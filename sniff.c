/* SPDX-License-Identifier: GPL-3.0-or-later
 * Passive receiver register settings adapted from soeinova/Fantasi,
 * platforms/flipper/rfid.c (284e9f2eae76618e520fc45452b5cfe35ecad2fb).
 */
#include <furi.h>
#include <furi/core/memmgr_heap.h>
#include <furi_hal.h>
#include <furi_hal_nfc.h>
#include <dolphin/dolphin.h>
#include <lib/drivers/st25r3916.h>
#include <storage/storage.h>
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>
#include "sniff_memory.h"
#include "sniff_packed.h"
#include "sniff_ui.h"

/* Setup and export only: keep it small so the capture ring can be larger. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("Os")
#endif

#define TAG "NfcSniff"

typedef enum {
    SniffPending,
    SniffActive,
    SniffPass,
    SniffFail,
} SniffCheck;

/* Hardware steps of one capture, exported as round_trip= in the TXT. */
enum {
    SniffStepChip,
    SniffStepReceiver,
    SniffStepCapture,
    SniffStepRestore,
    SniffStepRelease,
    SniffStepCount,
};

typedef enum {
    SniffCommandRecord,
    SniffCommandSave,
    SniffCommandQuit,
} SniffCommand;

typedef struct {
    SniffUi* ui;
    FuriMessageQueue* commands;
    FuriThread* worker;
    /* Below: worker only, except the launch-time reservation. */
    uint8_t checks[SniffStepCount];
    uint32_t sequence;
    bool decoded;
    uint8_t* raw;
    uint32_t raw_count;
    uint32_t ring_samples;
    SniffLog* log;
    void* workspace;
    SniffMemoryStats allocation;
    SniffCaptureStats raw_stats;
    SniffPackedStats packed_stats;
    SniffNativeStats native_stats;
    SniffPackedStream* packed_stream;
    SniffPackedLiveStats packed_live;
    atomic_bool stop_requested;
} SniffApp;

_Static_assert(ATOMIC_BOOL_LOCK_FREE == 2, "Capture stop flag must be lock-free");

/* Only these volatile registers are changed. Snapshot after HAL wake-up and restore
 * before HAL sleep. No SET_DEFAULT: that would erase OFW's analog calibration. */
static const uint8_t sniff_regs[] = {
    ST25R3916_REG_OP_CONTROL,
    ST25R3916_REG_MODE,
    ST25R3916_REG_RX_CONF1,
    ST25R3916_REG_RX_CONF2,
    ST25R3916_REG_RX_CONF3,
    ST25R3916_REG_RX_CONF4,
    ST25R3916_REG_AUX,
    ST25R3916_REG_IO_CONF2,
    ST25R3916_REG_IRQ_MASK_MAIN,
    ST25R3916_REG_IRQ_MASK_TIMER_NFC,
    ST25R3916_REG_IRQ_MASK_ERROR_WUP,
    ST25R3916_REG_IRQ_MASK_TARGET,
};

static bool sniff_write_checked(uint8_t reg, uint8_t value) {
    const FuriHalSpiBusHandle* spi = &furi_hal_spi_bus_handle_nfc;
    uint8_t actual = 0;
    st25r3916_write_reg(spi, reg, value);
    st25r3916_read_reg(spi, reg, &actual);
    if(actual == value) return true;
    FURI_LOG_E(TAG, "Register %02X: expected %02X got %02X", reg, value, actual);
    return false;
}

static bool sniff_chip_read(uint8_t* id) {
    st25r3916_read_reg(&furi_hal_spi_bus_handle_nfc, ST25R3916_REG_IC_IDENTITY, id);
    return (*id & ST25R3916_REG_IC_IDENTITY_ic_type_mask) ==
           ST25R3916_REG_IC_IDENTITY_ic_type_st25r3916;
}

static bool sniff_cancelled(void* context) {
    SniffApp* app = context;
    return atomic_load_explicit(&app->stop_requested, memory_order_relaxed);
}

static size_t sniff_heap_free(void* context) {
    UNUSED(context);
    return memmgr_get_free_heap();
}
static size_t sniff_heap_block(void* context) {
    UNUSED(context);
    return memmgr_heap_get_max_free_block();
}
static void* sniff_heap_allocate(size_t bytes, void* context) {
    UNUSED(context);
    return malloc(bytes);
}
static void sniff_heap_release(void* pointer, void* context) {
    UNUSED(context);
    free(pointer);
}

/* Reserve all capture memory once, at launch, and keep it until exit: the ring
 * is known good before the user records and later captures cannot fragment it. */
static bool sniff_reserve_memory(SniffApp* app) {
    void* blocks[SniffMemoryCount];
    const size_t fixed[SniffMemoryCount] = {
        [SniffMemoryLive] = sizeof(SniffLog),
        [SniffMemoryWorkspace] = SNIFF_PACKED_STREAM_WORK_BYTES};
    const SniffAllocator allocator = {
        .free_heap = sniff_heap_free,
        .max_block = sniff_heap_block,
        .allocate = sniff_heap_allocate,
        .release = sniff_heap_release};
    const bool planned = sniff_memory_plan(blocks, fixed, &allocator, &app->allocation);
    if(!planned || app->allocation.ring_samples < SNIFF_LIVE_RING_MIN) {
        for(size_t i = 0; i < SniffMemoryCount; i++)
            free(blocks[i]); /* all NULL when planning failed */
        return false;
    }
    app->raw = blocks[SniffMemoryRing];
    app->log = blocks[SniffMemoryLive];
    app->workspace = blocks[SniffMemoryWorkspace];
    app->ring_samples = app->allocation.ring_samples;
    return true;
}

/* False after any failure, with the reason shown to the user. */
static bool sniff_round_trip(SniffApp* app) {
    const FuriHalSpiBusHandle* spi = &furi_hal_spi_bus_handle_nfc;
    uint8_t saved[COUNT_OF(sniff_regs)];
    uint8_t chip = 0;
    bool awake_attempted = false;
    bool snapshot = false;
    bool all_ok = true;
    app->raw_count = 0;
    app->decoded = false;
    sniff_ui_message(app->ui, NULL, "Capture failed"); /* replaced by the result or a reason */
    memset(app->checks, 0, sizeof(app->checks));
    memset(&app->raw_stats, 0, sizeof(app->raw_stats));
    memset(&app->packed_live, 0, sizeof(app->packed_live));
    memset(&app->packed_stats, 0, sizeof(app->packed_stats));
    memset(&app->native_stats, 0, sizeof(app->native_stats));
    memset(app->log, 0, sizeof(*app->log));
    app->packed_stream = sniff_packed_stream_init(
        app->workspace, SNIFF_PACKED_STREAM_WORK_BYTES, app->log, &app->native_stats);
    if(!app->packed_stream) {
        sniff_ui_message(app->ui, NULL, "Decoder setup failed");
        return false;
    }
    app->checks[SniffStepChip] = SniffActive;
    if(furi_hal_nfc_acquire() != FuriHalNfcErrorNone) {
        app->checks[SniffStepChip] = SniffFail;
        sniff_ui_message(app->ui, NULL, "NFC is in use");
        return false;
    }
    furi_hal_power_insomnia_enter();

    do {
        awake_attempted = true;
        if(furi_hal_nfc_low_power_mode_stop() != FuriHalNfcErrorNone || !sniff_chip_read(&chip)) {
            app->checks[SniffStepChip] = SniffFail;
            sniff_ui_message(app->ui, NULL, "NFC chip not responding");
            all_ok = false;
            break;
        }
        app->checks[SniffStepChip] = SniffPass;

        for(size_t i = 0; i < COUNT_OF(sniff_regs); i++) {
            st25r3916_read_reg(spi, sniff_regs[i], &saved[i]);
        }
        snapshot = true;
        app->checks[SniffStepReceiver] = SniffActive;

        /* Mask chip IRQs before exposing its demodulator. Keep the OFW GPIO ISR
         * installed: no app callback or unloaded-code pointer is registered. */
        st25r3916_mask_irq(spi, ST25R3916_IRQ_MASK_ALL);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_STOP);
        bool config_ok = sniff_write_checked(
            ST25R3916_REG_OP_CONTROL,
            ST25R3916_REG_OP_CONTROL_en | ST25R3916_REG_OP_CONTROL_rx_en |
                ST25R3916_REG_OP_CONTROL_en_fd_auto_efd);
        config_ok &= sniff_write_checked(ST25R3916_REG_MODE, ST25R3916_REG_MODE_om_iso14443a);
        /* Passive AM-envelope settings from Fantasi's sniff_config. No RF TX. */
        config_ok &= sniff_write_checked(ST25R3916_REG_RX_CONF1, 0x03);
        config_ok &=
            sniff_write_checked(ST25R3916_REG_RX_CONF2, ST25R3916_REG_RX_CONF2_amd_sel_mixer);
        config_ok &= sniff_write_checked(ST25R3916_REG_RX_CONF3, 0x78);
        config_ok &= sniff_write_checked(ST25R3916_REG_RX_CONF4, 0x00);
        config_ok &= sniff_write_checked(ST25R3916_REG_AUX, ST25R3916_REG_AUX_dis_corr);
        config_ok &= sniff_write_checked(
            ST25R3916_REG_IO_CONF2,
            saved[7] & ~(ST25R3916_REG_IO_CONF2_miso_pd1 | ST25R3916_REG_IO_CONF2_miso_pd2));
        if(!config_ok) {
            app->checks[SniffStepReceiver] = SniffFail;
            sniff_ui_message(app->ui, NULL, "Receiver setup failed");
            all_ok = false;
            break;
        }
        st25r3916_direct_cmd(spi, ST25R3916_CMD_RESET_RXGAIN);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_UNMASK_RECEIVE_DATA);
        app->checks[SniffStepReceiver] = SniffPass;

        app->checks[SniffStepCapture] = SniffActive;
        sniff_ui_state(app->ui, SniffRecording); /* last requested redraw before DMA */
        st25r3916_direct_cmd(spi, ST25R3916_CMD_TRANSPARENT_MODE);
        furi_hal_spi_bus_handle_deinit(spi);
        /* Existing OFW deinit gives SCLK/CS pull-ups and MOSI low; only MISO
         * differs for sampling. No SPI transactions are permitted in this window. */
        furi_hal_gpio_init(spi->miso, GpioModeInput, GpioPullNo, GpioSpeedVeryHigh);
        SniffCaptureStats capture;
        const bool capture_ok = sniff_capture_packed_live(
            app->raw,
            app->ring_samples,
            &capture,
            &app->packed_stats,
            app->packed_stream,
            &app->packed_live,
            sniff_cancelled,
            app);
        furi_hal_spi_bus_handle_init(spi);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_STOP);
        app->raw_count = capture.count;
        app->raw_stats = capture;
        app->checks[SniffStepCapture] = capture_ok ? SniffPass : SniffFail;
        if(!capture_ok) {
            all_ok = false;
            const SniffPackedLiveStats* live = &app->packed_live;
            if(live->overruns && live->stop_reason != SniffStopError) {
                char note[32];
                snprintf(note, sizeof(note), "Data lost %lu times", (unsigned long)live->overruns);
                sniff_ui_message(app->ui, NULL, note);
            } else
                sniff_ui_message(app->ui, NULL, capture.error);
        }
    } while(false);

    app->checks[SniffStepRestore] = SniffActive;
    bool restored = true;
    if(snapshot) {
        restored = sniff_chip_read(&chip);
        /* OP_CONTROL first switches off the passive RX before restoring masks. */
        for(size_t i = 0; i < COUNT_OF(sniff_regs); i++) {
            if(!sniff_write_checked(sniff_regs[i], saved[i])) restored = false;
        }
        st25r3916_direct_cmd(spi, ST25R3916_CMD_RESET_RXGAIN);
        st25r3916_get_irq(spi);
        app->checks[SniffStepRestore] = restored ? SniffPass : SniffFail;
    } else {
        app->checks[SniffStepRestore] = SniffPending;
    }

    app->checks[SniffStepRelease] = SniffActive;
    bool sleep_ok = true;
    if(awake_attempted) {
        sleep_ok = furi_hal_nfc_low_power_mode_start() == FuriHalNfcErrorNone;
        uint8_t op = 0;
        st25r3916_read_reg(spi, ST25R3916_REG_OP_CONTROL, &op);
        sleep_ok &=
            !(op & (ST25R3916_REG_OP_CONTROL_en | ST25R3916_REG_OP_CONTROL_rx_en |
                    ST25R3916_REG_OP_CONTROL_tx_en | ST25R3916_REG_OP_CONTROL_wu));
    }
    sleep_ok &= furi_hal_nfc_release() == FuriHalNfcErrorNone;

    /* Independent acquire/read/release verifies the worker returned the bus. */
    bool relock_ok = furi_hal_nfc_acquire() == FuriHalNfcErrorNone;
    if(relock_ok) {
        relock_ok = sniff_chip_read(&chip);
        relock_ok &= furi_hal_nfc_release() == FuriHalNfcErrorNone;
    }
    app->checks[SniffStepRelease] = sleep_ok && relock_ok ? SniffPass : SniffFail;
    all_ok &= restored && sleep_ok && relock_ok;
    furi_hal_power_insomnia_exit();
    if(!restored || !sleep_ok || !relock_ok) sniff_ui_message(app->ui, NULL, "NFC cleanup failed");
    FURI_LOG_I(TAG, "Round trip %s, chip=%02X", all_ok ? "PASS" : "FAIL", chip);
    return all_ok;
}

static void sniff_put_u32(uint8_t* output, uint32_t value) {
    for(size_t i = 0; i < 4; i++)
        output[i] = (uint8_t)(value >> (8 * i));
}

static const char* sniff_integrity(SniffIntegrity value) {
    static const char* const names[] = {"--", "OK", "DIFF"};
    return names[value];
}

/* The live decoder already filled the log. Only the CRC/BCC pass is left. */
static void sniff_finish_trace(SniffApp* app) {
    if(!app->raw_count || !app->raw_stats.stopped || !app->raw_stats.stable ||
       !app->raw_stats.guards)
        return;
    const uint32_t began = DWT->CYCCNT;
    app->decoded = sniff_packed_stream_validate(app->packed_stream);
    SniffPackedLiveStats* live = &app->packed_live;
    live->validate_cycles = DWT->CYCCNT - began;
    app->native_stats.decode_cycles = live->decode_cycles > UINT32_MAX ? UINT32_MAX :
                                                                         live->decode_cycles;
}

static void sniff_show_result(SniffApp* app, bool ok) {
    char title[24], note[32];
    snprintf(title, sizeof(title), "%u frames", app->decoded ? app->log->count : 0U);
    if(!ok) {
        sniff_ui_message(app->ui, title, NULL); /* keep the note set where it failed */
        return;
    }
    if(!app->decoded)
        strlcpy(note, "Trace check failed", sizeof(note));
    else if(app->log->full)
        strlcpy(note, "Trace full, stopped", sizeof(note));
    else
        strlcpy(note, "No data lost", sizeof(note));
    sniff_ui_message(app->ui, title, note);
}

static const char* sniff_stop_name(SniffStopReason reason) {
    static const char* const names[] = {"none", "requested", "full", "error"};
    return reason <= SniffStopError ? names[reason] : "unknown";
}

static bool sniff_save_frames(File* file, const SniffLog* log) {
    char line[192];
    int n;
    bool ok = true;
    for(size_t i = 0; ok && i < log->count; i++) {
        SniffLogView frame;
        SniffLogPosition stored;
        if(!sniff_log_get(log, i, &frame) || !sniff_log_position(log, i, &stored)) {
            ok = false;
            break;
        }
        const SniffLogView* f = &frame;
        n = snprintf(
            line,
            sizeof(line),
            "%c sample=%llu..%llu bits=%u Pbad=%u CRC=%s BCC=%s partial=%u %s\n",
            f->direction,
            (unsigned long long)stored.start,
            (unsigned long long)stored.end,
            f->bits,
            f->parity_errors,
            sniff_integrity(f->crc),
            sniff_integrity(f->bcc),
            f->truncated,
            sniff_log_view_name(log, i, f));
        ok = n > 0 && (size_t)n < sizeof(line) && storage_file_write(file, line, n) == (size_t)n;
        for(size_t j = 0; ok && j < f->size; j++) {
            n = snprintf(
                line,
                sizeof(line),
                "%02X%s%s",
                f->data[j],
                (f->parity_bad && (f->parity_bad[j / 8] & (1U << (j % 8)))) ? "!" : "",
                j + 1 == f->size ? "\n" : " ");
            ok = storage_file_write(file, line, n) == (size_t)n;
        }
    }
    return ok;
}

static bool sniff_save_packed_live(SniffApp* app, File* file) {
    const SniffPackedLiveStats* l = &app->packed_live;
    const SniffNativeStats* d = &app->native_stats;
    char text[512];
    int n = snprintf(
        text,
        sizeof(text),
        "continuous=1 circular_dma=1 sample_hz=2000000 raw_tail_only=1 "
        "produced_bytes=%llu consumed_bytes=%llu discarded_bytes=%llu unprocessed_bytes=%llu "
        "raw_start_sample=%llu timeline_valid=%u elapsed_ms=%lu stop=%s\n",
        (unsigned long long)l->produced_bytes,
        (unsigned long long)l->consumed_bytes,
        (unsigned long long)l->discarded_bytes,
        (unsigned long long)l->unprocessed_bytes,
        (unsigned long long)l->raw_start_sample,
        l->timeline_valid,
        (unsigned long)l->elapsed_ms,
        sniff_stop_name(l->stop_reason));
    if(n <= 0 || (size_t)n >= sizeof(text) || storage_file_write(file, text, n) != (size_t)n)
        return false;
    n = snprintf(
        text,
        sizeof(text),
        "overruns=%lu max_backlog_bytes=%lu backlog_limit_bytes=%lu "
        "max_poll_cycles=%lu copy_cycles=%llu max_copy_cycles=%lu "
        "decode_cycles=%llu decode_active_cycles=%llu max_feed_cycles=%lu feed_calls=%lu "
        "feed_bytes=%u finish_cycles=%lu validate_cycles=%lu\n",
        (unsigned long)l->overruns,
        (unsigned long)l->max_backlog_bytes,
        (unsigned long)l->backlog_limit_bytes,
        (unsigned long)l->max_poll_cycles,
        (unsigned long long)l->copy_cycles,
        (unsigned long)l->max_copy_cycles,
        (unsigned long long)l->decode_cycles,
        (unsigned long long)l->active_decode_cycles,
        (unsigned long)l->max_feed_cycles,
        (unsigned long)l->feed_calls,
        SNIFF_PACKED_FEED_BYTES,
        (unsigned long)l->finish_cycles,
        (unsigned long)l->validate_cycles);
    if(n <= 0 || (size_t)n >= sizeof(text) || storage_file_write(file, text, n) != (size_t)n)
        return false;
    n = snprintf(
        text,
        sizeof(text),
        "incremental_promotions=%lu resync_waits=%lu resync_resumes=%lu "
        "resync_skipped_samples=%lu resync_waiting=%lu samples_saturated=%u\n"
        "trace_frames=%u trace_full=%u trace_limited=%u trace_payload_bytes=%u\n",
        (unsigned long)d->promotions,
        (unsigned long)d->recovery_waits,
        (unsigned long)d->recovery_resumes,
        (unsigned long)d->recovery_skipped_samples,
        (unsigned long)d->recovery_waiting,
        l->produced_bytes > UINT32_MAX / 8U,
        app->log->count,
        app->log->full,
        app->log->limited,
        app->log->payload_bytes);
    if(n <= 0 || (size_t)n >= sizeof(text) || storage_file_write(file, text, n) != (size_t)n)
        return false;
    static const char* const causes[] = {"backlog", "copy", "stall", "hardware", "tail"};
    for(unsigned i = 0; i < l->loss_count + (l->overruns ? 1U : 0U); i++) {
        const bool last = i == l->loss_count;
        const SniffPackedLoss* loss = last ? &l->last_loss : &l->losses[i];
        n = snprintf(
            text,
            sizeof(text),
            "packed_loss=%s%u sample=%llu skipped_bytes=%lu cause=%s\n",
            last ? "last/" : "",
            i + 1U,
            (unsigned long long)loss->sample,
            (unsigned long)loss->skipped_bytes,
            causes[loss->cause]);
        if(n <= 0 || (size_t)n >= sizeof(text) || storage_file_write(file, text, n) != (size_t)n)
            return false;
    }
    return true;
}

static bool sniff_save_packed_report(SniffApp* app, Storage* storage, uint32_t save_id) {
    char path[100], text[768];
    snprintf(
        path,
        sizeof(path),
        APP_DATA_PATH("packed_%08lX_%08lX.txt"),
        (unsigned long)save_id,
        (unsigned long)app->sequence);
    const SniffCaptureStats* c = &app->raw_stats;
    const SniffPackedStats* p = &app->packed_stats;
    const int n = snprintf(
        text,
        sizeof(text),
        "NFC Sniff V48 packed capture; mode=continuous; native 2MHz decoder\n"
        "clock_hz=%u divider=%u sample_hz=%u first_sample=bit7\n"
        "bytes=%lu samples=%lu capacity_bytes=%lu transferred_bytes=%lu\n"
        "elapsed_cycles=%lu remaining=%lu dma_flags=%08lX spi_status_or=%08lX drained=%lu\n"
        "complete=%u stopped=%u stable=%u guards=%u spi_restored=%u dma_restored=%u pins_held=%u tim2_off=%u\n"
        "high=%lu edges=%lu max_run=%lu error=%s\n"
        "round_trip=%u%u%u%u%u (0=pending 1=active 2=pass 3=fail)\n",
        SNIFF_TIMER_HZ,
        SNIFF_PACKED_DIV,
        SNIFF_TIMER_HZ / SNIFF_PACKED_DIV,
        (unsigned long)c->count,
        (unsigned long)c->count * 8U,
        (unsigned long)p->capacity_bytes,
        (unsigned long)p->transferred_bytes,
        (unsigned long)p->elapsed_cycles,
        (unsigned long)c->remaining,
        (unsigned long)c->dma_flags,
        (unsigned long)p->spi_status,
        (unsigned long)p->drained_bytes,
        c->complete,
        c->stopped,
        c->stable,
        c->guards,
        p->spi_restored,
        p->dma_restored,
        p->pins_held,
        p->tim2_untouched,
        (unsigned long)c->high,
        (unsigned long)c->edges,
        (unsigned long)c->max_run,
        c->error[0] ? c->error : "none",
        app->checks[0],
        app->checks[1],
        app->checks[2],
        app->checks[3],
        app->checks[4]);
    File* file = storage_file_alloc(storage);
    bool ok = n > 0 && (size_t)n < sizeof(text) &&
              storage_file_open(file, path, FSAM_WRITE, FSOM_CREATE_NEW);
    if(ok) ok = storage_file_write(file, text, n) == (size_t)n && storage_file_sync(file);
    if(ok) ok = sniff_save_packed_live(app, file);
    if(ok) {
        const int extra = snprintf(
            text,
            sizeof(text),
            "active_cr1=%08lX active_cr2=%08lX active_dma_ccr=%08lX active_dmamux=%08lX stop_sr=%08lX\n"
            "clock_output=PB3_AF5 external_pin=5 nfc_sclk=PA5_high pb3_restored=%u\n",
            (unsigned long)p->active_cr1,
            (unsigned long)p->active_cr2,
            (unsigned long)p->active_dma_ccr,
            (unsigned long)p->active_dmamux,
            (unsigned long)p->stop_status,
            p->clock_pin_restored);
        ok = extra > 0 && (size_t)extra < sizeof(text) &&
             storage_file_write(file, text, extra) == (size_t)extra && storage_file_sync(file);
    }
    if(ok) {
        const SniffMemoryStats* m = &app->allocation;
        const int extra = snprintf(
            text,
            sizeof(text),
            "ring_bytes=%lu workspace_bytes=%lu "
            "heap_before=%lu block_before=%lu heap_after=%lu block_after=%lu alloc_attempts=%lu\n",
            (unsigned long)app->ring_samples,
            (unsigned long)SNIFF_PACKED_STREAM_WORK_BYTES,
            (unsigned long)m->initial_heap,
            (unsigned long)m->initial_block,
            (unsigned long)m->final_heap,
            (unsigned long)m->final_block,
            (unsigned long)m->attempts);
        ok = extra > 0 && (size_t)extra < sizeof(text) &&
             storage_file_write(file, text, extra) == (size_t)extra;
    }
    if(ok && app->decoded) {
        const SniffNativeStats* d = &app->native_stats;
        const int n = snprintf(
            text,
            sizeof(text),
            "decode=packed2m sample_divider=32 cycles=%lu workspace=%u\n"
            "regions=%lu rejected=%lu reader=%lu card=%lu phase_trials=%lu ambiguous_bits=%lu\n"
            "crc_ok=%lu crc_bad=%lu parity_bad=%lu partial_frames=%lu max_card_bytes=%lu frame_limits=%lu\n"
            "reader_trials=%lu reader_fast=%lu reader_fallbacks=%lu reader_low_starts=%lu card_trials=%lu\n"
            "card_fast=%lu card_fallbacks=%lu card_full_trials=%lu\n",
            (unsigned long)d->decode_cycles,
            SNIFF_PACKED_STREAM_WORK_BYTES,
            (unsigned long)d->regions,
            (unsigned long)d->rejected,
            (unsigned long)d->reader_frames,
            (unsigned long)d->card_frames,
            (unsigned long)d->phase_trials,
            (unsigned long)d->ambiguous_bits,
            (unsigned long)d->crc_ok,
            (unsigned long)d->crc_bad,
            (unsigned long)d->parity_bad,
            (unsigned long)d->partial_frames,
            (unsigned long)d->max_card_bytes,
            (unsigned long)d->frame_limits,
            (unsigned long)d->reader_trials,
            (unsigned long)d->reader_fast,
            (unsigned long)d->reader_fallbacks,
            (unsigned long)d->reader_low_starts,
            (unsigned long)d->card_trials,
            (unsigned long)d->card_fast,
            (unsigned long)d->card_fallbacks,
            (unsigned long)d->card_full_trials);
        ok = n > 0 && (size_t)n < sizeof(text) && storage_file_write(file, text, n) == (size_t)n &&
             sniff_save_frames(file, app->log) && storage_file_sync(file);
    }
    ok = storage_file_close(file) && ok;
    storage_file_free(file);
    return ok;
}

static bool sniff_save_raw(SniffApp* app, Storage* storage, uint32_t save_id) {
    char path[100];
    snprintf(
        path,
        sizeof(path),
        APP_DATA_PATH("packed_%08lX_%08lX.spis"),
        (unsigned long)save_id,
        (unsigned long)app->sequence);
    const SniffCaptureStats* stats = &app->raw_stats;
    const SniffPackedStats* p = &app->packed_stats;
    const SniffPackedLiveStats* l = &app->packed_live;
    /* Fixed little-endian header, independent of struct padding or compiler ABI. */
    uint8_t header[128] = {'S', 'P', 'I', 'S'};
    const uint32_t words[] = {
        2U,
        sizeof(header),
        SNIFF_TIMER_HZ,
        SNIFF_PACKED_DIV,
        app->raw_count,
        app->raw_count * 8U,
        1U, /* first chronological sample in bit 7 */
        (uint32_t)stats->complete | ((uint32_t)stats->stopped << 1) |
            ((uint32_t)stats->stable << 2) | ((uint32_t)stats->guards << 3),
        stats->dma_flags,
        stats->high,
        stats->edges,
        stats->max_run,
        stats->remaining,
        p->elapsed_cycles,
        p->spi_status,
        p->capacity_bytes,
        0U, /* unused: was the length of a one-shot capture */
        p->transferred_bytes,
        p->drained_bytes,
        (uint32_t)p->spi_restored | ((uint32_t)p->dma_restored << 1) |
            ((uint32_t)p->pins_held << 2) | ((uint32_t)p->tim2_untouched << 3),
        0U,
        (uint32_t)l->produced_bytes,
        (uint32_t)(l->produced_bytes >> 32),
        (uint32_t)l->raw_start_sample,
        (uint32_t)(l->raw_start_sample >> 32),
        (uint32_t)l->discarded_bytes,
        (uint32_t)(l->discarded_bytes >> 32),
        l->overruns,
        1U | ((uint32_t)l->timeline_valid << 1) | ((uint32_t)(l->overruns != 0) << 2)};
    for(size_t i = 0; i < COUNT_OF(words); i++)
        sniff_put_u32(header + 4U + 4U * i, words[i]);
    File* file = storage_file_alloc(storage);
    bool ok = storage_file_open(file, path, FSAM_WRITE, FSOM_CREATE_NEW) &&
              storage_file_write(file, header, sizeof(header)) == sizeof(header) &&
              storage_file_write(file, app->raw + SNIFF_GUARD_SIZE, app->raw_count) ==
                  app->raw_count &&
              storage_file_sync(file);
    /* Storage requires close even when open failed. */
    ok = storage_file_close(file) && ok;
    storage_file_free(file);
    return ok;
}

/* Worker is serial: capture always releases NFC/SPI before a Save command.
 * Never touch the SD bus during the transparent or DMA window. */
static void sniff_save(SniffApp* app) {
    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_common_mkdir(storage, APP_DATA_PATH(""));
    const uint32_t save_id = furi_get_tick();
    /* The raw samples are only the last quarter second, mostly silence after a
     * manual stop. Save them for debugging only: Settings > System > Debug. A
     * failed attempt has none, but its report is still evidence. */
    const bool save_raw = app->raw_count && furi_hal_rtc_is_flag_set(FuriHalRtcFlagDebug);
    const bool raw_ok = !save_raw || sniff_save_raw(app, storage, save_id);
    const bool report_ok = sniff_save_packed_report(app, storage, save_id);
    furi_record_close(RECORD_STORAGE);
    sniff_ui_message(
        app->ui,
        NULL,
        raw_ok && report_ok ? "Saved" :
        raw_ok              ? "Trace save failed" :
                              "Save failed");
}

static int32_t sniff_worker(void* context) {
    SniffApp* app = context;
    SniffCommand command;
    while(furi_message_queue_get(app->commands, &command, FuriWaitForever) == FuriStatusOk) {
        if(command == SniffCommandQuit) break;
        if(command == SniffCommandSave) {
            sniff_save(app);
        } else {
            app->sequence++;
            const bool ok = sniff_round_trip(app);
            sniff_finish_trace(app);
            sniff_show_result(app, ok);
            if(app->decoded) dolphin_deed(DolphinDeedNfcRead);
        }
        sniff_ui_state(app->ui, SniffDone);
    }
    return 0;
}

/* UI thread. The UI allows one command at a time, so the queue never blocks. */
static void sniff_command(SniffApp* app, SniffCommand command) {
    furi_message_queue_put(app->commands, &command, FuriWaitForever);
}

static void sniff_action_record(void* context) {
    SniffApp* app = context;
    atomic_store_explicit(&app->stop_requested, false, memory_order_relaxed);
    sniff_command(app, SniffCommandRecord);
}

static void sniff_action_stop(void* context) {
    SniffApp* app = context;
    atomic_store_explicit(&app->stop_requested, true, memory_order_relaxed);
}

static void sniff_action_save(void* context) {
    sniff_command(context, SniffCommandSave);
}

int32_t sniff_app(void* context) {
    UNUSED(context);
    static const SniffUiActions actions = {
        .record = sniff_action_record, .stop = sniff_action_stop, .save = sniff_action_save};
    SniffApp* app = malloc(sizeof(SniffApp));
    memset(app, 0, sizeof(SniffApp));
    atomic_init(&app->stop_requested, false);
    app->commands = furi_message_queue_alloc(2, sizeof(SniffCommand));
    app->ui = sniff_ui_alloc(&actions, app);
    app->worker = furi_thread_alloc_ex("NfcSniffWorker", 4096, sniff_worker, app);
    /* After the UI has its memory, before any input is handled. */
    if(!sniff_reserve_memory(app))
        sniff_ui_low_memory(app->ui, app->allocation.ring_samples / 1024U);
    furi_thread_start(app->worker);

    sniff_ui_run(app->ui);

    /* Queue quit instead of killing the worker. Hardware cleanup must finish
     * before GUI/context/FAP code is freed. Pending commands run first. */
    sniff_action_stop(app);
    sniff_command(app, SniffCommandQuit);
    furi_thread_join(app->worker);
    furi_thread_free(app->worker);
    free(app->raw); /* worker has stopped DMA and joined */
    free(app->workspace);
    free(app->log);
    sniff_ui_free(app->ui);
    furi_message_queue_free(app->commands);
    free(app);
    return 0;
}
