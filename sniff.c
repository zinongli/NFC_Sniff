/* SPDX-License-Identifier: GPL-3.0-or-later
 * Passive receiver register settings adapted from soeinova/Fantasi,
 * platforms/flipper/rfid.c (284e9f2eae76618e520fc45452b5cfe35ecad2fb).
 */
#include <furi.h>
#include <furi/core/memmgr_heap.h>
#include <furi_hal.h>
#include <furi_hal_nfc.h>
#include <gui/gui.h>
#include <input/input.h>
#include <lib/drivers/st25r3916.h>
#include <storage/storage.h>
#include <stdio.h>
#include <stdatomic.h>
#include <string.h>
#include "sniff_capture.h"
#include "sniff_decode.h"
#include "sniff_memory.h"

#define TAG         "Sniff"
#define SNIFF_STEPS 6

typedef enum {
    SniffPending,
    SniffActive,
    SniffPass,
    SniffFail,
} SniffCheck;

typedef struct {
    uint32_t sequence;
    bool quit;
    bool wait_field;
    bool save;
} SniffCommand;

typedef struct {
    SniffLog log;
    SniffStream stream;
} SniffLiveMemory;

/* Keep the canvas snapshot small: GUI's thread stack is only 2 KB. The full
 * diagnostic event history stays in SniffApp and is only used for SD export. */
typedef struct {
    uint64_t discarded;
    uint32_t elapsed_ms;
    uint32_t overruns;
    uint32_t max_backlog;
    uint32_t max_loop_cycles;
    uint32_t max_poll_ticks;
    uint32_t decode_max_cycles;
    uint32_t phase_max_cycles[SniffPhaseCount];
    SniffStopReason stop_reason;
    bool full;
} SniffLiveView;

typedef struct {
    SniffCheck checks[SNIFF_STEPS];
    uint32_t sequence;
    uint32_t passed;
    uint8_t chip;
    uint8_t bad_reg;
    bool busy;
    bool cancel;
    bool stop;
    bool recording;
    uint8_t page;
    uint16_t frame_index;
    uint16_t hex_offset;
    uint16_t frame_count;
    uint16_t reader_count;
    uint16_t card_count;
    bool decoded;
    bool limited;
    bool waiting;
    SniffCaptureStats capture;
    SniffLiveView live;
    char message[24];
} SniffModel;

typedef struct {
    FuriMutex* mutex;
    FuriMessageQueue* input;
    FuriMessageQueue* commands;
    FuriThread* worker;
    ViewPort* viewport;
    SniffModel model;
    uint8_t* raw;
    uint32_t raw_count;
    uint32_t ring_samples;
    SniffMemoryStats allocation;
    SniffCaptureStats raw_stats;
    SniffTrace* trace;
    SniffLiveMemory* continuous;
    SniffDecodeWorkspace* workspace;
    atomic_bool stop_requested;
    SniffLiveStats last_live;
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

static void sniff_check(SniffApp* app, size_t step, SniffCheck check) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->model.checks[step] = check;
    furi_mutex_release(app->mutex);
    view_port_update(app->viewport);
}

static bool sniff_write_checked(SniffApp* app, uint8_t reg, uint8_t value) {
    const FuriHalSpiBusHandle* spi = &furi_hal_spi_bus_handle_nfc;
    uint8_t actual = 0;
    st25r3916_write_reg(spi, reg, value);
    st25r3916_read_reg(spi, reg, &actual);
    if(actual == value) return true;
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->model.bad_reg = reg;
    furi_mutex_release(app->mutex);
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

static void sniff_message(SniffApp* app, const char* message) {
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    strlcpy(app->model.message, message, sizeof(app->model.message));
    furi_mutex_release(app->mutex);
    view_port_update(app->viewport);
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

static void sniff_publish_capture(SniffApp* app) {
    const SniffLiveStats* live = &app->last_live;
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    SniffLiveView* view = &app->model.live;
    view->discarded = live->discarded;
    view->elapsed_ms = live->elapsed_ms;
    view->overruns = live->overruns;
    view->max_backlog = live->max_backlog;
    view->max_loop_cycles = live->max_loop_cycles;
    view->max_poll_ticks = live->max_poll_ticks;
    view->decode_max_cycles = live->decode_max_cycles;
    for(size_t p = 0; p < SniffPhaseCount; p++)
        view->phase_max_cycles[p] = live->phases[p].max_cycles;
    view->stop_reason = live->stop_reason;
    view->full = live->full;
    app->model.frame_count = app->continuous->log.count;
    app->model.reader_count = app->continuous->log.readers;
    app->model.card_count = app->continuous->log.cards;
    app->model.limited = app->continuous->log.limited;
    furi_mutex_release(app->mutex);
    view_port_update(app->viewport);
}

static void sniff_round_trip(SniffApp* app, bool wait_field) {
    const FuriHalSpiBusHandle* spi = &furi_hal_spi_bus_handle_nfc;
    uint8_t saved[COUNT_OF(sniff_regs)];
    uint8_t chip = 0;
    bool awake_attempted = false;
    bool snapshot = false;
    bool all_ok = true;
    app->raw_count = 0;
    /* Plan once, before NFC acquire. Retain every block until app exit.
     * Alternate orders recover large contiguous space without cutting reserves. */
    if(!app->raw) {
        void* blocks[SniffMemoryCount];
        const size_t fixed[] = {0, sizeof(SniffLiveMemory),
                               sizeof(SniffDecodeWorkspace), sizeof(SniffTrace)};
        const SniffAllocator allocator = {
            .free_heap = sniff_heap_free, .max_block = sniff_heap_block,
            .allocate = sniff_heap_allocate, .release = sniff_heap_release};
        if(!sniff_memory_plan(blocks, fixed, &allocator, &app->allocation)) {
            sniff_check(app, 3, SniffFail);
            sniff_message(app, "Capture: low RAM");
            return;
        }
        app->raw = blocks[SniffMemoryRing];
        app->continuous = blocks[SniffMemoryLive];
        app->workspace = blocks[SniffMemoryWorkspace];
        app->trace = blocks[SniffMemoryTrace];
        app->ring_samples = app->allocation.ring_samples;
    }
    sniff_stream_init(&app->continuous->stream, app->workspace, app->trace, &app->continuous->log);

    sniff_check(app, 1, SniffActive);
    if(furi_hal_nfc_acquire() != FuriHalNfcErrorNone) {
        sniff_check(app, 1, SniffFail);
        sniff_message(app, "NFC acquire failed");
        return;
    }
    furi_hal_power_insomnia_enter();

    do {
        awake_attempted = true;
        if(furi_hal_nfc_low_power_mode_stop() != FuriHalNfcErrorNone || !sniff_chip_read(&chip)) {
            sniff_check(app, 1, SniffFail);
            all_ok = false;
            break;
        }
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.chip = chip;
        furi_mutex_release(app->mutex);
        sniff_check(app, 1, SniffPass);

        for(size_t i = 0; i < COUNT_OF(sniff_regs); i++) {
            st25r3916_read_reg(spi, sniff_regs[i], &saved[i]);
        }
        snapshot = true;
        sniff_check(app, 2, SniffActive);

        /* Mask chip IRQs before exposing its demodulator. Keep the OFW GPIO ISR
         * installed: no app callback or unloaded-code pointer is registered. */
        st25r3916_mask_irq(spi, ST25R3916_IRQ_MASK_ALL);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_STOP);
        bool config_ok = sniff_write_checked(
            app,
            ST25R3916_REG_OP_CONTROL,
            ST25R3916_REG_OP_CONTROL_en | ST25R3916_REG_OP_CONTROL_rx_en |
                ST25R3916_REG_OP_CONTROL_en_fd_auto_efd);
        config_ok &= sniff_write_checked(app, ST25R3916_REG_MODE, ST25R3916_REG_MODE_om_iso14443a);
        /* Passive AM-envelope settings from Fantasi's sniff_config. No RF TX. */
        config_ok &= sniff_write_checked(app, ST25R3916_REG_RX_CONF1, 0x03);
        config_ok &=
            sniff_write_checked(app, ST25R3916_REG_RX_CONF2, ST25R3916_REG_RX_CONF2_amd_sel_mixer);
        config_ok &= sniff_write_checked(app, ST25R3916_REG_RX_CONF3, 0x78);
        config_ok &= sniff_write_checked(app, ST25R3916_REG_RX_CONF4, 0x00);
        config_ok &= sniff_write_checked(app, ST25R3916_REG_AUX, ST25R3916_REG_AUX_dis_corr);
        config_ok &= sniff_write_checked(
            app,
            ST25R3916_REG_IO_CONF2,
            saved[7] & ~(ST25R3916_REG_IO_CONF2_miso_pd1 | ST25R3916_REG_IO_CONF2_miso_pd2));
        if(!config_ok) {
            sniff_check(app, 2, SniffFail);
            all_ok = false;
            break;
        }
        st25r3916_direct_cmd(spi, ST25R3916_CMD_RESET_RXGAIN);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_UNMASK_RECEIVE_DATA);
        sniff_check(app, 2, SniffPass);

        if(wait_field) {
            sniff_message(app, "Waiting for field (5s)");
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->model.waiting = true;
            furi_mutex_release(app->mutex);
            const uint32_t started = furi_get_tick();
            while(!furi_hal_nfc_field_is_present() && !sniff_cancelled(app) &&
                  furi_get_tick() - started < 5000U) {
                furi_delay_ms(5);
            }
            const bool found = furi_hal_nfc_field_is_present();
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->model.waiting = false;
            furi_mutex_release(app->mutex);
            if(sniff_cancelled(app) || !found) {
                all_ok = false;
                sniff_check(app, 3, SniffFail);
                sniff_message(app, found ? "Cancelled" : "No field / cancelled");
                break;
            }
        }
        if(sniff_cancelled(app)) {
            all_ok = false;
            sniff_check(app, 3, SniffFail);
            sniff_message(app, "Cancelled");
            break;
        }
        sniff_check(app, 3, SniffActive);
        sniff_message(app, "Recording. OK: stop");
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.recording = true;
        furi_mutex_release(app->mutex);
        view_port_update(app->viewport); /* last requested redraw before DMA */
        st25r3916_direct_cmd(spi, ST25R3916_CMD_TRANSPARENT_MODE);
        furi_hal_spi_bus_handle_deinit(spi);
        /* Existing OFW deinit gives SCLK/CS pull-ups and MOSI low; only MISO
         * differs for sampling. No SPI transactions are permitted in this window. */
        furi_hal_gpio_init(spi->miso, GpioModeInput, GpioPullNo, GpioSpeedVeryHigh);
        SniffCaptureStats capture;
        const bool capture_ok = sniff_capture_live(
            app->raw, app->ring_samples, &capture, &app->last_live,
            &app->continuous->stream, sniff_cancelled, app);
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.recording = false;
        furi_mutex_release(app->mutex);
        sniff_publish_capture(app);
        furi_hal_spi_bus_handle_init(spi);
        st25r3916_direct_cmd(spi, ST25R3916_CMD_STOP);
        app->raw_count = capture.count;
        app->raw_stats = capture;
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.capture = capture;
        furi_mutex_release(app->mutex);
        sniff_check(app, 3, capture_ok ? SniffPass : SniffFail);
        if(!capture_ok) {
            all_ok = false;
            sniff_message(app, capture.error);
        }
    } while(false);

    sniff_check(app, 4, SniffActive);
    bool restored = true;
    if(snapshot) {
        restored = sniff_chip_read(&chip);
        /* OP_CONTROL first switches off the passive RX before restoring masks. */
        for(size_t i = 0; i < COUNT_OF(sniff_regs); i++) {
            if(!sniff_write_checked(app, sniff_regs[i], saved[i])) restored = false;
        }
        st25r3916_direct_cmd(spi, ST25R3916_CMD_RESET_RXGAIN);
        st25r3916_get_irq(spi);
        sniff_check(app, 4, restored ? SniffPass : SniffFail);
    } else {
        sniff_check(app, 4, SniffPending);
    }

    sniff_check(app, 5, SniffActive);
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
    sniff_check(app, 5, sleep_ok && relock_ok ? SniffPass : SniffFail);
    all_ok &= restored && sleep_ok && relock_ok;
    furi_hal_power_insomnia_exit();
    if(all_ok) {
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.passed++;
        furi_mutex_release(app->mutex);
        sniff_message(app, "Done. Up/Down: details");
    }
    FURI_LOG_I(TAG, "Round trip %s, chip=%02X", all_ok ? "PASS" : "FAIL", chip);
}

static void sniff_put_u32(uint8_t* output, uint32_t value) {
    for(size_t i = 0; i < 4; i++)
        output[i] = (uint8_t)(value >> (8 * i));
}

static const char* sniff_integrity(SniffIntegrity value) {
    static const char* const names[] = {"--", "OK", "DIFF"};
    return names[value];
}

static void sniff_decode_latest(SniffApp* app) {
    /* Stream decoder already ran behind DMA. Publish the complete retained log,
     * never re-decode the final raw ring as if it were the entire recording. */
    if(!app->continuous || !app->raw_count || !app->raw_stats.stopped || !app->raw_stats.stable ||
       !app->raw_stats.guards)
        return;
    SniffLog* log = &app->continuous->log;
    const uint32_t began = DWT->CYCCNT;
    const bool validated = sniff_log_validate(log);
    app->last_live.post_validate_cycles = DWT->CYCCNT - began;
    if(!validated) {
        sniff_message(app, "Trace validation failed");
        return;
    }
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    app->model.decoded = true;
    app->model.frame_count = log->count;
    app->model.reader_count = log->readers;
    app->model.card_count = log->cards;
    app->model.limited = log->limited;
    /* Publish only after all frames are complete. Draw copies a single frame
     * while holding this mutex; decoding never races a visible trace. */
    app->model.frame_index = 0;
    app->model.hex_offset = 0;
    furi_mutex_release(app->mutex);
    sniff_message(
        app,
        log->limited ? "GAPS: incomplete trace" :
        log->full    ? "Trace full: prefix kept" :
        log->count   ? "Frames ready: Down x2" :
                       "No decoded frames");
}

static const char* sniff_stop_name(SniffStopReason reason) {
    static const char* const names[] = {"none", "requested", "full", "error"};
    return reason <= SniffStopError ? names[reason] : "unknown";
}

static const char* sniff_phase_name(unsigned phase) {
    static const char* const names[] = {"poll", "copy", "stream", "yield", "control", "metrics"};
    return phase < COUNT_OF(names) ? names[phase] : "unknown";
}

static bool sniff_save_loss(File* file, const SniffLossEvent* e, const char* label) {
    static const char* const causes[] = {"backlog", "copy_overwrite", "stall", "dma", "tail"};
    char line[192];
    const int n = snprintf(
        line,
        sizeof(line),
        "loss=%s sample=%llu skipped=%lu backlog=%lu cause=%s preceding_phase=%s phase_cycles=%lu\n",
        label,
        (unsigned long long)e->sample,
        (unsigned long)e->skipped,
        (unsigned long)e->backlog,
        e->cause < COUNT_OF(causes) ? causes[e->cause] : "unknown",
        sniff_phase_name(e->phase),
        (unsigned long)e->phase_cycles);
    return n > 0 && (size_t)n < sizeof(line) && storage_file_write(file, line, n) == (size_t)n;
}

static bool sniff_save_trace(SniffApp* app, Storage* storage, uint32_t save_id) {
    char path[100], line[192];
    snprintf(
        path,
        sizeof(path),
        APP_DATA_PATH("trace_%08lX_%08lX.txt"),
        (unsigned long)save_id,
        (unsigned long)app->model.sequence);
    File* file = storage_file_alloc(storage);
    bool ok = storage_file_open(file, path, FSAM_WRITE, FSOM_CREATE_NEW);
    if(ok) {
        int n = snprintf(
            line,
            sizeof(line),
            "Sniff S23 14A 106kbps; sample_hz=64000000/26; frames=%u; gaps=%lu; full=%u; limited=%u\n",
            app->continuous->log.count,
            (unsigned long)app->continuous->log.gaps,
            app->continuous->log.full,
            app->continuous->log.limited);
        ok = storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "limits frame_bytes=%u scratch_edges=%u scratch_span=%u bitrate=106\n",
            SNIFF_LONG_FRAME_BYTES,
            SNIFF_EDGE_COUNT,
            UINT16_MAX);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "region_edge_limits=%lu region_span_limits=%lu includes_stable_tail=1\n",
            (unsigned long)app->continuous->stream.edge_limits,
            (unsigned long)app->continuous->stream.span_limits);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        const SniffStream* stream = &app->continuous->stream;
        n = snprintf(
            line,
            sizeof(line),
            "incremental_promotions=%lu rejects=%lu frame_limits=%lu\n",
            (unsigned long)stream->incremental_frames,
            (unsigned long)stream->incremental_rejects,
            (unsigned long)stream->frame_limits);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "promotion_reasons few_edges=%lu card_gap=%lu reader_probe=%lu card_phase=%lu stored=%u max=%u\n",
            (unsigned long)stream->promotion_reasons[SniffPromotionFewEdges],
            (unsigned long)stream->promotion_reasons[SniffPromotionCardGap],
            (unsigned long)stream->promotion_reasons[SniffPromotionReaderProbe],
            (unsigned long)stream->promotion_reasons[SniffPromotionCardPhase],
            stream->promotion_event_count, SNIFF_PROMOTION_EVENTS);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        static const char* const reasons[] = {"unknown", "few_edges", "card_gap", "reader_probe", "card_phase"};
        for(size_t i = 0; ok && i < stream->promotion_event_count; i++) {
            const SniffPromotionEvent* e = &stream->promotion_events[i];
            n = snprintf(
                line, sizeof(line),
                "promotion_reject=%u sample=%llu reason=%s edges=%lu span=%lu index=%lu gap=%lu\n",
                (unsigned)i + 1U, (unsigned long long)e->sample, reasons[e->reason],
                (unsigned long)e->edges, (unsigned long)e->span,
                (unsigned long)e->index, (unsigned long)e->gap);
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
            n = snprintf(
                line, sizeof(line),
                "promotion_probe=%u initial=%u frames=%u readers=%u cards=%u limited=%u widths=%u\n",
                (unsigned)i + 1U, e->initial, e->frames, e->readers, e->cards,
                e->limited, e->width_count);
            ok = ok && n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
            n = snprintf(line, sizeof(line), "promotion_widths=%u", (unsigned)i + 1U);
            for(size_t j = 0; j < e->width_count && n > 0 && (size_t)n < sizeof(line); j++)
                n += snprintf(line + n, sizeof(line) - n, " %u", e->widths[j]);
            if(n > 0 && (size_t)n < sizeof(line) - 1U) line[n++] = '\n';
            else n = -1;
            ok = ok && n > 0 && storage_file_write(file, line, n) == (size_t)n;
        }
        n = snprintf(
            line, sizeof(line),
            "card_start recovered=%lu phase_trials=%lu ambiguous=%lu shift_q8=%u prefix_bytes=8\n",
            (unsigned long)stream->phase_recovered, (unsigned long)stream->phase_trials,
            (unsigned long)stream->phase_ambiguous, stream->phase_shift_q8);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        static const char* const regions[] = {"bounded_reader", "bounded_card", "bounded_other"};
        for(unsigned i = 0; ok && i < 3; i++) {
            const SniffRegionCost* cost = &stream->region_core[i];
            n = snprintf(
                line, sizeof(line),
                "perf=%s calls=%lu cycles=%llu max_cycles=%lu edges=%lu nested_in=decode_core dma_active_only=1\n",
                regions[i], (unsigned long)cost->calls, (unsigned long long)cost->cycles,
                (unsigned long)cost->max_cycles, (unsigned long)cost->edges);
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
        }
        n = snprintf(
            line,
            sizeof(line),
            "perf=incremental calls=%lu cycles=%llu max_cycles=%lu nested_in=stream includes_retention=1\n",
            (unsigned long)stream->incremental_calls,
            (unsigned long long)stream->incremental_cycles,
            (unsigned long)stream->incremental_max_cycles);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "incremental_batches promote_edges=%u steady_edges=%u max_edges=%lu card_sample_batch=%u\n",
            SNIFF_INCREMENTAL_PROMOTE_EDGES,
            SNIFF_INCREMENTAL_BATCH_EDGES,
            (unsigned long)stream->incremental_max_edges,
            SNIFF_CARD_SAMPLE_BATCH);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "perf=incremental_begin calls=%lu cycles=%llu max_cycles=%lu nested_in=incremental\n",
            (unsigned long)stream->incremental_begin_calls,
            (unsigned long long)stream->incremental_begin_cycles,
            (unsigned long)stream->incremental_begin_max_cycles);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "perf=incremental_drain calls=%lu cycles=%llu max_cycles=%lu edges=%lu nested_in=incremental includes_direct_extract=%u\n",
            (unsigned long)(stream->incremental_calls - stream->incremental_begin_calls),
            (unsigned long long)(stream->incremental_cycles - stream->incremental_begin_cycles),
            (unsigned long)stream->incremental_drain_max_cycles,
            (unsigned long)stream->incremental_drain_edges,
            SNIFF_CARD_DIRECT_ENABLED);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "perf=dense_scan calls=%lu cycles=%llu max_cycles=%lu samples=%lu edges=%lu nested_in=stream\n",
            (unsigned long)stream->dense_scan_calls,
            (unsigned long long)stream->dense_scan_cycles,
            (unsigned long)stream->dense_scan_max_cycles,
            (unsigned long)stream->dense_scan_samples,
            (unsigned long)stream->dense_scan_edges);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "perf=card_edges_fast calls=%lu cycles=%llu max_cycles=%lu edges=%lu nested_in=incremental dma_active_only=1\n",
            (unsigned long)stream->card_edges_calls, (unsigned long long)stream->card_edges_cycles,
            (unsigned long)stream->card_edges_max_cycles, (unsigned long)stream->card_edges_count);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "perf=card_direct calls=%lu cycles=%llu max_cycles=%lu samples=%lu edges=%lu includes_extract=1 dma_active_only=1 nested_in=incremental\n",
            (unsigned long)stream->card_direct_calls,
            (unsigned long long)stream->card_direct_cycles,
            (unsigned long)stream->card_direct_max_cycles,
            (unsigned long)stream->card_direct_samples,
            (unsigned long)stream->card_direct_edges);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(line, sizeof(line), "card_bulk4_groups=%lu\n", (unsigned long)stream->card_bulk4_groups);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "resync waits=%lu resumes=%lu skipped_samples=%llu skipped_edges=%lu waiting=%u quiet_samples=%u\n",
            (unsigned long)stream->resync_waits,
            (unsigned long)stream->resync_resumes,
            (unsigned long long)stream->resync_samples,
            (unsigned long)stream->resync_edges,
            stream->dropping ? 1U : 0U,
            SNIFF_STREAM_GAP);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(line, sizeof(line), "hot_paths gcc_o3=%u card_direct=%u\n", SNIFF_GCC_HOT_O3, SNIFF_CARD_DIRECT_ENABLED);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "integrity=plain_odd_parity_crc_a encrypted_payloads_not_validated=1 decode_timing=bounded_path\n");
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        const SniffLog* log = &app->continuous->log;
        n = snprintf(
            line,
            sizeof(line),
            "storage=compact2 arena=%u records=%u index=%u payload=%u parity=%u free=%u max_entries=%u\n",
            SNIFF_LOG_BYTES,
            log->used,
            log->count * SNIFF_LOG_INDEX,
            log->payload_bytes,
            log->used - log->count * SNIFF_LOG_HEADER - log->payload_bytes,
            sniff_log_free(log),
            SNIFF_LOG_FRAMES);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "sampled=%llu elapsed_ms=%lu overruns=%lu max_backlog=%lu raw_tail_start=%llu\n",
            (unsigned long long)app->last_live.sampled,
            (unsigned long)app->last_live.elapsed_ms,
            (unsigned long)app->last_live.overruns,
            (unsigned long)app->last_live.max_backlog,
            (unsigned long long)(app->last_live.sampled - app->raw_count));
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        const SniffLiveStats* live = &app->last_live;
        const SniffMemoryStats* a = &app->allocation;
        n = snprintf(
            line, sizeof(line),
            "allocation initial_heap=%lu initial_block=%lu attempts=%lu order=%u%u%u%u\n",
            (unsigned long)a->initial_heap, (unsigned long)a->initial_block,
            (unsigned long)a->attempts, a->order[0], a->order[1], a->order[2], a->order[3]);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "allocation_ring heap_before=%lu block_before=%lu bytes=%lu\n",
            (unsigned long)a->ring_heap, (unsigned long)a->ring_block,
            (unsigned long)(a->ring_samples + 2U * SNIFF_GUARD_SIZE));
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "allocation_plan heap_after=%lu block_after=%lu reserve_heap=%u reserve_block=%u\n",
            (unsigned long)a->final_heap, (unsigned long)a->final_block,
            SNIFF_HEAP_RESERVE, SNIFF_BLOCK_RESERVE);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line, sizeof(line),
            "capture_ring samples=%lu backlog_limit=%lu heap_free=%lu heap_max_block=%lu stable_copy=%u\n",
            (unsigned long)live->ring_samples, (unsigned long)live->backlog_limit,
            (unsigned long)live->heap_free, (unsigned long)live->heap_max_block,
            (unsigned)sizeof(stream->input));
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "stop=%s consumed=%llu discarded=%llu loop_max_cycles=%lu poll_max_samples=%lu poll_max_ticks=%lu\n",
            sniff_stop_name(live->stop_reason),
            (unsigned long long)live->consumed,
            (unsigned long long)live->discarded,
            (unsigned long)live->max_loop_cycles,
            (unsigned long)live->max_poll_samples,
            (unsigned long)live->max_poll_ticks);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "stream_samples=%llu slow_chunks=%lu max_excess_cycles=%lu cycle_hz=64000000\n",
            (unsigned long long)live->stream_samples,
            (unsigned long)live->slow_chunks,
            (unsigned long)live->max_excess_cycles);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "quiet_samples=%llu quiet_runs=%lu\n",
            (unsigned long long)live->quiet_samples,
            (unsigned long)live->quiet_runs);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        for(unsigned phase = 0; ok && phase < SniffPhaseCount; phase++) {
            const SniffPhaseStats* p = &live->phases[phase];
            n = snprintf(
                line,
                sizeof(line),
                "perf=%s calls=%lu cycles=%llu max_cycles=%lu\n",
                sniff_phase_name(phase),
                (unsigned long)p->calls,
                (unsigned long long)p->cycles,
                (unsigned long)p->max_cycles);
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
        }
        n = snprintf(
            line,
            sizeof(line),
            "perf=decode calls=%lu cycles=%llu max_cycles=%lu nested_in=stream\n",
            (unsigned long)live->decode_calls,
            (unsigned long long)live->decode_cycles,
            (unsigned long)live->decode_max_cycles);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        for(unsigned part = 0; ok && part < 2; part++) {
            n = snprintf(
                line,
                sizeof(line),
                "perf=%s calls=%lu cycles=%llu max_cycles=%lu nested_in=decode\n",
                part ? "retain" : "decode_core",
                (unsigned long)live->decode_calls,
                (unsigned long long)(part ? live->timing.retain_cycles : live->timing.core_cycles),
                (unsigned long)(part ? live->timing.retain_max_cycles :
                                       live->timing.core_max_cycles));
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
        }
        n = snprintf(
            line,
            sizeof(line),
            "post_validate_cycles=%lu after_capture=1\n",
            (unsigned long)live->post_validate_cycles);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        n = snprintf(
            line,
            sizeof(line),
            "burst_windows=%u observed=%lu short_ignored=%lu target_samples=%u selection=loss_then_work\n",
            live->bursts.count,
            (unsigned long)live->bursts.seen,
            (unsigned long)live->bursts.short_ignored,
            SNIFF_BURST_SAMPLES);
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        for(size_t i = 0; ok && i < live->bursts.count; i++) {
            const SniffBurstWindow* b = &live->bursts.windows[i];
            n = snprintf(
                line,
                sizeof(line),
                "burst=%u start=%llu span=%lu processed=%lu quiet=%lu frames=%u backlog=%lu losses=%lu discarded=%lu clipped=%u\n",
                (unsigned)i + 1U,
                (unsigned long long)b->start,
                (unsigned long)b->span,
                (unsigned long)b->processed,
                (unsigned long)b->quiet,
                b->frames,
                (unsigned long)b->backlog,
                (unsigned long)b->overruns,
                (unsigned long)b->discarded,
                b->clipped);
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
            const uint64_t duty =
                (uint64_t)b->work * 1000U / ((uint64_t)b->span * SNIFF_TIMER_DIV);
            n = snprintf(
                line,
                sizeof(line),
                "burst_perf=%u copy=%lu stream=%lu core=%lu retain=%lu yield=%lu work=%lu duty_permille=%llu\n",
                (unsigned)i + 1U,
                (unsigned long)b->copy,
                (unsigned long)b->stream,
                (unsigned long)b->core,
                (unsigned long)b->retain,
                (unsigned long)b->yield,
                (unsigned long)b->work,
                (unsigned long long)duty);
            ok = ok && n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
        }
        for(size_t i = 0; ok && i < live->event_count; i++) {
            char label[12];
            snprintf(label, sizeof(label), "%u", (unsigned)i + 1U);
            ok = sniff_save_loss(file, &live->events[i], label);
        }
        if(ok && live->overruns > live->event_count)
            ok = sniff_save_loss(file, &live->last_loss, "last");
        n = snprintf(
            line,
            sizeof(line),
            "complete=%u stopped=%u stable=%u guards=%u error=%s\n",
            app->raw_stats.complete,
            app->raw_stats.stopped,
            app->raw_stats.stable,
            app->raw_stats.guards,
            app->raw_stats.error[0] ? app->raw_stats.error : "none");
        ok = ok && n > 0 && (size_t)n < sizeof(line) &&
             storage_file_write(file, line, n) == (size_t)n;
        for(size_t i = 0; ok && i < app->continuous->log.count; i++) {
            SniffLogView frame;
            SniffLogPosition stored;
            if(!sniff_log_get(&app->continuous->log, i, &frame) ||
               !sniff_log_position(&app->continuous->log, i, &stored)) {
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
                sniff_log_view_name(&app->continuous->log, i, f));
            ok = n > 0 && (size_t)n < sizeof(line) &&
                 storage_file_write(file, line, n) == (size_t)n;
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
        if(ok) ok = storage_file_sync(file);
    }
    ok = storage_file_close(file) && ok;
    storage_file_free(file);
    return ok;
}

static void sniff_save(SniffApp* app) {
    /* Worker is serial: capture always releases NFC/SPI before a Save command.
     * Never touch the SD bus during the transparent or DMA window. */
    if(!app->raw_count) {
        sniff_message(app, "No samples to save");
        return;
    }
    sniff_message(app, "Saving raw capture");
    Storage* storage = furi_record_open(RECORD_STORAGE);
    storage_common_mkdir(storage, APP_DATA_PATH(""));
    File* file = storage_file_alloc(storage);
    char path[100];
    const uint32_t save_id = furi_get_tick();
    snprintf(
        path,
        sizeof(path),
        APP_DATA_PATH("raw_tail_%08lX_%08lX.smis"),
        (unsigned long)save_id,
        (unsigned long)app->model.sequence);
    /* Fixed little-endian header, independent of struct padding or compiler ABI. */
    uint8_t header[48] = {'S', 'M', 'I', 'S'};
    sniff_put_u32(header + 4, 1);
    sniff_put_u32(header + 8, sizeof(header));
    sniff_put_u32(header + 12, SNIFF_TIMER_HZ);
    sniff_put_u32(header + 16, SNIFF_TIMER_DIV);
    sniff_put_u32(header + 20, app->raw_count);
    sniff_put_u32(header + 24, SNIFF_MISO_MASK);
    const SniffCaptureStats* stats = &app->raw_stats;
    sniff_put_u32(
        header + 28,
        (uint32_t)stats->complete | ((uint32_t)stats->stopped << 1) |
            ((uint32_t)stats->stable << 2) | ((uint32_t)stats->guards << 3));
    sniff_put_u32(header + 32, stats->dma_flags);
    sniff_put_u32(header + 36, stats->high);
    sniff_put_u32(header + 40, stats->edges);
    sniff_put_u32(header + 44, stats->max_run);
    bool ok = storage_file_open(file, path, FSAM_WRITE, FSOM_CREATE_NEW);
    if(ok) {
        ok = storage_file_write(file, header, sizeof(header)) == sizeof(header);
        if(ok)
            ok = storage_file_write(file, app->raw + SNIFF_GUARD_SIZE, app->raw_count) ==
                 app->raw_count;
        if(ok) ok = storage_file_sync(file);
    }
    /* Storage requires close even when open failed. */
    ok = storage_file_close(file) && ok;
    storage_file_free(file);
    bool trace_ok = true;
    if(ok && app->model.decoded) trace_ok = sniff_save_trace(app, storage, save_id);
    furi_record_close(RECORD_STORAGE);
    sniff_message(
        app,
        !ok                ? "Save failed" :
        !trace_ok          ? "Raw saved; trace failed" :
        app->model.decoded ? "Saved raw + trace" :
                             "Saved raw only");
    FURI_LOG_I(TAG, "Save %s: %s", ok ? "OK" : "FAIL", path);
}

static int32_t sniff_worker(void* context) {
    SniffApp* app = context;
    SniffCommand command;
    while(furi_message_queue_get(app->commands, &command, FuriWaitForever) == FuriStatusOk) {
        if(command.quit) break;
        if(command.save) {
            sniff_save(app);
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->model.busy = false;
            furi_mutex_release(app->mutex);
            view_port_update(app->viewport);
            continue;
        }
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        bool message_ok = command.sequence == app->model.sequence;
        furi_mutex_release(app->mutex);
        sniff_check(app, 0, message_ok ? SniffPass : SniffFail);
        if(message_ok) {
            sniff_round_trip(app, command.wait_field);
            sniff_decode_latest(app);
        }
        /* Retain both scratch allocations, like the ring/log, until exit.
         * Reallocating them beside a retained large ring can fragment the
         * remaining heap and fail preflight on capture two. The ring selector
         * already reserved service/SD headroom with these buffers allocated. */
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        app->model.busy = false;
        furi_mutex_release(app->mutex);
        view_port_update(app->viewport);
    }
    return 0;
}

static void sniff_draw(Canvas* canvas, void* context) {
    SniffApp* app = context;
    SniffModel model;
    SniffFrame frame;
    uint64_t frame_start = 0;
    const char* frame_name = "";
    furi_mutex_acquire(app->mutex, FuriWaitForever);
    model = app->model;
    bool show_frame = model.decoded && model.frame_index < model.frame_count;
    if(show_frame) {
        SniffLogView view;
        show_frame = sniff_log_get(&app->continuous->log, model.frame_index, &view);
        if(show_frame) {
            memset(&frame, 0, sizeof(frame));
            frame.direction = view.direction;
            frame.size = view.size;
            frame.bits = view.bits;
            frame.parity_errors = view.parity_errors;
            frame.truncated = view.truncated;
            frame.crc = view.crc;
            frame.bcc = view.bcc;
            if(model.hex_offset < view.size) {
                size_t n = view.size - model.hex_offset;
                if(n > 32) n = 32;
                memcpy(frame.data, view.data + model.hex_offset, n);
            }
            frame_start = view.start;
            frame_name = sniff_log_view_name(&app->continuous->log, model.frame_index, &view);
        }
    }
    furi_mutex_release(app->mutex);

    static const char* const labels[] = {
        "Worker message",
        "NFC wake / chip",
        "RX on / TX off",
        "Continuous capture",
        "SPI / registers",
        "Sleep / relock",
    };
    static const char* const status[] = {"--", "...", "OK", "FAIL"};
    char text[80];
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    if(model.recording) {
        canvas_draw_str(canvas, 0, 10, "Sniff S23 - recording");
        canvas_draw_str(canvas, 0, 28, "Screen held during capture");
        canvas_draw_str(canvas, 0, 44, "Results after stopping");
        canvas_draw_str(canvas, 0, 64, "OK:stop Back:exit");
        return;
    }
    snprintf(
        text,
        sizeof(text),
        "Sniff S23 %lu/%lu  ID:%02X",
        (unsigned long)model.passed,
        (unsigned long)model.sequence,
        model.chip);
    canvas_draw_str(canvas, 0, 8, text);
    if(model.page == 2) {
        if(show_frame) {
            snprintf(
                text,
                sizeof(text),
                "%u/%u %c %s%s",
                model.frame_index + 1,
                model.frame_count,
                frame.direction,
                frame_name,
                frame.truncated ? " ?" : "");
            canvas_draw_str(canvas, 0, 16, text);
            snprintf(
                text,
                sizeof(text),
                "%lums %ub P:%u C:%s B:%s",
                (unsigned long)(frame_start * 26U / 64000U),
                frame.bits,
                frame.parity_errors,
                sniff_integrity(frame.crc),
                sniff_integrity(frame.bcc));
            canvas_draw_str(canvas, 0, 24, text);
            for(size_t row = 0; row < 4; row++) {
                const size_t first = model.hex_offset + row * 8;
                if(first >= frame.size) break;
                size_t pos = 0;
                for(size_t i = first; i < frame.size && i < first + 8; i++)
                    pos += snprintf(
                        text + pos,
                        sizeof(text) - pos,
                        "%02X%s",
                        frame.data[i - model.hex_offset],
                        i + 1 < frame.size && i + 1 < first + 8 ? " " : "");
                canvas_draw_str(canvas, 0, 32 + row * 8, text);
            }
        } else {
            canvas_draw_str(
                canvas, 0, 24, model.busy ? "Waiting for decoder..." : "No decoded frames");
            canvas_draw_str(canvas, 0, 40, model.message);
        }
    } else if(model.page == 3) {
        const SniffLiveView* l = &model.live;
        snprintf(
            text,
            sizeof(text),
            "Stop:%s Lost:%llu",
            sniff_stop_name(l->stop_reason),
            (unsigned long long)l->discarded);
        canvas_draw_str(canvas, 0, 16, text);
        snprintf(text, sizeof(text), "Poll max:%lu ticks", (unsigned long)l->max_poll_ticks);
        canvas_draw_str(canvas, 0, 24, text);
        snprintf(
            text,
            sizeof(text),
            "Copy:%lu Ctrl:%lu us",
            (unsigned long)(l->phase_max_cycles[SniffPhaseCopy] / 64U),
            (unsigned long)(l->phase_max_cycles[SniffPhaseControl] / 64U));
        canvas_draw_str(canvas, 0, 32, text);
        snprintf(
            text,
            sizeof(text),
            "Feed:%lu Dec:%lu us",
            (unsigned long)(l->phase_max_cycles[SniffPhaseStream] / 64U),
            (unsigned long)(l->decode_max_cycles / 64U));
        canvas_draw_str(canvas, 0, 40, text);
        snprintf(
            text,
            sizeof(text),
            "Yield:%lu Loop:%lu us",
            (unsigned long)(l->phase_max_cycles[SniffPhaseWait] / 64U),
            (unsigned long)(l->max_loop_cycles / 64U));
        canvas_draw_str(canvas, 0, 48, text);
        canvas_draw_str(canvas, 0, 56, "Full diagnostics in trace");
    } else if(model.page == 1) {
        const SniffCaptureStats* c = &model.capture;
        snprintf(
            text,
            sizeof(text),
            "Time:%lums Ovr:%lu",
            (unsigned long)model.live.elapsed_ms,
            (unsigned long)model.live.overruns);
        canvas_draw_str(canvas, 0, 16, text);
        snprintf(
            text,
            sizeof(text),
            "Backlog:%lu Gaps:%s",
            (unsigned long)model.live.max_backlog,
            model.limited ? "YES" : "no");
        canvas_draw_str(canvas, 0, 24, text);
        canvas_draw_str(
            canvas,
            0,
            32,
            model.recording ? "DMA/TIM2: running" :
            c->stopped      ? "DMA/TIM2: stopped OK" :
                              "DMA/TIM2: not verified");
        snprintf(
            text,
            sizeof(text),
            "Stable:%s Guard:%s",
            c->stable ? "OK" : "--",
            c->guards ? "OK" : "--");
        canvas_draw_str(canvas, 0, 40, text);
        snprintf(
            text,
            sizeof(text),
            "F:%u R:%u C:%u%s",
            model.frame_count,
            model.reader_count,
            model.card_count,
            model.live.full ? " FULL" :
            model.limited   ? " GAP" :
                              "");
        canvas_draw_str(canvas, 0, 48, text);
        canvas_draw_str(canvas, 0, 56, model.message);
    } else
        for(size_t i = 0; i < SNIFF_STEPS; i++) {
            canvas_draw_str(canvas, 0, 16 + 8 * i, labels[i]);
            canvas_draw_str_aligned(
                canvas, 128, 16 + 8 * i, AlignRight, AlignBottom, status[model.checks[i]]);
        }
    if(model.page == 2 && show_frame && !model.busy) {
        canvas_draw_str(canvas, 0, 64, "L/R:frame OK:hex U/D:page");
    } else if(model.busy) {
        canvas_draw_str(
            canvas, 0, 64, model.waiting ? "Field wait. OK:stop" : "OK:stop Back:exit");
    } else if(model.bad_reg != 0xff) {
        snprintf(text, sizeof(text), "Reg:%02X  OK:retry Back:exit", model.bad_reg);
        canvas_draw_str(canvas, 0, 64, text);
    } else {
        canvas_draw_str(canvas, 0, 64, "OK:record R:field L:save");
    }
}

static void sniff_input(InputEvent* event, void* context) {
    SniffApp* app = context;
    /* Never block the system input thread if the queue fills. */
    if(event->type == InputTypeShort) furi_message_queue_put(app->input, event, 0);
}

int32_t sniff_app(void* context) {
    UNUSED(context);
    SniffApp* app = malloc(sizeof(SniffApp));
    memset(app, 0, sizeof(SniffApp));
    atomic_init(&app->stop_requested, false);
    app->model.bad_reg = 0xff;
    app->mutex = furi_mutex_alloc(FuriMutexTypeNormal);
    app->input = furi_message_queue_alloc(8, sizeof(InputEvent));
    app->commands = furi_message_queue_alloc(2, sizeof(SniffCommand));
    app->viewport = view_port_alloc();
    view_port_draw_callback_set(app->viewport, sniff_draw, app);
    view_port_input_callback_set(app->viewport, sniff_input, app);
    app->worker = furi_thread_alloc_ex("SniffWorker", 4096, sniff_worker, app);
    Gui* gui = furi_record_open(RECORD_GUI);
    gui_add_view_port(gui, app->viewport, GuiLayerFullscreen);
    furi_thread_start(app->worker);

    InputEvent event;
    while(furi_message_queue_get(app->input, &event, FuriWaitForever) == FuriStatusOk) {
        if(event.key == InputKeyBack) {
            atomic_store_explicit(&app->stop_requested, true, memory_order_relaxed);
            furi_mutex_acquire(app->mutex, FuriWaitForever);
            app->model.cancel = true;
            furi_mutex_release(app->mutex);
            break;
        }
        furi_mutex_acquire(app->mutex, FuriWaitForever);
        if(event.key == InputKeyOk && app->model.busy) {
            atomic_store_explicit(&app->stop_requested, true, memory_order_relaxed);
            app->model.stop = true;
            furi_mutex_release(app->mutex);
            continue;
        }
        /* Leave the recording canvas untouched. No timer-driven or button-
         * driven redraws while the worker owns the capture peripherals. */
        if(app->model.busy) {
            furi_mutex_release(app->mutex);
            continue;
        }
        if(event.key == InputKeyUp || event.key == InputKeyDown) {
            app->model.page = (app->model.page + (event.key == InputKeyDown ? 1 : 3)) % 4;
            furi_mutex_release(app->mutex);
            view_port_update(app->viewport);
            continue;
        }
        if(app->model.page == 2 && !app->model.busy) {
            if(app->model.frame_count &&
               (event.key == InputKeyLeft || event.key == InputKeyRight)) {
                app->model.frame_index = (app->model.frame_index + app->model.frame_count +
                                          (event.key == InputKeyRight ? 1 : -1)) %
                                         app->model.frame_count;
                app->model.hex_offset = 0;
            } else if(event.key == InputKeyOk && app->model.frame_count) {
                SniffLogView frame;
                sniff_log_get(&app->continuous->log, app->model.frame_index, &frame);
                const size_t size = frame.size;
                app->model.hex_offset =
                    app->model.hex_offset + 32U < size ? app->model.hex_offset + 32U : 0;
            }
            furi_mutex_release(app->mutex);
            view_port_update(app->viewport);
            continue;
        }
        bool start = !app->model.busy && (event.key == InputKeyOk || event.key == InputKeyRight ||
                                          event.key == InputKeyLeft);
        SniffCommand command = {0};
        if(start) {
            app->model.busy = true;
            command.save = event.key == InputKeyLeft;
            command.wait_field = event.key == InputKeyRight;
            if(!command.save) {
                atomic_store_explicit(&app->stop_requested, false, memory_order_relaxed);
                app->model.stop = false;
                memset(&app->model.live, 0, sizeof(app->model.live));
                memset(&app->last_live, 0, sizeof(app->last_live));
                memset(app->model.checks, 0, sizeof(app->model.checks));
                memset(&app->model.capture, 0, sizeof(app->model.capture));
                app->model.decoded = false;
                app->model.frame_count = 0;
                app->model.reader_count = 0;
                app->model.card_count = 0;
                app->model.limited = false;
                app->model.message[0] = 0;
                app->model.bad_reg = 0xff;
                command.sequence = ++app->model.sequence;
            }
        }
        furi_mutex_release(app->mutex);
        if(start) {
            furi_message_queue_put(app->commands, &command, FuriWaitForever);
            view_port_update(app->viewport);
        }
    }

    /* Queue quit instead of killing the worker. Hardware cleanup must finish
     * before GUI/context/FAP code is freed. Pending tests run before quit. */
    SniffCommand quit = {.quit = true};
    furi_message_queue_put(app->commands, &quit, FuriWaitForever);
    furi_thread_join(app->worker);
    furi_thread_free(app->worker);
    free(app->raw); /* worker has stopped DMA and joined */
    view_port_enabled_set(app->viewport, false);
    gui_remove_view_port(gui, app->viewport);
    view_port_free(app->viewport);
    free(app->trace);
    free(app->workspace);
    free(app->continuous);
    furi_record_close(RECORD_GUI);
    furi_message_queue_free(app->commands);
    furi_message_queue_free(app->input);
    furi_mutex_free(app->mutex);
    free(app);
    return 0;
}
