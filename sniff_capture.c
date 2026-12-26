/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_capture.h"
#include <furi_hal.h>
#include <furi/core/memmgr_heap.h>
#include <stm32wbxx_ll_rcc.h>
#include <stm32wbxx_ll_dmamux.h>
#include <string.h>

static uint32_t sniff_fingerprint(const volatile uint8_t* data, size_t size) {
    uint32_t value = 2166136261U;
    for(size_t i = 0; i < size; i++)
        value = (value ^ data[i]) * 16777619U;
    return value;
}

bool sniff_capture(
    uint8_t* allocation,
    SniffCaptureStats* stats,
    bool (*cancelled)(void*),
    void* context) {
    memset(stats, 0, sizeof(*stats));
    uint8_t* samples = allocation + SNIFF_GUARD_SIZE;
    memset(allocation, 0xA5, SNIFF_SAMPLE_COUNT + 2 * SNIFF_GUARD_SIZE);

    /* Global DMA clocks are shared: never reset or gate either controller. Refuse
     * to steal an active channel or TIM2 from a background hardware user. */
    if(!furi_hal_bus_is_enabled(FuriHalBusDMA1) || !furi_hal_bus_is_enabled(FuriHalBusDMAMUX1)) {
        strcpy(stats->error, "DMA clocks off");
        return false;
    }
    if(furi_hal_bus_is_enabled(FuriHalBusTIM2) ||
       (DMA1_Channel1->CCR & (DMA_CCR_EN | DMA_CCR_TCIE | DMA_CCR_HTIE | DMA_CCR_TEIE)) ||
       (DMA1->ISR & 0x0FU)) {
        strcpy(stats->error, "TIM2/DMA1 busy");
        return false;
    }
    if(SystemCoreClock != SNIFF_TIMER_HZ || LL_RCC_GetAPB1Prescaler() != LL_RCC_APB1_DIV_1) {
        strcpy(stats->error, "Unexpected clock");
        return false;
    }
    /* Preserve the unused channel's configuration and DMAMUX routing. Never
     * modify NVIC or any callback registered by OFW. Interrupt enables stay zero. */
    const uint32_t ccr = DMA1_Channel1->CCR;
    const uint32_t cndtr = DMA1_Channel1->CNDTR;
    const uint32_t cpar = DMA1_Channel1->CPAR;
    const uint32_t cmar = DMA1_Channel1->CMAR;
    const uint32_t mux = DMAMUX1_Channel0->CCR;

    furi_hal_bus_enable(FuriHalBusTIM2);
    TIM2->CR1 = 0;
    TIM2->CR2 = 0;
    TIM2->SMCR = 0;
    TIM2->DIER = 0;
    TIM2->PSC = 0;
    TIM2->ARR = SNIFF_TIMER_DIV - 1;
    TIM2->CNT = 0;
    /* Latch prescaler/ARR before connecting update events to DMA. */
    TIM2->EGR = TIM_EGR_UG;
    TIM2->SR = 0;

    DMA1_Channel1->CCR = 0;
    DMA1->IFCR = DMA_IFCR_CGIF1;
    DMAMUX1_Channel0->CCR = LL_DMAMUX_REQ_TIM2_UP;
    DMA1_Channel1->CPAR = (uint32_t)(uintptr_t)&GPIOB->IDR;
    DMA1_Channel1->CMAR = (uint32_t)(uintptr_t)samples;
    DMA1_Channel1->CNDTR = SNIFF_SAMPLE_COUNT;
    /* Byte source/destination, increment memory, high priority, NORMAL mode.
     * No TCIE/HTIE/TEIE and no CIRC: hardware bounds this to exactly 32768 bytes. */
    DMA1_Channel1->CCR = DMA_CCR_PL_1 | DMA_CCR_MINC;
    __DMB();
    DMA1_Channel1->CCR |= DMA_CCR_EN;
    TIM2->DIER = TIM_DIER_UDE;
    const uint32_t started = furi_get_tick();
    TIM2->CR1 = TIM_CR1_CEN;

    while(!(DMA1->ISR & (DMA_ISR_TCIF1 | DMA_ISR_TEIF1))) {
        if(cancelled(context)) {
            strcpy(stats->error, "Cancelled");
            break;
        }
        if(furi_get_tick() - started >= 100U) {
            strcpy(stats->error, "DMA timeout");
            break;
        }
        furi_delay_ms(1);
    }

    /* Disconnect producer first, then disable consumer. No path after arming
     * returns or frees the destination before this shutdown sequence. */
    TIM2->DIER = 0;
    TIM2->CR1 &= ~TIM_CR1_CEN;
    DMA1_Channel1->CCR &= ~DMA_CCR_EN;
    __DSB();
    /* Fail closed if EN ever refuses to clear: do not return a live DMA target
     * to the heap. A system fault/reboot is safer than silent heap corruption. */
    furi_check(!(DMA1_Channel1->CCR & DMA_CCR_EN));
    stats->remaining = DMA1_Channel1->CNDTR;
    stats->count = stats->remaining <= SNIFF_SAMPLE_COUNT ? SNIFF_SAMPLE_COUNT - stats->remaining :
                                                            0;
    stats->dma_flags = DMA1->ISR & 0x0FU;
    stats->complete = (stats->remaining == 0) && (stats->dma_flags & DMA_ISR_TCIF1) &&
                      !(stats->dma_flags & DMA_ISR_TEIF1);
    stats->stopped = !(TIM2->CR1 & TIM_CR1_CEN) && !(TIM2->DIER & TIM_DIER_UDE) &&
                     !(DMA1_Channel1->CCR & DMA_CCR_EN);
    const uint32_t counter = TIM2->CNT;
    const uint32_t hash = sniff_fingerprint(samples, SNIFF_SAMPLE_COUNT);
    furi_delay_ms(20);
    stats->stable = (counter == TIM2->CNT) && (stats->remaining == DMA1_Channel1->CNDTR) &&
                    (hash == sniff_fingerprint(samples, SNIFF_SAMPLE_COUNT));
    stats->stopped &= !(TIM2->CR1 & TIM_CR1_CEN) && !(TIM2->DIER & TIM_DIER_UDE) &&
                      !(DMA1_Channel1->CCR & DMA_CCR_EN);
    stats->guards = true;
    for(size_t i = 0; i < SNIFF_GUARD_SIZE; i++) {
        if(allocation[i] != 0xA5 || samples[SNIFF_SAMPLE_COUNT + i] != 0xA5) stats->guards = false;
    }
    DMA1->IFCR = DMA_IFCR_CGIF1;
    DMAMUX1_Channel0->CCR = mux;
    DMA1_Channel1->CNDTR = cndtr;
    DMA1_Channel1->CPAR = cpar;
    DMA1_Channel1->CMAR = cmar;
    DMA1_Channel1->CCR = ccr; /* original EN was checked clear */
    stats->stopped &= DMAMUX1_Channel0->CCR == mux && DMA1_Channel1->CCR == ccr &&
                      DMA1_Channel1->CNDTR == cndtr && DMA1_Channel1->CPAR == cpar &&
                      DMA1_Channel1->CMAR == cmar;
    furi_hal_bus_disable(FuriHalBusTIM2); /* resets TIM2 and gates its clock */
    stats->stopped &= !furi_hal_bus_is_enabled(FuriHalBusTIM2);

    uint32_t run = 0;
    bool previous = false;
    for(uint32_t i = 0; i < stats->count; i++) {
        const bool level = (samples[i] & SNIFF_MISO_MASK) != 0;
        stats->high += level;
        if(i && level != previous) {
            stats->edges++;
            run = 0;
        }
        run++;
        if(run > stats->max_run) stats->max_run = run;
        previous = level;
    }
    const bool ok = stats->complete && stats->stopped && stats->stable && stats->guards;
    if(!ok && !stats->error[0]) strcpy(stats->error, "Capture/check failed");
    return ok;
}

static void reverse_bytes(uint8_t* data, size_t size) {
    for(size_t i = 0; i < size / 2; i++) {
        uint8_t tmp = data[i];
        data[i] = data[size - i - 1];
        data[size - i - 1] = tmp;
    }
}

static uint64_t sniff_dma_position(SniffDmaCursor* cursor, uint32_t ring_size) {
    uint32_t remaining, cycles;
    /* Keep the DMA position/core-clock pair coherent across thread preemption.
     * This critical section is only two peripheral reads; DMA keeps running. */
    FURI_CRITICAL_ENTER();
    remaining = DMA1_Channel1->CNDTR;
    cycles = DWT->CYCCNT;
    FURI_CRITICAL_EXIT();
    return sniff_cursor_update(cursor, ring_size, remaining, cycles);
}

static uint32_t sniff_cycle_clock(void) {
    return DWT->CYCCNT;
}

static uint32_t sniff_phase_end(SniffLiveStats* live, SniffPhase phase, uint32_t began) {
    const uint32_t elapsed = DWT->CYCCNT - began;
    SniffPhaseStats* p = &live->phases[phase];
    p->cycles += elapsed;
    p->calls++;
    if(elapsed > p->max_cycles) p->max_cycles = elapsed;
    return elapsed;
}

static void sniff_loss(
    SniffLiveStats* live,
    SniffStream* stream,
    uint64_t* read,
    uint64_t resume,
    SniffLossCause cause,
    SniffPhase phase,
    uint32_t phase_cycles) {
    const uint64_t skipped = resume - *read;
    const SniffLossEvent event = {
        .sample = resume,
        .skipped = skipped > UINT32_MAX ? UINT32_MAX : (uint32_t)skipped,
        .backlog = skipped > UINT32_MAX ? UINT32_MAX : (uint32_t)skipped,
        .phase_cycles = phase_cycles,
        .phase = phase,
        .cause = cause,
    };
    live->overruns++;
    live->discarded += skipped;
    if(event.backlog > live->max_backlog) live->max_backlog = event.backlog;
    live->last_loss = event;
    if(live->event_count < SNIFF_LOSS_EVENTS) live->events[live->event_count++] = event;
    *read = resume;
    sniff_stream_gap(stream, resume);
}

static uint32_t sniff_burst_poll(
    SniffLiveStats* live,
    const SniffStream* stream,
    uint64_t written,
    uint64_t backlog,
    bool force) {
    SniffBurstStats* s = &live->bursts;
    const uint32_t peak = backlog > UINT32_MAX ? UINT32_MAX : backlog;
    if(peak > s->peak_backlog) s->peak_backlog = peak;
    if(!force && written - s->begin.sample < SNIFF_BURST_SAMPLES) return 0;
    const uint32_t began = DWT->CYCCNT;
    const SniffBurstPoint point = {
        .sample = written,
        .processed = live->stream_samples,
        .quiet = stream->quiet_samples,
        .copy = live->phases[SniffPhaseCopy].cycles,
        .stream = live->phases[SniffPhaseStream].cycles,
        .core = stream->timing.core_cycles,
        .retain = stream->timing.retain_cycles,
        .yield = live->phases[SniffPhaseWait].cycles,
        .discarded = live->discarded,
        .overruns = live->overruns,
        .frames = stream->log->readers + stream->log->cards,
    };
    sniff_burst_commit(s, &point);
    return force ? 0 : sniff_phase_end(live, SniffPhaseMetrics, began);
}

bool sniff_capture_live(
    uint8_t* allocation,
    uint32_t ring_size,
    SniffCaptureStats* stats,
    SniffLiveStats* live,
    SniffStream* stream,
    bool (*stop)(void*),
    void* context) {
    memset(stats, 0, sizeof(*stats));
    memset(live, 0, sizeof(*live));
    live->stop_reason = SniffStopError; /* pre-start resource/clock refusals */
    if(ring_size < SNIFF_RING_SIZE || ring_size > SNIFF_RING_MAX || (ring_size & 3U)) {
        strcpy(stats->error, "Invalid ring size");
        return false;
    }
    live->ring_samples = ring_size;
    live->backlog_limit = sniff_ring_backlog_limit(ring_size);
    live->heap_free = memmgr_get_free_heap();
    live->heap_max_block = memmgr_heap_get_max_free_block();
    uint8_t* ring = allocation + SNIFF_GUARD_SIZE;
    memset(allocation, 0xA5, ring_size + 2 * SNIFF_GUARD_SIZE);
    if(!furi_hal_bus_is_enabled(FuriHalBusDMA1) || !furi_hal_bus_is_enabled(FuriHalBusDMAMUX1) ||
       furi_hal_bus_is_enabled(FuriHalBusTIM2) ||
       (DMA1_Channel1->CCR & (DMA_CCR_EN | DMA_CCR_TCIE | DMA_CCR_HTIE | DMA_CCR_TEIE)) ||
       (DMA1->ISR & 0x0FU)) {
        strcpy(stats->error, "TIM2/DMA1 unavailable");
        return false;
    }
    if(SystemCoreClock != SNIFF_TIMER_HZ || LL_RCC_GetAPB1Prescaler() != LL_RCC_APB1_DIV_1 ||
       !(DWT->CTRL & DWT_CTRL_CYCCNTENA_Msk)) {
        strcpy(stats->error, "Clock/DWT unavailable");
        return false;
    }
    const uint32_t ccr = DMA1_Channel1->CCR, cndtr = DMA1_Channel1->CNDTR;
    const uint32_t cpar = DMA1_Channel1->CPAR, cmar = DMA1_Channel1->CMAR;
    const uint32_t mux = DMAMUX1_Channel0->CCR;
    const FuriThreadPriority priority = furi_thread_get_current_priority();
    furi_hal_bus_enable(FuriHalBusTIM2);
    TIM2->CR1 = 0;
    TIM2->CR2 = 0;
    TIM2->SMCR = 0;
    TIM2->DIER = 0;
    TIM2->PSC = 0;
    TIM2->ARR = SNIFF_TIMER_DIV - 1;
    TIM2->CNT = 0;
    TIM2->EGR = TIM_EGR_UG;
    TIM2->SR = 0;
    DMA1_Channel1->CCR = 0;
    DMA1->IFCR = DMA_IFCR_CGIF1;
    DMAMUX1_Channel0->CCR = LL_DMAMUX_REQ_TIM2_UP;
    DMA1_Channel1->CPAR = (uint32_t)(uintptr_t)&GPIOB->IDR;
    DMA1_Channel1->CMAR = (uint32_t)(uintptr_t)ring;
    DMA1_Channel1->CNDTR = ring_size;
    DMA1_Channel1->CCR = DMA_CCR_PL_1 | DMA_CCR_MINC | DMA_CCR_CIRC;
    __DMB();
    DMA1_Channel1->CCR |= DMA_CCR_EN;
    TIM2->DIER = TIM_DIER_UDE;
    SniffDmaCursor cursor = {0};
    stream->clock = sniff_cycle_clock;
    furi_thread_set_current_priority(FuriThreadPriorityHigh);
    const uint32_t started = furi_get_tick();
    uint32_t last_poll = started;
    uint64_t read = 0;
    uint32_t read_pos = 0; /* avoid 64-bit modulo for a runtime-sized ring */
    uint64_t previous_written = 0;
    SniffPhase previous_phase = SniffPhasePoll;
    uint32_t previous_cycles = 0, previous_poll;
    {
        FURI_CRITICAL_ENTER();
        cursor.cycles = DWT->CYCCNT;
        previous_poll = cursor.cycles;
        TIM2->CR1 = TIM_CR1_CEN;
        FURI_CRITICAL_EXIT();
    }
    for(;;) {
        const uint32_t loop_began = DWT->CYCCNT;
        const uint32_t loop_elapsed = loop_began - previous_poll;
        previous_poll = loop_began;
        if(loop_elapsed > live->max_loop_cycles) live->max_loop_cycles = loop_elapsed;
        uint32_t phase_began = loop_began;
        const uint32_t tick = furi_get_tick();
        const uint64_t written = sniff_dma_position(&cursor, ring_size);
        const uint32_t poll_cycles = sniff_phase_end(live, SniffPhasePoll, phase_began);
        const uint64_t poll_samples = written - previous_written;
        previous_written = written;
        if(poll_samples > live->max_poll_samples)
            live->max_poll_samples = poll_samples > UINT32_MAX ? UINT32_MAX : poll_samples;
        if(tick - last_poll > live->max_poll_ticks) live->max_poll_ticks = tick - last_poll;
        if(poll_cycles > previous_cycles) {
            previous_phase = SniffPhasePoll;
            previous_cycles = poll_cycles;
        }
        live->sampled = written;
        live->elapsed_ms = tick - started;
        if(tick - last_poll >= 1000U) {
            /* Avoid trusting wrap inference after an abnormally long stall. */
            sniff_loss(
                live, stream, &read, written, SniffLossStall, previous_phase, previous_cycles);
            strcpy(stats->error, "Scheduling stall");
            break;
        }
        last_poll = tick;
        if(DMA1->ISR & DMA_ISR_TEIF1) {
            sniff_loss(
                live, stream, &read, written, SniffLossDma, previous_phase, previous_cycles);
            strcpy(stats->error, "DMA transfer error");
            break;
        }
        const uint64_t backlog = written - read;
        if(backlog > live->max_backlog)
            live->max_backlog = backlog > UINT32_MAX ? UINT32_MAX : backlog;
        if(backlog > live->backlog_limit) {
            sniff_loss(
                live, stream, &read, written, SniffLossBacklog, previous_phase, previous_cycles);
            read_pos = cursor.write_pos;
        }
        previous_phase = SniffPhasePoll;
        previous_cycles = poll_cycles;
        const uint32_t metrics_cycles = sniff_burst_poll(live, stream, written, backlog, false);
        if(metrics_cycles > previous_cycles) {
            previous_phase = SniffPhaseMetrics;
            previous_cycles = metrics_cycles;
        }
        phase_began = DWT->CYCCNT;
        const bool requested = stop(context);
        uint32_t elapsed = sniff_phase_end(live, SniffPhaseControl, phase_began);
        if(elapsed > previous_cycles) {
            previous_phase = SniffPhaseControl;
            previous_cycles = elapsed;
        }
        /* A high-priority consumer must block when nearly caught up so the
         * normal-priority app/input threads can deliver OK/Back. */
        if(read < written && (backlog >= 512U || requested)) {
            size_t n = backlog > sizeof(stream->input) ? sizeof(stream->input) : (size_t)backlog;
            const size_t offset = read_pos;
            if(n > ring_size - offset) n = ring_size - offset;
            phase_began = DWT->CYCCNT;
            sniff_copy_samples(stream->input, ring + offset, n);
            __DMB();
            const uint64_t after = sniff_dma_position(&cursor, ring_size);
            elapsed = sniff_phase_end(live, SniffPhaseCopy, phase_began);
            if(elapsed > previous_cycles) {
                previous_phase = SniffPhaseCopy;
                previous_cycles = elapsed;
            }
            if(after - read >= ring_size) {
                sniff_loss(live, stream, &read, after, SniffLossCopy, SniffPhaseCopy, elapsed);
                read_pos = cursor.write_pos;
            } else {
                phase_began = DWT->CYCCNT;
                const uint64_t before = stream->cursor;
                const bool more = sniff_stream_feed(stream, stream->input, n);
                elapsed = sniff_phase_end(live, SniffPhaseStream, phase_began);
                live->stream_samples += stream->cursor - before;
                if(elapsed > n * SNIFF_TIMER_DIV) {
                    live->slow_chunks++;
                    const uint32_t excess = elapsed - n * SNIFF_TIMER_DIV;
                    if(excess > live->max_excess_cycles) live->max_excess_cycles = excess;
                }
                if(elapsed > previous_cycles) {
                    previous_phase = SniffPhaseStream;
                    previous_cycles = elapsed;
                }
                read_pos = sniff_ring_advance(read_pos, stream->cursor - before, ring_size);
                read += stream->cursor - before;
                live->consumed += stream->cursor - before;
                if(!more) break;
            }
        } else if(requested)
            break;
        else {
            phase_began = DWT->CYCCNT;
            /* furi_delay_ms(1) deliberately adds a tick in OFW. Use the RTOS
             * one-tick primitive here instead of sleeping for 1-2 ms. */
            furi_delay_tick(1);
            elapsed = sniff_phase_end(live, SniffPhaseWait, phase_began);
            if(elapsed > previous_cycles) {
                previous_phase = SniffPhaseWait;
                previous_cycles = elapsed;
            }
        }
        if(stream->log->full) break;
        /* Stop promptly; remaining tail is consumed after DMA is stopped below. */
        if(requested) break;
    }
    if(stream->failed) strcpy(stats->error, "Trace encode error");
    live->stop_reason = stats->error[0]   ? SniffStopError :
                        stream->log->full ? SniffStopFull :
                                            SniffStopRequested;
    uint32_t final_remaining, final_cycles;
    {
        FURI_CRITICAL_ENTER();
        TIM2->DIER = 0;
        TIM2->CR1 &= ~TIM_CR1_CEN;
        DMA1_Channel1->CCR &= ~DMA_CCR_EN;
        __DSB();
        final_remaining = DMA1_Channel1->CNDTR;
        final_cycles = DWT->CYCCNT;
        FURI_CRITICAL_EXIT();
    }
    furi_check(!(DMA1_Channel1->CCR & DMA_CCR_EN));
    live->sampled = sniff_cursor_update(&cursor, ring_size, final_remaining, final_cycles);
    live->elapsed_ms = furi_get_tick() - started;
    /* Decoder totals cover DMA-active work only. Final tail processing below
     * cannot cause a live overrun and must not inflate these measurements. */
    live->decode_calls = stream->decode_calls;
    live->decode_cycles = stream->decode_cycles;
    live->decode_max_cycles = stream->decode_max_cycles;
    live->timing = stream->timing;
    live->quiet_samples = stream->quiet_samples;
    live->quiet_runs = stream->quiet_runs;
    stream->clock = NULL;
    stats->remaining = DMA1_Channel1->CNDTR;
    stats->dma_flags = DMA1->ISR & 0xFU;
    stats->stopped = !(TIM2->CR1 & TIM_CR1_CEN) && !(TIM2->DIER & TIM_DIER_UDE);
    const uint32_t timer_count = TIM2->CNT;
    const uint32_t hash = sniff_fingerprint(ring, ring_size);
    furi_delay_ms(20);
    stats->stable = timer_count == TIM2->CNT && stats->remaining == DMA1_Channel1->CNDTR &&
                    hash == sniff_fingerprint(ring, ring_size);
    stats->stopped &= !(DMA1_Channel1->CCR & DMA_CCR_EN);
    stats->guards = true;
    for(size_t i = 0; i < SNIFF_GUARD_SIZE; i++)
        if(allocation[i] != 0xA5 || ring[ring_size + i] != 0xA5) stats->guards = false;
    DMA1->IFCR = DMA_IFCR_CGIF1;
    DMAMUX1_Channel0->CCR = mux;
    DMA1_Channel1->CNDTR = cndtr;
    DMA1_Channel1->CPAR = cpar;
    DMA1_Channel1->CMAR = cmar;
    DMA1_Channel1->CCR = ccr;
    stats->stopped &= DMAMUX1_Channel0->CCR == mux && DMA1_Channel1->CCR == ccr &&
                      DMA1_Channel1->CPAR == cpar && DMA1_Channel1->CMAR == cmar &&
                      DMA1_Channel1->CNDTR == cndtr;
    furi_hal_bus_disable(FuriHalBusTIM2);
    stats->stopped &= !furi_hal_bus_is_enabled(FuriHalBusTIM2);
    furi_thread_set_current_priority(priority);
    /* Consume stable residual samples, or mark a missed tail. Never join data
     * across a ring overwrite. No SD access occurs while NFC owns SPI. */
    const uint64_t final_backlog = live->sampled - read;
    if(final_backlog >= ring_size) {
        sniff_loss(
            live, stream, &read, live->sampled, SniffLossTail, previous_phase, previous_cycles);
        read_pos = cursor.write_pos;
    }
    sniff_burst_poll(live, stream, live->sampled, final_backlog, true);
    while(read < live->sampled && !stream->log->full && !stream->failed) {
        const size_t offset = read_pos;
        size_t n = (size_t)(live->sampled - read);
        if(n > ring_size - offset) n = ring_size - offset;
        const uint64_t before = stream->cursor;
        const bool more = sniff_stream_feed(stream, ring + offset, n);
        read_pos = sniff_ring_advance(read_pos, stream->cursor - before, ring_size);
        read += stream->cursor - before;
        live->consumed += stream->cursor - before;
        if(!more) break;
    }
    sniff_stream_finish(stream);
    if(stream->failed) {
        strcpy(stats->error, "Trace encode error");
        live->stop_reason = SniffStopError;
    }
    live->full = stream->log->full;
    /* Keep only the final ring as a chronological raw diagnostic tail. */
    stats->count = live->sampled < ring_size ? (uint32_t)live->sampled : ring_size;
    if(live->sampled >= ring_size && cursor.write_pos) {
        reverse_bytes(ring, cursor.write_pos);
        reverse_bytes(ring + cursor.write_pos, ring_size - cursor.write_pos);
        reverse_bytes(ring, ring_size);
    }
    uint32_t run = 0;
    bool previous = false;
    for(size_t i = 0; i < stats->count; i++) {
        bool level = (ring[i] & SNIFF_MISO_MASK) != 0;
        stats->high += level;
        if(i && level != previous) {
            stats->edges++;
            run = 0;
        }
        if(++run > stats->max_run) stats->max_run = run;
        previous = level;
    }
    stats->complete = !stats->error[0] && !live->overruns && !stream->log->limited;
    const bool ok = stats->complete && stats->stopped && stats->stable && stats->guards;
    if(!ok && !stats->error[0]) strcpy(stats->error, "Data loss / check fail");
    return ok;
}
