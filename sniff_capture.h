/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <furi.h>
#include "sniff_stream.h"
#include "sniff_metrics.h"

#define SNIFF_SAMPLE_COUNT 32768U
#define SNIFF_TIMER_HZ     64000000U
#define SNIFF_TIMER_DIV    26U
#define SNIFF_MISO_MASK    (1U << 4)

typedef struct {
    uint32_t count;
    uint32_t high;
    uint32_t edges;
    uint32_t max_run;
    uint32_t remaining;
    uint32_t dma_flags;
    bool complete;
    bool stopped;
    bool stable;
    bool guards;
    char error[24];
} SniffCaptureStats;

/* Call with NFC in transparent mode. Owner keeps allocation alive through return.
 * No app ISR, circular transfer, file I/O, or GUI callbacks in this function. */
bool sniff_capture(
    uint8_t* allocation,
    SniffCaptureStats* stats,
    bool (*cancelled)(void*),
    void* context);

typedef enum {
    SniffPhasePoll,
    SniffPhaseCopy,
    SniffPhaseStream,
    SniffPhaseWait,
    SniffPhaseControl,
    SniffPhaseMetrics,
    SniffPhaseCount,
} SniffPhase;

typedef enum {
    SniffStopNone,
    SniffStopRequested,
    SniffStopFull,
    SniffStopError,
} SniffStopReason;

typedef struct {
    uint64_t cycles;
    uint32_t max_cycles;
    uint32_t calls;
} SniffPhaseStats;

typedef enum {
    SniffLossBacklog,
    SniffLossCopy,
    SniffLossStall,
    SniffLossDma,
    SniffLossTail,
} SniffLossCause;

typedef struct {
    uint64_t sample;
    uint32_t skipped;
    uint32_t backlog;
    uint32_t phase_cycles;
    uint8_t phase;
    uint8_t cause;
} SniffLossEvent;

#define SNIFF_LOSS_EVENTS 8U

typedef struct {
    uint64_t sampled;
    uint64_t consumed;
    uint64_t discarded;
    uint32_t elapsed_ms;
    uint32_t overruns;
    uint32_t max_backlog;
    uint32_t max_loop_cycles;
    uint32_t max_poll_samples;
    uint32_t max_poll_ticks;
    uint32_t ring_samples;
    uint32_t backlog_limit;
    uint32_t heap_free;
    uint32_t heap_max_block;
    uint64_t stream_samples;
    uint64_t quiet_samples;
    uint32_t quiet_runs;
    uint32_t slow_chunks;
    uint32_t max_excess_cycles;
    uint32_t decode_calls;
    uint32_t decode_max_cycles;
    uint64_t decode_cycles;
    SniffDecodeTiming timing;
    uint32_t post_validate_cycles; /* populated by the app after NFC cleanup */
    SniffBurstStats bursts;
    SniffPhaseStats phases[SniffPhaseCount];
    SniffLossEvent events[SNIFF_LOSS_EVENTS]; /* first losses, plus last below */
    SniffLossEvent last_loss;
    uint8_t event_count;
    SniffStopReason stop_reason;
    bool full;
} SniffLiveStats;

bool sniff_capture_live(
    uint8_t* allocation,
    uint32_t ring_size,
    SniffCaptureStats* stats,
    SniffLiveStats* live,
    SniffStream* stream,
    bool (*stop)(void*),
    void* context);
