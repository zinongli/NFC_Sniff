/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "sniff_decode.h"
#include "sniff_incremental.h"
#include "sniff_ring.h"

#define SNIFF_LOG_BYTES  16384U
#define SNIFF_LOG_HEADER 15U
#define SNIFF_LOG_INDEX  2U
/* Physical upper bound (zero-payload records). There is no fixed frame table. */
#define SNIFF_LOG_FRAMES (SNIFF_LOG_BYTES / (SNIFF_LOG_HEADER + SNIFF_LOG_INDEX))
#define SNIFF_STREAM_GAP SNIFF_FRAME_GAP
#if defined(__GNUC__) && !defined(__clang__)
#define SNIFF_GCC_HOT_O3 1U
#else
#define SNIFF_GCC_HOT_O3 0U
#endif

typedef struct {
    uint64_t start, end;
    uint16_t size, bits, parity_errors;
    char direction;
    bool truncated;
    SniffIntegrity crc, bcc;
    const uint8_t* data;
    const uint8_t* parity_bad;
} SniffLogView;

typedef struct {
    uint64_t total;
    uint32_t write_pos;
    uint32_t cycles;
} SniffDmaCursor;

/* Timer and DWT both run at 64 MHz: reconcile modulo DMA position with elapsed
 * core cycles to count wraps even when the worker was preempted for a full ring. */
uint64_t sniff_cursor_update(
    SniffDmaCursor* cursor, uint32_t ring_size, uint32_t remaining, uint32_t cycles);

typedef struct {
    uint64_t start;
    uint64_t end;
} SniffLogPosition;

typedef struct {
    /* Records grow up, 16-bit record offsets grow down in this same arena.
     * Record: flags8, start64, duration32, bits16, data, optional parity map.
     * Size is ceil(bits/8); good-parity records have no parity-map allocation. */
    uint8_t data[SNIFF_LOG_BYTES];
    uint16_t count;
    uint16_t used;
    uint16_t readers;
    uint16_t cards;
    uint32_t gaps;
    uint16_t payload_bytes;
    bool full;
    bool limited;
} SniffLog;

_Static_assert(sizeof(SniffLog) == 16400, "Retained log must keep its stage-6 RAM budget");

typedef struct {
    uint64_t core_cycles;
    uint64_t retain_cycles;
    uint32_t core_max_cycles;
    uint32_t retain_max_cycles;
} SniffDecodeTiming;

typedef struct {
    uint64_t cycles;
    uint32_t calls, max_cycles, edges;
} SniffRegionCost;

struct SniffStream {
    SniffDecodeWorkspace* workspace;
    SniffTrace* batch;
    SniffLog* log;
    uint64_t cursor;
    uint64_t origin;
    uint32_t last_edge; /* low sample word; subtraction is wrap-safe */
    size_t edge_count;
    bool level;
    bool initial;
    bool seeded;
    bool dropping;
    bool failed;
    uint32_t (*clock)(void); /* optional cycle clock; no Furi dependency */
    uint32_t decode_calls;
    uint32_t decode_max_cycles;
    uint64_t decode_cycles;
    SniffDecodeTiming timing;
    uint64_t quiet_samples;
    uint32_t quiet_runs;
    uint32_t edge_limits;
    uint32_t span_limits;
    SniffIncremental incremental;
    uint32_t incremental_frames, incremental_calls, incremental_rejects, frame_limits;
    uint64_t incremental_cycles;
    uint32_t incremental_max_cycles;
    uint64_t incremental_begin_cycles;
    uint32_t incremental_begin_calls, incremental_begin_max_cycles;
    uint32_t incremental_drain_max_cycles, incremental_drain_edges, incremental_max_edges;
    uint64_t dense_scan_cycles;
    uint32_t dense_scan_calls, dense_scan_max_cycles, dense_scan_samples, dense_scan_edges;
    uint32_t card_bulk4_groups;
    uint64_t resync_samples;
    uint32_t resync_waits, resync_resumes, resync_edges;
    uint64_t card_direct_cycles;
    uint32_t card_direct_calls, card_direct_max_cycles;
    uint32_t card_direct_samples, card_direct_edges;
    uint64_t card_edges_cycles;
    uint32_t card_edges_calls, card_edges_max_cycles, card_edges_count;
    SniffRegionCost region_core[3]; /* reader-only, card-only, mixed/empty */
    uint32_t phase_trials, phase_recovered, phase_ambiguous;
    uint16_t phase_shift_q8;
    uint32_t promotion_reasons[SniffPromotionReasonCount];
    SniffPromotionEvent promotion_events[SNIFF_PROMOTION_EVENTS];
    uint8_t promotion_event_count;
    uint8_t input[1024]; /* stable copy, never decode from live DMA memory */
};

/* Copy a stable snapshot from DMA SRAM with aligned volatile word loads when
 * possible. Caller must check the DMA cursor again before consuming the copy. */
void sniff_copy_samples(uint8_t* to, const volatile uint8_t* from, size_t count);

void sniff_stream_init(
    SniffStream* stream,
    SniffDecodeWorkspace* workspace,
    SniffTrace* batch,
    SniffLog* log);
bool sniff_stream_feed(SniffStream* stream, const uint8_t* samples, size_t count);
bool sniff_stream_finish(SniffStream* stream);
void sniff_stream_gap(SniffStream* stream, uint64_t resume_at);
/* Storage copies integrity results without revalidating frame context. True
 * means the record was stored, even when it used the final available bytes.
 * A capacity refusal sets full; invalid input is rejected without mutation. */
bool sniff_log_append(SniffLog* log, const SniffFrame* frame, uint64_t start, uint64_t end);
uint16_t sniff_log_free(const SniffLog* log);
/* Bounded copy API: returns false for frames over 256 bytes; use log_get for
 * long records. View pointers are valid only while the log is immutable. */
bool sniff_log_frame(const SniffLog* log, size_t index, SniffFrame* frame);
bool sniff_log_position(const SniffLog* log, size_t index, SniffLogPosition* position);
/* Post-capture pass. Updates only CRC/BCC result bits, preserving raw bytes,
 * parity markers, times, gap/partial flags and storage consumption. */
bool sniff_log_validate(SniffLog* log);
const char* sniff_log_name(const SniffLog* log, size_t index, const SniffFrame* frame);
bool sniff_log_get(const SniffLog* log, size_t index, SniffLogView* view);
bool sniff_log_append_data(SniffLog* log, const SniffLogView* view);
const char* sniff_log_view_name(const SniffLog* log, size_t index, const SniffLogView* view);
