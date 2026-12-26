/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SNIFF_LONG_FRAME_BYTES 4096U
#define SNIFF_INCREMENTAL_PROMOTE_EDGES 1536U
#define SNIFF_INCREMENTAL_BATCH_EDGES 256U

typedef enum {
    SniffPromotionFewEdges = 1,
    SniffPromotionCardGap,
    SniffPromotionReaderProbe,
    SniffPromotionCardPhase,
    SniffPromotionReasonCount,
} SniffPromotionReason;

#define SNIFF_PROMOTION_EVENTS 2U
#define SNIFF_PROMOTION_WIDTHS 16U
typedef struct {
    uint64_t sample;
    uint32_t edges, span, index, gap;
    uint16_t widths[SNIFF_PROMOTION_WIDTHS];
    uint8_t reason, initial, frames, readers, cards, limited, width_count;
} SniffPromotionEvent;

typedef struct {
    uint64_t origin, start, end;
    uint32_t previous, dense_end, edges;
    uint32_t h1, first_half, second_half, nbits;
    uint32_t fraction, first_at, second_at;
    int32_t reader_base;
    uint32_t index, maxi, trusted, offgrid;
    uint16_t size, bad, packed, proven_edges;
    uint8_t remaining, symbol, short_bits;
    bool active, card, stopped, error, initial, initialized;
} SniffIncremental;

typedef struct SniffStream SniffStream;
bool sniff_incremental_begin(SniffStream* stream);
bool sniff_incremental_drain(SniffStream* stream, bool finish, bool partial);

#define SNIFF_CARD_SAMPLE_BATCH 512U
size_t sniff_incremental_card_samples(
    SniffStream* stream, const uint8_t* samples, size_t count, uint64_t at);

/* Build-time reference path for differential tests/benchmarks, not a UI mode. */
#ifndef SNIFF_CARD_DIRECT_ENABLED
#define SNIFF_CARD_DIRECT_ENABLED 1U
#endif

#ifndef SNIFF_EDGE_FAST_ENABLED
#define SNIFF_EDGE_FAST_ENABLED SNIFF_CARD_DIRECT_ENABLED
#endif
