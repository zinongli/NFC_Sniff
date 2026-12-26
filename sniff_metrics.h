/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdbool.h>
#include <stdint.h>

#define SNIFF_BURST_WINDOWS 12U
#define SNIFF_BURST_SAMPLES 16384U /* 6.656 ms at the existing sample clock */
#define SNIFF_BURST_MIN     4096U

typedef struct {
    uint64_t sample, processed, quiet;
    uint64_t copy, stream, core, retain, yield;
    uint64_t discarded;
    uint32_t overruns;
    uint16_t frames;
} SniffBurstPoint;

typedef struct {
    uint64_t start;
    uint32_t span, processed, quiet;
    uint32_t copy, stream, core, retain, yield, work;
    uint32_t backlog, discarded, overruns;
    uint16_t frames;
    bool clipped;
} SniffBurstWindow;

typedef struct {
    SniffBurstPoint begin;
    SniffBurstWindow windows[SNIFF_BURST_WINDOWS];
    uint32_t peak_backlog, seen, short_ignored;
    uint8_t count;
} SniffBurstStats;

void sniff_burst_init(SniffBurstStats* stats);
/* Caller updates peak_backlog at each poll; snapshots are only needed when a
 * window is due or at stop. Kept windows prioritize loss, then CPU work/sample. */
bool sniff_burst_commit(SniffBurstStats* stats, const SniffBurstPoint* point);
