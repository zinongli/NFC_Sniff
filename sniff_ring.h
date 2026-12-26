/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stddef.h>
#include <stdint.h>

#define SNIFF_RING_SIZE 32768U /* minimum/fallback; live capture uses selected size */
#define SNIFF_RING_MAX  61440U /* 60 KiB; DMA CNDTR cannot represent 65536 */
#define SNIFF_GUARD_SIZE 16U
#define SNIFF_HEAP_RESERVE 8192U
#define SNIFF_BLOCK_RESERVE 4096U

_Static_assert(SNIFF_RING_MAX <= UINT16_MAX, "Ring must fit DMA transfer counter");

/* Call only after fixed decoder/log allocations. OFW malloc faults on OOM,
 * so inspect both total heap and contiguous space, leaving service headroom.
 * This is a preflight, not a heap lock; no allocations occur during DMA. */
static inline size_t sniff_ring_select(size_t free_heap, size_t max_block) {
    const size_t choices[] = {SNIFF_RING_MAX, 49152U, 40960U, SNIFF_RING_SIZE};
    for(size_t i = 0; i < sizeof(choices) / sizeof(choices[0]); i++) {
        const size_t allocation = choices[i] + 2U * SNIFF_GUARD_SIZE;
        if(free_heap >= allocation + SNIFF_HEAP_RESERVE &&
           max_block >= allocation + SNIFF_BLOCK_RESERVE)
            return choices[i];
    }
    return 0;
}

static inline uint32_t sniff_ring_backlog_limit(uint32_t size) {
    return size * 3U / 4U;
}

/* The caller consumes no more than one ring per step. */
static inline uint32_t sniff_ring_advance(uint32_t position, uint32_t count, uint32_t size) {
    position += count;
    return position >= size ? position - size : position;
}
