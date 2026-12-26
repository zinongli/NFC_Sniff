/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_memory.h"
#include <string.h>

bool sniff_memory_plan(
    void* blocks[SniffMemoryCount], const size_t fixed[SniffMemoryCount],
    const SniffAllocator* a, SniffMemoryStats* stats) {
    const size_t rings[] = {SNIFF_RING_MAX, 49152U, 40960U, SNIFF_RING_SIZE};
    memset(blocks, 0, sizeof(void*) * SniffMemoryCount);
    memset(stats, 0, sizeof(*stats));
    stats->initial_heap = a->free_heap(a->context);
    stats->initial_block = a->max_block(a->context);
    const size_t extra = fixed[SniffMemoryLive] + fixed[SniffMemoryWorkspace] +
                         fixed[SniffMemoryTrace];
    for(size_t r = 0; r < sizeof(rings) / sizeof(rings[0]); r++) {
        const size_t sizes[] = {rings[r] + 2U * SNIFF_GUARD_SIZE,
                               fixed[SniffMemoryLive], fixed[SniffMemoryWorkspace],
                               fixed[SniffMemoryTrace]};
        /* Include conservative allocator overhead as well as service reserve. */
        if(a->free_heap(a->context) < sizes[0] + extra + SNIFF_HEAP_RESERVE + 256U)
            continue;
        /* Base-four enumeration yields all 24 permutations, starting with
         * ring/live/workspace/trace. The OFW allocator remains in charge. */
        for(unsigned code = 0; code < 256U; code++) {
            uint8_t order[SniffMemoryCount];
            unsigned seen = 0;
            for(unsigned i = 0; i < SniffMemoryCount; i++) {
                order[i] = (code >> (6U - 2U * i)) & 3U;
                seen |= 1U << order[i];
            }
            if(seen != 15U) continue;
            stats->attempts++;
            unsigned done = 0;
            for(; done < SniffMemoryCount; done++) {
                const unsigned kind = order[done];
                const size_t heap = a->free_heap(a->context);
                const size_t block = a->max_block(a->context);
                if(heap < sizes[kind] + SNIFF_HEAP_RESERVE ||
                   block < sizes[kind] + SNIFF_BLOCK_RESERVE) break;
                if(kind == SniffMemoryRing) {
                    stats->ring_heap = heap;
                    stats->ring_block = block;
                }
                blocks[kind] = a->allocate(sizes[kind], a->context);
                if(!blocks[kind]) break;
            }
            if(done == SniffMemoryCount) {
                stats->final_heap = a->free_heap(a->context);
                stats->final_block = a->max_block(a->context);
                if(stats->final_heap >= SNIFF_HEAP_RESERVE &&
                   stats->final_block >= SNIFF_BLOCK_RESERVE) {
                    stats->ring_samples = rings[r];
                    memcpy(stats->order, order, sizeof(order));
                    return true;
                }
            }
            while(done) {
                const unsigned kind = order[--done];
                a->release(blocks[kind], a->context);
                blocks[kind] = NULL;
            }
        }
    }
    return false;
}
