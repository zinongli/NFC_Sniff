/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_memory.h"
#include <string.h>

bool sniff_memory_plan(
    void* blocks[SniffMemoryCount],
    const size_t fixed[SniffMemoryCount],
    const SniffAllocator* a,
    SniffMemoryStats* stats) {
    const size_t rings[] = {SNIFF_RING_MAX, 49152U, 40960U, SNIFF_RING_SIZE};
    memset(blocks, 0, sizeof(void*) * SniffMemoryCount);
    memset(stats, 0, sizeof(*stats));
    stats->initial_heap = a->free_heap(a->context);
    stats->initial_block = a->max_block(a->context);
    const size_t extra = fixed[SniffMemoryLive] + fixed[SniffMemoryWorkspace];
    for(size_t r = 0; r < sizeof(rings) / sizeof(rings[0]); r++) {
        const size_t sizes[] = {
            rings[r] + 2U * SNIFF_GUARD_SIZE, fixed[SniffMemoryLive], fixed[SniffMemoryWorkspace]};
        /* Include conservative allocator overhead as well as service reserve. */
        if(a->free_heap(a->context) < sizes[0] + extra + SNIFF_HEAP_RESERVE + 256U) continue;
        /* Enumerate all six orders, starting with ring/log/workspace. The OFW
         * allocator remains in charge. */
        for(unsigned code = 0; code < 64U; code++) {
            uint8_t order[SniffMemoryCount];
            unsigned seen = 0;
            for(unsigned i = 0; i < SniffMemoryCount; i++) {
                order[i] = (code >> (4U - 2U * i)) & 3U;
                seen |= 1U << order[i];
            }
            if(seen != 7U) continue;
            stats->attempts++;
            unsigned done = 0;
            for(; done < SniffMemoryCount; done++) {
                const unsigned kind = order[done];
                const size_t heap = a->free_heap(a->context);
                const size_t block = a->max_block(a->context);
                /* Only this block has to fit here (malloc crashes otherwise). The
                 * contiguous reserve is checked once, on what is finally left. */
                if(heap < sizes[kind] + SNIFF_HEAP_RESERVE ||
                   block < sizes[kind] + SNIFF_BLOCK_SLACK)
                    break;
                blocks[kind] = a->allocate(sizes[kind], a->context);
                if(!blocks[kind]) break;
            }
            if(done == SniffMemoryCount) {
                stats->final_heap = a->free_heap(a->context);
                stats->final_block = a->max_block(a->context);
                if(stats->final_heap >= SNIFF_HEAP_RESERVE &&
                   stats->final_block >= SNIFF_BLOCK_RESERVE) {
                    stats->ring_samples = rings[r];
                    return true;
                }
            }
            while(done) {
                const unsigned kind = order[--done];
                if(blocks[kind]) a->release(blocks[kind], a->context);
                blocks[kind] = NULL;
            }
        }
    }
    return false;
}
