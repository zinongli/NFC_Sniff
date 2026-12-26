/* SPDX-License-Identifier: GPL-3.0-or-later
 * Pulse classification and Miller/Manchester grid decoding adapted from
 * Fantasi platforms/flipper/rfid.c, commit 284e9f2eae76618e520fc45452b5cfe35ecad2fb
 * (GPLv3). Reworked as a bounded, reentrant decoder with explicit diagnostics.
 */
#include "sniff_decode.h"
#include <string.h>

/* These pure data paths must keep up with DMA even in a debug FAP build. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O3")
#endif

/* Samples per elementary time unit in Q8. All arithmetic is integer. */
#define ETU_Q     ((int32_t)((64000000ULL * 128ULL * 256ULL) / (26ULL * 13560000ULL)))
#define FRAME_GAP SNIFF_FRAME_GAP

uint16_t sniff_crc_a(const uint8_t* data, size_t size) {
    uint16_t crc = 0x6363;
    for(size_t i = 0; i < size; i++) {
        uint8_t v = data[i] ^ (uint8_t)crc;
        v ^= (uint8_t)(v << 4);
        crc = (crc >> 8) ^ ((uint16_t)v << 8) ^ ((uint16_t)v << 3) ^ (v >> 4);
    }
    return crc;
}

static bool anticoll(const SniffFrame* f) {
    return f && f->direction == 'R' && f->size == 2 && f->bits == 16 &&
           (f->data[0] == 0x93 || f->data[0] == 0x95 || f->data[0] == 0x97) && f->data[1] == 0x20;
}

void sniff_frame_validate(SniffFrame* f, const SniffFrame* previous) {
    f->crc = SniffIntegrityNA;
    f->bcc = SniffIntegrityNA;
    if(f->truncated || f->bits != f->size * 8U) return;
    if(f->direction == 'C' && f->size == 5 && anticoll(previous)) {
        const uint8_t bcc = f->data[0] ^ f->data[1] ^ f->data[2] ^ f->data[3];
        f->bcc = bcc == f->data[4] ? SniffIntegrityMatch : SniffIntegrityDiff;
    } else if(f->size >= 3) {
        const uint16_t crc = sniff_crc_a(f->data, f->size - 2);
        f->crc = (uint8_t)crc == f->data[f->size - 2] &&
                         (uint8_t)(crc >> 8) == f->data[f->size - 1] ?
                     SniffIntegrityMatch :
                     SniffIntegrityDiff;
    }
}

const char* sniff_frame_name(const SniffFrame* f, const SniffFrame* previous) {
    if(f->direction == 'R') {
        if(f->bits == 7 && f->data[0] == 0x26) return "REQA";
        if(f->bits == 7 && f->data[0] == 0x52) return "WUPA";
        if(f->size >= 2 && (f->data[0] == 0x93 || f->data[0] == 0x95 || f->data[0] == 0x97)) {
            if(f->data[1] == 0x20) return "Anticollision";
            if(f->data[1] == 0x70) return "Select";
        }
        if(f->size && f->data[0] == 0x30) return "Read";
        if(f->size && f->data[0] == 0x50) return "Halt";
        if(f->size && f->data[0] == 0xE0) return "RATS";
        return "Reader frame";
    }
    if(f->bcc != SniffIntegrityNA) return "UID / BCC";
    if(f->bits == 4) return "ACK / NAK";
    if(previous && previous->direction == 'R' && previous->size == 9 &&
       previous->data[1] == 0x70 && f->size == 3 &&
       (previous->data[0] == 0x93 || previous->data[0] == 0x95 || previous->data[0] == 0x97))
        return "SAK";
    return "Card frame";
}

static void parity(SniffFrame* f, size_t byte, uint8_t received) {
    uint8_t v = f->data[byte];
    v ^= v >> 4;
    v ^= v >> 2;
    v ^= v >> 1;
    if(((v ^ received) & 1U) == 0) {
        f->parity_bad[byte / 8] |= 1U << (byte % 8);
        f->parity_errors++;
    }
}

static SniffFrame* new_frame(SniffTrace* trace, char direction, uint16_t start, uint16_t end) {
    if(trace->count == SNIFF_FRAME_COUNT) {
        trace->limited = true;
        return NULL;
    }
    SniffFrame* frame = &trace->frames[trace->count];
    memset(frame, 0, sizeof(*frame));
    frame->direction = direction;
    frame->start_sample = start;
    frame->end_sample = end;
    return frame;
}

static void reader_decode(SniffTrace* trace, SniffDecodeWorkspace* w, size_t first, size_t end) {
    if(end - first < 4) return;
    int32_t base = (int32_t)w->pauses[first] * 256 - ETU_Q / 4;
    size_t maxi = 0, trusted = 0, offgrid = 0, initialized = 0;
    bool truncated = false;
    for(size_t i = first; i < end; i++) {
        int32_t rel = (int32_t)w->pauses[i] * 256 - base;
        if(rel < 0) rel = 0;
        const size_t index = rel / ETU_Q;
        const int32_t within = rel % ETU_Q;
        int32_t dz = within - ETU_Q / 4, dx = within - 3 * ETU_Q / 4;
        if(dz < 0) dz = -dz;
        if(dx < 0) dx = -dx;
        const bool half = dx < dz;
        if((half ? dx : dz) > ETU_Q * 16 / 100) {
            offgrid++;
            continue;
        }
        trusted++;
        if(index >= SNIFF_SYMBOL_COUNT) {
            truncated = true;
            trace->limited = true;
            break;
        }
        /* A short command uses tens of slots, not the entire 2.3-KB symbol
         * array. Clear new slots in blocks while preserving implicit zeros
         * and duplicate-pause behavior exactly. */
        if(index >= initialized) {
            size_t upper = (index + 32U) & ~(size_t)31U;
            if(upper > SNIFF_SYMBOL_COUNT) upper = SNIFF_SYMBOL_COUNT;
            memset(w->symbols + initialized, 0, upper - initialized);
            initialized = upper;
        }
        if(!w->symbols[index]) w->symbols[index] = half ? 2 : 1;
        if(index > maxi) maxi = index;
        base = (int32_t)w->pauses[i] * 256 - (int32_t)index * ETU_Q -
               (half ? 3 * ETU_Q / 4 : ETU_Q / 4);
    }
    if(trusted < 4 || offgrid > trusted / 4) return;
    SniffFrame* f = new_frame(trace, 'R', w->pauses[first], w->pauses[end - 1]);
    if(!f) return;
    if(maxi >= 6 && maxi <= 7) {
        f->size = 1;
        f->bits = maxi;
        for(size_t k = 1; k <= maxi; k++)
            f->data[0] |= (w->symbols[k] == 2) << (k - 1);
        f->truncated = maxi != 7;
    } else {
        for(size_t k = 1; k + 8 <= maxi && f->size < SNIFF_FRAME_BYTES; k += 9) {
            for(size_t j = 0; j < 8; j++)
                f->data[f->size] |= (w->symbols[k + j] == 2) << j;
            parity(f, f->size, w->symbols[k + 8] == 2);
            f->size++;
        }
        f->bits = f->size * 8;
        /* An EOF can contribute one zero slot. More residual bits are partial. */
        f->truncated = truncated || maxi % 9 > 1;
    }
    if(f->size) trace->count++;
}

/* Exact lower_bound over sorted edges. Empty halves return after one edge
 * check. Dense halves skip eight edges at a time, then locate the boundary
 * inside a full block with three comparisons. Scalar tail never overreads. */
static inline __attribute__((always_inline)) const uint16_t*
    card_advance(const uint16_t* p, const uint16_t* limit, uint32_t threshold) {
    while(p < limit && *p < threshold) {
        if((size_t)(limit - p) >= 8U) {
            if(p[7] < threshold) {
                p += 8;
                continue;
            }
            size_t n = p[3] < threshold ? 4U : 0U;
            if(p[n + 1U] < threshold) n += 2U;
            return p + n + (p[n] < threshold);
        }
        do {
            p++;
        } while(p < limit && *p < threshold);
        break;
    }
    return p;
}

_Static_assert(
    SNIFF_SYMBOL_COUNT >= SNIFF_FRAME_BYTES + (SNIFF_FRAME_BYTES + 7U) / 8U,
    "Card byte/parity scratch must fit in symbol workspace");

static void card_decode(
    SniffTrace* trace,
    SniffDecodeWorkspace* w,
    size_t ne,
    uint16_t start,
    uint16_t end) {
    const uint16_t* p = w->edges;
    const uint16_t* limit = w->edges + ne;
    size_t nbits = 0, bytes = 0;
    uint16_t packed = 0, bad = 0;
    unsigned remaining = 9;
    uint8_t* payload = w->symbols;
    uint8_t* bad_map = w->symbols + SNIFF_FRAME_BYTES;
    memset(bad_map, 0, (SNIFF_FRAME_BYTES + 7U) / 8U);
    while(p < limit && *p < start)
        p++;
    uint32_t h1 = (uint32_t)start * 256U;
    const uint32_t last = (uint32_t)end * 256U + ETU_Q;
    for(size_t k = 0; k < SNIFF_SYMBOL_COUNT; k++) {
        if(h1 > last) break;
        /* edge*256 < threshold is exactly edge < ceil(threshold/256).
         * Compute thresholds once per bit instead of scaling every edge.
         * Keep 32 bits: a threshold can be beyond the uint16 edge range. */
        const uint32_t mid = (h1 + ETU_Q / 2U + 255U) >> 8;
        const uint32_t finish = (h1 + ETU_Q + 255U) >> 8;
        if((size_t)(limit - p) < 3U) break;
        const uint16_t* first = p;
        /* Only the >=3 decision is needed, not both exact half counts. If
         * edge three precedes mid, this is a valid one. Otherwise half one
         * has 0-2 edges, counted directly; total-c1 must be >=3 for a zero. */
        const bool one = p[2] < mid;
        const unsigned c1 = one ? 0U : (unsigned)(p[0] < mid) + (unsigned)(p[1] < mid);
        p = card_advance(p, limit, finish);
        if(!one && (size_t)(p - first) < c1 + 3U) break;
        /* Skip SOF, then accumulate each data/parity group directly. No
         * per-bit scratch array or second bit-to-byte traversal is needed. */
        if(nbits) {
            packed = (packed >> 1) | ((uint16_t)one << 8);
            if(--remaining == 0) {
                if(bytes < SNIFF_FRAME_BYTES) {
                    payload[bytes] = packed;
                    uint16_t folded = packed ^ (packed >> 8);
                    folded ^= folded >> 4;
                    folded ^= folded >> 2;
                    folded ^= folded >> 1;
                    if(!(folded & 1U)) {
                        bad_map[bytes / 8U] |= 1U << (bytes % 8U);
                        bad++;
                    }
                    bytes++;
                }
                packed = 0;
                remaining = 9;
            }
        }
        nbits++;
        h1 += ETU_Q;
    }
    if(nbits < 5) return;
    SniffFrame* f = new_frame(trace, 'C', start, end);
    if(!f) return;
    if(nbits == 5 || nbits == 6) {
        f->size = 1;
        f->bits = 4;
        f->data[0] = (packed >> (10U - nbits)) & 0x0FU;
    } else {
        f->size = bytes;
        memcpy(f->data, payload, bytes);
        f->parity_errors = bad;
        if(bad) memcpy(f->parity_bad, bad_map, (bytes + 7U) / 8U);
        f->bits = f->size * 8;
        f->truncated = nbits == SNIFF_SYMBOL_COUNT || nbits - (1U + bytes * 9U) > 1;
        if(nbits == SNIFF_SYMBOL_COUNT) trace->limited = true;
    }
    if(f->size) trace->count++;
}

bool sniff_decode_14a(
    const uint8_t* samples,
    size_t count,
    SniffTrace* trace,
    SniffDecodeWorkspace* w) {
    if(!trace) return false;
    memset(trace, 0, sizeof(*trace));
    if(!samples || !w || count > 32768) return false;
    if(count < 2) return true;
    size_t ne = 0;
    bool level = (samples[0] & 16U) != 0;
    const bool initial = level;
    for(size_t i = 1; i < count; i++) {
        const bool next = (samples[i] & 16U) != 0;
        if(next != level) {
            if(ne == SNIFF_EDGE_COUNT) {
                trace->limited = true;
                break;
            }
            w->edges[ne++] = i;
            level = next;
        }
    }
    const bool limited = trace->limited;
    sniff_decode_edges_14a(ne, initial, trace, w);
    trace->limited |= limited;
    return true;
}

static void decode_edges(
    size_t ne,
    bool initial,
    SniffTrace* trace,
    SniffDecodeWorkspace* w,
    bool validate) {
    /* new_frame clears each used frame. Clearing all 24 slots here used to
     * touch 7 KB for every individual frame in the live decoder. */
    trace->count = trace->reader_count = trace->card_count = 0;
    trace->limited = false;
    if(ne < 4 || ne > SNIFF_EDGE_COUNT) return;
    size_t dense = 0, np = 0;
    uint16_t bs = 0, be = 0;
    bool burst = false;
    for(size_t i = 1; i < ne; i++) {
        const uint16_t width = w->edges[i] - w->edges[i - 1];
        if(width <= 4) {
            if(++dense == 5 && !burst) {
                burst = true;
                bs = w->edges[i - 5];
            }
            if(burst) be = w->edges[i];
        } else {
            if(burst) {
                if((int32_t)(w->edges[i] - be) * 256 > 4 * ETU_Q) {
                    card_decode(trace, w, ne, bs, be);
                    burst = false;
                }
            } else if(width >= 5 && (initial ^ (i & 1U)) == 0) {
                if(np < SNIFF_PAUSE_COUNT)
                    w->pauses[np++] = (w->edges[i - 1] + w->edges[i]) / 2;
                else
                    trace->limited = true;
            }
            dense = 0;
        }
    }
    if(burst) card_decode(trace, w, ne, bs, be);
    for(size_t first = 0, i = 1; i <= np && np; i++) {
        if(i == np || (uint32_t)(w->pauses[i] - w->pauses[i - 1]) >= FRAME_GAP) {
            reader_decode(trace, w, first, i);
            first = i;
        }
    }
    /* Insertion sort needs no frame-sized stack temporary. Swap bytewise. */
    for(size_t i = 1; i < trace->count; i++) {
        for(size_t j = i; j && trace->frames[j].start_sample < trace->frames[j - 1].start_sample;
            j--) {
            uint8_t* a = (uint8_t*)&trace->frames[j];
            uint8_t* b = (uint8_t*)&trace->frames[j - 1];
            for(size_t k = 0; k < sizeof(SniffFrame); k++) {
                uint8_t t = a[k];
                a[k] = b[k];
                b[k] = t;
            }
        }
    }
    for(size_t i = 0; i < trace->count; i++) {
        SniffFrame* f = &trace->frames[i];
        if(validate) sniff_frame_validate(f, i ? &trace->frames[i - 1] : NULL);
        if(f->direction == 'R')
            trace->reader_count++;
        else
            trace->card_count++;
    }
}

void sniff_decode_edges_14a(size_t ne, bool initial, SniffTrace* trace, SniffDecodeWorkspace* w) {
    decode_edges(ne, initial, trace, w, true);
}

void sniff_decode_region_14a(size_t ne, bool initial, SniffTrace* trace, SniffDecodeWorkspace* w) {
    if(ne >= 6 && ne <= SNIFF_EDGE_COUNT) {
        size_t dense = 1;
        while(dense < 6 && (uint16_t)(w->edges[dense] - w->edges[dense - 1]) <= 4U)
            dense++;
        if(dense == 6) {
            /* The initial five dense intervals establish the same card burst
             * at edge zero. Prove it never ends: an entire eight-edge block
             * within four ETUs of the last dense edge cannot trigger the old
             * end condition. Search backwards for its latest dense edge.
             * Typical carrier runs need only a few checks per eight edges.
             * Ambiguous/noisy regions fall back before producing any frames. */
            size_t last = 5, i = 6;
            const uint32_t burst_gap = (4U * ETU_Q) / 256U;
            while(i < ne) {
                if(ne - i >= 8 && (uint32_t)(w->edges[i + 7] - w->edges[last]) <= burst_gap) {
                    size_t newest = i + 7;
                    while(newest > last &&
                          (uint16_t)(w->edges[newest] - w->edges[newest - 1]) > 4U)
                        newest--;
                    last = newest;
                    i += 8;
                } else {
                    if((uint16_t)(w->edges[i] - w->edges[i - 1]) <= 4U)
                        last = i;
                    else if((uint32_t)(w->edges[i] - w->edges[last]) > burst_gap)
                        break;
                    i++;
                }
            }
            if(i != ne) {
                decode_edges(ne, initial, trace, w, false);
                return;
            }
            trace->count = trace->reader_count = trace->card_count = 0;
            trace->limited = false;
            card_decode(trace, w, ne, w->edges[0], w->edges[last]);
            trace->card_count = trace->count;
            return;
        }
    }
    decode_edges(ne, initial, trace, w, false);
}
