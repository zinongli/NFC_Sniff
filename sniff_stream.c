/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_stream.h"
#include <string.h>

/* These pure data paths must keep up with DMA even in a debug FAP build. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O3")
#endif

#include "sniff_transitions.h"

static inline uint32_t sample_word(const uint8_t* p) {
    uint32_t word;
    memcpy(&word, p, sizeof(word));
    return word;
}

/* Keep this small loop separate from frame/edge bookkeeping. A quiet 1-KB
 * chunk stays here instead of spilling the large scanner's state every word.
 * Return whole words only: the caller handles the first changed word and the
 * final 0-3 bytes without losing the boundary transition. */
static __attribute__((noinline)) size_t
    quiet_prefix(const uint8_t* p, size_t count, uint32_t expected) {
    const uint8_t* start = p;
    /* Choose polarity once per run. OR detects any high sample in a low run;
     * AND detects any low sample in a high run. No per-word XORs are needed. */
    if(expected) {
        while(count >= 16U) {
            const uint32_t all = sample_word(p) & sample_word(p + 4) & sample_word(p + 8) &
                                 sample_word(p + 12);
            if((all & 0x10101010U) != 0x10101010U) break;
            p += 16U;
            count -= 16U;
        }
    } else {
        while(count >= 16U) {
            const uint32_t any = sample_word(p) | sample_word(p + 4) | sample_word(p + 8) |
                                 sample_word(p + 12);
            if(any & 0x10101010U) break;
            p += 16U;
            count -= 16U;
        }
    }
    while(count >= 4U && (sample_word(p) & 0x10101010U) == expected) {
        p += 4U;
        count -= 4U;
    }
    return (size_t)(p - start);
}

/* Append one changed word. The run pre-bound reserves four writable slots;
 * only real transitions advance out. Force inline in the paired loop even in
 * size-optimized device builds, so there is no call per waveform word. */
static inline __attribute__((always_inline)) uint32_t
    scan_word(uint16_t** out, uint32_t base_pair, uint32_t changes) {
    const unsigned code = (changes * 0x01020408U) >> 28;
    const uint32_t packed = dense_words[code];
    const uint32_t pair0 = base_pair + (packed & 0x00030003U);
    const uint32_t pair1 = base_pair + ((packed >> 8) & 0x00030003U);
    memcpy(*out, &pair0, sizeof(pair0));
    memcpy(*out + 2U, &pair1, sizeof(pair1));
    *out += (packed >> 2) & 7U;
    return packed;
}

/* Carry through short quiet stretches inside the waveform instead of returning
 * through the parser at every Manchester half-bit. Stop at a physical frame
 * gap, capacity/span bound or chunk end. Caller guarantees a changed first word
 * and caps input at 1024 samples and the remaining region span. Reserve edge
 * space inside the run: sparse transitions can use the full input chunk rather
 * than returning whenever input length reaches the number of free edge slots.
 * Each pair reserves eight scratch slots; its at-most-one-word tail reserves
 * four. Table stores may touch unused slots, but only real edges advance out.
 * Low result: consumed[10:0], edges[21:11],
 * level[22], samples behind end to last edge[29:23]. High: quiet[10:0], runs[18:11]. */
static __attribute__((noinline)) uint64_t scan_run(
    const uint8_t* samples,
    size_t count,
    uint16_t* edges,
    uint32_t base_pair,
    uint32_t previous,
    size_t capacity) {
    const uint8_t* p = samples;
    const uint8_t* const pair_end = samples + (count & ~(size_t)7U);
    uint16_t* out = edges;
    uint16_t* const edge_end = edges + capacity;
    uint32_t back = 0;
    uint32_t quiet = 0; /* samples[10:0], runs[18:11], cannot carry between fields */
    bool in_quiet = false;
    while(p < pair_end && (size_t)(edge_end - out) >= 8U) {
        /* A sample adds at most one edge. Reserve a safe inner span once,
         * avoiding an output-pointer/capacity check for every eight samples.
         * Replenish here using actual output, without returning to the stream. */
        size_t budget = (size_t)(pair_end - p);
        if(budget > (size_t)(edge_end - out)) budget = edge_end - out;
        const uint8_t* const block_end = p + (budget & ~(size_t)7U);
        do {
            const uint32_t first = sample_word(p);
            const uint32_t changes0 = (first ^ (first << 8) ^ (previous >> 24)) & 0x10101010U;
            /* A quiet first word can end the run before word two. Do not consume
             * that second word or publish its level across a possible frame gap. */
            if(!changes0 && back >= SNIFF_STREAM_GAP - 8U) {
                quiet += 4U + (in_quiet ? 0U : 1U << 11);
                back += 4U;
                p += 4U;
                goto done;
            }
            const uint32_t second = sample_word(p + 4U);
            const uint32_t changes1 = (second ^ (second << 8) ^ (first >> 24)) & 0x10101010U;
            previous = second;
            if(changes0) {
                const uint32_t meta0 = scan_word(&out, base_pair, changes0);
                if(changes1) {
                    const uint32_t meta1 = scan_word(&out, base_pair + 0x00040004U, changes1);
                    back = (meta1 >> 5) & 3U;
                    in_quiet = false;
                } else {
                    back = ((meta0 >> 5) & 3U) + 4U;
                    quiet += 4U + (1U << 11);
                    in_quiet = true;
                }
            } else {
                quiet += 4U + (in_quiet ? 0U : 1U << 11);
                if(changes1) {
                    const uint32_t meta1 = scan_word(&out, base_pair + 0x00040004U, changes1);
                    back = (meta1 >> 5) & 3U;
                    in_quiet = false;
                } else {
                    quiet += 4U;
                    back += 8U;
                    in_quiet = true;
                    if(back >= SNIFF_STREAM_GAP - 4U) {
                        p += 8U;
                        goto done;
                    }
                }
            }
            p += 8U;
            base_pair += 0x00080008U;
        } while(p < block_end);
    }
    /* Try one final word after the input or edge-capacity bound stops pairs. */
    if((size_t)(samples + count - p) >= 4U && (size_t)(edge_end - out) >= 4U) {
        const uint32_t word = sample_word(p);
        const uint32_t changes = (word ^ (word << 8) ^ (previous >> 24)) & 0x10101010U;
        if(changes) {
            back = (scan_word(&out, base_pair, changes) >> 5) & 3U;
            previous = word;
        } else {
            quiet += 4U + (in_quiet ? 0U : 1U << 11);
            back += 4U;
        }
        p += 4U;
    }
done:;
    const uint32_t low = (p - samples) | ((uint32_t)(out - edges) << 11) |
                         (((previous >> 28) & 1U) << 22) | (back << 23);
    return low | ((uint64_t)quiet << 32);
}

void sniff_copy_samples(uint8_t* to, const volatile uint8_t* from, size_t count) {
    /* The DMA ring is malloc-aligned. Avoid a byte load/store loop on the MCU;
     * memcpy cannot express volatile source accesses. Never read past count. */
    while(count && ((uintptr_t)from & 3U)) {
        *to++ = *from++;
        count--;
    }
    /* Eight straight word copies amortize loop/branch overhead. The volatile
     * source still has explicit loads, and constant memcpy stores support any
     * destination alignment without aliasing casts. No speculative overread. */
    while(count >= 32U) {
        uint32_t word;
        word = *(const volatile uint32_t*)(const volatile void*)(from + 0);
        memcpy(to + 0, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 4);
        memcpy(to + 4, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 8);
        memcpy(to + 8, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 12);
        memcpy(to + 12, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 16);
        memcpy(to + 16, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 20);
        memcpy(to + 20, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 24);
        memcpy(to + 24, &word, 4);
        word = *(const volatile uint32_t*)(const volatile void*)(from + 28);
        memcpy(to + 28, &word, 4);
        from += 32U;
        to += 32U;
        count -= 32U;
    }
    while(count >= 4) {
        const uint32_t word = *(const volatile uint32_t*)(const volatile void*)from;
        memcpy(to, &word, sizeof(word));
        from += 4;
        to += 4;
        count -= 4;
    }
    while(count--)
        *to++ = *from++;
}

static uint16_t get16(const uint8_t* p) {
    return (uint16_t)p[0] | (uint16_t)p[1] << 8;
}

static void put16(uint8_t* p, uint16_t v) {
    p[0] = v;
    p[1] = v >> 8;
}

static uint16_t parity_count(const uint8_t* p, size_t size) {
    uint16_t count = 0;
    for(size_t i = 0; i < (size + 7U) / 8U; i++) {
        uint8_t v = p[i];
        if(i == size / 8U && size % 8U) v &= (1U << (size % 8U)) - 1U;
        v = (v & 0x55U) + ((v >> 1) & 0x55U);
        v = (v & 0x33U) + ((v >> 2) & 0x33U);
        count += (v + (v >> 4)) & 0x0FU;
    }
    return count;
}

uint16_t sniff_log_free(const SniffLog* log) {
    if(log->count > SNIFF_LOG_FRAMES || log->used > SNIFF_LOG_BYTES - log->count * SNIFF_LOG_INDEX)
        return 0;
    return SNIFF_LOG_BYTES - log->used - log->count * SNIFF_LOG_INDEX;
}

typedef struct {
    uint64_t start;
    uint32_t duration;
    uint16_t bits;
    uint16_t size;
    uint8_t flags;
    const uint8_t* payload;
    const uint8_t* parity;
} LogView;

static bool log_view(const SniffLog* log, size_t i, LogView* view) {
    if(i >= log->count || log->count > SNIFF_LOG_FRAMES ||
       log->used > SNIFF_LOG_BYTES - log->count * SNIFF_LOG_INDEX)
        return false;
    const uint16_t offset = get16(log->data + SNIFF_LOG_BYTES - (i + 1U) * SNIFF_LOG_INDEX);
    const uint16_t end = i + 1U < log->count ?
                             get16(log->data + SNIFF_LOG_BYTES - (i + 2U) * SNIFF_LOG_INDEX) :
                             log->used;
    if(end > log->used || (size_t)offset + SNIFF_LOG_HEADER > end) return false;
    const uint8_t* p = log->data + offset;
    view->flags = p[0];
    view->start = 0;
    for(size_t k = 0; k < 8; k++)
        view->start |= (uint64_t)p[1 + k] << (8U * k);
    view->duration = (uint32_t)get16(p + 9) | (uint32_t)get16(p + 11) << 16;
    view->bits = get16(p + 13);
    view->size = (view->bits + 7U) / 8U;
    const size_t parity_bytes = p[0] & 0x80U ? (view->size + 7U) / 8U : 0;
    if(view->size > SNIFF_LONG_FRAME_BYTES ||
       (size_t)offset + SNIFF_LOG_HEADER + view->size + parity_bytes != end || (p[0] & 3U) == 3U ||
       ((p[0] >> 3) & 3U) > SniffIntegrityDiff || ((p[0] >> 5) & 3U) > SniffIntegrityDiff ||
       view->start > UINT64_MAX - view->duration)
        return false;
    if(!(p[0] & 3U) && (p[0] || view->size || view->duration)) return false;
    if((p[0] & 3U) && !view->size) return false;
    view->payload = p + SNIFF_LOG_HEADER;
    view->parity = parity_bytes ? view->payload + view->size : NULL;
    return true;
}

bool sniff_log_append_data(SniffLog* log, const SniffLogView* f) {
    if(f->size > SNIFF_LONG_FRAME_BYTES || f->size != (f->bits + 7U) / 8U ||
       (unsigned)f->crc > SniffIntegrityDiff || (unsigned)f->bcc > SniffIntegrityDiff ||
       (f->direction != 'R' && f->direction != 'C' && f->direction != '!') || f->end < f->start ||
       f->end - f->start > UINT32_MAX ||
       (f->parity_bad ? parity_count(f->parity_bad, f->size) : 0) != f->parity_errors ||
       (f->size && !f->data))
        return false;
    if(f->direction == '!' ? (f->size || f->start != f->end || f->truncated || f->crc || f->bcc) :
                             !f->size)
        return false;
    if(log->full) return false;
    const size_t parity_bytes = f->parity_errors ? (f->size + 7U) / 8U : 0;
    const size_t record_bytes = SNIFF_LOG_HEADER + f->size + parity_bytes;
    if(record_bytes + SNIFF_LOG_INDEX > sniff_log_free(log)) {
        log->full = true;
        return false;
    }
    uint8_t* p = log->data + log->used;
    p[0] = (f->direction == 'R' ? 1U :
            f->direction == 'C' ? 2U :
                                  0U) |
           (f->truncated ? 4U : 0U) | ((unsigned)f->crc << 3) | ((unsigned)f->bcc << 5) |
           (parity_bytes ? 0x80U : 0U);
    for(size_t k = 0; k < 8; k++)
        p[1 + k] = f->start >> (8U * k);
    const uint32_t duration = f->end - f->start;
    put16(p + 9, duration);
    put16(p + 11, duration >> 16);
    put16(p + 13, f->bits);
    if(f->size) memmove(p + SNIFF_LOG_HEADER, f->data, f->size);
    if(parity_bytes) {
        uint8_t* parity = p + SNIFF_LOG_HEADER + f->size;
        memmove(parity, f->parity_bad, parity_bytes);
        if(f->size % 8U) parity[parity_bytes - 1] &= (1U << (f->size % 8U)) - 1U;
    }
    put16(log->data + SNIFF_LOG_BYTES - (log->count + 1U) * SNIFF_LOG_INDEX, log->used);
    log->used += record_bytes;
    log->payload_bytes += f->size;
    log->count++;
    if(f->direction == 'R')
        log->readers++;
    else if(f->direction == 'C')
        log->cards++;
    if(sniff_log_free(log) < SNIFF_LOG_HEADER + SNIFF_LOG_INDEX) log->full = true;
    return true;
}

bool sniff_log_append(SniffLog* log, const SniffFrame* f, uint64_t start, uint64_t end) {
    if(f->size > SNIFF_FRAME_BYTES) return false;
    const SniffLogView v = {
        .start = start,
        .end = end,
        .size = f->size,
        .bits = f->bits,
        .direction = f->direction,
        .truncated = f->truncated,
        .crc = f->crc,
        .bcc = f->bcc,
        .parity_errors = f->parity_errors,
        .data = f->data,
        .parity_bad = f->parity_bad};
    return sniff_log_append_data(log, &v);
}

bool sniff_log_get(const SniffLog* log, size_t i, SniffLogView* v) {
    memset(v, 0, sizeof(*v));
    LogView p;
    if(!log_view(log, i, &p)) return false;
    v->start = p.start;
    v->end = p.start + p.duration;
    v->size = p.size;
    v->bits = p.bits;
    v->direction = (p.flags & 3U) == 1U ? 'R' : (p.flags & 3U) == 2U ? 'C' : '!';
    v->truncated = p.flags & 4U;
    v->crc = (p.flags >> 3) & 3U;
    v->bcc = (p.flags >> 5) & 3U;
    v->data = p.payload;
    v->parity_bad = p.parity;
    v->parity_errors = p.parity ? parity_count(p.parity, p.size) : 0;
    return true;
}

bool sniff_log_position(const SniffLog* log, size_t i, SniffLogPosition* position) {
    memset(position, 0, sizeof(*position));
    LogView view;
    if(!log_view(log, i, &view)) return false;
    position->start = view.start;
    position->end = view.start + view.duration;
    return true;
}

bool sniff_log_frame(const SniffLog* log, size_t i, SniffFrame* f) {
    memset(f, 0, sizeof(*f));
    LogView view;
    if(!log_view(log, i, &view) || view.size > SNIFF_FRAME_BYTES) return false;
    f->direction = (view.flags & 3U) == 1U ? 'R' : (view.flags & 3U) == 2U ? 'C' : '!';
    f->size = view.size;
    f->bits = view.bits;
    f->truncated = (view.flags & 4U) != 0;
    f->crc = (view.flags >> 3) & 3U;
    f->bcc = (view.flags >> 5) & 3U;
    memcpy(f->data, view.payload, f->size);
    if(view.parity) {
        memcpy(f->parity_bad, view.parity, (view.size + 7U) / 8U);
        f->parity_errors = parity_count(f->parity_bad, f->size);
    }
    return true;
}

const char* sniff_log_name(const SniffLog* log, size_t i, const SniffFrame* f) {
    if(f->direction == '!') return "Capture gap";
    if(i && f->direction == 'C' && f->size == 3) {
        LogView p;
        if(log_view(log, i - 1, &p) && (p.flags & 3U) == 1U && p.size == 9 &&
           p.payload[1] == 0x70 &&
           (p.payload[0] == 0x93 || p.payload[0] == 0x95 || p.payload[0] == 0x97))
            return "SAK";
    }
    return sniff_frame_name(f, NULL);
}

uint64_t sniff_cursor_update(
    SniffDmaCursor* c, uint32_t ring_size, uint32_t remaining, uint32_t cycles) {
    /* CNDTR can be zero during reload. Both reductions need at most one
     * subtraction; avoid runtime modulo/division on the ordinary poll path. */
    const uint32_t position = remaining ? ring_size - remaining : 0;
    const uint32_t distance = position + ring_size - c->write_pos;
    uint32_t delta = distance >= ring_size ? distance - ring_size : distance;
    const uint32_t expected = (uint32_t)(cycles - c->cycles) / 26U;
    if(expected > delta + ring_size / 2U)
        delta += ((expected - delta + ring_size / 2U) / ring_size) * ring_size;
    c->total += delta;
    c->write_pos = position;
    c->cycles = cycles;
    return c->total;
}

const char* sniff_log_view_name(const SniffLog* log, size_t i, const SniffLogView* v) {
    SniffFrame f = {.direction = v->direction, .size = v->size, .bits = v->bits, .bcc = v->bcc};
    if(v->size) memcpy(f.data, v->data, v->size < 3 ? v->size : 3);
    return sniff_log_name(log, i, &f);
}

bool sniff_log_validate(SniffLog* log) {
    SniffLogView f, previous = {0};
    for(size_t i = 0; i < log->count; i++) {
        if(!sniff_log_get(log, i, &f)) return false;
        unsigned crc = 0, bcc = 0;
        if(!f.truncated && f.bits == f.size * 8U) {
            if(f.direction == 'C' && f.size == 5 && previous.direction == 'R' &&
               previous.size == 2 && previous.bits == 16 &&
               (previous.data[0] == 0x93 || previous.data[0] == 0x95 ||
                previous.data[0] == 0x97) &&
               previous.data[1] == 0x20) {
                bcc = (f.data[0] ^ f.data[1] ^ f.data[2] ^ f.data[3]) == f.data[4] ?
                          SniffIntegrityMatch :
                          SniffIntegrityDiff;
            } else if(f.size >= 3) {
                const uint16_t value = sniff_crc_a(f.data, f.size - 2);
                crc = (uint8_t)value == f.data[f.size - 2] &&
                              (uint8_t)(value >> 8) == f.data[f.size - 1] ?
                          SniffIntegrityMatch :
                          SniffIntegrityDiff;
            }
        }
        const uint16_t off = get16(log->data + SNIFF_LOG_BYTES - (i + 1U) * SNIFF_LOG_INDEX);
        log->data[off] = (log->data[off] & ~0x78U) | (crc << 3) | (bcc << 5);
        previous = f;
    }
    return true;
}

static bool append(SniffStream* s, SniffFrame* f) {
    SniffLog* log = s->log;
    if(!sniff_log_append(log, f, s->origin + f->start_sample, s->origin + f->end_sample)) {
        s->failed = !log->full;
        log->limited |= s->failed;
        return false;
    }
    return !log->full;
}

static bool flush(SniffStream* s, bool partial) {
    if(s->failed) return false;
    if(s->incremental.active) return sniff_incremental_drain(s, true, partial);
    if(!s->edge_count || s->dropping) {
        s->edge_count = 0;
        return !s->log->full && !s->failed;
    }
    const size_t region_edges = s->edge_count;
    const uint32_t began = s->clock ? s->clock() : 0;
    sniff_decode_region_14a(s->edge_count, s->initial, s->batch, s->workspace);
    const uint32_t decoded = s->clock ? s->clock() : 0;
    s->log->limited |= s->batch->limited;
    for(size_t i = 0; i < s->batch->count; i++) {
        SniffFrame* f = &s->batch->frames[i];
        f->truncated |= partial;
        if(!append(s, f)) {
            s->edge_count = 0;
            break;
        }
    }
    if(s->clock) {
        const uint32_t ended = s->clock();
        const uint32_t elapsed = ended - began;
        const uint32_t core = decoded - began, retain = ended - decoded;
        const unsigned kind = s->batch->reader_count && !s->batch->card_count ? 0U :
                              s->batch->card_count && !s->batch->reader_count ? 1U : 2U;
        SniffRegionCost* cost = &s->region_core[kind];
        cost->calls++;
        cost->cycles += core;
        cost->edges += region_edges;
        if(core > cost->max_cycles) cost->max_cycles = core;
        s->timing.core_cycles += core;
        s->timing.retain_cycles += retain;
        if(core > s->timing.core_max_cycles) s->timing.core_max_cycles = core;
        if(retain > s->timing.retain_max_cycles) s->timing.retain_max_cycles = retain;
        s->decode_cycles += elapsed;
        if(elapsed > s->decode_max_cycles) s->decode_max_cycles = elapsed;
        s->decode_calls++;
    }
    s->edge_count = 0;
    return !s->log->full && !s->failed;
}

void sniff_stream_init(SniffStream* s, SniffDecodeWorkspace* w, SniffTrace* batch, SniffLog* log) {
    memset(s, 0, sizeof(*s));
    memset(log, 0, sizeof(*log));
    s->workspace = w;
    s->batch = batch;
    s->log = log;
}

void sniff_stream_gap(SniffStream* s, uint64_t resume_at) {
    if(s->incremental.active) sniff_incremental_drain(s, true, true);
    s->edge_count = 0;
    s->seeded = false;
    s->dropping = true;
    s->last_edge = (uint32_t)resume_at;
    s->resync_waits++;
    s->cursor = resume_at;
    s->log->gaps++;
    s->log->limited = true;
    const SniffFrame gap = {.direction = '!'};
    if(!sniff_log_append(s->log, &gap, resume_at, resume_at)) s->failed |= !s->log->full;
}

/* Loss invalidates the old last-edge time. Count a fresh quiet interval from
 * retained samples; no suffix of the interrupted frame can become a new SOF. */
static __attribute__((noinline, cold)) size_t
    resynchronize(SniffStream* s, const uint8_t* samples, size_t count, uint64_t at) {
    size_t i = 0;
    while(i < count) {
        const size_t take = count - i < 4U ? count - i : 4U;
        uint32_t word = 0;
        if(take == 4U) word = sample_word(samples + i);
        else for(size_t j = 0; j < take; j++) word |= (uint32_t)samples[i + j] << (j * 8U);
        uint32_t changes = (word ^ ((word << 8) | (s->level ? 16U : 0U))) & 0x10101010U;
        if(take < 4U) changes &= (1U << (take * 8U)) - 1U;
        if(!changes) {
            const uint32_t age = (uint32_t)(at + i) - s->last_edge;
            size_t quiet = take;
            if(age >= SNIFF_STREAM_GAP || quiet >= SNIFF_STREAM_GAP - age) {
                quiet = age >= SNIFF_STREAM_GAP ? 0U : SNIFF_STREAM_GAP - age;
                s->dropping = false;
                s->resync_resumes++;
            }
            s->quiet_samples += quiet;
            s->quiet_runs++;
            i += quiet;
            if(!s->dropping) break;
        } else {
            while(changes) {
                const unsigned offset = (unsigned)__builtin_ctz(changes) / 8U;
                const uint32_t edge = (uint32_t)(at + i + offset);
                if(edge - s->last_edge >= SNIFF_STREAM_GAP) {
                    i += offset;
                    s->dropping = false;
                    s->resync_resumes++;
                    goto done;
                }
                changes &= changes - 1U;
                s->last_edge = edge;
                s->level = !s->level;
                s->resync_edges++;
            }
            i += take;
        }
    }
done:
    s->resync_samples += i;
    return i;
}

bool sniff_stream_feed(SniffStream* s, const uint8_t* samples, size_t count) {
    if(s->log->full || s->failed) return false;
    if(!count) return true;
    size_t i = 0;
    if(!s->seeded) {
        s->level = (samples[0] & 16U) != 0;
        s->seeded = true;
    }
    while(i < count) {
        if(s->dropping) {
            i += resynchronize(s, samples + i, count - i, s->cursor + i);
            if(i == count) break;
        }
        size_t edge_limit = s->incremental.active ? SNIFF_INCREMENTAL_BATCH_EDGES :
                                                    SNIFF_INCREMENTAL_PROMOTE_EDGES;
        if(!s->dropping && s->edge_count &&
           (s->edge_count >= edge_limit ||
            (uint32_t)s->cursor + (uint32_t)i - (uint32_t)s->origin >= 60000U)) {
            if(!s->incremental.active && !sniff_incremental_begin(s)) {
                s->incremental_rejects++;
                const uint64_t cursor = s->cursor;
                sniff_stream_gap(s, s->cursor + i);
                s->cursor = cursor;
                s->dropping = true;
                s->seeded = true;
            } else if(!sniff_incremental_drain(s, false, false)) {
                s->cursor += i;
                return false;
            }
            edge_limit = SNIFF_INCREMENTAL_BATCH_EDGES;
        }
        /* Only a proven, promoted card region takes the fused sample path.
         * Pending edge batches and stopped/error regions retain the old path. */
        if(SNIFF_CARD_DIRECT_ENABLED && s->incremental.active && s->incremental.card && !s->incremental.stopped &&
           !s->edge_count) {
            size_t n = count - i;
            if(n > SNIFF_CARD_SAMPLE_BATCH) n = SNIFF_CARD_SAMPLE_BATCH;
            const size_t consumed = sniff_incremental_card_samples(s, samples + i, n, s->cursor + i);
            i += consumed;
            if(s->log->full) {
                if(!sniff_incremental_drain(s, true, true)) {
                    s->cursor += i;
                    return false;
                }
            }
            if(s->incremental.active && (uint32_t)(s->cursor + i) - s->last_edge >= SNIFF_STREAM_GAP)
                if(!flush(s, false)) {
                    s->cursor += i;
                    return false;
                }
            if(consumed) continue;
        }
        size_t take = count - i >= 4 ? 4 : count - i;
        if(!s->dropping && take > edge_limit - s->edge_count)
            take = edge_limit - s->edge_count;
        uint32_t word = 0;
        if(take == 4) {
            word = sample_word(samples + i);
            const uint32_t expected = s->level ? 0x10101010U : 0U;
            if((word & 0x10101010U) == expected) {
                const size_t quiet = 4U + quiet_prefix(samples + i + 4U, count - i - 4U, expected);
                s->quiet_samples += quiet;
                s->quiet_runs++;
                i += quiet;
                continue;
            }
        } else
            for(size_t j = 0; j < take; j++)
                word |= (uint32_t)samples[i + j] << (j * 8U);
        /* Compare every sample to its predecessor, including the carried level.
         * Only bits 4,12,20,28 can be set. Long quiet runs took the compact
         * path above; changed words retain the existing edge decoder. */
        uint32_t changes = (word ^ ((word << 8) | (s->level ? 16U : 0U))) & 0x10101010U;
        if(take < 4) changes &= (1U << (take * 8U)) - 1U;
        const uint32_t word_at = (uint32_t)s->cursor + (uint32_t)i;
        /* Gather transition bits 4,12,20,28 into a four-bit table index. */
        const unsigned code = ((changes >> 4) * 0x01020408U) >> 24;
        const uint32_t meta = dense_words[code];
        /* Within one four-sample word there cannot be a physical frame gap.
         * Once the first edge and bounds are checked, append its remaining
         * transitions without repeating region checks or 64-bit arithmetic. */
        if(take == 4 && changes && s->edge_count && !s->dropping &&
           word_at + (meta & 3U) - s->last_edge < SNIFF_STREAM_GAP &&
           s->edge_count <= SNIFF_EDGE_COUNT - 4U &&
           word_at + (uint32_t)take - 1U - (uint32_t)s->origin <= UINT16_MAX) {
            const uint32_t relative = word_at - (uint32_t)s->origin;
            size_t n = count - i;
            if(n > 1024U) n = 1024U;
            if(n > 65536U - relative) n = 65536U - relative;
            /* The run reserves eight slots per pair and four for its word
             * tail. Speculative stores stay inside the remaining edge budget. */
            const uint32_t scan_began = s->clock ? s->clock() : 0;
            const uint64_t result = scan_run(
                samples + i,
                n,
                s->workspace->edges + s->edge_count,
                relative | (relative << 16),
                s->level ? 0x10000000U : 0U,
                edge_limit - s->edge_count);
            const size_t consumed = result & 2047U;
            const uint32_t extracted = (result >> 11) & 2047U;
            if(s->clock) {
                const uint32_t elapsed = s->clock() - scan_began;
                s->dense_scan_calls++;
                s->dense_scan_cycles += elapsed;
                s->dense_scan_samples += consumed;
                s->dense_scan_edges += extracted;
                if(elapsed > s->dense_scan_max_cycles) s->dense_scan_max_cycles = elapsed;
            }
            s->edge_count += extracted;
            s->last_edge = word_at + consumed - 1U - ((result >> 23) & 127U);
            s->level = (result >> 22) & 1U;
            s->quiet_samples += (result >> 32) & 2047U;
            s->quiet_runs += (result >> 43) & 255U;
            i += consumed;
            continue;
        }
        while(changes) {
            const unsigned bit = (unsigned)__builtin_ctz(changes);
            changes &= changes - 1U;
            const uint32_t at = (uint32_t)s->cursor + (uint32_t)i + bit / 8U;
            if((s->edge_count || s->dropping || s->incremental.active) &&
               at - s->last_edge >= SNIFF_STREAM_GAP) {
                if(!flush(s, false)) {
                    s->cursor += i + bit / 8U;
                    return false;
                }
                s->dropping = false;
            }
            if(!s->edge_count && !s->dropping) {
                s->origin = s->cursor + i + bit / 8U;
                s->initial = s->level;
            }
            if(!s->dropping) {
                if(s->edge_count == SNIFF_EDGE_COUNT || at - (uint32_t)s->origin > UINT16_MAX) {
                    s->edge_limits += s->edge_count == SNIFF_EDGE_COUNT;
                    s->span_limits += at - (uint32_t)s->origin > UINT16_MAX;
                    /* No decode across an overflowing region. Emit a gap, then
                     * discard until a physical inter-frame gap resynchronizes. */
                    const uint64_t cursor = s->cursor;
                    sniff_stream_gap(s, s->cursor + i + bit / 8U);
                    s->cursor = cursor;
                    s->seeded = true;
                    s->dropping = true;
                    if(s->log->full) {
                        s->cursor += i + bit / 8U + 1U;
                        return false;
                    }
                } else
                    s->workspace->edges[s->edge_count++] = (uint16_t)(at - (uint32_t)s->origin);
            }
            s->last_edge = at;
            s->level = !s->level;
        }
        i += take;
    }
    s->cursor += count;
    if((s->edge_count || s->dropping || s->incremental.active) &&
       (uint32_t)s->cursor - s->last_edge >= SNIFF_STREAM_GAP) {
        if(!flush(s, false)) return false;
        s->dropping = false;
    }
    return true;
}

bool sniff_stream_finish(SniffStream* s) {
    return flush(s, (uint32_t)s->cursor - s->last_edge < SNIFF_STREAM_GAP);
}
