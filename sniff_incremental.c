/* SPDX-License-Identifier: GPL-3.0-or-later
 * Incremental continuation of sniff_decode.c Miller/Manchester decoding,
 * adapted from Fantasi platforms/flipper/rfid.c
 * (284e9f2eae76618e520fc45452b5cfe35ecad2fb, GPLv3).
 */
#include "sniff_stream.h"
#include "sniff_card_words.h"
#include <string.h>

/* The bounded/reader helpers retain the compact ARM structure. Proven long
 * card regions can bypass timestamp scratch using the bounded mask path below. */
/* These pure data paths must keep up with DMA even in a debug FAP build. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("O3")
#endif

#define ETU ((uint32_t)(64000000ULL * 128U * 256U / (26ULL * 13560000U)))
#define ETU_FRACTION                                                           \
    ((uint32_t)(((64000000ULL * 128U * 256U) % (26ULL * 13560000U)) * 65536U / \
                (26ULL * 13560000U)))

static bool byte(SniffStream* s, uint8_t value, bool bad) {
    SniffIncremental* d = &s->incremental;
    if(d->stopped) return false;
    if(d->size == SNIFF_LONG_FRAME_BYTES) {
        s->frame_limits++;
        s->log->limited = d->error = d->stopped = true;
        return false;
    }
    const size_t size = d->size + 1U;
    const size_t map = d->bad || bad ? (size + 7U) / 8U : 0;
    if(SNIFF_LOG_HEADER + size + map + SNIFF_LOG_INDEX > sniff_log_free(s->log)) {
        s->log->full = d->error = d->stopped = true;
        return false;
    }
    s->log->data[s->log->used + SNIFF_LOG_HEADER + d->size] = value;
    if(bad) {
        s->workspace->symbols[d->size / 8U] |= 1U << (d->size % 8U);
        d->bad++;
    }
    d->size++;
    return true;
}

static void bit(SniffStream* s, bool one) {
    SniffIncremental* d = &s->incremental;
    if(d->nbits && d->nbits <= 7U) d->short_bits |= one << (d->nbits - 1U);
    if(d->nbits++) {
        d->packed = (d->packed >> 1) | ((uint16_t)one << 8);
        if(--d->remaining == 0) {
            uint16_t v = d->packed;
            v ^= v >> 8;
            v ^= v >> 4;
            v ^= v >> 2;
            v ^= v >> 1;
            byte(s, d->packed, !(v & 1U));
            d->packed = 0;
            d->remaining = 9;
        }
    }
}

static bool card_bit(SniffStream* s) {
    SniffIncremental* d = &s->incremental;
    if(d->first_half < 3 && d->second_half < 3) return false;
    const bool one = d->first_half >= 3;
    bit(s, one);
    /* Long frames cannot use a rounded fixed grid: even the Q8 truncation
     * drifts by >50 samples at 4096 bytes. Carry fractional timing and gently
     * track the observed active-half onset to tolerate clock mismatch.
     * Keep the grid one sample ahead of that onset so quantization cannot
     * steal the next bit's first edge into the preceding window. */
    const uint32_t first = one ? d->first_at : d->second_at;
    const int32_t error = (int32_t)(first * 256U) - (int32_t)d->h1 - (one ? 0 : ETU / 2U) - 256;
    if(d->nbits > 1U && error > -(int32_t)(ETU / 4U) && error < (int32_t)(ETU / 4U))
        d->h1 = (uint32_t)((int32_t)d->h1 + error / 8);
    d->fraction += ETU_FRACTION;
    d->h1 += ETU + (d->fraction >> 16);
    d->fraction &= 65535U;
    d->first_half = d->second_half = 0;
    return !d->stopped;
}

static void pause_at(SniffStream* s, uint32_t at) {
    SniffIncremental* d = &s->incremental;
    if(d->stopped) return;
    if(!d->initialized) {
        d->reader_base = (int32_t)(at * 256U) - ETU / 4U;
        d->start = d->origin + at;
        d->initialized = true;
    }
    int32_t rel = (int32_t)(at * 256U) - d->reader_base;
    if(rel < 0) rel = 0;
    const uint32_t index = (uint32_t)rel / ETU, within = (uint32_t)rel % ETU;
    int32_t z = (int32_t)within - ETU / 4U, x = (int32_t)within - 3U * ETU / 4U;
    if(z < 0) z = -z;
    if(x < 0) x = -x;
    const bool half = x < z;
    if((uint32_t)(half ? x : z) > ETU * 16U / 100U) {
        d->offgrid++;
        return;
    }
    d->trusted++;
    if(index < d->index || index > SNIFF_LONG_FRAME_BYTES * 9U + 2U) {
        d->error = d->stopped = true;
        s->frame_limits++;
        return;
    }
    while(d->index < index && !d->stopped) {
        bit(s, d->symbol == 2);
        d->index++;
        d->symbol = 0;
    }
    if(!d->symbol) d->symbol = half ? 2 : 1;
    if(index > d->maxi) d->maxi = index;
    d->reader_base =
        (int32_t)(at * 256U) - (int32_t)(index * ETU) - (half ? 3U * ETU / 4U : ETU / 4U);
    d->end = d->origin + at;
}

/* Only on refusal: bounded binary evidence; formatting waits until SD export. */
static __attribute__((noinline, cold)) bool reject_promotion(
    SniffStream* s, SniffPromotionReason reason, uint32_t index, uint32_t gap) {
    s->promotion_reasons[reason]++;
    if(s->promotion_event_count < SNIFF_PROMOTION_EVENTS) {
        SniffPromotionEvent* event = &s->promotion_events[s->promotion_event_count++];
        memset(event, 0, sizeof(*event));
        const size_t ne = s->edge_count;
        const uint16_t* e = s->workspace->edges;
        event->sample = s->origin + (ne ? e[0] : 0);
        event->edges = ne;
        event->span = ne ? e[ne - 1U] - e[0] : 0;
        event->reason = reason;
        event->initial = s->initial;
        event->index = index;
        event->gap = gap;
        if(reason == SniffPromotionReaderProbe || reason == SniffPromotionCardPhase) {
            event->frames = s->batch->count;
            event->readers = s->batch->reader_count;
            event->cards = s->batch->card_count;
            event->limited = s->batch->limited;
        }
        for(size_t i = 1; i < ne && i <= SNIFF_PROMOTION_WIDTHS; i++)
            event->widths[event->width_count++] = e[i] - e[i - 1U];
    }
    return false;
}

/* Validate density in blocks, preserving the scalar cutoff and its evidence. */
static bool card_region(const uint16_t* e, size_t ne, size_t cluster,
                        size_t* failed_at, uint32_t* gap) {
    size_t last = cluster - 1U, i = cluster;
    const uint32_t cutoff = 4U * ETU / 256U;
    while(i < ne) {
        if(ne - i >= 8U && (uint32_t)(e[i + 7U] - e[last]) <= cutoff) {
            size_t newest = i + 7U;
            while(newest > last && (uint16_t)(e[newest] - e[newest - 1U]) > 4U) newest--;
            last = newest;
            i += 8U;
        } else {
            if((uint16_t)(e[i] - e[i - 1U]) <= 4U) last = i;
            else if((uint32_t)(e[i] - e[last]) > cutoff) {
                *failed_at = i; *gap = e[i] - e[last];
                return false;
            }
            i++;
        }
    }
    return true;
}

#define PHASE_PREFIX_BYTES 8U
/* A bounded geometric/parity check, independent of command names/payloads.
 * Candidates must agree on all eight raw bytes. Bad parity is never corrected. */
static bool phase_probe(const uint16_t* e, size_t ne, uint32_t h1,
                        uint8_t* bytes, uint32_t* score) {
    size_t p = 0;
    uint32_t fraction = 0, total = 0;
    uint16_t packed = 0;
    unsigned remaining = 9, out = 0;
    for(unsigned symbol = 0; symbol <= PHASE_PREFIX_BYTES * 9U; symbol++) {
        const uint32_t mid = (h1 + ETU / 2U + 255U) >> 8;
        const uint32_t end = (h1 + ETU + 255U) >> 8;
        const size_t start = p;
        while(p < ne && e[p] < mid) p++;
        const size_t second = p;
        while(p < ne && e[p] < end) p++;
        const size_t a = second - start, b = p - second;
        const bool one = a >= 3U;
        if(one ? b > 2U : (a > 2U || b < 3U)) return false;
        if(!symbol && !one) return false; /* SOF has its first half active. */
        const uint32_t first = e[one ? start : second];
        const int32_t error = (int32_t)(first * 256U) - (int32_t)h1 -
                              (one ? 0 : ETU / 2U) - 256;
        if(symbol) {
            if(error <= -(int32_t)(ETU / 4U) || error >= (int32_t)(ETU / 4U)) return false;
            total += error < 0 ? -error : error;
            packed = (packed >> 1) | ((uint16_t)one << 8);
            if(--remaining == 0) {
                uint16_t v = packed ^ (packed >> 8);
                v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
                if(!(v & 1U)) return false;
                bytes[out++] = packed;
                packed = 0; remaining = 9;
            }
        }
        if(symbol > 0U) h1 = (uint32_t)((int32_t)h1 + error / 8);
        fraction += ETU_FRACTION;
        h1 += ETU + (fraction >> 16);
        fraction &= 65535U;
    }
    *score = total;
    return out == PHASE_PREFIX_BYTES;
}

static __attribute__((noinline, cold)) bool recover_phase(SniffStream* s, uint16_t* shift) {
    uint8_t reference[PHASE_PREFIX_BYTES], bytes[PHASE_PREFIX_BYTES];
    uint32_t best = UINT32_MAX;
    bool found = false, ambiguous = false;
    for(unsigned delay = 0; delay <= 8; delay++) {
        uint32_t score;
        s->phase_trials++;
        if(!phase_probe(s->workspace->edges, s->edge_count,
                        (uint32_t)s->workspace->edges[0] * 256U - delay * 256U,
                        bytes, &score)) continue;
        if(found && memcmp(reference, bytes, sizeof(reference))) ambiguous = true;
        if(!found) memcpy(reference, bytes, sizeof(reference));
        found = true;
        if(score < best) { best = score; *shift = delay * 256U; }
    }
    s->phase_ambiguous += ambiguous;
    return found && !ambiguous;
}

static bool begin_frame(SniffStream* s) {
    const size_t ne = s->edge_count;
    const uint16_t* e = s->workspace->edges;
    if(ne < 6) return reject_promotion(s, SniffPromotionFewEdges, 0, 0);
    size_t cluster = 1;
    while(cluster < ne && cluster < 6U && (uint16_t)(e[cluster] - e[cluster - 1U]) <= 4U)
        cluster++;
    bool card = cluster == 6U, tried_phase = false;
    uint16_t shift = 0;
    size_t failed_at = 0;
    uint32_t gap = 0;
    if(card) {
        if(!card_region(e, ne, cluster, &failed_at, &gap))
            return reject_promotion(s, SniffPromotionCardGap, failed_at, gap);
    } else {
        /* Only a clipped 3-5-edge SOF with a dense single-card continuation
         * gets phase trials. Other ambiguous regions retain the reader probe. */
        if(cluster >= 3U && (uint16_t)(e[cluster] - e[cluster - 1U]) <= 2U * ETU / 256U &&
           card_region(e, ne, cluster, &failed_at, &gap)) {
            tried_phase = true;
            card = recover_phase(s, &shift);
            if(card) { s->phase_recovered++; s->phase_shift_q8 = shift; }
        }
        if(!card) {
            sniff_decode_region_14a(ne, s->initial, s->batch, s->workspace);
            if(s->batch->count != 1 || s->batch->reader_count != 1 || s->batch->limited)
                return reject_promotion(s, tried_phase ? SniffPromotionCardPhase :
                                            SniffPromotionReaderProbe, 0, 0);
        }
    }
    SniffIncremental* d = &s->incremental;
    memset(d, 0, sizeof(*d));
    d->active = true;
    d->card = card;
    d->proven_edges = card ? ne : 0;
    d->initial = s->initial;
    d->origin = s->origin;
    d->start = d->origin + e[0]; /* retain the first observed edge timestamp */
    d->end = d->start;
    d->h1 = (uint32_t)e[0] * 256U - shift;
    d->remaining = 9;
    memset(s->workspace->symbols, 0, (SNIFF_LONG_FRAME_BYTES + 7U) / 8U);
    s->incremental_frames++;
    return true;
}

static uint32_t timing(SniffStream* s, uint32_t began, bool begin, size_t edges) {
    if(!s->clock) return 0;
    const uint32_t elapsed = s->clock() - began;
    s->incremental_cycles += elapsed;
    s->incremental_calls++;
    if(elapsed > s->incremental_max_cycles) s->incremental_max_cycles = elapsed;
    if(begin) {
        s->incremental_begin_calls++;
        s->incremental_begin_cycles += elapsed;
        if(elapsed > s->incremental_begin_max_cycles) s->incremental_begin_max_cycles = elapsed;
    } else {
        s->incremental_drain_edges += edges;
        if(edges > s->incremental_max_edges) s->incremental_max_edges = edges;
        if(elapsed > s->incremental_drain_max_cycles) s->incremental_drain_max_cycles = elapsed;
    }
    return elapsed;
}

bool sniff_incremental_begin(SniffStream* s) {
    const uint32_t began = s->clock ? s->clock() : 0;
    const bool ok = begin_frame(s);
    timing(s, began, true, 0);
    return ok;
}

static bool commit(SniffStream* s, bool partial) {
    SniffIncremental* d = &s->incremental;
    if(d->card && !d->stopped) {
        /* EOF leaves at most one active symbol beyond the final byte. */
        card_bit(s);
    } else if(!d->card && d->initialized && !d->stopped) {
        bit(s, d->symbol == 2);
    }
    uint16_t bits = d->size * 8U;
    if(d->card && (d->nbits == 5 || d->nbits == 6)) {
        byte(s, d->short_bits & 15U, false);
        bits = 4;
    } else if(!d->card && d->maxi >= 6 && d->maxi <= 7) {
        byte(s, d->short_bits, false);
        bits = d->maxi;
        partial |= d->maxi != 7;
    } else if(d->card) {
        partial |= d->nbits - (1U + d->size * 9U) > 1U;
    } else {
        partial |= d->maxi % 9U > 1U || d->offgrid > d->trusted / 4U;
    }
    partial |= d->error;
    const bool full = s->log->full;
    s->log->full = false;
    bool ok = true;
    if(d->size) {
        const SniffLogView frame = {
            .start = d->start,
            .end = d->end,
            .size = d->size,
            .bits = bits,
            .direction = d->card ? 'C' : 'R',
            .truncated = partial,
            .parity_errors = d->bad,
            .data = s->log->data + s->log->used + SNIFF_LOG_HEADER,
            .parity_bad = s->workspace->symbols,
        };
        ok = sniff_log_append_data(s->log, &frame);
    }
    s->log->full |= full;
    s->log->limited |= partial;
    d->active = false;
    return ok;
}

/* Consume each Manchester half as one run. Its boundary is constant until
 * the next bit; only edge density and the half boundary remain per edge. */
static void card_edges_reference(SniffStream* s, const uint16_t* edges, size_t count, uint32_t base) {
    SniffIncremental* d = &s->incremental;
    size_t i = 0;
    uint32_t previous = d->previous, seen = d->edges, dense_end = d->dense_end;
    const uint32_t old_dense_end = dense_end;
    uint32_t bulk_groups = 0;
    while(i < count && !d->stopped) {
        const uint32_t limits[2] = {
            (d->h1 + ETU / 2U + 255U) >> 8,
            (d->h1 + ETU + 255U) >> 8,
        };
        for(unsigned half = 0; half < 2; half++) {
            const uint32_t limit = limits[half];
            uint32_t hits = 0;
            const uint32_t first = base + edges[i];
            while(i < count) {
                const uint32_t at = base + edges[i];
                if(at >= limit) break;
                const uint32_t width = at - previous;
                if(seen && width <= 4U)
                    dense_end = at;
                else if(seen > 5U && at - dense_end > 4U * ETU / 256U) {
                    d->stopped = d->error = true;
                    previous = at;
                    seen++;
                    i++;
                    hits++;
                    break;
                }
                /* Four strictly ordered edges spanning at most six samples
                 * have no internal spacing above four. Keep the half boundary. */
                if(count - i >= 4U) {
                    const uint32_t last = base + edges[i + 3U];
                    if(last < limit && last - at <= 6U) {
                        previous = dense_end = last;
                        seen += 4U;
                        i += 4U;
                        hits += 4U;
                        bulk_groups++;
                        continue;
                    }
                }
                previous = at;
                seen++;
                i++;
                hits++;
            }
            if(half == 0) {
                if(!d->first_half && hits) d->first_at = first;
                d->first_half += hits;
            } else {
                if(!d->second_half && hits) d->second_at = first;
                d->second_half += hits;
            }
            if(i == count || d->stopped) goto done;
        }
        if(!card_bit(s)) d->stopped = d->error = true;
    }
done:
    /* Keep the rejected suffix's edge accounting, as in the bounded path.
     * A storage-full stop leaves the explicit prefix without further work. */
    while(i < count && !s->log->full) {
        const uint32_t at = base + edges[i++];
        if(seen && at - previous <= 4U) dense_end = at;
        previous = at;
        seen++;
    }
    s->card_bulk4_groups += bulk_groups;
    d->previous = previous;
    d->edges = seen;
    d->dense_end = dense_end;
    if(dense_end != old_dense_end) d->end = d->origin + dense_end;
}

/* Exact lower_bound, with bounded eight-edge skips and no speculative read. */
static inline const uint16_t* advance_edges(
    const uint16_t* p, const uint16_t* limit, uint32_t threshold) {
    while(p < limit && *p < threshold) {
        if((size_t)(limit - p) >= 8U) {
            if(p[7] < threshold) { p += 8U; continue; }
            size_t n = p[3] < threshold ? 4U : 0U;
            if(p[n + 1U] < threshold) n += 2U;
            return p + n + (p[n] < threshold);
        }
        do { p++; } while(p < limit && *p < threshold);
        break;
    }
    return p;
}

/* The immediately preceding promotion proved this exact pending vector is a
 * single dense card region. Count half windows directly instead of rechecking
 * density for every edge. Capacity/limit boundaries keep the retained path. */
static __attribute__((noinline)) bool card_initial_edges(
    SniffStream* s, const uint16_t* edges, size_t count, uint32_t base) {
    SniffIncremental* d = &s->incremental;
    if(!count || count != d->proven_edges || base || d->edges || d->nbits ||
       d->size || d->stopped || d->error || s->log->full) return false;
    const size_t max_bytes = count / 27U + 2U;
    if(max_bytes > SNIFF_LONG_FRAME_BYTES ||
       SNIFF_LOG_HEADER + max_bytes + (max_bytes + 7U) / 8U + SNIFF_LOG_INDEX >
           sniff_log_free(s->log)) return false;
    const uint16_t* p = edges;
    const uint16_t* const limit = edges + count;
    uint32_t h1 = d->h1, fraction = 0, nbits = 0;
    uint32_t first_hits = 0, second_hits = 0, first_at = 0, second_at = 0;
    uint16_t packed = 0;
    unsigned remaining = 9;
    uint8_t short_bits = 0;
    while(p < limit) {
        const uint32_t middle = (h1 + ETU / 2U + 255U) >> 8;
        const uint32_t end = (h1 + ETU + 255U) >> 8;
        const uint16_t* first = p;
        p = advance_edges(p, limit, middle);
        if(p != first && !first_hits) first_at = *first;
        first_hits += p - first;
        if(p == limit) break;
        first = p;
        p = advance_edges(p, limit, end);
        if(p != first && !second_hits) second_at = *first;
        second_hits += p - first;
        if(p == limit) break;
        if(first_hits < 3U && second_hits < 3U) {
            d->stopped = d->error = true;
            break;
        }
        const bool one = first_hits >= 3U;
        if(nbits && nbits <= 7U) short_bits |= one << (nbits - 1U);
        if(nbits++) {
            packed = (packed >> 1) | ((uint16_t)one << 8);
            if(--remaining == 0) {
                uint16_t v = packed ^ (packed >> 8);
                v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
                byte(s, packed, !(v & 1U));
                packed = 0; remaining = 9;
            }
        }
        const uint32_t onset = one ? first_at : second_at;
        const int32_t error = (int32_t)(onset * 256U) - (int32_t)h1 -
                              (one ? 0 : ETU / 2U) - 256;
        if(nbits > 1U && error > -(int32_t)(ETU / 4U) && error < (int32_t)(ETU / 4U))
            h1 = (uint32_t)((int32_t)h1 + error / 8);
        fraction += ETU_FRACTION;
        h1 += ETU + (fraction >> 16);
        fraction &= 65535U;
        first_hits = second_hits = 0;
        if(d->stopped) { d->error = true; break; }
    }
    /* Density was already proved; identify the final dense transition for
     * identical end/partial bookkeeping, including a rejected bit suffix. */
    size_t dense = count - 1U;
    while(dense && (uint16_t)(edges[dense] - edges[dense - 1U]) > 4U) dense--;
    d->h1 = h1; d->fraction = fraction; d->nbits = nbits;
    d->first_half = first_hits; d->second_half = second_hits;
    d->first_at = first_at; d->second_at = second_at;
    d->packed = packed; d->remaining = remaining; d->short_bits = short_bits;
    d->previous = edges[count - 1U]; d->edges = count; d->dense_end = edges[dense];
    if(d->dense_end) d->end = d->origin + d->dense_end;
    return true;
}

static void reader_edges(SniffStream* s, const uint16_t* edges, size_t count, uint32_t base) {
    SniffIncremental* d = &s->incremental;
    for(size_t i = 0; i < count; i++) {
        const uint32_t at = base + edges[i];
        if(d->edges && at - d->previous >= 5U && (d->initial ^ (d->edges & 1U)) == 0)
            pause_at(s, (d->previous + at) / 2U);
        d->previous = at;
        d->edges++;
        if(s->log->full) break;
    }
}

bool sniff_incremental_drain(SniffStream* s, bool finish, bool partial) {
    SniffIncremental* d = &s->incremental;
    const uint32_t began = s->clock ? s->clock() : 0;
    const uint64_t delta = s->origin - d->origin;
    const size_t edges = s->edge_count;
    if(delta > UINT32_MAX) d->stopped = d->error = true;
    bool fast_edges = false;
    if(d->card) {
        fast_edges = SNIFF_EDGE_FAST_ENABLED &&
                     card_initial_edges(s, s->workspace->edges, edges, delta);
        if(!fast_edges) card_edges_reference(s, s->workspace->edges, edges, delta);
    } else
        reader_edges(s, s->workspace->edges, edges, delta);
    d->proven_edges = 0;
    s->edge_count = 0;
    bool ok = true;
    if(finish || s->log->full) ok = commit(s, partial || s->log->full);
    const uint32_t elapsed = timing(s, began, false, edges);
    if(fast_edges && s->clock) {
        s->card_edges_calls++;
        s->card_edges_count += edges;
        s->card_edges_cycles += elapsed;
        if(elapsed > s->card_edges_max_cycles) s->card_edges_max_cycles = elapsed;
    }
    if(!ok && !s->log->full) s->failed = s->log->limited = true;
    return ok && !s->log->full;
}


/* Decode only a proven active card region. Eight samples produce one small
 * transition mask, consumed directly by the Manchester windows: no edge array,
 * timestamp stores or replay. A word spans at most one half-bit boundary. */
size_t sniff_incremental_card_samples(
    SniffStream* s, const uint8_t* samples, size_t count, uint64_t at) {
    SniffIncremental* d = &s->incremental;
    /* Promotion has already consumed SOF and the first byte. Keep shorter
     * states on the retained edge path; the hot loop packs data bits only. */
    if(d->nbits < 8U || d->stopped) return 0;
    const uint32_t began = s->clock ? s->clock() : 0;
    const uint32_t old_edges = d->edges, old_dense = d->dense_end;
    uint32_t previous = d->previous, seen = d->edges, dense = d->dense_end;
    uint32_t first_hits = d->first_half, second_hits = d->second_half;
    uint32_t first_at = d->first_at, second_at = d->second_at;
    uint32_t h1 = d->h1, fraction = d->fraction, nbits = d->nbits;
    uint16_t packed = d->packed;
    unsigned remaining = d->remaining;
    uint32_t middle = (h1 + ETU / 2U + 255U) >> 8;
    uint32_t end = (h1 + ETU + 255U) >> 8;
    const uint32_t base = (uint32_t)(at - d->origin);
    uint32_t last_edge = s->last_edge;
    uint32_t level = s->level ? 16U : 0U;
    uint32_t quiet = 0, quiet_runs = 0;
    bool in_quiet = false;
    const size_t full_count = count & ~(size_t)7U;
    size_t i = 0;
    while(i < full_count) {
        uint32_t lo, hi;
        memcpy(&lo, samples + i, sizeof(lo));
        memcpy(&hi, samples + i + 4U, sizeof(hi));
        const uint32_t changes0 = (lo ^ ((lo << 8) | level)) & 0x10101010U;
        const uint32_t changes1 = (hi ^ ((hi << 8) | (lo >> 24))) & 0x10101010U;
        unsigned code = ((changes0 * 0x01020408U) >> 28) |
                        (((changes1 * 0x01020408U) >> 24) & 0xF0U);
        if(!code) {
            quiet += 8U;
            quiet_runs += !in_quiet;
            in_quiet = true;
            i += 8U;
            if((uint32_t)at + i - last_edge >= SNIFF_STREAM_GAP) break;
            continue;
        }
        in_quiet = false;
        const uint32_t meta = card_words[code];
        const uint32_t word_at = (uint32_t)at + i;
        if(word_at + (meta & 7U) - last_edge >= SNIFF_STREAM_GAP) break;
        const uint32_t relative = base + i;
        const uint32_t first = relative + (meta & 7U);
        /* Near the density timeout, a later sparse edge inside this word
         * could cross the cutoff before another dense pair resets it. Leave
         * these rare words to the edge path, which checks every interval. */
        if(first - dense > 4U * ETU / 256U - 7U &&
           first - previous > 4U && seen > 5U)
            break;
        const uint32_t last_here = relative + ((meta >> 7) & 7U);
        const uint32_t all_hits = (meta >> 3) & 15U;
        if(last_here < middle) {
            if(!first_hits) first_at = first;
            first_hits += all_hits;
            code = 0;
        } else if(first >= middle && last_here < end) {
            if(!second_hits) second_at = first;
            second_hits += all_hits;
            code = 0;
        }
        while(code) {
            const uint32_t first_here = relative + (card_words[code] & 7U);
            if(first_here >= end) {
                if(first_hits < 3U && second_hits < 3U) {
                    d->stopped = d->error = true;
                    break;
                }
                const bool one = first_hits >= 3U;
                nbits++;
                packed = (packed >> 1) | ((uint16_t)one << 8);
                if(--remaining == 0) {
                    uint16_t v = packed ^ (packed >> 8);
                    v ^= v >> 4; v ^= v >> 2; v ^= v >> 1;
                    byte(s, packed, !(v & 1U));
                    packed = 0;
                    remaining = 9;
                }
                const uint32_t onset = one ? first_at : second_at;
                const int32_t error = (int32_t)(onset * 256U) - (int32_t)h1 -
                                      (one ? 0 : ETU / 2U) - 256;
                if(error > -(int32_t)(ETU / 4U) && error < (int32_t)(ETU / 4U))
                    h1 = (uint32_t)((int32_t)h1 + error / 8);
                fraction += ETU_FRACTION;
                h1 += ETU + (fraction >> 16);
                fraction &= 65535U;
                first_hits = second_hits = 0;
                if(d->stopped) {
                    d->error = true;
                    break;
                }
                middle = (h1 + ETU / 2U + 255U) >> 8;
                end = (h1 + ETU + 255U) >> 8;
                continue;
            }
            const bool half = first_here >= middle;
            const uint32_t boundary = half ? end : middle;
            const uint32_t last_here = relative + ((card_words[code] >> 7) & 7U);
            const unsigned part = last_here < boundary ? code :
                                  code & ((1U << (boundary - relative)) - 1U);
            const uint32_t hits = (card_words[part] >> 3) & 15U;
            if(half) {
                if(!second_hits) second_at = first_here;
                second_hits += hits;
            } else {
                if(!first_hits) first_at = first_here;
                first_hits += hits;
            }
            code &= ~part;
        }
        if(d->stopped) break;
        const uint32_t hits = (meta >> 3) & 15U;
        const uint32_t last = relative + ((meta >> 7) & 7U);
        const uint32_t internal_dense = (meta >> 10) & 15U;
        if(internal_dense < 8U) dense = relative + internal_dense;
        else if(seen && first - previous <= 4U) dense = first;
        previous = last;
        seen += hits;
        level ^= (hits & 1U) << 4;
        last_edge = word_at + ((meta >> 7) & 7U);
        i += 8U;
    }
    d->h1 = h1;
    d->fraction = fraction;
    d->nbits = nbits;
    d->packed = packed;
    d->remaining = remaining;
    d->first_half = first_hits;
    d->second_half = second_hits;
    d->first_at = first_at;
    d->second_at = second_at;
    d->previous = previous;
    d->edges = seen;
    d->dense_end = dense;
    if(dense != old_dense) d->end = d->origin + dense;
    s->last_edge = last_edge;
    s->level = level != 0;
    s->quiet_samples += quiet;
    s->quiet_runs += quiet_runs;
    /* A final 1-7 samples use the exact retained edge decoder after local
     * state is published. No per-word tail branches in the common loop. */
    const size_t next_size = d->size + 1U;
    const size_t tail_space = SNIFF_LOG_HEADER + next_size + (next_size + 7U) / 8U + SNIFF_LOG_INDEX;
    if(i == full_count && i < count && !d->stopped &&
       (uint32_t)(at + i) - s->last_edge < SNIFF_STREAM_GAP &&
       d->size < SNIFF_LONG_FRAME_BYTES && tail_space <= sniff_log_free(s->log)) {
        uint16_t tail[7];
        size_t ne = 0, consumed = 0;
        bool state = s->level;
        const uint32_t tail_base = (uint32_t)(at + i - d->origin);
        for(; i + consumed < count; consumed++) {
            const bool next = (samples[i + consumed] & 16U) != 0;
            if(next != state) {
                if((uint32_t)(at + i + consumed) - s->last_edge >= SNIFF_STREAM_GAP) break;
                tail[ne++] = consumed;
                state = next;
                s->last_edge = (uint32_t)(at + i + consumed);
            }
        }
        if(ne) card_edges_reference(s, tail, ne, tail_base);
        s->level = state;
        i += consumed;
    }
    const uint32_t edges = d->edges - old_edges;
    const uint32_t elapsed = timing(s, began, false, edges);
    /* Match the DMA-active timing scope: stopped-tail work has clock=NULL. */
    if(s->clock) {
        s->card_direct_calls++;
        s->card_direct_samples += i;
        s->card_direct_edges += edges;
        s->card_direct_cycles += elapsed;
        if(elapsed > s->card_direct_max_cycles) s->card_direct_max_cycles = elapsed;
    }
    return i;
}
