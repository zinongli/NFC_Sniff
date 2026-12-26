/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_metrics.h"
#include <limits.h>
#include <string.h>

void sniff_burst_init(SniffBurstStats* s) {
    memset(s, 0, sizeof(*s));
}

static uint32_t narrow(uint64_t value, bool* clipped) {
    if(value > UINT32_MAX) {
        *clipped = true;
        return UINT32_MAX;
    }
    return value;
}

static bool before(const SniffBurstWindow* a, const SniffBurstWindow* b) {
    if((a->overruns != 0) != (b->overruns != 0)) return a->overruns != 0;
    const uint64_t left = (uint64_t)a->work * b->span;
    const uint64_t right = (uint64_t)b->work * a->span;
    if(left != right) return left > right;
    if(a->backlog != b->backlog) return a->backlog > b->backlog;
    return a->start < b->start;
}

bool sniff_burst_commit(SniffBurstStats* s, const SniffBurstPoint* p) {
    const SniffBurstPoint* b = &s->begin;
    if(p->sample <= b->sample || p->processed < b->processed || p->quiet < b->quiet ||
       p->copy < b->copy || p->stream < b->stream || p->core < b->core || p->retain < b->retain ||
       p->yield < b->yield || p->discarded < b->discarded || p->overruns < b->overruns ||
       p->frames < b->frames)
        return false;
    SniffBurstWindow w = {.start = b->sample, .backlog = s->peak_backlog};
    w.span = narrow(p->sample - b->sample, &w.clipped);
    w.processed = narrow(p->processed - b->processed, &w.clipped);
    w.quiet = narrow(p->quiet - b->quiet, &w.clipped);
    w.copy = narrow(p->copy - b->copy, &w.clipped);
    w.stream = narrow(p->stream - b->stream, &w.clipped);
    w.core = narrow(p->core - b->core, &w.clipped);
    w.retain = narrow(p->retain - b->retain, &w.clipped);
    w.yield = narrow(p->yield - b->yield, &w.clipped);
    w.work = narrow((uint64_t)w.copy + w.stream, &w.clipped);
    w.discarded = narrow(p->discarded - b->discarded, &w.clipped);
    w.overruns = p->overruns - b->overruns;
    w.frames = p->frames - b->frames;
    s->begin = *p;
    s->peak_backlog = 0;
    s->seen++;
    if(w.span < SNIFF_BURST_MIN && !w.overruns) {
        s->short_ignored++;
        return true;
    }
    size_t at = 0;
    while(at < s->count && !before(&w, &s->windows[at]))
        at++;
    if(at == SNIFF_BURST_WINDOWS) return true;
    if(s->count < SNIFF_BURST_WINDOWS) s->count++;
    for(size_t i = s->count - 1; i > at; i--)
        s->windows[i] = s->windows[i - 1];
    s->windows[at] = w;
    return true;
}
