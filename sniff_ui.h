/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "sniff_stream.h"

#define SNIFF_SUMMARY_BYTES 96U

typedef enum {
    SniffLowMemory, /* no usable ring: only Back works */
    SniffBusy,
    SniffRecording,
    SniffSaved, /* the picture after saving */
    SniffDone, /* summary of the trace */
    SniffList,
    SniffMessage,
} SniffState;

typedef struct SniffUi SniffUi;

/* Called on the UI thread. None of them may block. */
typedef struct {
    void (*record)(void* context);
    void (*stop)(void* context); /* ask a running capture to end */
    void (*save)(void* context);
} SniffUiActions;

SniffUi* sniff_ui_alloc(const SniffUiActions* actions, void* context);
/* Returns when the user leaves the app. Never leaves a running capture behind. */
void sniff_ui_run(SniffUi* ui);
void sniff_ui_free(SniffUi* ui);

/* Safe from the worker. Only sniff_ui_state() asks for a redraw. */
void sniff_ui_state(SniffUi* ui, SniffState state);
void sniff_ui_message(
    SniffUi* ui,
    const char* title,
    const char* note); /* NULL keeps the old text */
/* Up to three summary lines, and the trace the user may look through (NULL: none).
 * The log may only change while the state is SniffBusy or SniffRecording. */
void sniff_ui_trace(SniffUi* ui, const SniffLog* log, const char* summary);
/* Before sniff_ui_run(): the capture ring this launch got, for the menu title. Below
 * SNIFF_LIVE_RING_MIN the restart advice is shown instead of the menu. */
void sniff_ui_buffer(SniffUi* ui, uint32_t ring_kib);
