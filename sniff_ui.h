/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>

typedef enum {
    SniffLowMemory, /* no usable ring: only Back works */
    SniffBusy,
    SniffRecording,
    SniffDone,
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
/* Before sniff_ui_run(): show the restart advice instead of the menu. */
void sniff_ui_low_memory(SniffUi* ui, uint32_t ring_kib);
