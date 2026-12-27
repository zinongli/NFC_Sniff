/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_ui.h"
#include "sniff_ring.h"
#include "nfc_sniff_icons.h"
#include <furi.h>
#include <gui/gui.h>
#include <gui/modules/submenu.h>
#include <gui/modules/widget.h>
#include <gui/scene_manager.h>
#include <gui/view_dispatcher.h>
#include <stdio.h>
#include <string.h>

/* Keep it small so the capture ring can be larger. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("Os")
#endif

typedef enum {
    SniffSceneStart,
    SniffSceneProtocol,
    SniffSceneCapture,
    SniffSceneAbout,
    SniffSceneCount
} SniffScene;
typedef enum {
    SniffViewMenu,
    SniffViewCapture,
    SniffViewAbout
} SniffViewId;

typedef struct {
    SniffState state;
    uint8_t ring_kib; /* best ring found, 0 if none */
    char title[24];
    char note[32];
} SniffModel;

struct SniffUi {
    const SniffUiActions* actions;
    void* context;
    Gui* gui;
    ViewDispatcher* views;
    SceneManager* scenes;
    Submenu* menu; /* shared by both menu scenes */
    View* capture;
    Widget* about;
    bool low_memory;
};

static void sniff_draw_capture(Canvas* canvas, void* model_ptr) {
    const SniffModel* model = model_ptr;
    canvas_clear(canvas);
    canvas_set_font(canvas, FontSecondary);
    switch(model->state) {
    case SniffLowMemory: {
        char text[32];
        snprintf(
            text,
            sizeof(text),
            "Buffer %u KB, need %u KB",
            model->ring_kib,
            SNIFF_LIVE_RING_MIN / 1024U);
        canvas_draw_str(canvas, 0, 10, "Low memory");
        canvas_draw_str(canvas, 0, 22, text);
        canvas_draw_str(canvas, 0, 36, "Restart the Flipper, then");
        canvas_draw_str(canvas, 0, 46, "open this app first.");
        canvas_draw_str(canvas, 0, 64, "Back:exit");
        break;
    }
    case SniffBusy:
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str_aligned(canvas, 64, 32, AlignCenter, AlignCenter, "Please wait");
        break;
    case SniffRecording:
        /* A still picture: nothing may redraw while a capture owns the SPI bus. */
        canvas_draw_icon(canvas, 0, 3, &I_RFIDDolphinReceive_97x61);
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str(canvas, 64, 44, "Press OK");
        canvas_draw_str(canvas, 70, 56, "to stop");
        break;
    case SniffDone:
        canvas_draw_str_aligned(canvas, 64, 34, AlignCenter, AlignCenter, model->note);
        canvas_draw_str_aligned(
            canvas, 64, 56, AlignCenter, AlignCenter, "Left: save    OK: again");
        canvas_set_font(canvas, FontPrimary);
        canvas_draw_str_aligned(canvas, 64, 16, AlignCenter, AlignCenter, model->title);
        break;
    }
}

/* The README text. The scroll element cuts lines anywhere, so these are broken
 * between words to fit its 124 pixels. "\e#" is bold, "\e*" monospace. */
static const char sniff_about_text[] = "\e#NFC Sniff V" FAP_VERSION "\n"
                                       "\e*What it does\n"
                                       "NFC Sniff eavesdrops the\n"
                                       "conversation between a\n"
                                       "reader and a tag without\n"
                                       "participating in it. Start it,\n"
                                       "hold the Flipper Zero near the\n"
                                       "two, and press OK when the\n"
                                       "reader and the tag are done.\n"
                                       "It saves the trace into a .txt\n"
                                       "file.\n"
                                       "It currently supports ISO\n"
                                       "14443A at the standard 106\n"
                                       "kbit/s. Please leave pin 5 on\n"
                                       "the Flipper's header\n"
                                       "disconnected while sniffing,\n"
                                       "because the app uses it\n"
                                       "internally.\n"
                                       "\n"
                                       "\e*Credit\n"
                                       "This app is largely inspired by\n"
                                       "the work of @noproto and\n"
                                       "@soeinova in the Fantasi\n"
                                       "firmware. This repo is more of\n"
                                       "a fork of their first\n"
                                       "implementation of NFC\n"
                                       "sniffing on Flipper Zero, with\n"
                                       "some tweaks here and there.";

static SniffState sniff_ui_get_state(SniffUi* ui) {
    SniffState state;
    with_view_model(ui->capture, SniffModel * model, { state = model->state; }, false);
    return state;
}

static bool sniff_input_capture(InputEvent* event, void* context) {
    SniffUi* ui = context;
    const SniffState state = sniff_ui_get_state(ui);
    if(state == SniffLowMemory) return false;
    const bool back = event->key == InputKeyBack;
    if(state == SniffBusy || state == SniffRecording) {
        /* Leave the picture untouched: no button-driven redraws while the worker
         * owns the capture peripherals. Back also stops, and shows the result. */
        if(event->type == InputTypeShort && (back || event->key == InputKeyOk))
            ui->actions->stop(ui->context);
        return true;
    }
    if(back) return false; /* previous scene */
    if(event->type != InputTypeShort) return true;
    if(event->key == InputKeyOk) {
        sniff_ui_state(ui, SniffBusy);
        ui->actions->record(ui->context);
    } else if(event->key == InputKeyLeft) {
        sniff_ui_state(ui, SniffBusy);
        ui->actions->save(ui->context);
    }
    return true;
}

static void sniff_menu_selected(void* context, uint32_t index) {
    SniffUi* ui = context;
    view_dispatcher_send_custom_event(ui->views, index);
}

/* Menu items use the scene they open as their index. */
static bool sniff_scene_menu_event(void* context, SceneManagerEvent event) {
    SniffUi* ui = context;
    if(event.type != SceneManagerEventTypeCustom) return false;
    scene_manager_set_scene_state(
        ui->scenes, scene_manager_get_current_scene(ui->scenes), event.event);
    scene_manager_next_scene(ui->scenes, event.event);
    return true;
}

static void sniff_scene_menu_exit(void* context) {
    SniffUi* ui = context;
    submenu_reset(ui->menu);
}

static void sniff_scene_start_enter(void* context) {
    SniffUi* ui = context;
    submenu_set_header(ui->menu, "NFC Sniff");
    submenu_add_item(ui->menu, "Sniff", SniffSceneProtocol, sniff_menu_selected, ui);
    submenu_add_item(ui->menu, "About", SniffSceneAbout, sniff_menu_selected, ui);
    submenu_set_selected_item(
        ui->menu, scene_manager_get_scene_state(ui->scenes, SniffSceneStart));
    view_dispatcher_switch_to_view(ui->views, SniffViewMenu);
}

static void sniff_scene_protocol_enter(void* context) {
    SniffUi* ui = context;
    submenu_set_header(ui->menu, "Select Protocol");
    submenu_add_item(ui->menu, "ISO 14443A", SniffSceneCapture, sniff_menu_selected, ui);
    view_dispatcher_switch_to_view(ui->views, SniffViewMenu);
}

static void sniff_scene_capture_enter(void* context) {
    SniffUi* ui = context;
    if(!ui->low_memory) sniff_ui_state(ui, SniffBusy);
    view_dispatcher_switch_to_view(ui->views, SniffViewCapture);
    if(!ui->low_memory) ui->actions->record(ui->context);
}

static void sniff_scene_about_enter(void* context) {
    SniffUi* ui = context;
    widget_add_text_scroll_element(ui->about, 0, 0, 128, 64, sniff_about_text);
    view_dispatcher_switch_to_view(ui->views, SniffViewAbout);
}

/* Gives the text's memory back while the user is elsewhere. */
static void sniff_scene_about_exit(void* context) {
    SniffUi* ui = context;
    widget_reset(ui->about);
}

static bool sniff_scene_no_event(void* context, SceneManagerEvent event) {
    UNUSED(context);
    UNUSED(event);
    return false;
}

static void sniff_scene_no_exit(void* context) {
    UNUSED(context);
}

static const AppSceneOnEnterCallback sniff_on_enter[SniffSceneCount] = {
    [SniffSceneStart] = sniff_scene_start_enter,
    [SniffSceneProtocol] = sniff_scene_protocol_enter,
    [SniffSceneCapture] = sniff_scene_capture_enter,
    [SniffSceneAbout] = sniff_scene_about_enter};
static const AppSceneOnEventCallback sniff_on_event[SniffSceneCount] = {
    [SniffSceneStart] = sniff_scene_menu_event,
    [SniffSceneProtocol] = sniff_scene_menu_event,
    [SniffSceneCapture] = sniff_scene_no_event,
    [SniffSceneAbout] = sniff_scene_no_event};
static const AppSceneOnExitCallback sniff_on_exit[SniffSceneCount] = {
    [SniffSceneStart] = sniff_scene_menu_exit,
    [SniffSceneProtocol] = sniff_scene_menu_exit,
    [SniffSceneCapture] = sniff_scene_no_exit,
    [SniffSceneAbout] = sniff_scene_about_exit};
static const SceneManagerHandlers sniff_scenes = {
    .on_enter_handlers = sniff_on_enter,
    .on_event_handlers = sniff_on_event,
    .on_exit_handlers = sniff_on_exit,
    .scene_num = SniffSceneCount};

static bool sniff_ui_custom_event(void* context, uint32_t event) {
    SniffUi* ui = context;
    return scene_manager_handle_custom_event(ui->scenes, event);
}

static bool sniff_ui_back_event(void* context) {
    SniffUi* ui = context;
    return scene_manager_handle_back_event(ui->scenes);
}

SniffUi* sniff_ui_alloc(const SniffUiActions* actions, void* context) {
    SniffUi* ui = malloc(sizeof(SniffUi));
    memset(ui, 0, sizeof(*ui));
    ui->actions = actions;
    ui->context = context;
    ui->scenes = scene_manager_alloc(&sniff_scenes, ui);
    ui->views = view_dispatcher_alloc();
    view_dispatcher_set_event_callback_context(ui->views, ui);
    view_dispatcher_set_custom_event_callback(ui->views, sniff_ui_custom_event);
    view_dispatcher_set_navigation_event_callback(ui->views, sniff_ui_back_event);

    ui->menu = submenu_alloc();
    view_dispatcher_add_view(ui->views, SniffViewMenu, submenu_get_view(ui->menu));
    ui->capture = view_alloc();
    view_allocate_model(ui->capture, ViewModelTypeLocking, sizeof(SniffModel));
    with_view_model(ui->capture, SniffModel * model, { memset(model, 0, sizeof(*model)); }, false);
    view_set_context(ui->capture, ui);
    view_set_draw_callback(ui->capture, sniff_draw_capture);
    view_set_input_callback(ui->capture, sniff_input_capture);
    view_dispatcher_add_view(ui->views, SniffViewCapture, ui->capture);
    ui->about = widget_alloc();
    view_dispatcher_add_view(ui->views, SniffViewAbout, widget_get_view(ui->about));

    ui->gui = furi_record_open(RECORD_GUI);
    view_dispatcher_attach_to_gui(ui->views, ui->gui, ViewDispatcherTypeFullscreen);
    return ui;
}

void sniff_ui_run(SniffUi* ui) {
    scene_manager_next_scene(ui->scenes, ui->low_memory ? SniffSceneCapture : SniffSceneStart);
    view_dispatcher_run(ui->views);
}

void sniff_ui_free(SniffUi* ui) {
    view_dispatcher_remove_view(ui->views, SniffViewMenu);
    view_dispatcher_remove_view(ui->views, SniffViewCapture);
    view_dispatcher_remove_view(ui->views, SniffViewAbout);
    submenu_free(ui->menu);
    view_free(ui->capture);
    widget_free(ui->about);
    view_dispatcher_free(ui->views);
    scene_manager_free(ui->scenes);
    furi_record_close(RECORD_GUI);
    free(ui);
}

void sniff_ui_state(SniffUi* ui, SniffState state) {
    with_view_model(ui->capture, SniffModel * model, { model->state = state; }, true);
}

void sniff_ui_message(SniffUi* ui, const char* title, const char* note) {
    with_view_model(
        ui->capture,
        SniffModel * model,
        {
            if(title) strlcpy(model->title, title, sizeof(model->title));
            if(note) strlcpy(model->note, note, sizeof(model->note));
        },
        false);
}

void sniff_ui_low_memory(SniffUi* ui, uint32_t ring_kib) {
    ui->low_memory = true;
    with_view_model(
        ui->capture,
        SniffModel * model,
        {
            model->state = SniffLowMemory;
            model->ring_kib = ring_kib;
        },
        false);
}
