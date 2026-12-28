/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include "sniff_packed_decode.h"

/* The decoder of one protocol is a plugin inside the app file, so only the chosen
 * one takes memory. The app calls it by the names in sniff_packed_decode.h:
 * sniff_decoder.c passes those calls on, and sniff_plugin.c passes the decoder's
 * calls to the message log back to the app. Raise the version after any change
 * here or to a type used here. */
#define SNIFF_DECODER_APP     "nfc_sniff"
#define SNIFF_DECODER_VERSION 1U

typedef struct {
    bool (*append)(SniffLog* log, const SniffLogView* view);
    bool (*get)(const SniffLog* log, size_t index, SniffLogView* view);
    bool (*validate)(SniffLog* log);
} SniffDecoderHost;

typedef struct {
    void (*attach)(const SniffDecoderHost* host); /* before anything else */
    SniffPackedStream* (*init)(void* memory, size_t size, SniffLog* log, SniffNativeStats* stats);
    uint8_t* (*input)(SniffPackedStream* stream);
    uint64_t (*position)(const SniffPackedStream* stream);
    bool (*feed)(SniffPackedStream* stream, const uint8_t* bytes, size_t count);
    void (*gap)(SniffPackedStream* stream, uint64_t next_byte);
    bool (*finish)(SniffPackedStream* stream);
    bool (*validate)(SniffPackedStream* stream);
} SniffDecoder;

/* NULL if the file is missing, damaged, of another version, or does not fit in
 * memory. Load before reserving the capture memory. */
void* sniff_decoder_load(const char* path);
void sniff_decoder_unload(void* decoder);
