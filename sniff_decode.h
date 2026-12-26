/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SNIFF_FRAME_BYTES  256U
#define SNIFF_FRAME_COUNT  24U
#define SNIFF_EDGE_COUNT   4096U
#define SNIFF_PAUSE_COUNT  1024U
#define SNIFF_SYMBOL_COUNT (SNIFF_FRAME_BYTES * 9U + 2U)
#define SNIFF_FRAME_GAP    81U

typedef enum {
    SniffIntegrityNA,
    SniffIntegrityMatch,
    SniffIntegrityDiff
} SniffIntegrity;

typedef struct {
    uint16_t start_sample;
    uint16_t end_sample;
    uint16_t size;
    uint16_t bits;
    uint16_t parity_errors;
    uint8_t parity_bad[SNIFF_FRAME_BYTES / 8U];
    uint8_t data[SNIFF_FRAME_BYTES];
    char direction; /* R reader, C card */
    bool truncated;
    SniffIntegrity crc;
    SniffIntegrity bcc;
} SniffFrame;

typedef struct {
    SniffFrame frames[SNIFF_FRAME_COUNT];
    uint16_t count;
    uint16_t reader_count;
    uint16_t card_count;
    bool limited;
} SniffTrace;

/* Caller-owned scratch: no heap, globals, Furi, peripheral access or file I/O. */
typedef struct {
    uint16_t edges[SNIFF_EDGE_COUNT];
    uint16_t pauses[SNIFF_PAUSE_COUNT];
    uint8_t symbols[SNIFF_SYMBOL_COUNT];
} SniffDecodeWorkspace;

/* Fixed sampling geometry: 64 MHz / 26, ISO14443-A 106 kbps. Returns false on
 * invalid arguments. Limited data is explicitly marked; no decryption is done. */
bool sniff_decode_14a(
    const uint8_t* samples,
    size_t count,
    SniffTrace* trace,
    SniffDecodeWorkspace* workspace);
/* Decode an already-extracted region of edges in workspace->edges. Initial is
 * the level before edge zero. Used by continuous capture at inter-frame gaps. */
void sniff_decode_edges_14a(
    size_t edge_count,
    bool initial,
    SniffTrace* trace,
    SniffDecodeWorkspace* workspace);
/* Live scanner contract: sorted edges from ONE region, every neighboring gap
 * strictly below SNIFF_FRAME_GAP. Does waveform/byte/parity decoding only;
 * CRC/BCC validation is deferred until recording has stopped. */
void sniff_decode_region_14a(
    size_t edge_count,
    bool initial,
    SniffTrace* trace,
    SniffDecodeWorkspace* workspace);
void sniff_frame_validate(SniffFrame* frame, const SniffFrame* previous);
const char* sniff_frame_name(const SniffFrame* frame, const SniffFrame* previous);

uint16_t sniff_crc_a(const uint8_t* data, size_t size);
