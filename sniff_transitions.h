/* SPDX-License-Identifier: GPL-3.0-or-later */
#pragma once
#include <stdint.h>
/* Byte-interleaved offsets yield both halfword pairs with one AND each.
 * Low byte: first[1:0], count[4:2], samples after last edge[6:5]. */
static const uint32_t dense_words[16] = {
    0x00000000U, /* 0 */
    0x00000064U, /* 1 */
    0x00000045U, /* 2 */
    0x00010048U, /* 3 */
    0x00000026U, /* 4 */
    0x00020028U, /* 5 */
    0x00020029U, /* 6 */
    0x0001022CU, /* 7 */
    0x00000007U, /* 8 */
    0x00030008U, /* 9 */
    0x00030009U, /* A */
    0x0001030CU, /* B */
    0x0003000AU, /* C */
    0x0002030CU, /* D */
    0x0002030DU, /* E */
    0x03010210U, /* F */
};
_Static_assert(sizeof(dense_words) == 64, "Transition lookup must remain compact");

