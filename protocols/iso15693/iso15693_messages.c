/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "sniff_names.h"
#include <stdio.h>
#include <string.h>

/* ISO 15693: names and checksums of messages. Runs after the capture only. */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize("Os")
#endif

#define FLAG_INVENTORY 0x04U /* the request flags mean something else with it */
#define FLAG_ADDRESSED 0x20U /* the tag's UID follows the command */

/* Command byte and name. After '#' comes the number of the first block. From A0 up
 * every maker has its own commands: these are NXP's. */
static const char iso15693_names[] = "\x01"
                                     "INVENTORY\0"
                                     "\x02"
                                     "STAY QUIET\0"
                                     "\x20"
                                     "READ BLOCK #\0"
                                     "\x21"
                                     "WRITE BLOCK #\0"
                                     "\x22"
                                     "LOCK BLOCK #\0"
                                     "\x23"
                                     "READ BLOCKS #\0"
                                     "\x24"
                                     "WRITE BLOCKS #\0"
                                     "\x25"
                                     "SELECT\0"
                                     "\x26"
                                     "RESET TO READY\0"
                                     "\x27"
                                     "WRITE AFI\0"
                                     "\x28"
                                     "LOCK AFI\0"
                                     "\x29"
                                     "WRITE DSFID\0"
                                     "\x2A"
                                     "LOCK DSFID\0"
                                     "\x2B"
                                     "GET SYSTEM INFO\0"
                                     "\x2C"
                                     "GET SECURITY #\0"
                                     "\xA0"
                                     "INVENTORY READ\0"
                                     "\xA1"
                                     "FAST INV. READ\0"
                                     "\xA2"
                                     "SET EAS\0"
                                     "\xA3"
                                     "RESET EAS\0"
                                     "\xA4"
                                     "LOCK EAS\0"
                                     "\xA5"
                                     "EAS ALARM\0"
                                     "\xA6"
                                     "PROTECT EAS\0"
                                     "\xA7"
                                     "WRITE EAS ID\0"
                                     "\xAB"
                                     "GET NXP INFO\0"
                                     "\xB2"
                                     "GET RANDOM\0"
                                     "\xB3"
                                     "SET PASSWORD\0"
                                     "\xB4"
                                     "WRITE PASSWORD\0"
                                     "\xB5"
                                     "LOCK PASSWORD\0"
                                     "\xB6"
                                     "PROTECT PAGE #\0"
                                     "\xB9"
                                     "DESTROY\0"
                                     "\xBA"
                                     "ENABLE PRIVACY\0"
                                     "\xBD"
                                     "READ SIGNATURE\0";

static const char* iso15693_name(const SniffLogView* f) {
    const uint8_t command = f->data[1];
    if(command >= 0xA0U && f->data[2] != 0x04U) return NULL; /* another maker */
    for(const char* p = iso15693_names; *p; p += 2U + strlen(p + 1))
        if((uint8_t)p[0] == command) return p + 1;
    return NULL;
}

/* Nothing in this protocol makes a CRC unreadable. */
unsigned sniff_log_login_step(const SniffLog* log, size_t index, const SniffLogView* f) {
    (void)log;
    (void)index;
    (void)f;
    return 0;
}

void sniff_log_title(
    const SniffLog* log,
    size_t index,
    const SniffLogView* f,
    char title[SNIFF_TITLE_BYTES]) {
    const char* name = NULL;
    unsigned number = 0;
    if(f->direction == '!') {
        name = "CAPTURE GAP";
    } else if(f->truncated || f->size < 3U) {
        name = "PARTIAL FRAME";
    } else if(f->direction == 'R') {
        name = iso15693_name(f);
        size_t at = f->data[1] >= 0xA0U ? 3U : 2U;
        if((f->data[0] & (FLAG_INVENTORY | FLAG_ADDRESSED)) == FLAG_ADDRESSED) at += 8U;
        if(at < f->size) number = f->data[at];
        if(!name) {
            name = "COMMAND $";
            number = f->data[1];
        }
    } else {
        SniffLogView p = {0};
        if(index) sniff_log_get(log, index - 1U, &p);
        const uint8_t asked = p.direction == 'R' && p.size > 3U ? p.data[1] : 0U;
        name = "REPLY, # bytes";
        number = f->size;
        if(f->data[0] & 1U) {
            name = "ERROR $";
            number = f->data[1];
        } else if(asked == 0x01U && f->size == 12U) {
            name = "UID";
        } else if(asked == 0x2BU) {
            name = "SYSTEM INFO";
        } else if(f->size == 3U) {
            name = "OK";
        }
    }
    /* '#' prints the number in decimal, '$' in hex. */
    const size_t text = strcspn(name, "#$");
    snprintf(
        title,
        SNIFF_TITLE_BYTES,
        !name[text]       ? "%.*s" :
        name[text] == '#' ? "%.*s%u%s" :
                            "%.*s%02X%s",
        (int)text,
        name,
        number,
        name[text] ? name + text + 1 : "");
}

static uint16_t iso15693_crc(const uint8_t* data, size_t size) {
    uint16_t crc = 0xFFFF;
    while(size--) {
        crc ^= *data++;
        for(unsigned i = 0; i < 8; i++)
            crc = crc >> 1 ^ (crc & 1U ? 0x8408U : 0U);
    }
    return ~crc;
}

bool sniff_log_validate(SniffLog* log) {
    for(size_t i = 0; i < log->count; i++) {
        SniffLogView f;
        if(!sniff_log_get(log, i, &f)) return false;
        SniffIntegrity crc = SniffIntegrityNA;
        if(!f.truncated && f.size >= 3U && f.bits == f.size * 8U) {
            const uint16_t value = iso15693_crc(f.data, f.size - 2U);
            crc = (f.data[f.size - 2U] | f.data[f.size - 1U] << 8) == value ? SniffIntegrityMatch :
                                                                              SniffIntegrityDiff;
        }
        sniff_log_mark(log, i, crc, SniffIntegrityNA);
    }
    return true;
}
