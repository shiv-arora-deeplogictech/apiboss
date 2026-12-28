/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * Exposes libinjection's SQL injection check to JavaScript. The caller can use the memory
 * from __heap_base onwards.
 */
#include "libinjection_sqli.c"

/* Returns 1 if the text is SQL injection, 0 if not, -1 on a parser error. fingerprint needs 8 bytes. */
__attribute__((export_name("sqli"))) int sqli(const char *text, size_t length, char *fingerprint) {
    return libinjection_sqli(text, length, fingerprint);
}
