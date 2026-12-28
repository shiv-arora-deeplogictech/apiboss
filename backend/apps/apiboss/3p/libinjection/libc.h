/*
 * (C) 2026 TekMonks. All rights reserved.
 * License: See enclosed LICENSE file.
 *
 * The few C library functions libinjection uses, so the module needs no C library.
 */
#ifndef APIBOSS_LIBC_H
#define APIBOSS_LIBC_H
#include <stddef.h>

#define assert(condition) ((condition) ? (void)0 : __builtin_trap())

void *memcpy(void *dest, const void *src, size_t n) {
    char *d = dest; const char *s = src; while (n--) *d++ = *s++; return dest; }

void *memset(void *dest, int c, size_t n) {char *d = dest; while (n--) *d++ = (char)c; return dest;}

int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *x = a, *y = b; for (; n; n--, x++, y++) if (*x != *y) return *x - *y; return 0; }

void *memchr(const void *src, int c, size_t n) {
    const unsigned char *s = src; for (; n; n--, s++) if (*s == (unsigned char)c) return (void *)s; return NULL; }

size_t strlen(const char *s) {const char *p = s; while (*p) p++; return (size_t)(p - s);}

int strcmp(const char *a, const char *b) {
    while (*a && *a == *b) {a++; b++;} return *(const unsigned char *)a - *(const unsigned char *)b; }

char *strcpy(char *dest, const char *src) {size_t i = 0; do dest[i] = src[i]; while (src[i++]); return dest;}

char *strchr(const char *s, int c) {
    for (;; s++) {if (*s == (char)c) return (char *)s; if (!*s) return NULL;} }

#endif
