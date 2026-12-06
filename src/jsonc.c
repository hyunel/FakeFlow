/*
 * jsonc.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
 *
 * Original works Copyright (C) 2025  MikeWang000000
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, either version 3 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#define _GNU_SOURCE
#include "jsonc.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *src;
    const char *p;
    int line;
    char *err;
    size_t err_sz;
} jparse_t;

static void set_err(jparse_t *jp, int line, const char *msg)
{
    if (jp->err && jp->err_sz > 0) {
        snprintf(jp->err, jp->err_sz, "%s:%d: %s", jp->src, line, msg);
    }
}

void ff_jsonc_free(ff_jval_t *v)
{
    size_t i;
    if (!v) {
        return;
    }
    if (v->type == FF_J_STR) {
        free(v->sval);
    } else if (v->type == FF_J_ARR) {
        for (i = 0; i < v->len; i++) {
            ff_jsonc_free(v->items[i]);
        }
        free(v->items);
    } else if (v->type == FF_J_OBJ) {
        for (i = 0; i < v->len; i++) {
            free(v->pairs[i].key);
            ff_jsonc_free(v->pairs[i].val);
        }
        free(v->pairs);
    }
    free(v);
}

static ff_jval_t *jval_new(ff_jtype_t t, int line)
{
    ff_jval_t *v = calloc(1, sizeof(*v));
    if (v) {
        v->type = t;
        v->line = line;
    }
    return v;
}

static void jskip(jparse_t *jp)
{
    for (;;) {
        while (*jp->p && isspace((unsigned char) *jp->p)) {
            if (*jp->p == '\n') {
                jp->line++;
            }
            jp->p++;
        }
        if (jp->p[0] == '/' && jp->p[1] == '/') {
            jp->p += 2;
            while (*jp->p && *jp->p != '\n') {
                jp->p++;
            }
            continue;
        }
        if (jp->p[0] == '/' && jp->p[1] == '*') {
            jp->p += 2;
            while (*jp->p && !(jp->p[0] == '*' && jp->p[1] == '/')) {
                if (*jp->p == '\n') {
                    jp->line++;
                }
                jp->p++;
            }
            if (*jp->p) {
                jp->p += 2;
            }
            continue;
        }
        break;
    }
}

static char *jparse_str_raw(jparse_t *jp)
{
    if (*jp->p != '"') {
        set_err(jp, jp->line, "expected '\"'");
        return NULL;
    }
    jp->p++;
    size_t cap = 64, len = 0;
    char *buf = malloc(cap);
    if (!buf) {
        return NULL;
    }
    while (*jp->p && *jp->p != '"') {
        char c = *jp->p++;
        if (c == '\n') {
            free(buf);
            set_err(jp, jp->line, "unterminated string");
            return NULL;
        }
        if (c == '\\') {
            char e = *jp->p++;
            switch (e) {
                case '"':
                    c = '"';
                    break;
                case '\\':
                    c = '\\';
                    break;
                case '/':
                    c = '/';
                    break;
                case 'n':
                    c = '\n';
                    break;
                case 'r':
                    c = '\r';
                    break;
                case 't':
                    c = '\t';
                    break;
                default:
                    free(buf);
                    if (jp->err && jp->err_sz > 0) {
                        snprintf(jp->err, jp->err_sz,
                                 "%s:%d: unsupported escape '\\%c'", jp->src,
                                 jp->line, e ? e : '?');
                    }
                    return NULL;
            }
        }
        if (len + 2 > cap) {
            cap *= 2;
            char *nb = realloc(buf, cap);
            if (!nb) {
                free(buf);
                return NULL;
            }
            buf = nb;
        }
        buf[len++] = c;
    }
    if (*jp->p != '"') {
        free(buf);
        set_err(jp, jp->line, "unterminated string");
        return NULL;
    }
    jp->p++;
    buf[len] = '\0';
    return buf;
}

static ff_jval_t *jparse_val(jparse_t *jp, int depth);

static ff_jval_t *jparse_arr(jparse_t *jp, int depth)
{
    ff_jval_t *arr = jval_new(FF_J_ARR, jp->line);
    if (!arr) {
        return NULL;
    }
    jp->p++; /* '[' */
    jskip(jp);
    if (*jp->p == ']') {
        jp->p++;
        return arr;
    }
    for (;;) {
        ff_jval_t *item = jparse_val(jp, depth + 1);
        if (!item) {
            ff_jsonc_free(arr);
            return NULL;
        }
        if (arr->len == arr->cap) {
            size_t ncap = arr->cap ? arr->cap * 2 : 8;
            ff_jval_t **ni = realloc(arr->items, ncap * sizeof(*ni));
            if (!ni) {
                ff_jsonc_free(item);
                ff_jsonc_free(arr);
                return NULL;
            }
            arr->items = ni;
            arr->cap = ncap;
        }
        arr->items[arr->len++] = item;
        jskip(jp);
        if (*jp->p == ',') {
            jp->p++;
            jskip(jp);
            if (*jp->p == ']') {
                jp->p++;
                return arr;
            }
            continue;
        }
        if (*jp->p == ']') {
            jp->p++;
            return arr;
        }
        set_err(jp, jp->line, "expected ',' or ']'");
        ff_jsonc_free(arr);
        return NULL;
    }
}

static ff_jval_t *jparse_obj(jparse_t *jp, int depth)
{
    ff_jval_t *obj = jval_new(FF_J_OBJ, jp->line);
    if (!obj) {
        return NULL;
    }
    jp->p++; /* '{' */
    jskip(jp);
    if (*jp->p == '}') {
        jp->p++;
        return obj;
    }
    for (;;) {
        char *key = jparse_str_raw(jp);
        if (!key) {
            ff_jsonc_free(obj);
            return NULL;
        }
        jskip(jp);
        if (*jp->p != ':') {
            free(key);
            set_err(jp, jp->line, "expected ':'");
            ff_jsonc_free(obj);
            return NULL;
        }
        jp->p++;
        ff_jval_t *val = jparse_val(jp, depth + 1);
        if (!val) {
            free(key);
            ff_jsonc_free(obj);
            return NULL;
        }
        if (obj->len == obj->cap) {
            size_t ncap = obj->cap ? obj->cap * 2 : 8;
            ff_jpair_t *np = realloc(obj->pairs, ncap * sizeof(*np));
            if (!np) {
                free(key);
                ff_jsonc_free(val);
                ff_jsonc_free(obj);
                return NULL;
            }
            obj->pairs = np;
            obj->cap = ncap;
        }
        obj->pairs[obj->len].key = key;
        obj->pairs[obj->len].val = val;
        obj->len++;

        jskip(jp);
        if (*jp->p == ',') {
            jp->p++;
            jskip(jp);
            if (*jp->p == '}') {
                jp->p++;
                return obj;
            }
            continue;
        }
        if (*jp->p == '}') {
            jp->p++;
            return obj;
        }
        set_err(jp, jp->line, "expected ',' or '}'");
        ff_jsonc_free(obj);
        return NULL;
    }
}

static ff_jval_t *jparse_val(jparse_t *jp, int depth)
{
    if (depth > 16) {
        set_err(jp, jp->line, "nesting too deep");
        return NULL;
    }
    jskip(jp);
    int ln = jp->line;
    if (*jp->p == '{') {
        return jparse_obj(jp, depth);
    }
    if (*jp->p == '[') {
        return jparse_arr(jp, depth);
    }
    if (*jp->p == '"') {
        char *s = jparse_str_raw(jp);
        if (!s) {
            return NULL;
        }
        ff_jval_t *v = jval_new(FF_J_STR, ln);
        if (!v) {
            free(s);
            return NULL;
        }
        v->sval = s;
        return v;
    }
    if (strncmp(jp->p, "true", 4) == 0 && !isalnum((unsigned char) jp->p[4])) {
        jp->p += 4;
        ff_jval_t *v = jval_new(FF_J_BOOL, ln);
        if (v)
            v->bval = 1;
        return v;
    }
    if (strncmp(jp->p, "false", 5) == 0 &&
        !isalnum((unsigned char) jp->p[5])) {
        jp->p += 5;
        ff_jval_t *v = jval_new(FF_J_BOOL, ln);
        if (v)
            v->bval = 0;
        return v;
    }
    if (strncmp(jp->p, "null", 4) == 0 && !isalnum((unsigned char) jp->p[4])) {
        jp->p += 4;
        return jval_new(FF_J_NULL, ln);
    }
    if (*jp->p == '-' || isdigit((unsigned char) *jp->p)) {
        char *endp = NULL;
        errno = 0;
        long long n = strtoll(jp->p, &endp, 10);
        if (errno != 0 || endp == jp->p) {
            set_err(jp, ln, "invalid number");
            return NULL;
        }
        jp->p = endp;
        ff_jval_t *v = jval_new(FF_J_INT, ln);
        if (v)
            v->ival = (int64_t) n;
        return v;
    }
    if (jp->err && jp->err_sz > 0) {
        snprintf(jp->err, jp->err_sz, "%s:%d: unexpected token '%c'", jp->src,
                 ln, *jp->p ? *jp->p : '?');
    }
    return NULL;
}

ff_jval_t *ff_jsonc_parse(const char *text, const char *source_name,
                          char *err_buf, size_t err_sz)
{
    jparse_t jp;
    ff_jval_t *root;

    if (err_buf && err_sz > 0) {
        err_buf[0] = '\0';
    }
    jp.src = source_name ? source_name : "<input>";
    jp.p = text;
    jp.line = 1;
    jp.err = err_buf;
    jp.err_sz = err_sz;

    root = jparse_val(&jp, 0);
    if (!root) {
        return NULL;
    }
    jskip(&jp);
    if (*jp.p != '\0') {
        set_err(&jp, jp.line, "trailing content after root value");
        ff_jsonc_free(root);
        return NULL;
    }
    return root;
}
