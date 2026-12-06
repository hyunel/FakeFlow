/*
 * jsonc.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_JSONC_H
#define FF_JSONC_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    FF_J_NULL = 0,
    FF_J_BOOL,
    FF_J_INT,
    FF_J_STR,
    FF_J_ARR,
    FF_J_OBJ
} ff_jtype_t;

typedef struct ff_jval ff_jval_t;

typedef struct {
    char *key;
    ff_jval_t *val;
} ff_jpair_t;

struct ff_jval {
    ff_jtype_t type;
    int line;
    int bval;
    int64_t ival;
    char *sval;
    ff_jval_t **items;
    ff_jpair_t *pairs;
    size_t len;
    size_t cap;
};

ff_jval_t *ff_jsonc_parse(const char *text, const char *source_name,
                          char *err_buf, size_t err_sz);
void ff_jsonc_free(ff_jval_t *val);

#endif /* FF_JSONC_H */
