/*
 * logging.c - FakeFlow rate-limited logger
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
#include "logging.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

static const char *level_str(ff_log_level_t level)
{
    switch (level) {
        case FF_LOG_ERROR:
            return "ERR ";
        case FF_LOG_WARN:
            return "WARN";
        case FF_LOG_INFO:
            return "INFO";
        case FF_LOG_DEBUG:
            return "DBG ";
        default:
            return "LOG ";
    }
}

static const char *base_name(const char *path)
{
    const char *p = strrchr(path, '/');
    if (p) {
        return p + 1;
    }
    p = strrchr(path, '\\');
    return p ? p + 1 : path;
}

int ff_log_setup(void)
{
    if (g_ctx.cfg.log_file[0] != '\0') {
        g_ctx.log_fp = fopen(g_ctx.cfg.log_file, "a");
        if (!g_ctx.log_fp) {
            g_ctx.log_fp = stderr;
            FF_ERR("fopen(%s) failed: %s", g_ctx.cfg.log_file,
                   strerror(errno));
            return -1;
        }
        (void) setvbuf(g_ctx.log_fp, NULL, _IOLBF, 0);
    } else {
        g_ctx.log_fp = stderr;
    }
    return 0;
}

void ff_log_cleanup(void)
{
    if (g_ctx.log_fp && g_ctx.log_fp != stderr && g_ctx.log_fp != stdout) {
        fflush(g_ctx.log_fp);
        fclose(g_ctx.log_fp);
    }
    g_ctx.log_fp = stderr;
}

void ff_log_msg(ff_log_level_t level, const char *file, unsigned long line,
                const char *fmt, ...)
{
    static time_t last_sec = 0;
    static char cached_ts[32] = "1970-01-01 00:00:00";
    va_list args;
    time_t now;
    FILE *fp = g_ctx.log_fp ? g_ctx.log_fp : stderr;

    if (level > g_ctx.cfg.log_level) {
        return;
    }

    now = time(NULL);
    if (now != last_sec) {
        struct tm tm_buf;
        localtime_r(&now, &tm_buf);
        strftime(cached_ts, sizeof(cached_ts), "%Y-%m-%d %H:%M:%S", &tm_buf);
        last_sec = now;
    }

    fprintf(fp, "%s [%s] [%s:%lu] ", cached_ts, level_str(level),
            base_name(file), line);
    va_start(args, fmt);
    vfprintf(fp, fmt, args);
    va_end(args);
    fputc('\n', fp);
    if (level <= FF_LOG_WARN) {
        fflush(fp);
    }
}

void ff_log_raw(const char *fmt, ...)
{
    va_list args;
    FILE *fp = g_ctx.log_fp ? g_ctx.log_fp : stderr;

    va_start(args, fmt);
    vfprintf(fp, fmt, args);
    va_end(args);
    fflush(fp);
}
