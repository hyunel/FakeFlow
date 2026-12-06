/*
 * logging.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_LOGGING_H
#define FF_LOGGING_H

#include "common.h"

int ff_log_setup(void);
void ff_log_cleanup(void);
void ff_log_msg(ff_log_level_t level, const char *file, unsigned long line,
                const char *fmt, ...);
void ff_log_raw(const char *fmt, ...);

#define FF_ERR(...)                                                       \
    do {                                                                  \
        if (g_ctx.cfg.log_level >= FF_LOG_ERROR)                          \
            ff_log_msg(FF_LOG_ERROR, __FILE__, __LINE__, __VA_ARGS__);    \
    } while (0)
#define FF_WARN(...)                                                      \
    do {                                                                  \
        if (g_ctx.cfg.log_level >= FF_LOG_WARN)                           \
            ff_log_msg(FF_LOG_WARN, __FILE__, __LINE__, __VA_ARGS__);     \
    } while (0)
#define FF_INFO(...)                                                      \
    do {                                                                  \
        if (g_ctx.cfg.log_level >= FF_LOG_INFO)                           \
            ff_log_msg(FF_LOG_INFO, __FILE__, __LINE__, __VA_ARGS__);     \
    } while (0)
#define FF_DBG(...)                                                       \
    do {                                                                  \
        if (g_ctx.cfg.log_level >= FF_LOG_DEBUG)                          \
            ff_log_msg(FF_LOG_DEBUG, __FILE__, __LINE__, __VA_ARGS__);    \
    } while (0)

#endif /* FF_LOGGING_H */
