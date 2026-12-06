/*
 * config.h - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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

#ifndef FF_CONFIG_H
#define FF_CONFIG_H

#include "common.h"

void ff_config_init_defaults(ff_config_t *cfg);
int ff_config_load_file(const char *path, ff_config_t *cfg);
int ff_config_load_string(const char *text, const char *source_name,
                          ff_config_t *cfg);
void ff_config_dump(const ff_config_t *cfg);

#endif /* FF_CONFIG_H */
