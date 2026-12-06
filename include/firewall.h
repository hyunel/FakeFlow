/*
 * firewall.h - FakeFlow Netfilter (nftables / iptables) pipeline setup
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

#ifndef FF_FIREWALL_H
#define FF_FIREWALL_H

#include "common.h"

int ff_fw_setup(const ff_config_t *cfg);
void ff_fw_cleanup(const ff_config_t *cfg);
int ff_fw_is_iptables(void);

#endif /* FF_FIREWALL_H */
