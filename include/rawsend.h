/*
 * rawsend.h - FakeFlow stateless packet handler & notrack raw injector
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

#ifndef FF_RAWSEND_H
#define FF_RAWSEND_H

#include "nfqueue.h"

int ff_rawsend_setup(void);
void ff_rawsend_cleanup(void);
void ff_rawsend_handle(ff_nfq_pkt_t *pkt, ff_verdict_t *out,
                       ff_accept_now_fn accept_now, void *accept_arg);

#endif /* FF_RAWSEND_H */
