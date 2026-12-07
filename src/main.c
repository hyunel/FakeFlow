/*
 * main.c - FakeFlow (Netfilter-native TCP/UDP DPI-aware Obfuscator)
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
#include <errno.h>
#include <inttypes.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>

#include "common.h"
#include "config.h"
#include "decoy.h"
#include "firewall.h"
#include "logging.h"
#include "netutil.h"
#include "nfqueue.h"
#include "rawsend.h"
#include "sysutil.h"

#ifndef VERSION
#define VERSION "dev"
#endif

ff_context_t g_ctx;

static void print_usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s -c <config_file> [options]\n"
            "\n"
            "Options:\n"
            "  -c <file>   Path to configuration file (required)\n"
            "  -t          Validate configuration and exit\n"
            "  -d          Run in background as a daemon\n"
            "  -k          Stop running instance (SIGTERM)\n"
            "  -v          Enable debug logging\n"
            "  -h          Show this help\n"
            "\n"
            "FakeFlow v" VERSION
            " (Netfilter-native TCP/UDP DPI-aware Obfuscator, GPLv3)\n",
            prog);
}

int main(int argc, char *argv[])
{
    const char *cfg_path = NULL;
    int opt, test_only = 0, daemon_flag = 0, kill_flag = 0, verbose = 0;
    int exitcode = EXIT_FAILURE;

    memset(&g_ctx, 0, sizeof(g_ctx));
    g_ctx.log_fp = stderr;
    ff_config_init_defaults(&g_ctx.cfg);

    while ((opt = getopt(argc, argv, "c:tdkvh")) != -1) {
        switch (opt) {
            case 'c':
                cfg_path = optarg;
                break;
            case 't':
                test_only = 1;
                break;
            case 'd':
                daemon_flag = 1;
                break;
            case 'k':
                kill_flag = 1;
                break;
            case 'v':
                verbose = 1;
                break;
            case 'h':
                print_usage(argv[0]);
                return EXIT_SUCCESS;
            default:
                print_usage(argv[0]);
                return EXIT_FAILURE;
        }
    }

    if (kill_flag) {
        return ff_sys_kill_running(SIGTERM) == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }

    if (!cfg_path) {
        print_usage(argv[0]);
        return EXIT_FAILURE;
    }

    ff_net_rand_seed(0);

    if (ff_config_load_file(cfg_path, &g_ctx.cfg) < 0) {
        return EXIT_FAILURE;
    }
    if (verbose) {
        g_ctx.cfg.log_level = FF_LOG_DEBUG;
    }

    if (ff_decoy_setup_all(&g_ctx.cfg) < 0) {
        return EXIT_FAILURE;
    }

    if (test_only) {
        if (g_ctx.cfg.log_level < FF_LOG_INFO) {
            g_ctx.cfg.log_level = FF_LOG_INFO;
        }
        ff_config_dump(&g_ctx.cfg);
        FF_INFO("Configuration '%s' is valid.", cfg_path);
        return EXIT_SUCCESS;
    }

    if (daemon_flag) {
        if (g_ctx.cfg.log_file[0] == '\0') {
            g_ctx.cfg.log_level = FF_LOG_ERROR;
        }
    }

    /* Open the log before daemon() chdirs to / so relative paths work */
    if (ff_log_setup() < 0) {
        return EXIT_FAILURE;
    }

    if (daemon_flag && daemon(0, 0) < 0) {
        FF_ERR("daemon() failed: %s", strerror(errno));
        ff_log_cleanup();
        return EXIT_FAILURE;
    }

    /* Before any firewall change, so SIGTERM during setup still cleans up */
    if (ff_sys_signal_setup() < 0) {
        goto clean_log;
    }

    FF_INFO("FakeFlow v" VERSION " starting (config=%s)", cfg_path);
    ff_config_dump(&g_ctx.cfg);

    if (ff_rawsend_setup() < 0) {
        goto clean_log;
    }
    if (ff_nfq_setup() < 0) {
        goto clean_raw;
    }
    if (ff_fw_setup(&g_ctx.cfg) < 0) {
        goto clean_nfq;
    }

    (void) setpriority(PRIO_PROCESS, getpid(), -10);

    FF_INFO("Ready. Processing NFQUEUE %" PRIu32 "...", g_ctx.cfg.nfq_num);
    if (ff_nfq_loop() == 0) {
        exitcode = EXIT_SUCCESS;
    }

    FF_INFO("Shutting down cleanly...");

    ff_fw_cleanup(&g_ctx.cfg);
clean_nfq:
    ff_nfq_cleanup();
clean_raw:
    ff_rawsend_cleanup();
clean_log:
    ff_log_cleanup();
    return exitcode;
}
