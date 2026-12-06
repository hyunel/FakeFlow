/*
 * sysutil.c - FakeFlow (merged & refactored from FakeHTTP & FakeSIP)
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
#include "sysutil.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#include "common.h"
#include "logging.h"

int ff_sys_exec(char *const argv[], int silent, const char *stdin_data)
{
    int pipefd[2];
    int status, fd, i;
    pid_t pid;

    if (stdin_data) {
        if (pipe(pipefd) < 0) {
            FF_ERR("pipe() failed: %s", strerror(errno));
            return -1;
        }
    }

    pid = fork();
    if (pid < 0) {
        FF_ERR("fork() failed: %s", strerror(errno));
        if (stdin_data) {
            close(pipefd[0]);
            close(pipefd[1]);
        }
        return -1;
    }

    if (pid == 0) {
        fd = -1;
        if (silent) {
            fd = open("/dev/null", O_WRONLY);
            if (fd < 0) {
                _exit(EXIT_FAILURE);
            }
        } else if (g_ctx.log_fp && g_ctx.log_fp != stderr) {
            fd = fileno(g_ctx.log_fp);
        }

        if (fd >= 0) {
            if (dup2(fd, STDOUT_FILENO) < 0 || dup2(fd, STDERR_FILENO) < 0) {
                _exit(EXIT_FAILURE);
            }
            if (silent) {
                close(fd);
            }
        }

        if (stdin_data) {
            close(pipefd[1]);
            if (dup2(pipefd[0], STDIN_FILENO) < 0) {
                _exit(EXIT_FAILURE);
            }
            close(pipefd[0]);
        }

        execvp(argv[0], argv);
        if (!silent) {
            FF_ERR("execvp(%s) failed: %s", argv[0], strerror(errno));
        }
        _exit(EXIT_FAILURE);
    }

    if (stdin_data) {
        size_t len = strlen(stdin_data);
        size_t written = 0;
        close(pipefd[0]);
        while (written < len) {
            ssize_t n = write(pipefd[1], stdin_data + written, len - written);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                FF_ERR("write(pipe) failed: %s", strerror(errno));
                break;
            }
            written += (size_t) n;
        }
        close(pipefd[1]);
    }

    while (waitpid(pid, &status, 0) < 0) {
        if (errno == EINTR) {
            continue;
        }
        FF_ERR("waitpid() failed: %s", strerror(errno));
        return -1;
    }

    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }

    if (!silent) {
        FF_ERR("Command failed (exit=%d): %s",
               WIFEXITED(status) ? WEXITSTATUS(status) : -1, argv[0]);
        for (i = 1; argv[i]; i++) {
            ff_log_raw(" %s", argv[i]);
        }
        ff_log_raw("\n");
    }
    return -1;
}

static void on_signal(int sig)
{
    if (sig == SIGINT || sig == SIGTERM) {
        g_ctx.exit_flag = 1;
    }
}

int ff_sys_signal_setup(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGPIPE, &sa, NULL) < 0 ||
        sigaction(SIGHUP, &sa, NULL) < 0) {
        FF_ERR("sigaction(IGN) failed: %s", strerror(errno));
        return -1;
    }

    sa.sa_handler = on_signal;
    if (sigaction(SIGINT, &sa, NULL) < 0 ||
        sigaction(SIGTERM, &sa, NULL) < 0) {
        FF_ERR("sigaction(INT/TERM) failed: %s", strerror(errno));
        return -1;
    }

    return 0;
}

int ff_sys_kill_running(int sig)
{
    char self_path[PATH_MAX], proc_path[PATH_MAX], exe_path[PATH_MAX];
    DIR *dir;
    struct dirent *ent;
    pid_t self_pid = getpid();
    ssize_t len;
    int matched = 0, had_err = 0;

    len = readlink("/proc/self/exe", self_path, sizeof(self_path) - 1);
    if (len < 0) {
        FF_ERR("readlink(/proc/self/exe) failed: %s", strerror(errno));
        return -1;
    }
    self_path[len] = '\0';

    dir = opendir("/proc");
    if (!dir) {
        FF_ERR("opendir(/proc) failed: %s", strerror(errno));
        return -1;
    }

    while ((ent = readdir(dir)) != NULL) {
        char *endp = NULL;
        unsigned long pid_ul = strtoul(ent->d_name, &endp, 10);
        if (!ent->d_name[0] || !endp || *endp != '\0' || pid_ul <= 1) {
            continue;
        }
        pid_t pid = (pid_t) pid_ul;
        if (pid == self_pid) {
            continue;
        }

        if (snprintf(exe_path, sizeof(exe_path), "/proc/%s/exe",
                     ent->d_name) >= (int) sizeof(exe_path)) {
            continue;
        }
        len = readlink(exe_path, proc_path, sizeof(proc_path) - 1);
        if (len < 0) {
            continue;
        }
        proc_path[len] = '\0';

        if (strcmp(self_path, proc_path) == 0) {
            matched = 1;
            if (sig > 0 && kill(pid, sig) < 0) {
                FF_ERR("kill(%ld) failed: %s", (long) pid, strerror(errno));
                had_err = 1;
            }
        }
    }

    closedir(dir);
    return (matched && !had_err) ? 0 : -1;
}
