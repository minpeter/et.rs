#if defined(__APPLE__)
#define _DARWIN_C_SOURCE
#else
#define _GNU_SOURCE
#endif

#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#if defined(__linux__)
#include <lastlog.h>
#endif

#if defined(__APPLE__)
#include <crt_externs.h>
#include <mach-o/dyld.h>
#endif

#define ET_BIN_POLL_IN 1
#define ET_BIN_POLL_OUT 2
#define ET_BIN_POLL_HUP 4
#define ET_BIN_POLL_ERR 8
#define ET_BIN_POLL_NVAL 16

#define ET_BIN_SIG_INT 1
#define ET_BIN_SIG_TERM 2
#define ET_BIN_SIG_WINCH 4
#define ET_BIN_SIG_HUP 8

static int g_sig_pipe[2] = {-1, -1};
static volatile sig_atomic_t g_sig_flags = 0;

static int copy_cstr(const uint8_t *src, size_t len, char *dst, size_t cap) {
    if (len + 1 > cap) {
        return -ENAMETOOLONG;
    }
    if (len > 0) {
        if (memchr(src, 0, len) != NULL) {
            return -EINVAL;
        }
        memcpy(dst, src, len);
    }
    dst[len] = '\0';
    return 0;
}

static void set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

static void set_nonblock_fd(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
}

static void et_bin_sig_handler(int sig) {
    int saved = errno;
    int bit = 0;
    if (sig == SIGINT) {
        bit = ET_BIN_SIG_INT;
    } else if (sig == SIGTERM) {
        bit = ET_BIN_SIG_TERM;
    } else if (sig == SIGWINCH) {
        bit = ET_BIN_SIG_WINCH;
    } else if (sig == SIGHUP) {
        bit = ET_BIN_SIG_HUP;
    }
    if (bit != 0) {
        g_sig_flags |= bit;
        if (g_sig_pipe[1] >= 0) {
            uint8_t b = (uint8_t)bit;
            ssize_t _w = write(g_sig_pipe[1], &b, 1);
            (void)_w;
        }
    }
    errno = saved;
}

int32_t et_bin_ignore_sigpipe(void) {
    signal(SIGPIPE, SIG_IGN);
    return 0;
}

int32_t et_bin_signals_init(int32_t handle_int_term, int32_t handle_winch, int32_t handle_hup) {
    signal(SIGPIPE, SIG_IGN);
    if (g_sig_pipe[0] < 0) {
        if (pipe(g_sig_pipe) != 0) {
            return -errno;
        }
        set_cloexec(g_sig_pipe[0]);
        set_cloexec(g_sig_pipe[1]);
        set_nonblock_fd(g_sig_pipe[0]);
        set_nonblock_fd(g_sig_pipe[1]);
    }
    g_sig_flags = 0;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = et_bin_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = SA_RESTART;

    if (handle_int_term != 0) {
        (void)sigaction(SIGINT, &sa, NULL);
        (void)sigaction(SIGTERM, &sa, NULL);
    }
    if (handle_winch != 0) {
        (void)sigaction(SIGWINCH, &sa, NULL);
    }
    if (handle_hup != 0) {
        (void)sigaction(SIGHUP, &sa, NULL);
    }
    return g_sig_pipe[0];
}

int32_t et_bin_signals_take_flags(void) {
    if (g_sig_pipe[0] >= 0) {
        uint8_t drain[64];
        for (;;) {
            ssize_t n = read(g_sig_pipe[0], drain, sizeof(drain));
            if (n <= 0) {
                break;
            }
        }
    }
    int32_t flags = (int32_t)g_sig_flags;
    g_sig_flags = 0;
    return flags;
}

int32_t et_bin_argv0(uint8_t *out, size_t cap, size_t *out_len) {
    *out_len = 0;
#if defined(__APPLE__)
    char ***argvp = _NSGetArgv();
    if (argvp == NULL || *argvp == NULL || (*argvp)[0] == NULL) {
        return -ENOENT;
    }
    const char *arg0 = (*argvp)[0];
    size_t n = strlen(arg0);
    if (n > cap) {
        n = cap;
    }
    if (n > 0) {
        memcpy(out, arg0, n);
    }
    *out_len = n;
    return 0;
#else
    int fd = open("/proc/self/cmdline", O_RDONLY);
    if (fd < 0) {
        return -errno;
    }
    size_t total = 0;
    while (total < cap) {
        ssize_t n = read(fd, out + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (n == 0) {
            break;
        }
        const void *nul = memchr(out + total, 0, (size_t)n);
        if (nul != NULL) {
            total = (size_t)((const uint8_t *)nul - out);
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    *out_len = total;
    return 0;
#endif
}

int32_t et_bin_self_exe(uint8_t *out, size_t cap, size_t *out_len) {
    *out_len = 0;
#if defined(__APPLE__)
    char raw[4096];
    uint32_t size = (uint32_t)sizeof(raw);
    if (_NSGetExecutablePath(raw, &size) != 0) {
        return -ENAMETOOLONG;
    }
    char resolved[4096];
    const char *src = realpath(raw, resolved) != NULL ? resolved : raw;
    size_t n = strlen(src);
    if (n > cap) {
        return -ERANGE;
    }
    memcpy(out, src, n);
    *out_len = n;
    return 0;
#else
    char resolved[4096];
    ssize_t n = readlink("/proc/self/exe", resolved, sizeof(resolved) - 1);
    if (n < 0) {
        return -errno;
    }
    resolved[n] = '\0';
    if ((size_t)n > cap) {
        return -ERANGE;
    }
    memcpy(out, resolved, (size_t)n);
    *out_len = (size_t)n;
    return 0;
#endif
}

int32_t et_bin_getpid(void) {
    return (int32_t)getpid();
}

uint32_t et_bin_geteuid(void) {
    return (uint32_t)geteuid();
}

uint32_t et_bin_getegid(void) {
    return (uint32_t)getegid();
}

int32_t et_bin_setsid(void) {
    pid_t rc = setsid();
    if (rc < 0) {
        return -errno;
    }
    return (int32_t)rc;
}

int64_t et_bin_unix_secs(void) {
    return (int64_t)time(NULL);
}

void et_bin_sleep_ms(uint32_t ms) {
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)(ms % 1000U) * 1000000L;
    while (nanosleep(&req, &req) != 0 && errno == EINTR) {
    }
}

int32_t et_bin_tty_termios_size(void) {
    return (int32_t)sizeof(struct termios);
}

int32_t et_bin_tty_enter_raw(int32_t fd, uint8_t *saved, size_t saved_cap) {
    if (saved_cap < sizeof(struct termios)) {
        return -ERANGE;
    }
    struct termios orig;
    if (tcgetattr(fd, &orig) != 0) {
        return -errno;
    }
    memcpy(saved, &orig, sizeof(orig));
    struct termios raw = orig;
    cfmakeraw(&raw);
    raw.c_cc[VMIN] = 1;
    raw.c_cc[VTIME] = 0;
    if (tcsetattr(fd, TCSANOW, &raw) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_tty_restore(int32_t fd, const uint8_t *saved, size_t saved_len) {
    if (saved_len < sizeof(struct termios)) {
        return -EINVAL;
    }
    struct termios orig;
    memcpy(&orig, saved, sizeof(orig));
    if (tcsetattr(fd, TCSANOW, &orig) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_tty_winsize(
    int32_t fd,
    uint16_t *rows,
    uint16_t *cols,
    uint16_t *xpixel,
    uint16_t *ypixel
) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(fd, TIOCGWINSZ, &ws) != 0) {
        return -errno;
    }
    *rows = ws.ws_row;
    *cols = ws.ws_col;
    *xpixel = ws.ws_xpixel;
    *ypixel = ws.ws_ypixel;
    return 0;
}

int32_t et_bin_redirect_stdio_devnull(void) {
    int fd = open("/dev/null", O_RDWR);
    if (fd < 0) {
        return -errno;
    }
    (void)dup2(fd, STDIN_FILENO);
    (void)dup2(fd, STDOUT_FILENO);
    (void)dup2(fd, STDERR_FILENO);
    if (fd > STDERR_FILENO) {
        close(fd);
    }
    return 0;
}

int32_t et_bin_close_inherited_fds(int32_t keep_max) {
    long max_fd = sysconf(_SC_OPEN_MAX);
    if (max_fd < 0 || max_fd > 4096) {
        max_fd = 1024;
    }
    int start = keep_max >= 3 ? keep_max + 1 : 3;
    for (int fd = start; fd < (int)max_fd; fd++) {
        (void)close(fd);
    }
    return 0;
}

int32_t et_bin_spawn_exec(
    const uint8_t *argv_nul,
    size_t argv_len,
    int32_t stdin_mode,
    int32_t stdout_mode,
    int32_t stderr_mode,
    int32_t detach_setsid,
    int32_t *out_stdin_fd,
    int32_t *out_stdout_fd,
    int32_t *out_stderr_fd,
    int32_t *out_pid
) {
    *out_stdin_fd = -1;
    *out_stdout_fd = -1;
    *out_stderr_fd = -1;
    *out_pid = -1;

    if (argv_len == 0) {
        return -EINVAL;
    }

    char *copy = (char *)malloc(argv_len + 1);
    if (copy == NULL) {
        return -ENOMEM;
    }
    memcpy(copy, argv_nul, argv_len);
    copy[argv_len] = '\0';

    size_t count = 0;
    size_t pos = 0;
    while (pos < argv_len) {
        count++;
        size_t slen = strlen(copy + pos);
        pos += slen + 1;
    }
    if (count == 0) {
        free(copy);
        return -EINVAL;
    }

    char **argv = (char **)malloc((count + 1) * sizeof(char *));
    if (argv == NULL) {
        free(copy);
        return -ENOMEM;
    }
    pos = 0;
    for (size_t i = 0; i < count; i++) {
        argv[i] = copy + pos;
        pos += strlen(argv[i]) + 1;
    }
    argv[count] = NULL;

    int in_p[2] = {-1, -1};
    int out_p[2] = {-1, -1};
    int err_p[2] = {-1, -1};

    if (stdin_mode == 2 && pipe(in_p) != 0) {
        int e = errno;
        free(argv);
        free(copy);
        return -e;
    }
    if (stdout_mode == 2 && pipe(out_p) != 0) {
        int e = errno;
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        free(argv);
        free(copy);
        return -e;
    }
    if (stderr_mode == 2 && pipe(err_p) != 0) {
        int e = errno;
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        free(argv);
        free(copy);
        return -e;
    }

    if (in_p[1] >= 0) set_cloexec(in_p[1]);
    if (out_p[0] >= 0) set_cloexec(out_p[0]);
    if (err_p[0] >= 0) set_cloexec(err_p[0]);

    pid_t pid = fork();
    if (pid < 0) {
        int e = errno;
        if (in_p[0] >= 0) { close(in_p[0]); close(in_p[1]); }
        if (out_p[0] >= 0) { close(out_p[0]); close(out_p[1]); }
        if (err_p[0] >= 0) { close(err_p[0]); close(err_p[1]); }
        free(argv);
        free(copy);
        return -e;
    }

    if (pid == 0) {
        if (detach_setsid != 0) {
            (void)setsid();
        }
        int devnull = -1;
        if (stdin_mode == 1 || stdout_mode == 1 || stderr_mode == 1) {
            devnull = open("/dev/null", O_RDWR);
        }
        if (stdin_mode == 2) {
            (void)dup2(in_p[0], STDIN_FILENO);
            close(in_p[0]);
            close(in_p[1]);
        } else if (stdin_mode == 1 && devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
        }
        if (stdout_mode == 2) {
            (void)dup2(out_p[1], STDOUT_FILENO);
            close(out_p[0]);
            close(out_p[1]);
        } else if (stdout_mode == 1 && devnull >= 0) {
            (void)dup2(devnull, STDOUT_FILENO);
        }
        if (stderr_mode == 2) {
            (void)dup2(err_p[1], STDERR_FILENO);
            close(err_p[0]);
            close(err_p[1]);
        } else if (stderr_mode == 1 && devnull >= 0) {
            (void)dup2(devnull, STDERR_FILENO);
        }
        if (devnull > STDERR_FILENO) {
            close(devnull);
        }

        signal(SIGPIPE, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGTERM, SIG_DFL);
        signal(SIGHUP, SIG_DFL);
        signal(SIGWINCH, SIG_DFL);

        execvp(argv[0], argv);
        _exit(127);
    }

    free(argv);
    free(copy);
    if (in_p[0] >= 0) close(in_p[0]);
    if (out_p[1] >= 0) close(out_p[1]);
    if (err_p[1] >= 0) close(err_p[1]);

    *out_stdin_fd = in_p[1];
    *out_stdout_fd = out_p[0];
    *out_stderr_fd = err_p[0];
    *out_pid = (int32_t)pid;
    return 0;
}

int32_t et_bin_waitpid(int32_t pid, int32_t nohang, int32_t *out_exited, int32_t *out_code) {
    *out_exited = 0;
    *out_code = 0;
    int status = 0;
    int flags = nohang != 0 ? WNOHANG : 0;
    for (;;) {
        pid_t rc = waitpid((pid_t)pid, &status, flags);
        if (rc == 0) {
            return 0;
        }
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -errno;
        }
        *out_exited = 1;
        if (WIFEXITED(status)) {
            *out_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            *out_code = 128 + WTERMSIG(status);
        } else {
            *out_code = 1;
        }
        return 0;
    }
}

int32_t et_bin_kill(int32_t pid, int32_t sig) {
    if (kill((pid_t)pid, sig) != 0) {
        return -errno;
    }
    return 0;
}

static short to_native_events(int16_t mask) {
    short ev = 0;
    if ((mask & ET_BIN_POLL_IN) != 0) ev |= POLLIN;
    if ((mask & ET_BIN_POLL_OUT) != 0) ev |= POLLOUT;
    return ev;
}

static int16_t from_native_revents(short rev) {
    int16_t mask = 0;
    if ((rev & POLLIN) != 0) mask |= ET_BIN_POLL_IN;
    if ((rev & POLLOUT) != 0) mask |= ET_BIN_POLL_OUT;
    if ((rev & POLLHUP) != 0) mask |= ET_BIN_POLL_HUP;
    if ((rev & POLLERR) != 0) mask |= ET_BIN_POLL_ERR;
    if ((rev & POLLNVAL) != 0) mask |= ET_BIN_POLL_NVAL;
    return mask;
}

int32_t et_bin_poll_many(
    const int32_t *fds,
    const int16_t *evs,
    int16_t *revs,
    size_t count,
    int32_t timeout_ms
) {
    if (count == 0) {
        if (timeout_ms > 0) {
            et_bin_sleep_ms((uint32_t)timeout_ms);
        }
        return 0;
    }
    struct pollfd stack_pfds[32];
    struct pollfd *pfds = stack_pfds;
    if (count > 32) {
        pfds = (struct pollfd *)malloc(count * sizeof(struct pollfd));
        if (pfds == NULL) {
            return -ENOMEM;
        }
    }
    for (size_t i = 0; i < count; i++) {
        if (fds[i] < 0 || evs[i] == 0) {
            pfds[i].fd = -1;
            pfds[i].events = 0;
        } else {
            pfds[i].fd = fds[i];
            pfds[i].events = to_native_events(evs[i]);
        }
        pfds[i].revents = 0;
    }
    int rc = poll(pfds, (nfds_t)count, timeout_ms);
    int err = errno;
    if (rc >= 0) {
        for (size_t i = 0; i < count; i++) {
            revs[i] = from_native_revents(pfds[i].revents);
        }
    } else if (err == EINTR) {
        for (size_t i = 0; i < count; i++) {
            revs[i] = 0;
        }
        rc = 0;
    }
    if (pfds != stack_pfds) {
        free(pfds);
    }
    return rc >= 0 ? rc : -err;
}

int32_t et_bin_tcp_connect(
    const uint8_t *host_bytes,
    size_t host_len,
    uint16_t port,
    int32_t timeout_ms
) {
    char host[512];
    int rc = copy_cstr(host_bytes, host_len, host, sizeof(host));
    if (rc < 0) {
        return rc;
    }
    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%u", (unsigned)port);

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo *res = NULL;
    int gai = getaddrinfo(host, port_str, &hints, &res);
    if (gai != 0 || res == NULL) {
        return -EHOSTUNREACH;
    }

    int last_err = ECONNREFUSED;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        int fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) {
            last_err = errno;
            continue;
        }
        set_cloexec(fd);
        int flags = fcntl(fd, F_GETFL);
        if (flags >= 0) {
            (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
        }
        int crc = connect(fd, ai->ai_addr, ai->ai_addrlen);
        if (crc != 0 && errno != EINPROGRESS) {
            last_err = errno;
            close(fd);
            continue;
        }
        if (crc != 0) {
            struct pollfd pfd;
            pfd.fd = fd;
            pfd.events = POLLOUT;
            pfd.revents = 0;
            int prc = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 5000);
            if (prc <= 0) {
                last_err = prc == 0 ? ETIMEDOUT : errno;
                close(fd);
                continue;
            }
            int so_err = 0;
            socklen_t slen = sizeof(so_err);
            if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
                last_err = so_err != 0 ? so_err : errno;
                close(fd);
                continue;
            }
        }
        if (flags >= 0) {
            (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
        }
        int one = 1;
        (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        freeaddrinfo(res);
        return fd;
    }

    freeaddrinfo(res);
    return -last_err;
}

int32_t et_bin_write_file_mode(
    const uint8_t *path_bytes,
    size_t path_len,
    const uint8_t *data,
    size_t data_len,
    uint32_t mode
) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, (mode_t)mode);
    if (fd < 0) {
        return -errno;
    }
    (void)fchmod(fd, (mode_t)mode);
    size_t off = 0;
    while (off < data_len) {
        ssize_t n = write(fd, data + off, data_len - off);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        off += (size_t)n;
    }
    close(fd);
    return 0;
}

int32_t et_bin_chmod(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (chmod(path, (mode_t)mode) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_unlink(const uint8_t *path_bytes, size_t path_len) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (unlink(path) != 0 && errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_lstat_info(
    const uint8_t *path_bytes,
    size_t path_len,
    int32_t *out_type,
    uint32_t *out_uid,
    uint32_t *out_mode,
    uint64_t *out_dev,
    uint64_t *out_ino,
    uint64_t *out_nlink
) {
    *out_type = 0;
    *out_uid = 0;
    *out_mode = 0;
    *out_dev = 0;
    *out_ino = 0;
    *out_nlink = 0;
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    struct stat st;
    if (lstat(path, &st) != 0) {
        return -errno;
    }
    if (S_ISREG(st.st_mode)) {
        *out_type = 1;
    } else if (S_ISDIR(st.st_mode)) {
        *out_type = 2;
    } else if (S_ISLNK(st.st_mode)) {
        *out_type = 3;
    } else if (S_ISSOCK(st.st_mode)) {
        *out_type = 4;
    } else {
        *out_type = 5;
    }
    *out_uid = (uint32_t)st.st_uid;
    *out_mode = (uint32_t)(st.st_mode & 07777U);
    *out_dev = (uint64_t)st.st_dev;
    *out_ino = (uint64_t)st.st_ino;
    *out_nlink = (uint64_t)st.st_nlink;
    return 0;
}

int32_t et_bin_mkdir_mode(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (mkdir(path, (mode_t)mode) != 0) {
        return -errno;
    }
    if (chmod(path, (mode_t)mode) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_rmdir(const uint8_t *path_bytes, size_t path_len) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    if (rmdir(path) != 0 && errno != ENOENT) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_symlink(
    const uint8_t *target_bytes,
    size_t target_len,
    const uint8_t *link_bytes,
    size_t link_len
) {
    char target[1024];
    char linkp[1024];
    int rc = copy_cstr(target_bytes, target_len, target, sizeof(target));
    if (rc < 0) {
        return rc;
    }
    rc = copy_cstr(link_bytes, link_len, linkp, sizeof(linkp));
    if (rc < 0) {
        return rc;
    }
    if (symlink(target, linkp) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_rename(
    const uint8_t *old_bytes,
    size_t old_len,
    const uint8_t *new_bytes,
    size_t new_len
) {
    char oldp[1024];
    char newp[1024];
    int rc = copy_cstr(old_bytes, old_len, oldp, sizeof(oldp));
    if (rc < 0) {
        return rc;
    }
    rc = copy_cstr(new_bytes, new_len, newp, sizeof(newp));
    if (rc < 0) {
        return rc;
    }
    if (rename(oldp, newp) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_flock_open(const uint8_t *path_bytes, size_t path_len) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int flags = O_RDWR | O_CREAT | O_NOFOLLOW;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, 0600);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        int err = errno != 0 ? errno : EINVAL;
        close(fd);
        return -err;
    }
    while (flock(fd, LOCK_EX) != 0) {
        if (errno == EINTR) {
            continue;
        }
        int err = errno;
        close(fd);
        return -err;
    }
    return fd;
}

int32_t et_bin_peer_uid(int32_t sock_fd, uint32_t *out_uid) {
    *out_uid = 0;
#if defined(__linux__)
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(sock_fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0) {
        return -errno;
    }
    *out_uid = (uint32_t)cred.uid;
    return 0;
#elif defined(__APPLE__)
    uid_t uid = 0;
    gid_t gid = 0;
    if (getpeereid(sock_fd, &uid, &gid) != 0) {
        return -errno;
    }
    *out_uid = (uint32_t)uid;
    return 0;
#else
    (void)sock_fd;
    return -ENOSYS;
#endif
}

int32_t et_bin_unix_listen(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (path_len == 0 || path_len >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    if (memchr(path_bytes, 0, path_len) != NULL) {
        return -EINVAL;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_bytes, path_len);
    addr.sun_path[path_len] = '\0';

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);

    mode_t prev_mask = umask(0077);
    int brc = bind(fd, (struct sockaddr *)&addr, sizeof(addr));
    int bind_err = errno;
    (void)umask(prev_mask);
    if (brc != 0) {
        close(fd);
        return -bind_err;
    }
    if (chmod(addr.sun_path, (mode_t)mode) != 0) {
        int err = errno;
        close(fd);
        (void)unlink(addr.sun_path);
        return -err;
    }
    if (listen(fd, 64) != 0) {
        int err = errno;
        close(fd);
        (void)unlink(addr.sun_path);
        return -err;
    }
    set_nonblock_fd(fd);
    return fd;
}

int32_t et_bin_unix_accept(int32_t listen_fd) {
    for (;;) {
        int fd = accept(listen_fd, NULL, NULL);
        if (fd >= 0) {
            set_cloexec(fd);
            return fd;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

int32_t et_bin_unix_connect(
    const uint8_t *path_bytes,
    size_t path_len,
    int32_t timeout_ms
) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    if (path_len == 0 || path_len >= sizeof(addr.sun_path)) {
        return -ENAMETOOLONG;
    }
    if (memchr(path_bytes, 0, path_len) != NULL) {
        return -EINVAL;
    }
    addr.sun_family = AF_UNIX;
    memcpy(addr.sun_path, path_bytes, path_len);
    addr.sun_path[path_len] = '\0';

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);
    int flags = fcntl(fd, F_GETFL);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
    int crc = connect(fd, (struct sockaddr *)&addr, sizeof(addr));
    if (crc != 0 && errno != EINPROGRESS && errno != EAGAIN) {
        int err = errno;
        close(fd);
        return -err;
    }
    if (crc != 0) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLOUT;
        pfd.revents = 0;
        int prc = poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 5000);
        if (prc <= 0) {
            int err = prc == 0 ? ETIMEDOUT : errno;
            close(fd);
            return -err;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) != 0 || so_err != 0) {
            int err = so_err != 0 ? so_err : errno;
            close(fd);
            return -err;
        }
    }
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }
    return fd;
}

int32_t et_bin_socketpair(int32_t *out_a, int32_t *out_b) {
    *out_a = -1;
    *out_b = -1;
    int sv[2] = {-1, -1};
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
        return -errno;
    }
    set_cloexec(sv[0]);
    set_cloexec(sv[1]);
    *out_a = sv[0];
    *out_b = sv[1];
    return 0;
}

int32_t et_bin_send_fd_mux(int32_t sock_fd, int32_t fd_to_send) {
    uint8_t nul = 0;
    struct iovec iov;
    iov.iov_base = &nul;
    iov.iov_len = 1;

    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    int sfd = (int)fd_to_send;
    memcpy(CMSG_DATA(cmsg), &sfd, sizeof(int));

    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags |= MSG_NOSIGNAL;
#endif
    for (;;) {
        ssize_t n = sendmsg(sock_fd, &msg, send_flags);
        if (n > 0) {
            return 0;
        }
        if (n == 0) {
            return -EPIPE;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
}

int32_t et_bin_recv_fd_mux(int32_t sock_fd, int32_t *out_fd) {
    *out_fd = -1;
    uint8_t dummy = 0;
    struct iovec iov;
    iov.iov_base = &dummy;
    iov.iov_len = 1;

    union {
        char buf[CMSG_SPACE(sizeof(int) * 4)];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));

    struct msghdr msg;
    memset(&msg, 0, sizeof(msg));
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg_buf.buf;
    msg.msg_controllen = sizeof(cmsg_buf.buf);

    int flags = 0;
#ifdef MSG_CMSG_CLOEXEC
    flags |= MSG_CMSG_CLOEXEC;
#endif
    ssize_t n = 0;
    for (;;) {
        n = recvmsg(sock_fd, &msg, flags);
        if (n >= 0) {
            break;
        }
        if (errno == EINTR) {
            continue;
        }
        return -errno;
    }
    if (n == 0) {
        return 0;
    }
    int received = -1;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t dlen = cmsg->cmsg_len >= CMSG_LEN(0)
                ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0))
                : 0;
            size_t count = dlen / sizeof(int);
            const unsigned char *ptr = CMSG_DATA(cmsg);
            for (size_t i = 0; i < count; i++) {
                int fd = -1;
                memcpy(&fd, ptr + i * sizeof(int), sizeof(int));
                if (received < 0) {
                    received = fd;
                    set_cloexec(received);
                } else if (fd >= 0) {
                    close(fd);
                }
            }
        }
    }
    if (received < 0) {
        return -EPROTO;
    }
    *out_fd = (int32_t)received;
    return 1;
}

int32_t et_bin_open_devnull(int32_t write_only) {
    int flags = write_only != 0 ? O_WRONLY : O_RDONLY;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open("/dev/null", flags);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);
    return fd;
}

int32_t et_bin_setenv(
    const uint8_t *key_bytes,
    size_t key_len,
    const uint8_t *val_bytes,
    size_t val_len
) {
    char key[256];
    char val[2048];
    int rc = copy_cstr(key_bytes, key_len, key, sizeof(key));
    if (rc < 0) {
        return rc;
    }
    rc = copy_cstr(val_bytes, val_len, val, sizeof(val));
    if (rc < 0) {
        return rc;
    }
    if (setenv(key, val, 1) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_unsetenv(const uint8_t *key_bytes, size_t key_len) {
    char key[256];
    int rc = copy_cstr(key_bytes, key_len, key, sizeof(key));
    if (rc < 0) {
        return rc;
    }
    if (unsetenv(key) != 0) {
        return -errno;
    }
    return 0;
}

int32_t et_bin_read_regular_nonblock(
    const uint8_t *path_bytes,
    size_t path_len,
    uint8_t *out,
    size_t cap,
    size_t *out_len
) {
    *out_len = 0;
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    size_t total = 0;
    while (total < cap) {
        ssize_t n = read(fd, out + total, cap - total);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            int err = errno;
            close(fd);
            return -err;
        }
        if (n == 0) {
            break;
        }
        total += (size_t)n;
    }
    close(fd);
    *out_len = total;
    return 0;
}

int32_t et_bin_list_dir_nul(
    const uint8_t *path_bytes,
    size_t path_len,
    uint8_t *out,
    size_t cap,
    size_t *out_len
) {
    *out_len = 0;
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    DIR *dir = opendir(path);
    if (dir == NULL) {
        return -errno;
    }
    size_t off = 0;
    struct dirent *ent = NULL;
    while ((ent = readdir(dir)) != NULL) {
        if (strcmp(ent->d_name, ".") == 0 || strcmp(ent->d_name, "..") == 0) {
            continue;
        }
        size_t n = strlen(ent->d_name);
        if (off + n + 1 > cap) {
            break;
        }
        memcpy(out + off, ent->d_name, n);
        off += n;
        out[off++] = 0;
    }
    closedir(dir);
    *out_len = off;
    return 0;
}

int32_t et_bin_read_lastlog(
    const uint8_t *path_bytes,
    size_t path_len,
    uint32_t uid,
    uint8_t *out,
    size_t cap,
    size_t *out_len
) {
    *out_len = 0;
#if defined(__linux__)
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int flags = O_RDONLY | O_NONBLOCK;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags);
    if (fd < 0) {
        return -errno;
    }
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -EINVAL;
    }
    struct lastlog rec;
    memset(&rec, 0, sizeof(rec));
    off_t offset = (off_t)((uint64_t)uid * (uint64_t)sizeof(rec));
    ssize_t n = pread(fd, &rec, sizeof(rec), offset);
    close(fd);
    if (n != (ssize_t)sizeof(rec) || rec.ll_time == 0) {
        return 0;
    }
    time_t ts = (time_t)rec.ll_time;
    struct tm tm_buf;
    if (localtime_r(&ts, &tm_buf) == NULL) {
        return 0;
    }
    char time_str[64];
    if (strftime(time_str, sizeof(time_str), "%a %b %e %T %Y", &tm_buf) == 0) {
        return 0;
    }
    char host[UT_HOSTSIZE + 1];
    char line[UT_LINESIZE + 1];
    memcpy(host, rec.ll_host, UT_HOSTSIZE);
    host[UT_HOSTSIZE] = '\0';
    memcpy(line, rec.ll_line, UT_LINESIZE);
    line[UT_LINESIZE] = '\0';

    char formatted[512];
    int flen = 0;
    if (host[0] != '\0') {
        flen = snprintf(formatted, sizeof(formatted), "Last login: %s from %s\r\n", time_str, host);
    } else if (line[0] != '\0') {
        flen = snprintf(formatted, sizeof(formatted), "Last login: %s on %s\r\n", time_str, line);
    } else {
        flen = snprintf(formatted, sizeof(formatted), "Last login: %s\r\n", time_str);
    }
    if (flen <= 0) {
        return 0;
    }
    size_t copy_n = (size_t)flen;
    if (copy_n > cap) {
        copy_n = cap;
    }
    memcpy(out, formatted, copy_n);
    *out_len = copy_n;
    return 0;
#else
    (void)path_bytes;
    (void)path_len;
    (void)uid;
    (void)out;
    (void)cap;
    return 0;
#endif
}

int32_t et_bin_open_append_mode(const uint8_t *path_bytes, size_t path_len, uint32_t mode) {
    char path[1024];
    int rc = copy_cstr(path_bytes, path_len, path, sizeof(path));
    if (rc < 0) {
        return rc;
    }
    int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef O_CLOEXEC
    flags |= O_CLOEXEC;
#endif
    int fd = open(path, flags, (mode_t)mode);
    if (fd < 0) {
        return -errno;
    }
    set_cloexec(fd);
    return fd;
}

int32_t et_bin_iso_timestamp(uint8_t *out, size_t cap, size_t *out_len) {
    *out_len = 0;
    time_t now = time(NULL);
    struct tm tm_buf;
    if (gmtime_r(&now, &tm_buf) == NULL) {
        return -EINVAL;
    }
    char buf[32];
    size_t n = strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm_buf);
    if (n == 0 || n > cap) {
        return -ERANGE;
    }
    memcpy(out, buf, n);
    *out_len = n;
    return 0;
}

extern char **environ;

int32_t et_bin_environ_nul(uint8_t *out, size_t cap, size_t *out_len) {
    *out_len = 0;
    if (environ == NULL) {
        return 0;
    }
    size_t pos = 0;
    for (char **ep = environ; *ep != NULL; ep++) {
        size_t len = strlen(*ep);
        if (pos + len + 1 > cap) {
            break;
        }
        memcpy(out + pos, *ep, len);
        pos += len;
        out[pos++] = 0;
    }
    *out_len = pos;
    return 0;
}
