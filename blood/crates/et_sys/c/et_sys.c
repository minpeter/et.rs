#if defined(__linux__)
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#elif defined(__APPLE__)
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#endif

#ifndef _XOPEN_SOURCE
#define _XOPEN_SOURCE 700
#endif

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <unistd.h>

#include <sodium.h>

static int32_t neg_errno(void) {
    int e = errno;
    return e > 0 ? -(int32_t)e : -1;
}

int32_t et_sys_is_wouldblock(int32_t rc) {
    if (rc >= 0 || rc == INT32_MIN) {
        return 0;
    }
    int e = -rc;
    return (e == EAGAIN || e == EWOULDBLOCK) ? 1 : 0;
}

int32_t et_sys_secretbox_easy_at(
    uint8_t *out,
    uint64_t out_offset,
    const uint8_t *msg,
    uint64_t mlen,
    const uint8_t *nonce,
    const uint8_t *key
) {
    static const uint8_t empty = 0;
    const uint8_t *m = (mlen == 0) ? &empty : msg;
    return (int32_t)crypto_secretbox_easy(
        out + out_offset,
        m,
        (unsigned long long)mlen,
        nonce,
        key
    );
}

int32_t et_sys_secretbox_open_easy(
    uint8_t *out,
    const uint8_t *ct,
    uint64_t clen,
    const uint8_t *nonce,
    const uint8_t *key
) {
    if (clen < crypto_secretbox_MACBYTES) {
        return -1;
    }
    uint8_t dummy = 0;
    uint8_t *dst = (clen == crypto_secretbox_MACBYTES && out == NULL) ? &dummy : out;
    return (int32_t)crypto_secretbox_open_easy(
        dst,
        ct,
        (unsigned long long)clen,
        nonce,
        key
    );
}

int32_t et_sys_secretbox_open_in_place(
    uint8_t *buf,
    uint64_t clen,
    const uint8_t *nonce,
    const uint8_t *key
) {
    if (clen < crypto_secretbox_MACBYTES) {
        return -1;
    }
    return (int32_t)crypto_secretbox_open_easy(
        buf,
        buf,
        (unsigned long long)clen,
        nonce,
        key
    );
}

int32_t et_sys_generichash(
    uint8_t *out,
    uint64_t outlen,
    const uint8_t *msg,
    uint64_t mlen,
    const uint8_t *key,
    uint64_t keylen
) {
    static const uint8_t empty = 0;
    const uint8_t *m = (mlen == 0) ? &empty : msg;
    const uint8_t *k = (keylen == 0) ? NULL : key;
    return (int32_t)crypto_generichash(
        out,
        (size_t)outlen,
        m,
        (unsigned long long)mlen,
        k,
        (size_t)keylen
    );
}

int32_t et_sys_sha256(
    uint8_t *out,
    const uint8_t *msg,
    uint64_t mlen
) {
    static const uint8_t empty = 0;
    const uint8_t *m = (mlen == 0) ? &empty : msg;
    return (int32_t)crypto_hash_sha256(out, m, (unsigned long long)mlen);
}

/* Non-blocking MSG_PEEK probe:
 *  1 = readable bytes available (peer alive)
 *  0 = EOF (peer closed)
 *  2 = EAGAIN/EWOULDBLOCK/EINTR (peer alive, no data yet)
 * <0 = -errno (broken socket)
 */
int32_t et_sys_recv_peek_nonblock(int32_t fd) {
    uint8_t byte = 0;
    ssize_t n = recv(fd, &byte, 1, MSG_PEEK | MSG_DONTWAIT);
    if (n > 0) {
        return 1;
    }
    if (n == 0) {
        return 0;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
        return 2;
    }
    return neg_errno();
}

int32_t et_sys_set_tcp_notsent_lowat(int32_t fd, uint32_t bytes) {
#ifdef TCP_NOTSENT_LOWAT
    uint32_t val = bytes;
    if (setsockopt(fd, IPPROTO_TCP, TCP_NOTSENT_LOWAT, &val, sizeof(val)) != 0) {
        return neg_errno();
    }
    return 0;
#else
    (void)fd;
    (void)bytes;
    return 0;
#endif
}

int32_t et_sys_set_sndbuf_force(int32_t fd, int32_t bytes) {
    int val = (int)bytes;
#ifdef SO_SNDBUFFORCE
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUFFORCE, &val, sizeof(val)) == 0) {
        return 0;
    }
#endif
    if (setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &val, sizeof(val)) != 0) {
        return neg_errno();
    }
    return 0;
}

int32_t et_sys_send_fd(
    int32_t sock_fd,
    const uint8_t *tag,
    uint64_t tag_len,
    int32_t fd_to_send
) {
    uint8_t dummy = 0;
    struct iovec iov;
    if (tag_len == 0) {
        iov.iov_base = &dummy;
        iov.iov_len = 1;
    } else {
        iov.iov_base = (void *)(uintptr_t)tag;
        iov.iov_len = (size_t)tag_len;
    }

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
    int send_fd = (int)fd_to_send;
    memcpy(CMSG_DATA(cmsg), &send_fd, sizeof(int));

    int send_flags = 0;
#ifdef MSG_NOSIGNAL
    send_flags |= MSG_NOSIGNAL;
#endif
    for (;;) {
        ssize_t n = sendmsg(sock_fd, &msg, send_flags);
        if (n >= 0) {
            return (int32_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return neg_errno();
    }
}

/* Receive tag bytes and an optional SCM_RIGHTS fd (with CLOEXEC).
 * Returns:
 *  1 = received data and fd (*fd_out >= 0)
 *  2 = received data without fd (*fd_out == -1)
 *  0 = EOF
 * <0 = -errno
 */
int32_t et_sys_recv_fd(
    int32_t sock_fd,
    uint8_t *tag_out,
    uint64_t tag_cap,
    uint64_t *tag_len_out,
    int32_t *fd_out
) {
    *tag_len_out = 0;
    *fd_out = -1;

    uint8_t dummy = 0;
    struct iovec iov;
    if (tag_cap == 0) {
        iov.iov_base = &dummy;
        iov.iov_len = 1;
    } else {
        iov.iov_base = tag_out;
        iov.iov_len = (size_t)tag_cap;
    }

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
        return neg_errno();
    }
    if (n == 0) {
        return 0;
    }

    *tag_len_out = (tag_cap == 0) ? 0 : (uint64_t)n;

    int received_fd = -1;
    for (struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
         cmsg != NULL;
         cmsg = CMSG_NXTHDR(&msg, cmsg)) {
        if (cmsg->cmsg_level == SOL_SOCKET && cmsg->cmsg_type == SCM_RIGHTS) {
            size_t data_len = cmsg->cmsg_len >= CMSG_LEN(0)
                ? (size_t)(cmsg->cmsg_len - CMSG_LEN(0))
                : 0;
            size_t count = data_len / sizeof(int);
            const unsigned char *ptr = CMSG_DATA(cmsg);
            for (size_t i = 0; i < count; i++) {
                int fd = -1;
                memcpy(&fd, ptr + i * sizeof(int), sizeof(int));
                if (received_fd < 0) {
                    received_fd = fd;
#ifndef MSG_CMSG_CLOEXEC
                    int fd_flags = fcntl(received_fd, F_GETFD);
                    if (fd_flags >= 0) {
                        (void)fcntl(received_fd, F_SETFD, fd_flags | FD_CLOEXEC);
                    }
#endif
                } else if (fd >= 0) {
                    (void)close(fd);
                }
            }
        }
    }

    *fd_out = (int32_t)received_fd;
    return (received_fd >= 0) ? 1 : 2;
}

static void copy_cstr(char *dst, size_t dst_cap, const uint8_t *src, uint64_t len) {
    if (dst_cap == 0) {
        return;
    }
    size_t n = (size_t)len;
    if (n >= dst_cap) {
        n = dst_cap - 1;
    }
    if (n > 0 && src != NULL) {
        memcpy(dst, src, n);
    }
    dst[n] = '\0';
}

static void apply_nul_env(const uint8_t *env_ptr, uint64_t env_len) {
    if (env_ptr == NULL || env_len == 0) {
        return;
    }
    uint64_t pos = 0;
    while (pos < env_len) {
        uint64_t start = pos;
        while (pos < env_len && env_ptr[pos] != 0) {
            pos++;
        }
        uint64_t entry_len = pos - start;
        if (pos < env_len) {
            pos++;
        }
        if (entry_len == 0) {
            continue;
        }
        const uint8_t *entry = env_ptr + start;
        const uint8_t *eq = (const uint8_t *)memchr(entry, '=', (size_t)entry_len);
        if (eq == NULL || eq == entry) {
            continue;
        }
        size_t klen = (size_t)(eq - entry);
        size_t vlen = (size_t)(entry_len - klen - 1);
        char *kbuf = (char *)malloc(klen + 1);
        char *vbuf = (char *)malloc(vlen + 1);
        if (kbuf != NULL && vbuf != NULL) {
            memcpy(kbuf, entry, klen);
            kbuf[klen] = '\0';
            if (vlen > 0) {
                memcpy(vbuf, eq + 1, vlen);
            }
            vbuf[vlen] = '\0';
            (void)setenv(kbuf, vbuf, 1);
        }
        free(kbuf);
        free(vbuf);
    }
}

int32_t et_sys_get_home_user_shell(uint8_t *out, uint64_t cap, uint64_t *len_out) {
    *len_out = 0;
    struct passwd pwd;
    struct passwd *res = NULL;
    char pwbuf[4096];
    const char *home = NULL;
    const char *user = NULL;
    const char *shell = NULL;

    if (getpwuid_r(getuid(), &pwd, pwbuf, sizeof(pwbuf), &res) == 0 && res != NULL) {
        home = res->pw_dir;
        user = res->pw_name;
        shell = res->pw_shell;
    }
    if (home == NULL || home[0] == '\0') {
        home = getenv("HOME");
    }
    if (home == NULL || home[0] == '\0') {
        home = "/";
    }
    if (user == NULL || user[0] == '\0') {
        user = getenv("USER");
    }
    if (user == NULL) {
        user = "";
    }
    if (shell == NULL || shell[0] == '\0') {
        shell = getenv("SHELL");
    }
    if (shell == NULL || shell[0] == '\0') {
        shell = "/bin/sh";
    }

    size_t hlen = strlen(home);
    size_t ulen = strlen(user);
    size_t slen = strlen(shell);
    uint64_t total = (uint64_t)(hlen + 1 + ulen + 1 + slen);
    *len_out = total;
    if (total > cap) {
        return -ENOSPC;
    }

    uint64_t off = 0;
    memcpy(out + off, home, hlen);
    off += hlen;
    out[off++] = 0;
    memcpy(out + off, user, ulen);
    off += ulen;
    out[off++] = 0;
    memcpy(out + off, shell, slen);
    return 0;
}

int32_t et_sys_spawn_pty_shell(
    const uint8_t *shell_ptr,
    uint64_t shell_len,
    const uint8_t *home_ptr,
    uint64_t home_len,
    const uint8_t *user_ptr,
    uint64_t user_len,
    const uint8_t *cmd_ptr,
    uint64_t cmd_len,
    const uint8_t *env_ptr,
    uint64_t env_len,
    uint16_t rows,
    uint16_t cols,
    uint16_t xpixel,
    uint16_t ypixel,
    int32_t *master_fd_out,
    int32_t *child_pid_out
) {
    *master_fd_out = -1;
    *child_pid_out = -1;

    struct passwd pwd;
    struct passwd *res = NULL;
    char pwbuf[4096];
    int have_pw = (getpwuid_r(getuid(), &pwd, pwbuf, sizeof(pwbuf), &res) == 0 && res != NULL);

    char shell[512];
    char home[1024];
    char user[256];
    if (shell_len > 0) {
        copy_cstr(shell, sizeof(shell), shell_ptr, shell_len);
    } else if (have_pw && res->pw_shell != NULL && res->pw_shell[0] != '\0') {
        snprintf(shell, sizeof(shell), "%s", res->pw_shell);
    } else {
        const char *env_sh = getenv("SHELL");
        snprintf(shell, sizeof(shell), "%s", (env_sh && env_sh[0]) ? env_sh : "/bin/sh");
    }

    if (home_len > 0) {
        copy_cstr(home, sizeof(home), home_ptr, home_len);
    } else if (have_pw && res->pw_dir != NULL && res->pw_dir[0] != '\0') {
        snprintf(home, sizeof(home), "%s", res->pw_dir);
    } else {
        const char *env_home = getenv("HOME");
        snprintf(home, sizeof(home), "%s", (env_home && env_home[0]) ? env_home : "/");
    }

    if (user_len > 0) {
        copy_cstr(user, sizeof(user), user_ptr, user_len);
    } else if (have_pw && res->pw_name != NULL && res->pw_name[0] != '\0') {
        snprintf(user, sizeof(user), "%s", res->pw_name);
    } else {
        const char *env_user = getenv("USER");
        snprintf(user, sizeof(user), "%s", env_user ? env_user : "");
    }

    char *cmd_copy = NULL;
    if (cmd_len > 0) {
        cmd_copy = (char *)malloc((size_t)cmd_len + 1);
        if (cmd_copy == NULL) {
            return -ENOMEM;
        }
        memcpy(cmd_copy, cmd_ptr, (size_t)cmd_len);
        cmd_copy[cmd_len] = '\0';
    }

    int master = posix_openpt(O_RDWR | O_NOCTTY);
    if (master < 0) {
        int32_t err = neg_errno();
        free(cmd_copy);
        return err;
    }
    int mflags = fcntl(master, F_GETFD);
    if (mflags >= 0) {
        (void)fcntl(master, F_SETFD, mflags | FD_CLOEXEC);
    }
    if (grantpt(master) != 0 || unlockpt(master) != 0) {
        int32_t err = neg_errno();
        (void)close(master);
        free(cmd_copy);
        return err;
    }
    char slave_name[256];
#if defined(__linux__)
    if (ptsname_r(master, slave_name, sizeof(slave_name)) != 0) {
        int32_t err = neg_errno();
        (void)close(master);
        free(cmd_copy);
        return err;
    }
#else
    {
        const char *pts = ptsname(master);
        if (pts == NULL || strlen(pts) >= sizeof(slave_name)) {
            int32_t err = (pts == NULL) ? neg_errno() : -ENAMETOOLONG;
            (void)close(master);
            free(cmd_copy);
            return err;
        }
        snprintf(slave_name, sizeof(slave_name), "%s", pts);
    }
#endif

    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows > 0 ? rows : 24;
    ws.ws_col = cols > 0 ? cols : 80;
    ws.ws_xpixel = xpixel;
    ws.ws_ypixel = ypixel;
    (void)ioctl(master, TIOCSWINSZ, &ws);

    pid_t pid = fork();
    if (pid < 0) {
        int32_t err = neg_errno();
        (void)close(master);
        free(cmd_copy);
        return err;
    }

    if (pid == 0) {
        (void)close(master);
        (void)setsid();

        int slave = open(slave_name, O_RDWR);
        if (slave < 0) {
            _exit(126);
        }
#ifdef TIOCSCTTY
        (void)ioctl(slave, TIOCSCTTY, 0);
#endif
        (void)ioctl(slave, TIOCSWINSZ, &ws);

        if (dup2(slave, STDIN_FILENO) < 0 ||
            dup2(slave, STDOUT_FILENO) < 0 ||
            dup2(slave, STDERR_FILENO) < 0) {
            _exit(126);
        }
        if (slave > STDERR_FILENO) {
            (void)close(slave);
        }

        signal(SIGPIPE, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGTSTP, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);

        (void)setenv("HOME", home, 1);
        (void)setenv("SHELL", shell, 1);
        if (user[0] != '\0') {
            (void)setenv("USER", user, 1);
            (void)setenv("LOGNAME", user, 1);
        }
        apply_nul_env(env_ptr, env_len);
        (void)chdir(home);

        const char *slash = strrchr(shell, '/');
        const char *base = (slash != NULL && slash[1] != '\0') ? slash + 1 : shell;
        if (cmd_copy != NULL) {
            execl(shell, base, "-c", cmd_copy, (char *)NULL);
        } else {
            char login_arg0[260];
            snprintf(login_arg0, sizeof(login_arg0), "-%s", base);
            execl(shell, login_arg0, (char *)NULL);
        }
        _exit(127);
    }

    free(cmd_copy);
    *master_fd_out = (int32_t)master;
    *child_pid_out = (int32_t)pid;
    return 0;
}

static void set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
    }
}

int32_t et_sys_spawn_pipe_cmd(
    const uint8_t *shell_ptr,
    uint64_t shell_len,
    const uint8_t *home_ptr,
    uint64_t home_len,
    const uint8_t *user_ptr,
    uint64_t user_len,
    const uint8_t *cmd_ptr,
    uint64_t cmd_len,
    const uint8_t *env_ptr,
    uint64_t env_len,
    int32_t *stdin_fd_out,
    int32_t *stdout_fd_out,
    int32_t *stderr_fd_out,
    int32_t *child_pid_out
) {
    *stdin_fd_out = -1;
    *stdout_fd_out = -1;
    *stderr_fd_out = -1;
    *child_pid_out = -1;

    struct passwd pwd;
    struct passwd *res = NULL;
    char pwbuf[4096];
    int have_pw = (getpwuid_r(getuid(), &pwd, pwbuf, sizeof(pwbuf), &res) == 0 && res != NULL);

    char shell[512];
    char home[1024];
    char user[256];
    if (shell_len > 0) {
        copy_cstr(shell, sizeof(shell), shell_ptr, shell_len);
    } else if (have_pw && res->pw_shell != NULL && res->pw_shell[0] != '\0') {
        snprintf(shell, sizeof(shell), "%s", res->pw_shell);
    } else {
        const char *env_sh = getenv("SHELL");
        snprintf(shell, sizeof(shell), "%s", (env_sh && env_sh[0]) ? env_sh : "/bin/sh");
    }

    if (home_len > 0) {
        copy_cstr(home, sizeof(home), home_ptr, home_len);
    } else if (have_pw && res->pw_dir != NULL && res->pw_dir[0] != '\0') {
        snprintf(home, sizeof(home), "%s", res->pw_dir);
    } else {
        const char *env_home = getenv("HOME");
        snprintf(home, sizeof(home), "%s", (env_home && env_home[0]) ? env_home : "/");
    }

    if (user_len > 0) {
        copy_cstr(user, sizeof(user), user_ptr, user_len);
    } else if (have_pw && res->pw_name != NULL && res->pw_name[0] != '\0') {
        snprintf(user, sizeof(user), "%s", res->pw_name);
    } else {
        const char *env_user = getenv("USER");
        snprintf(user, sizeof(user), "%s", env_user ? env_user : "");
    }

    char *cmd_copy = NULL;
    if (cmd_len > 0) {
        cmd_copy = (char *)malloc((size_t)cmd_len + 1);
        if (cmd_copy == NULL) {
            return -ENOMEM;
        }
        memcpy(cmd_copy, cmd_ptr, (size_t)cmd_len);
        cmd_copy[cmd_len] = '\0';
    }

    int in_pipe[2] = {-1, -1};
    int out_pipe[2] = {-1, -1};
    int err_pipe[2] = {-1, -1};

    if (pipe(in_pipe) != 0) {
        int32_t err = neg_errno();
        free(cmd_copy);
        return err;
    }
    if (pipe(out_pipe) != 0) {
        int32_t err = neg_errno();
        (void)close(in_pipe[0]);
        (void)close(in_pipe[1]);
        free(cmd_copy);
        return err;
    }
    if (pipe(err_pipe) != 0) {
        int32_t err = neg_errno();
        (void)close(in_pipe[0]);
        (void)close(in_pipe[1]);
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        free(cmd_copy);
        return err;
    }

    set_cloexec(in_pipe[0]);
    set_cloexec(in_pipe[1]);
    set_cloexec(out_pipe[0]);
    set_cloexec(out_pipe[1]);
    set_cloexec(err_pipe[0]);
    set_cloexec(err_pipe[1]);

    pid_t pid = fork();
    if (pid < 0) {
        int32_t err = neg_errno();
        (void)close(in_pipe[0]);
        (void)close(in_pipe[1]);
        (void)close(out_pipe[0]);
        (void)close(out_pipe[1]);
        (void)close(err_pipe[0]);
        (void)close(err_pipe[1]);
        free(cmd_copy);
        return err;
    }

    if (pid == 0) {
        (void)setsid();
        if (dup2(in_pipe[0], STDIN_FILENO) < 0 ||
            dup2(out_pipe[1], STDOUT_FILENO) < 0 ||
            dup2(err_pipe[1], STDERR_FILENO) < 0) {
            _exit(126);
        }
        int fds[6] = {
            in_pipe[0], in_pipe[1],
            out_pipe[0], out_pipe[1],
            err_pipe[0], err_pipe[1]
        };
        for (int i = 0; i < 6; i++) {
            if (fds[i] > STDERR_FILENO) {
                (void)close(fds[i]);
            }
        }

        signal(SIGPIPE, SIG_DFL);
        signal(SIGINT, SIG_DFL);
        signal(SIGQUIT, SIG_DFL);
        signal(SIGTSTP, SIG_DFL);
        signal(SIGCHLD, SIG_DFL);

        (void)setenv("HOME", home, 1);
        (void)setenv("SHELL", shell, 1);
        if (user[0] != '\0') {
            (void)setenv("USER", user, 1);
            (void)setenv("LOGNAME", user, 1);
        }
        apply_nul_env(env_ptr, env_len);
        (void)chdir(home);

        const char *slash = strrchr(shell, '/');
        const char *base = (slash != NULL && slash[1] != '\0') ? slash + 1 : shell;
        if (cmd_copy != NULL) {
            execl(shell, base, "-c", cmd_copy, (char *)NULL);
        } else {
            execl(shell, base, (char *)NULL);
        }
        _exit(127);
    }

    free(cmd_copy);
    (void)close(in_pipe[0]);
    (void)close(out_pipe[1]);
    (void)close(err_pipe[1]);
    *stdin_fd_out = (int32_t)in_pipe[1];
    *stdout_fd_out = (int32_t)out_pipe[0];
    *stderr_fd_out = (int32_t)err_pipe[0];
    *child_pid_out = (int32_t)pid;
    return 0;
}

int32_t et_sys_get_pty_winsize(
    int32_t master_fd,
    uint16_t *rows_out,
    uint16_t *cols_out
) {
    *rows_out = 0;
    *cols_out = 0;
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    if (ioctl(master_fd, TIOCGWINSZ, &ws) != 0) {
        return neg_errno();
    }
    *rows_out = ws.ws_row;
    *cols_out = ws.ws_col;
    return 0;
}

int32_t et_sys_resize_pty(
    int32_t master_fd,
    uint16_t rows,
    uint16_t cols,
    uint16_t xpixel,
    uint16_t ypixel
) {
    struct winsize ws;
    memset(&ws, 0, sizeof(ws));
    ws.ws_row = rows;
    ws.ws_col = cols;
    ws.ws_xpixel = xpixel;
    ws.ws_ypixel = ypixel;
    if (ioctl(master_fd, TIOCSWINSZ, &ws) != 0) {
        return neg_errno();
    }
    return 0;
}

/* Returns: 1 if exited (*status_out normalized), 0 if still running, <0 on -errno. */
int32_t et_sys_waitpid_nonblock(int32_t pid, int32_t *status_out) {
    *status_out = 0;
    for (;;) {
        int st = 0;
        pid_t rc = waitpid((pid_t)pid, &st, WNOHANG);
        if (rc == 0) {
            return 0;
        }
        if (rc > 0) {
            if (WIFEXITED(st)) {
                *status_out = (int32_t)WEXITSTATUS(st);
            } else if (WIFSIGNALED(st)) {
                *status_out = (int32_t)(128 + WTERMSIG(st));
            } else {
                *status_out = 1;
            }
            return 1;
        }
        if (errno == EINTR) {
            continue;
        }
        return neg_errno();
    }
}

/* Blocking waitpid (retrying EINTR). Returns 1 with normalized *status_out, or <0 on -errno. */
int32_t et_sys_waitpid_blocking(int32_t pid, int32_t *status_out) {
    *status_out = 0;
    for (;;) {
        int st = 0;
        pid_t rc = waitpid((pid_t)pid, &st, 0);
        if (rc > 0) {
            if (WIFEXITED(st)) {
                *status_out = (int32_t)WEXITSTATUS(st);
            } else if (WIFSIGNALED(st)) {
                *status_out = (int32_t)(128 + WTERMSIG(st));
            } else {
                *status_out = 1;
            }
            return 1;
        }
        if (errno == EINTR) {
            continue;
        }
        return neg_errno();
    }
}

/* Wait up to timeout_ms for fd readability/HUP/ERR.
 * Returns: 1 if ready (POLLIN/POLLHUP/POLLERR), 0 on timeout, <0 on -errno.
 */
int32_t et_sys_poll_readable(int32_t fd, int32_t timeout_ms) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, timeout_ms);
        if (rc == 0) {
            return 0;
        }
        if (rc > 0) {
            if ((pfd.revents & POLLNVAL) != 0) {
                return -EBADF;
            }
            return 1;
        }
        if (errno == EINTR) {
            continue;
        }
        return neg_errno();
    }
}

int32_t et_sys_killpg(int32_t pgid, int32_t sig) {
    if (killpg((pid_t)pgid, (int)sig) != 0) {
        return neg_errno();
    }
    return 0;
}

int32_t et_sys_daemonize(int32_t nochdir, int32_t noclose) {
    pid_t pid = fork();
    if (pid < 0) {
        return neg_errno();
    }
    if (pid > 0) {
        _exit(0);
    }
    if (setsid() < 0) {
        return neg_errno();
    }
    signal(SIGHUP, SIG_IGN);
    pid = fork();
    if (pid < 0) {
        return neg_errno();
    }
    if (pid > 0) {
        _exit(0);
    }
    if (!nochdir) {
        if (chdir("/") != 0) {
            return neg_errno();
        }
    }
    if (!noclose) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            (void)dup2(devnull, STDIN_FILENO);
            (void)dup2(devnull, STDOUT_FILENO);
            (void)dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO) {
                (void)close(devnull);
            }
        }
    }
    return 0;
}

int32_t et_sys_isatty(int32_t fd) {
    return isatty(fd) ? 1 : 0;
}

int32_t et_sys_fd_is_readable(int32_t fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return 0;
    }
    return ((flags & O_ACCMODE) != O_WRONLY) ? 1 : 0;
}

/* Returns 1 if poll(POLLIN, 0) yields POLLNVAL (#947), 0 otherwise, <0 on error. */
int32_t et_sys_poll_nval_probe(int32_t fd) {
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    for (;;) {
        int rc = poll(&pfd, 1, 0);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            return neg_errno();
        }
        return (pfd.revents & POLLNVAL) != 0 ? 1 : 0;
    }
}

int32_t et_sys_dup(int32_t fd) {
    int duped = fcntl(fd, F_DUPFD_CLOEXEC, 0);
    if (duped < 0) {
        return neg_errno();
    }
    return (int32_t)duped;
}

int32_t et_sys_close_raw(int32_t fd) {
    if (close(fd) != 0) {
        return neg_errno();
    }
    return 0;
}

int64_t et_sys_read_raw(int32_t fd, uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = read(fd, buf, (size_t)len);
        if (n >= 0) {
            return (int64_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return (int64_t)neg_errno();
    }
}

int64_t et_sys_write_raw(int32_t fd, const uint8_t *buf, uint64_t len) {
    for (;;) {
        ssize_t n = write(fd, buf, (size_t)len);
        if (n >= 0) {
            return (int64_t)n;
        }
        if (errno == EINTR) {
            continue;
        }
        return (int64_t)neg_errno();
    }
}

int32_t et_sys_set_nonblock_raw(int32_t fd, int32_t nonblock) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) {
        return neg_errno();
    }
    int next = nonblock ? (flags | O_NONBLOCK) : (flags & ~O_NONBLOCK);
    if (fcntl(fd, F_SETFL, next) != 0) {
        return neg_errno();
    }
    return 0;
}

int32_t et_sys_mkdir_mode(const uint8_t *path, uint64_t path_len, uint32_t mode) {
    char p[1024];
    if (path_len == 0 || path_len >= sizeof(p)) {
        return -ENAMETOOLONG;
    }
    copy_cstr(p, sizeof(p), path, path_len);
    if (mkdir(p, (mode_t)mode) != 0) {
        return neg_errno();
    }
    if (chmod(p, (mode_t)mode) != 0) {
        int err = errno;
        (void)rmdir(p);
        return -(int32_t)err;
    }
    return 0;
}

int32_t et_sys_rmdir(const uint8_t *path, uint64_t path_len) {
    char p[1024];
    if (path_len == 0 || path_len >= sizeof(p)) {
        return -ENAMETOOLONG;
    }
    copy_cstr(p, sizeof(p), path, path_len);
    if (rmdir(p) != 0) {
        return neg_errno();
    }
    return 0;
}

int32_t et_sys_chown(const uint8_t *path, uint64_t path_len, uint32_t uid, uint32_t gid) {
    char p[1024];
    if (path_len == 0 || path_len >= sizeof(p)) {
        return -ENAMETOOLONG;
    }
    copy_cstr(p, sizeof(p), path, path_len);
    if (chown(p, (uid_t)uid, (gid_t)gid) != 0) {
        return neg_errno();
    }
    return 0;
}
