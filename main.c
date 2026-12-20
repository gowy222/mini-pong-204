#define _GNU_SOURCE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#define DEFAULT_HOST "127.0.0.1"
#define DEFAULT_PORT 8080
#define MAX_CONNS 64
#define LISTEN_BACKLOG 64
#define MAX_ACCEPT_PER_TICK 64
#define MAX_IO_STEPS 16
#define IO_TIMEOUT_MS 2000
#define DRAIN_TIMEOUT_MS 300
#define MAX_REQ_BYTES 8192
#define MAX_DRAIN_BYTES 65536

static const char TARGET_PATH[] = "/ping";
static const char HTTP_PREFIX[] = "HTTP/1.";

static const char RESP_204[] =
    "HTTP/1.1 204 No Content\r\n"
    "Cache-Control: no-store\r\n"
    "Connection: close\r\n"
    "\r\n";

static const char RESP_404[] =
    "HTTP/1.1 404 Not Found\r\n"
    "Cache-Control: no-store\r\n"
    "Content-Length: 0\r\n"
    "Connection: close\r\n"
    "\r\n";

enum conn_state {
    STATE_FREE = 0,
    STATE_READ_HDR = 1,
    STATE_WRITE_RESP = 2,
    STATE_DRAIN_EOF = 3,
};

enum req_line_state {
    RL_METHOD = 0,
    RL_TARGET = 1,
    RL_AFTER_TARGET = 2,
    RL_QUERY = 3,
    RL_VERSION = 4,
    RL_CR = 5,
    RL_OK = 6,
    RL_BAD = 7,
};

struct conn_slot {
    int fd;
    enum conn_state state;
    uint8_t rl_state;
    uint8_t rl_pos;
    size_t req_bytes;
    size_t drain_bytes;
    const char *resp_buf;
    size_t resp_len;
    size_t sent_bytes;
    uint8_t tail[2];
    size_t tail_len;
    int64_t deadline_ms;
};

static volatile sig_atomic_t g_stop = 0;

static void handle_stop(int sig) {
    (void)sig;
    g_stop = 1;
}

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        perror("clock_gettime");
        exit(EXIT_FAILURE);
    }
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int set_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static int set_cloexec(int fd) {
    int flags = fcntl(fd, F_GETFD, 0);
    if (flags < 0) {
        return -1;
    }
    return fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
}

static void close_slot(struct conn_slot *slot) {
    if (slot->fd >= 0) {
        close(slot->fd);
    }
    memset(slot, 0, sizeof(*slot));
    slot->fd = -1;
    slot->state = STATE_FREE;
}

static void evict_oldest_slot(struct conn_slot *conns) {
    int oldest = -1;
    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].state == STATE_FREE) {
            continue;
        }
        if (oldest < 0 || conns[i].deadline_ms < conns[oldest].deadline_ms) {
            oldest = i;
        }
    }
    if (oldest >= 0) {
        close_slot(&conns[oldest]);
    }
}

static void feed_req_line(struct conn_slot *slot, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t b = buf[i];
        if (slot->rl_state == RL_OK || slot->rl_state == RL_BAD) {
            return;
        }
        switch (slot->rl_state) {
        case RL_METHOD:
            if (b >= 'A' && b <= 'Z') {
                if (slot->rl_pos >= 16) {
                    slot->rl_state = RL_BAD;
                } else {
                    slot->rl_pos++;
                }
            } else if (b == ' ' && slot->rl_pos > 0) {
                slot->rl_state = RL_TARGET;
                slot->rl_pos = 0;
            } else {
                slot->rl_state = RL_BAD;
            }
            break;
        case RL_TARGET:
            if (b == (uint8_t)TARGET_PATH[slot->rl_pos]) {
                slot->rl_pos++;
                if (slot->rl_pos == sizeof(TARGET_PATH) - 1) {
                    slot->rl_state = RL_AFTER_TARGET;
                }
            } else {
                slot->rl_state = RL_BAD;
            }
            break;
        case RL_AFTER_TARGET:
            if (b == ' ') {
                slot->rl_state = RL_VERSION;
                slot->rl_pos = 0;
            } else if (b == '?') {
                slot->rl_state = RL_QUERY;
            } else {
                slot->rl_state = RL_BAD;
            }
            break;
        case RL_QUERY:
            if (b == ' ') {
                slot->rl_state = RL_VERSION;
                slot->rl_pos = 0;
            } else if (b <= 0x20 || b >= 0x7f) {
                slot->rl_state = RL_BAD;
            }
            break;
        case RL_VERSION:
            if (slot->rl_pos < sizeof(HTTP_PREFIX) - 1) {
                if (b == (uint8_t)HTTP_PREFIX[slot->rl_pos]) {
                    slot->rl_pos++;
                } else {
                    slot->rl_state = RL_BAD;
                }
            } else if (slot->rl_pos == sizeof(HTTP_PREFIX) - 1) {
                if (b == '0' || b == '1') {
                    slot->rl_pos++;
                } else {
                    slot->rl_state = RL_BAD;
                }
            } else {
                if (b == '\r') {
                    slot->rl_state = RL_CR;
                } else if (b == '\n') {
                    slot->rl_state = RL_OK;
                } else {
                    slot->rl_state = RL_BAD;
                }
            }
            break;
        case RL_CR:
            if (b == '\n') {
                slot->rl_state = RL_OK;
            } else {
                slot->rl_state = RL_BAD;
            }
            break;
        default:
            slot->rl_state = RL_BAD;
            break;
        }
    }
}

static int find_header_end(struct conn_slot *slot, const uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        uint8_t b = buf[i];
        if (b == '\n') {
            if (slot->tail_len >= 1 && slot->tail[slot->tail_len - 1] == '\n') {
                return 1;
            }
            if (slot->tail_len == 2 && slot->tail[0] == '\n' && slot->tail[1] == '\r') {
                return 1;
            }
        }
        if (slot->tail_len < 2) {
            slot->tail[slot->tail_len++] = b;
        } else {
            slot->tail[0] = slot->tail[1];
            slot->tail[1] = b;
        }
    }
    return 0;
}

static int parse_port(const char *s, int *out_port) {
    if (s == NULL || *s == '\0') {
        return -1;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < 1 || v > 65535) {
        return -1;
    }
    *out_port = (int)v;
    return 0;
}

static void handle_conn_io(struct conn_slot *slot, short revents, int64_t t_ms) {
    uint8_t buf[1024];

    if ((revents & (POLLERR | POLLNVAL)) != 0) {
        close_slot(slot);
        return;
    }

    if (slot->state == STATE_READ_HDR) {
        if ((revents & (POLLIN | POLLHUP)) == 0) {
            return;
        }
        for (int step = 0; step < MAX_IO_STEPS; step++) {
            if (slot->req_bytes >= MAX_REQ_BYTES) {
                slot->resp_buf = RESP_404;
                slot->resp_len = sizeof(RESP_404) - 1;
                slot->state = STATE_WRITE_RESP;
                slot->sent_bytes = 0;
                slot->deadline_ms = t_ms + IO_TIMEOUT_MS;
                break;
            }
            size_t want = MAX_REQ_BYTES - slot->req_bytes;
            if (want > sizeof(buf)) {
                want = sizeof(buf);
            }
            ssize_t n = recv(slot->fd, buf, want, 0);
            if (n > 0) {
                slot->req_bytes += (size_t)n;
                feed_req_line(slot, buf, (size_t)n);
                int hdr_done = find_header_end(slot, buf, (size_t)n);
                if (hdr_done || slot->req_bytes >= MAX_REQ_BYTES) {
                    if (hdr_done && slot->rl_state == RL_OK) {
                        slot->resp_buf = RESP_204;
                        slot->resp_len = sizeof(RESP_204) - 1;
                    } else {
                        slot->resp_buf = RESP_404;
                        slot->resp_len = sizeof(RESP_404) - 1;
                    }
                    slot->state = STATE_WRITE_RESP;
                    slot->sent_bytes = 0;
                    slot->deadline_ms = t_ms + IO_TIMEOUT_MS;
                    break;
                }
            } else if (n == 0) {
                close_slot(slot);
                return;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else if (errno == EINTR) {
                continue;
            } else {
                close_slot(slot);
                return;
            }
        }
    }

    if (slot->state == STATE_WRITE_RESP) {
        for (int step = 0; step < MAX_IO_STEPS && slot->sent_bytes < slot->resp_len; step++) {
            ssize_t n = send(
                slot->fd,
                slot->resp_buf + slot->sent_bytes,
                slot->resp_len - slot->sent_bytes,
                MSG_NOSIGNAL
            );
            if (n > 0) {
                slot->sent_bytes += (size_t)n;
            } else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
                return;
            } else if (n < 0 && errno == EINTR) {
                continue;
            } else {
                close_slot(slot);
                return;
            }
        }
        if (slot->sent_bytes < slot->resp_len) {
            return;
        }
        (void)shutdown(slot->fd, SHUT_WR);
        slot->state = STATE_DRAIN_EOF;
        slot->deadline_ms = t_ms + DRAIN_TIMEOUT_MS;
    }

    if (slot->state == STATE_DRAIN_EOF) {
        if ((revents & (POLLIN | POLLHUP)) == 0) {
            return;
        }
        for (int step = 0; step < MAX_IO_STEPS; step++) {
            ssize_t n = recv(slot->fd, buf, sizeof(buf), 0);
            if (n > 0) {
                slot->drain_bytes += (size_t)n;
                if (slot->drain_bytes >= MAX_DRAIN_BYTES) {
                    close_slot(slot);
                    return;
                }
            } else if (n == 0) {
                close_slot(slot);
                return;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return;
            } else if (errno == EINTR) {
                continue;
            } else {
                close_slot(slot);
                return;
            }
        }
    }
}

int main(int argc, char **argv) {
    const char *host = DEFAULT_HOST;
    int port = DEFAULT_PORT;

    if (argc > 3) {
        fprintf(stderr, "usage: %s [ipv4_host] [port]\n", argv[0]);
        return 2;
    }
    if (argc == 2 && (strcmp(argv[1], "-h") == 0 || strcmp(argv[1], "--help") == 0)) {
        fprintf(stderr, "usage: %s [ipv4_host] [port]\n", argv[0]);
        return 0;
    }
    if (argc >= 2) {
        host = argv[1];
    }
    if (argc >= 3 && parse_port(argv[2], &port) != 0) {
        fprintf(stderr, "error: invalid port '%s' (expected 1..65535)\n", argv[2]);
        return 2;
    }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        fprintf(stderr, "error: invalid IPv4 host '%s' (use 127.0.0.1 or 0.0.0.0)\n", host);
        return 2;
    }

    sigset_t block_mask;
    sigset_t orig_mask;
    sigemptyset(&block_mask);
    sigaddset(&block_mask, SIGTERM);
    sigaddset(&block_mask, SIGINT);
    if (sigprocmask(SIG_BLOCK, &block_mask, &orig_mask) != 0) {
        perror("sigprocmask");
        return 1;
    }
    sigdelset(&orig_mask, SIGTERM);
    sigdelset(&orig_mask, SIGINT);

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_stop;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGTERM, &sa, NULL) != 0 || sigaction(SIGINT, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }
    (void)signal(SIGPIPE, SIG_IGN);

    int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) {
        perror("socket");
        return 1;
    }
    (void)set_cloexec(listen_fd);
    int opt = 1;
    if (setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) != 0) {
        perror("setsockopt(SO_REUSEADDR)");
        close(listen_fd);
        return 1;
    }
    if (set_nonblock(listen_fd) != 0) {
        perror("fcntl(O_NONBLOCK)");
        close(listen_fd);
        return 1;
    }
    if (bind(listen_fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(listen_fd);
        return 1;
    }
    if (listen(listen_fd, LISTEN_BACKLOG) != 0) {
        perror("listen");
        close(listen_fd);
        return 1;
    }

    struct conn_slot conns[MAX_CONNS];
    for (int i = 0; i < MAX_CONNS; i++) {
        memset(&conns[i], 0, sizeof(conns[i]));
        conns[i].fd = -1;
        conns[i].state = STATE_FREE;
    }

    struct pollfd pfds[1 + MAX_CONNS];
    int slot_map[1 + MAX_CONNS];
    int exit_code = 0;

    while (!g_stop) {
        int64_t t_ms = monotonic_ms();
        int timeout_ms = -1;
        int nfds = 0;

        pfds[nfds].fd = listen_fd;
        pfds[nfds].events = POLLIN;
        pfds[nfds].revents = 0;
        slot_map[nfds] = -1;
        nfds++;

        for (int i = 0; i < MAX_CONNS; i++) {
            if (conns[i].state == STATE_FREE) {
                continue;
            }
            if (t_ms >= conns[i].deadline_ms) {
                close_slot(&conns[i]);
                continue;
            }
            int64_t diff = conns[i].deadline_ms - t_ms;
            int rem = (diff > IO_TIMEOUT_MS) ? IO_TIMEOUT_MS : (int)diff;
            if (rem < 1) {
                rem = 1;
            }
            if (timeout_ms < 0 || rem < timeout_ms) {
                timeout_ms = rem;
            }
            pfds[nfds].fd = conns[i].fd;
            pfds[nfds].events = (conns[i].state == STATE_WRITE_RESP) ? POLLOUT : POLLIN;
            pfds[nfds].revents = 0;
            slot_map[nfds] = i;
            nfds++;
        }

        struct timespec poll_ts;
        struct timespec *ts_ptr = NULL;
        if (timeout_ms >= 0) {
            poll_ts.tv_sec = timeout_ms / 1000;
            poll_ts.tv_nsec = (long)(timeout_ms % 1000) * 1000000L;
            ts_ptr = &poll_ts;
        }

        int rc = ppoll(pfds, (nfds_t)nfds, ts_ptr, &orig_mask);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("ppoll");
            exit_code = 1;
            break;
        }
        if (rc == 0) {
            continue;
        }

        t_ms = monotonic_ms();
        for (int p = 1; p < nfds; p++) {
            if (pfds[p].revents == 0) {
                continue;
            }
            int idx = slot_map[p];
            if (idx >= 0 && conns[idx].state != STATE_FREE && conns[idx].fd == pfds[p].fd) {
                handle_conn_io(&conns[idx], pfds[p].revents, t_ms);
            }
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            for (int acc = 0; acc < MAX_ACCEPT_PER_TICK && !g_stop; acc++) {
                int cfd = accept(listen_fd, NULL, NULL);
                if (cfd < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    if (errno == EMFILE || errno == ENFILE) {
                        evict_oldest_slot(conns);
                    }
                    break;
                }
                int free_idx = -1;
                for (int i = 0; i < MAX_CONNS; i++) {
                    if (conns[i].state != STATE_FREE && t_ms >= conns[i].deadline_ms) {
                        close_slot(&conns[i]);
                    }
                    if (free_idx < 0 && conns[i].state == STATE_FREE) {
                        free_idx = i;
                    }
                }
                if (free_idx < 0) {
                    close(cfd);
                    continue;
                }
                (void)set_cloexec(cfd);
                if (set_nonblock(cfd) != 0) {
                    close(cfd);
                    continue;
                }
                int one = 1;
                (void)setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
                conns[free_idx].fd = cfd;
                conns[free_idx].state = STATE_READ_HDR;
                conns[free_idx].rl_state = RL_METHOD;
                conns[free_idx].rl_pos = 0;
                conns[free_idx].req_bytes = 0;
                conns[free_idx].drain_bytes = 0;
                conns[free_idx].resp_buf = NULL;
                conns[free_idx].resp_len = 0;
                conns[free_idx].sent_bytes = 0;
                conns[free_idx].tail_len = 0;
                conns[free_idx].deadline_ms = t_ms + IO_TIMEOUT_MS;
            }
        }
    }

    for (int i = 0; i < MAX_CONNS; i++) {
        if (conns[i].state != STATE_FREE) {
            close_slot(&conns[i]);
        }
    }
    close(listen_fd);
    return exit_code;
}
