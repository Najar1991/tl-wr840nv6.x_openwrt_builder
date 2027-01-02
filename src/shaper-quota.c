/*
 * shaper-quota.c — Pure C per-device IPv4 upload+download quota engine for OpenWrt.
 *
 * Design guarantees:
 *  - Zero external runtime library dependencies (musl libc only).
 *  - The kernel may spend ONLY a durably reserved 32 MiB block (BLOCK).
 *  - Batched + piggyback atomic flash writes: when one or more devices exhaust
 *    their reserved block, all depleted devices AND any other active device with
 *    <= 8 MiB (COALESCE_THRESHOLD) remaining in its current block are topped up
 *    in a single atomic fsync'd flash write, while strictly capping every device
 *    to at most BLOCK (32 MiB) ahead of its current usage.
 *  - State file (/etc/shaper-quota.state):
 *      period YYYY-MM
 *      dev MAC total charged
 *  - Tmpfs status file (/var/run/shaper-quota.status):
 *      period YYYY-MM
 *      dev MAC total used remaining blocked end live
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <syslog.h>
#include <time.h>
#include <unistd.h>

#define BLOCK_BYTES        33554432ULL         /* 32 MiB */
#define COALESCE_THRESHOLD 8388608ULL          /* 8 MiB (BLOCK / 4) */
#define MAX_BYTES          107374182400000ULL  /* 100 TiB */
#define MAX_MB             102400000ULL
#define MAX_DEVS           512
#define CAPTURE_BUF_SIZE   65536
#define MAX_PATH_BUF       512

#define PARENT_CHAIN       "SHAPER_QUOTA"
#define MARK_CHAIN         "SHAPER_Q_MARK"
#define GUARD_CHAIN        "SHAPER_Q_GUARD"

typedef struct {
    uint64_t total;
    char mac[18];       /* lowercase aa:bb:cc:dd:ee:ff */
    char key[13];       /* 12 hex chars; tail is key + 6 */
} CfgDev;

typedef struct {
    uint64_t total;
    uint64_t charged;
    uint64_t used;
    uint64_t end;
    char mac[18];
    char key[13];       /* tail is key + 6 */
    uint8_t live;
    uint8_t active;
    uint8_t counter_missing;
} StateDev;

typedef struct {
    uint64_t total;
    uint64_t used;
    uint64_t end;
    char key[13];
    uint8_t live;
} StatusDev;

/* Environment-overridable paths and tools */
static const char *g_state_file;
static const char *g_status_file;
static const char *g_lock_file;
static const char *g_proc_dir;
static const char *g_ipt_bin;
static const char *g_date_bin;
static const char *g_sync_bin;
static const char *g_modprobe_bin;
static const char *g_cfg_shaper;
static const char *g_cfg_network;
static char g_retry_file[MAX_PATH_BUF];

/* Parsed config */
static int g_enabled = 1;
static int g_routed = 1;
static char g_lan_dev[64] = "br-lan";
static CfgDev g_cfg_devs[MAX_DEVS];
static size_t g_cfg_count = 0;

/* State & status tables (in .bss — zero heap churn in daemon loop) */
static char g_period[16] = "";
static StateDev g_s_devs[MAX_DEVS];
static size_t g_s_count = 0;

static char g_t_period[16] = "";
static StatusDev g_t_devs[MAX_DEVS];
static size_t g_t_count = 0;
static bool g_t_clean = false;

/* Shared scratch buffer for state/status I/O and iptables -S capture (mutually exclusive) */
static char g_scratch[CAPTURE_BUF_SIZE];

/* Daemon cached live state from last tick/apply/flush (-1 = unknown) */
static int g_last_live = -1;

/* Lock fd & daemon stop flag */
static int g_lock_fd = -1;
static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig) {
    (void)sig;
    g_stop = 1;
}

static const char *env_or(const char *name, const char *def) {
    const char *v = getenv(name);
    return (v && v[0] != '\0') ? v : def;
}

static void init_paths(void) {
    g_state_file   = env_or("SHAPER_STATE_FILE", "/etc/shaper-quota.state");
    g_status_file  = env_or("SHAPER_STATUS_FILE", "/var/run/shaper-quota.status");
    g_lock_file    = env_or("SHAPER_LOCK_FILE", "/var/lock/shaper-quota.lock");
    g_proc_dir     = env_or("SHAPER_QUOTA_PROC", "/proc/net/xt_quota");
    g_ipt_bin      = env_or("SHAPER_IPT", "/usr/sbin/iptables");
    g_date_bin     = getenv("SHAPER_DATE");       /* NULL/empty -> native time() */
    g_sync_bin     = getenv("SHAPER_SYNC");       /* NULL/empty -> native fsync() */
    g_modprobe_bin = env_or("SHAPER_MODPROBE", "modprobe");
    g_cfg_shaper   = env_or("SHAPER_CONFIG_SHAPER", "/etc/config/shaper");
    g_cfg_network  = env_or("SHAPER_CONFIG_NETWORK", "/etc/config/network");

    snprintf(g_retry_file, sizeof(g_retry_file), "%s.retry", g_status_file);
}

static void log_msg(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void log_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vsyslog(LOG_NOTICE, fmt, ap);
    va_end(ap);
}

/* ---------- String / validation helpers ---------- */

static bool is_hex_lower(char c) {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
}

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (dst_sz == 0) return;
    size_t n = strnlen(src, dst_sz - 1);
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static void lowercase_str(char *dst, size_t dst_sz, const char *src) {
    size_t i = 0;
    if (dst_sz == 0) return;
    for (; src[i] != '\0' && i + 1 < dst_sz; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

static bool is_mac(const char *s) {
    if (!s || strlen(s) != 17) return false;
    for (int i = 0; i < 17; i++) {
        if ((i % 3) == 2) {
            if (s[i] != ':') return false;
        } else {
            if (!is_hex_lower(s[i])) return false;
        }
    }
    return true;
}

static bool parse_uint(const char *s, uint64_t *out) {
    if (!s || *s == '\0') return false;
    for (const char *p = s; *p != '\0'; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    while (*s == '0' && s[1] != '\0') s++;
    size_t len = strlen(s);
    if (len > 15) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < len; i++) {
        v = v * 10ULL + (uint64_t)(s[i] - '0');
    }
    if (v > MAX_BYTES) return false;
    *out = v;
    return true;
}

static void mac_to_key(const char *mac, char key[13]) {
    int k = 0;
    for (int i = 0; i < 17 && k < 12; i++) {
        if (mac[i] != ':') key[k++] = mac[i];
    }
    key[12] = '\0';
}

static void make_mark(const char *tail, char mark[24]) {
    unsigned long t = strtoul(tail, NULL, 16);
    snprintf(mark, 24, "0x%lx", 0x51000000UL + (t & 0xffffffUL));
}

static bool valid_period(const char *p) {
    if (!p || strlen(p) != 7) return false;
    if (p[0] != '2' || p[1] != '0') return false;
    if (p[2] < '2' || p[2] > '9') return false;
    if (p[3] < '0' || p[3] > '9') return false;
    if (p[4] != '-') return false;
    if (!isdigit((unsigned char)p[5]) || !isdigit((unsigned char)p[6])) return false;
    int year = (p[0] - '0') * 1000 + (p[1] - '0') * 100 + (p[2] - '0') * 10 + (p[3] - '0');
    int mon  = (p[5] - '0') * 10 + (p[6] - '0');
    return (year >= 2024 && year <= 2099 && mon >= 1 && mon <= 12);
}

static bool period_newer(const char *a, const char *b) {
    return strcmp(a, b) > 0;
}

static bool valid_iface(const char *s) {
    if (!s || s[0] == '\0' || strlen(s) >= 64) return false;
    for (const char *p = s; *p != '\0'; p++) {
        unsigned char c = (unsigned char)*p;
        if (!(isalnum(c) || c == '_' || c == '.' || c == ':' || c == '-')) {
            return false;
        }
    }
    return true;
}

static int parse_bool(const char *s, int def) {
    if (!s || s[0] == '\0') return def;
    if (strcasecmp(s, "1") == 0 || strcasecmp(s, "on") == 0 ||
        strcasecmp(s, "true") == 0 || strcasecmp(s, "yes") == 0 ||
        strcasecmp(s, "enabled") == 0) {
        return 1;
    }
    if (strcasecmp(s, "0") == 0 || strcasecmp(s, "off") == 0 ||
        strcasecmp(s, "false") == 0 || strcasecmp(s, "no") == 0 ||
        strcasecmp(s, "disabled") == 0) {
        return 0;
    }
    return def;
}

/* ---------- Process execution helpers (fork + exec, no shell) ---------- */

static int run_cmd(char *const argv[], bool quiet_err, char *capture, size_t cap_sz) {
    int pipefd[2] = {-1, -1};
    if (capture && cap_sz > 0) {
        capture[0] = '\0';
        if (pipe(pipefd) != 0) return -1;
    }

    pid_t pid = fork();
    if (pid < 0) {
        if (pipefd[0] >= 0) { close(pipefd[0]); close(pipefd[1]); }
        return -1;
    }

    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (!capture) dup2(devnull, STDOUT_FILENO);
            if (quiet_err) dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        if (pipefd[0] >= 0) {
            close(pipefd[0]);
            dup2(pipefd[1], STDOUT_FILENO);
            close(pipefd[1]);
        }
        execvp(argv[0], argv);
        _exit(127);
    }

    if (pipefd[0] >= 0) {
        close(pipefd[1]);
        size_t total = 0;
        while (total + 1 < cap_sz) {
            ssize_t r = read(pipefd[0], capture + total, cap_sz - 1 - total);
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
            total += (size_t)r;
        }
        capture[total] = '\0';
        /* Drain any remaining bytes so child never stalls on SIGPIPE */
        char discard[512];
        for (;;) {
            ssize_t r = read(pipefd[0], discard, sizeof(discard));
            if (r < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (r == 0) break;
        }
        close(pipefd[0]);
    }

    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    return -1;
}

static bool now_period(char out[16]) {
    if (g_date_bin && g_date_bin[0] != '\0') {
        char buf[64];
        char *argv[] = {(char *)g_date_bin, (char *)"+%Y-%m", NULL};
        if (run_cmd(argv, true, buf, sizeof(buf)) != 0) return false;
        size_t n = strcspn(buf, "\r\n");
        buf[n] = '\0';
        if (!valid_period(buf)) return false;
        copy_str(out, 16, buf);
        return true;
    }
    time_t now = time(NULL);
    struct tm tm_now;
    if (!localtime_r(&now, &tm_now)) return false;
    char buf[16];
    if (strftime(buf, sizeof(buf), "%Y-%m", &tm_now) != 7) return false;
    if (!valid_period(buf)) return false;
    copy_str(out, 16, buf);
    return true;
}

/* ---------- Filesystem & locking helpers ---------- */

static int mkdir_p(const char *path) {
    char tmp[MAX_PATH_BUF];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, path, len + 1);
    while (len > 1 && tmp[len - 1] == '/') tmp[--len] = '\0';
    for (char *p = tmp + 1; *p != '\0'; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, 0755) != 0 && errno != EEXIST) return -1;
    return 0;
}

static int ensure_parent_dir(const char *filepath) {
    const char *slash = strrchr(filepath, '/');
    if (!slash || slash == filepath) return 0;
    char dir[MAX_PATH_BUF];
    size_t n = (size_t)(slash - filepath);
    if (n >= sizeof(dir)) return -1;
    memcpy(dir, filepath, n);
    dir[n] = '\0';
    return mkdir_p(dir);
}

static int open_create_lazy(const char *path, int flags, mode_t mode) {
    int fd = open(path, flags, mode);
    if (fd < 0 && errno == ENOENT) {
        if (ensure_parent_dir(path) != 0) return -1;
        fd = open(path, flags, mode);
    }
    return fd;
}

static int fsync_fd(int fd) {
    while (fsync(fd) != 0) {
        if (errno == EINTR) continue;
        return -1;
    }
    return 0;
}

static void fsync_parent_dir(const char *filepath) {
    const char *slash = strrchr(filepath, '/');
    char dir[MAX_PATH_BUF];
    if (!slash) {
        copy_str(dir, sizeof(dir), ".");
    } else if (slash == filepath) {
        copy_str(dir, sizeof(dir), "/");
    } else {
        size_t n = (size_t)(slash - filepath);
        if (n >= sizeof(dir)) return;
        memcpy(dir, filepath, n);
        dir[n] = '\0';
    }
    int dfd = open(dir, O_RDONLY | O_DIRECTORY);
    if (dfd >= 0) {
        (void)fsync_fd(dfd);
        close(dfd);
    }
}

static int write_all(int fd, const char *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, buf + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        off += (size_t)w;
    }
    return 0;
}

static bool file_equals(const char *path, const char *data, size_t len) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || (uint64_t)st.st_size != (uint64_t)len) {
        close(fd);
        return false;
    }
    char buf[1024];
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > sizeof(buf)) chunk = sizeof(buf);
        ssize_t r = read(fd, buf, chunk);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) {
            close(fd);
            return false;
        }
        if (memcmp(buf, data + off, (size_t)r) != 0) {
            close(fd);
            return false;
        }
        off += (size_t)r;
    }
    close(fd);
    return true;
}

typedef enum {
    RETRY_NONE = 0,
    RETRY_APPLY = 1,
    RETRY_FLUSH = 2
} RetryIntent;

static RetryIntent read_retry_intent(void) {
    int fd = open(g_retry_file, O_RDONLY);
    if (fd < 0) return RETRY_NONE;
    char buf[32];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1);
    } while (r < 0 && errno == EINTR);
    close(fd);
    if (r < 0) return RETRY_APPLY;
    buf[r] = '\0';
    if (strncmp(buf, "flush", 5) == 0) return RETRY_FLUSH;
    return RETRY_APPLY;
}

/* Write retry intent atomically in tmpfs.
 * H2 priority rule: an existing RETRY_FLUSH must never be downgraded to apply
 * before flush completes. */
static int write_retry_intent(RetryIntent intent) {
    if (intent == RETRY_NONE) return 0;
    if (intent == RETRY_APPLY && read_retry_intent() == RETRY_FLUSH) {
        return 0;
    }
    const char *text = (intent == RETRY_FLUSH) ? "flush\n" : "apply\n";
    size_t len = strlen(text);
    char tmp[MAX_PATH_BUF];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", g_retry_file, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof(tmp)) return -1;
    int fd = open_create_lazy(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return -1;
    if (write_all(fd, text, len) != 0 || close(fd) != 0) {
        unlink(tmp);
        return -1;
    }
    if (rename(tmp, g_retry_file) != 0) {
        unlink(tmp);
        return -1;
    }
    return 0;
}

static void write_retry_if_absent(RetryIntent intent) {
    if (intent == RETRY_NONE) return;
    const char *text = (intent == RETRY_FLUSH) ? "flush\n" : "apply\n";
    int fd = open_create_lazy(g_retry_file, O_WRONLY | O_CREAT | O_EXCL, 0644);
    if (fd >= 0) {
        (void)write_all(fd, text, strlen(text));
        close(fd);
    }
}

static int cli_lock_tries(void) {
    const char *v = getenv("SHAPER_LOCK_TRIES");
    if (!v || v[0] == '\0') return 10;
    uint64_t n = 0;
    if (!parse_uint(v, &n) || n < 1) return 10;
    if (n > 300) n = 300;
    return (int)n;
}

static int acquire_lock(int tries) {
    if (g_lock_fd >= 0) {
        close(g_lock_fd);
        g_lock_fd = -1;
    }
    g_lock_fd = open_create_lazy(g_lock_file, O_WRONLY | O_CREAT | O_CLOEXEC, 0644);
    if (g_lock_fd < 0) return -1;
    int max_polls = (tries <= 1) ? 1 : ((tries - 1) * 10 + 1);
    for (int n = 0; n < max_polls; n++) {
        for (;;) {
            if (flock(g_lock_fd, LOCK_EX | LOCK_NB) == 0) return 0;
            if (errno == EINTR) continue;
            break;
        }
        if (n + 1 >= max_polls) break;
        struct timespec ts = {0, 100000000L};
        nanosleep(&ts, NULL);
    }
    close(g_lock_fd);
    g_lock_fd = -1;
    return -1;
}

static void release_lock(void) {
    if (g_lock_fd >= 0) {
        (void)flock(g_lock_fd, LOCK_UN);
        close(g_lock_fd);
        g_lock_fd = -1;
    }
}

/* ---------- Pure C UCI configuration parser ---------- */

static int tokenize_uci_line(const char *line, char tok[4][128]) {
    int count = 0;
    const char *p = line;

    while (*p != '\0' && count < 4) {
        while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
        if (*p == '\0' || *p == '#') break;

        size_t len = 0;
        char quote = '\0';
        while (*p != '\0') {
            if (quote == '\0') {
                if (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == '#') break;
                if (*p == '\'' || *p == '"') {
                    quote = *p++;
                    continue;
                }
                if (*p == '\\' && p[1] != '\0') {
                    p++;
                }
                if (len + 1 < 128) tok[count][len++] = *p;
                p++;
            } else if (quote == '\'') {
                if (*p == '\'') {
                    quote = '\0';
                    p++;
                    continue;
                }
                if (len + 1 < 128) tok[count][len++] = *p;
                p++;
            } else { /* double quote */
                if (*p == '"') {
                    quote = '\0';
                    p++;
                    continue;
                }
                if (*p == '\\' && p[1] != '\0') {
                    p++;
                }
                if (len + 1 < 128) tok[count][len++] = *p;
                p++;
            }
        }
        tok[count][len] = '\0';
        count++;
    }
    return count;
}

static bool read_line_full(FILE *fp, char *buf, size_t sz) {
    if (!fgets(buf, (int)sz, fp)) return false;
    if (strchr(buf, '\n') == NULL) {
        int c;
        while ((c = fgetc(fp)) != EOF && c != '\n') {}
    }
    return true;
}

static void read_network_wan_proto(char out[64]) {
    out[0] = '\0';
    FILE *fp = fopen(g_cfg_network, "r");
    if (!fp) return;

    char line[512];
    bool in_wan = false;
    while (read_line_full(fp, line, sizeof(line))) {
        char tok[4][128];
        int n = tokenize_uci_line(line, tok);
        if (n >= 2 && strcmp(tok[0], "config") == 0) {
            in_wan = (strcmp(tok[1], "interface") == 0 && n >= 3 && strcmp(tok[2], "wan") == 0);
        } else if (in_wan && n >= 3 && strcmp(tok[0], "option") == 0 && strcmp(tok[1], "proto") == 0) {
            copy_str(out, 64, tok[2]);
        }
    }
    fclose(fp);
}

static void commit_cfg_device(const char *raw_mac, const char *raw_mb, int enabled) {
    char mac[32];
    lowercase_str(mac, sizeof(mac), raw_mac);
    if (!is_mac(mac)) return;

    char key[13];
    mac_to_key(mac, key);

    for (size_t i = 0; i < g_cfg_count; i++) {
        if (strcmp(g_cfg_devs[i].key, key) == 0) return;
    }

    uint64_t mb = 0;
    if (!parse_uint(raw_mb[0] ? raw_mb : "0", &mb)) return;
    if (mb > MAX_MB) mb = MAX_MB;
    if (!enabled) mb = 0;
    uint64_t total = mb * 1048576ULL;

    if (total > 0) {
        for (size_t i = 0; i < g_cfg_count; i++) {
            if (g_cfg_devs[i].total > 0 && strcmp(g_cfg_devs[i].key + 6, key + 6) == 0) {
                log_msg("quota MAC tail collision: %s; ignored", mac);
                return;
            }
        }
    }

    if (g_cfg_count >= MAX_DEVS) return;
    CfgDev *d = &g_cfg_devs[g_cfg_count++];
    copy_str(d->mac, sizeof(d->mac), mac);
    copy_str(d->key, sizeof(d->key), key);
    d->total = total;
}

static int load_config(void) {
    g_cfg_count = 0;
    g_enabled = 1;
    g_routed = 1;
    copy_str(g_lan_dev, sizeof(g_lan_dev), "br-lan");

    FILE *fp = fopen(g_cfg_shaper, "r");
    if (!fp) return -1;

    char wan[64] = "auto";
    enum { SEC_NONE, SEC_SETTINGS, SEC_DEVICE } sec = SEC_NONE;
    char dev_mac[64] = "";
    char dev_mb[64] = "0";
    int dev_enabled = 1;

    char line[512];
    while (read_line_full(fp, line, sizeof(line))) {
        char tok[4][128];
        int n = tokenize_uci_line(line, tok);
        if (n < 2) continue;

        if (strcmp(tok[0], "config") == 0) {
            if (sec == SEC_DEVICE) {
                commit_cfg_device(dev_mac, dev_mb, dev_enabled);
            }
            if ((n >= 3 && strcmp(tok[2], "settings") == 0) ||
                (n == 2 && strcmp(tok[1], "settings") == 0)) {
                sec = SEC_SETTINGS;
            } else if (strcmp(tok[1], "device") == 0) {
                sec = SEC_DEVICE;
                dev_mac[0] = '\0';
                copy_str(dev_mb, sizeof(dev_mb), "0");
                dev_enabled = 1;
            } else {
                sec = SEC_NONE;
            }
            continue;
        }

        if (strcmp(tok[0], "option") == 0 && n >= 3) {
            if (sec == SEC_SETTINGS) {
                if (strcmp(tok[1], "enabled") == 0) {
                    g_enabled = parse_bool(tok[2], 1);
                } else if (strcmp(tok[1], "lan") == 0) {
                    if (tok[2][0] != '\0') {
                        copy_str(g_lan_dev, sizeof(g_lan_dev), tok[2]);
                    }
                } else if (strcmp(tok[1], "wan") == 0) {
                    copy_str(wan, sizeof(wan), tok[2]);
                }
            } else if (sec == SEC_DEVICE) {
                if (strcmp(tok[1], "mac") == 0) {
                    copy_str(dev_mac, sizeof(dev_mac), tok[2]);
                } else if (strcmp(tok[1], "quota_mb") == 0) {
                    copy_str(dev_mb, sizeof(dev_mb), tok[2]);
                } else if (strcmp(tok[1], "enabled") == 0) {
                    dev_enabled = parse_bool(tok[2], 1);
                }
            }
        }
    }
    if (sec == SEC_DEVICE) {
        commit_cfg_device(dev_mac, dev_mb, dev_enabled);
    }
    fclose(fp);

    if (!valid_iface(g_lan_dev)) return -1;

    if (strcmp(wan, "none") == 0) {
        g_routed = 0;
    } else if (wan[0] == '\0' || strcmp(wan, "auto") == 0) {
        char proto[64];
        read_network_wan_proto(proto);
        if (proto[0] == '\0' || strcmp(proto, "none") == 0) {
            g_routed = 0;
        }
    }
    return 0;
}

/* ---------- State & status file I/O ---------- */

static StateDev *find_s_dev(const char *key) {
    for (size_t i = 0; i < g_s_count; i++) {
        if (strcmp(g_s_devs[i].key, key) == 0) return &g_s_devs[i];
    }
    return NULL;
}

static StatusDev *find_t_dev(const char *key) {
    for (size_t i = 0; i < g_t_count; i++) {
        if (strcmp(g_t_devs[i].key, key) == 0) return &g_t_devs[i];
    }
    return NULL;
}

static CfgDev *find_c_dev(const char *key) {
    for (size_t i = 0; i < g_cfg_count; i++) {
        if (strcmp(g_cfg_devs[i].key, key) == 0) return &g_cfg_devs[i];
    }
    return NULL;
}

static ssize_t read_file_to_scratch(const char *path) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
    size_t total = 0;
    while (total + 1 < sizeof(g_scratch)) {
        ssize_t r = read(fd, g_scratch + total, sizeof(g_scratch) - 1 - total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        total += (size_t)r;
    }
    close(fd);
    g_scratch[total] = '\0';
    return (ssize_t)total;
}

static int split_fields(char *line, char *out[], int max_fields) {
    int n = 0;
    char *p = line;
    while (n < max_fields) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (*p == '\0') break;
        out[n++] = p;
        while (*p != '\0' && *p != ' ' && *p != '\t' && *p != '\r') p++;
        if (*p == '\0') break;
        *p++ = '\0';
    }
    return n;
}

static void load_state(void) {
    g_s_count = 0;
    g_period[0] = '\0';
    if (read_file_to_scratch(g_state_file) < 0) return;

    char *p = g_scratch;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *f[4];
        int n = split_fields(p, f, 4);
        if (n >= 2 && strcmp(f[0], "period") == 0) {
            if (valid_period(f[1])) copy_str(g_period, sizeof(g_period), f[1]);
        } else if (n >= 4 && strcmp(f[0], "dev") == 0) {
            uint64_t total = 0, charged = 0;
            if (is_mac(f[1]) && parse_uint(f[2], &total) && parse_uint(f[3], &charged)) {
                char key[13];
                mac_to_key(f[1], key);
                if (!find_s_dev(key) && g_s_count < MAX_DEVS) {
                    StateDev *d = &g_s_devs[g_s_count++];
                    memset(d, 0, sizeof(*d));
                    copy_str(d->mac, sizeof(d->mac), f[1]);
                    copy_str(d->key, sizeof(d->key), key);
                    d->total = total;
                    d->charged = charged;
                }
            }
        }
        if (!nl) break;
        p = nl + 1;
    }
}

static bool load_status(void) {
    g_t_count = 0;
    g_t_period[0] = '\0';
    g_t_clean = false;

    ssize_t sz = read_file_to_scratch(g_status_file);
    if (sz < 0) return false;

    bool clean = ((size_t)sz + 1 < sizeof(g_scratch));
    bool seen_period = false;
    char *p = g_scratch;
    while (*p != '\0') {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *f[9];
        int n = split_fields(p, f, 9);
        if (n == 0) {
            clean = false;
        } else if (n == 2 && strcmp(f[0], "period") == 0) {
            if (valid_period(f[1])) {
                if (seen_period) clean = false;
                seen_period = true;
                copy_str(g_t_period, sizeof(g_t_period), f[1]);
            } else {
                clean = false;
            }
        } else if (n >= 8 && strcmp(f[0], "dev") == 0) {
            uint64_t total = 0, used = 0, rem = 0, end = 0;
            bool ok = (is_mac(f[1]) && parse_uint(f[2], &total) &&
                       parse_uint(f[3], &used) && parse_uint(f[6], &end) &&
                       end >= used);
            if (!ok) {
                clean = false;
            } else {
                char key[13];
                mac_to_key(f[1], key);
                if (find_t_dev(key) || g_t_count >= MAX_DEVS) {
                    clean = false;
                } else {
                    uint64_t exp_rem = (total > used) ? (total - used) : 0;
                    int exp_blk = (total > 0 && exp_rem == 0) ? 1 : 0;
                    if (n != 8 || !parse_uint(f[4], &rem) || rem != exp_rem ||
                        (f[5][0] != ('0' + exp_blk) || f[5][1] != '\0') ||
                        ((f[7][0] != '0' && f[7][0] != '1') || f[7][1] != '\0')) {
                        clean = false;
                    }
                    StatusDev *d = &g_t_devs[g_t_count++];
                    copy_str(d->key, sizeof(d->key), key);
                    d->total = total;
                    d->used = used;
                    d->end = end;
                    d->live = (strcmp(f[7], "1") == 0) ? 1 : 0;
                }
            }
        } else {
            clean = false;
        }
        if (!nl) break;
        p = nl + 1;
    }
    g_t_clean = clean;
    return true;
}

static size_t format_state(char *buf, size_t sz) {
    size_t off = 0;
    if (g_period[0] != '\0') {
        int n = snprintf(buf + off, sz - off, "period %s\n", g_period);
        if (n > 0 && (size_t)n < sz - off) off += (size_t)n;
    }
    for (size_t i = 0; i < g_s_count; i++) {
        const StateDev *d = &g_s_devs[i];
        int n = snprintf(buf + off, sz - off, "dev %s %" PRIu64 " %" PRIu64 "\n",
                         d->mac, d->total, d->charged);
        if (n > 0 && (size_t)n < sz - off) off += (size_t)n;
    }
    return off;
}

static int run_sync_hook(void) {
    if (!g_sync_bin || g_sync_bin[0] == '\0') return 0;
    char *argv[] = {(char *)g_sync_bin, NULL};
    return (run_cmd(argv, true, NULL, 0) == 0) ? 0 : -1;
}

static int save_state(void) {
    /* Avoid creating an empty state file on flash when no devices have quota history. */
    if (g_s_count == 0 && access(g_state_file, F_OK) != 0) return 0;

    size_t len = format_state(g_scratch, sizeof(g_scratch));
    if (file_equals(g_state_file, g_scratch, len)) return 0;

    char tmp[MAX_PATH_BUF];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", g_state_file, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof(tmp)) {
        log_msg("cannot persist quota state");
        return -1;
    }
    int fd = open_create_lazy(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        log_msg("cannot persist quota state");
        return -1;
    }
    if (write_all(fd, g_scratch, len) != 0 || fsync_fd(fd) != 0) {
        close(fd);
        unlink(tmp);
        log_msg("cannot persist quota state");
        return -1;
    }
    if (close(fd) != 0) {
        unlink(tmp);
        log_msg("cannot persist quota state");
        return -1;
    }

    /* Fail closed: never release unreserved bytes if sync fails */
    if (run_sync_hook() != 0) {
        unlink(tmp);
        log_msg("cannot persist quota state");
        return -1;
    }
    if (rename(tmp, g_state_file) != 0) {
        unlink(tmp);
        log_msg("cannot persist quota state");
        return -1;
    }
    fsync_parent_dir(g_state_file);
    if (run_sync_hook() != 0) {
        log_msg("cannot persist quota state");
        return -1;
    }
    return 0;
}

static size_t format_status(char *buf, size_t sz) {
    size_t off = 0;
    if (g_period[0] != '\0') {
        int n = snprintf(buf + off, sz - off, "period %s\n", g_period);
        if (n > 0 && (size_t)n < sz - off) off += (size_t)n;
    }
    for (size_t i = 0; i < g_s_count; i++) {
        const StateDev *d = &g_s_devs[i];
        uint64_t rem = (d->total > d->used) ? (d->total - d->used) : 0;
        int blocked = (d->total > 0 && rem == 0) ? 1 : 0;
        int n = snprintf(buf + off, sz - off,
                         "dev %s %" PRIu64 " %" PRIu64 " %" PRIu64 " %d %" PRIu64 " %u\n",
                         d->mac, d->total, d->used, rem, blocked, d->end, (unsigned)d->live);
        if (n > 0 && (size_t)n < sz - off) off += (size_t)n;
    }
    return off;
}

static void update_last_live(void) {
    int any = 0;
    for (size_t i = 0; i < g_s_count; i++) {
        if (g_s_devs[i].live == 1) {
            any = 1;
            break;
        }
    }
    g_last_live = any;
}

static bool status_unchanged(void) {
    if (!g_t_clean) return false;
    if (strcmp(g_period, g_t_period) != 0) return false;
    if (g_s_count != g_t_count) return false;
    for (size_t i = 0; i < g_s_count; i++) {
        const StateDev *s = &g_s_devs[i];
        const StatusDev *t = &g_t_devs[i];
        if (strcmp(s->key, t->key) != 0 ||
            s->total != t->total ||
            s->used != t->used ||
            s->end != t->end ||
            s->live != t->live) {
            return false;
        }
    }
    return true;
}

static int save_status(void) {
    size_t len = format_status(g_scratch, sizeof(g_scratch));

    if (file_equals(g_status_file, g_scratch, len)) {
        update_last_live();
        return 0;
    }

    char tmp[MAX_PATH_BUF];
    int tn = snprintf(tmp, sizeof(tmp), "%s.tmp.%ld", g_status_file, (long)getpid());
    if (tn < 0 || (size_t)tn >= sizeof(tmp)) {
        log_msg("cannot save RAM quota snapshot");
        return -1;
    }
    int fd = open_create_lazy(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        log_msg("cannot save RAM quota snapshot");
        return -1;
    }
    if (write_all(fd, g_scratch, len) != 0 || close(fd) != 0) {
        unlink(tmp);
        log_msg("cannot save RAM quota snapshot");
        return -1;
    }
    if (rename(tmp, g_status_file) != 0) {
        unlink(tmp);
        log_msg("cannot save RAM quota snapshot");
        return -1;
    }
    update_last_live();
    return 0;
}

/* ---------- /proc/net/xt_quota helpers ---------- */

static bool read_remaining(const char *tail, uint64_t *out) {
    char path[MAX_PATH_BUF];
    int pn = snprintf(path, sizeof(path), "%s/sq_%s", g_proc_dir, tail);
    if (pn < 0 || (size_t)pn >= sizeof(path)) return false;
    int fd = open(path, O_RDONLY);
    if (fd < 0) return false;
    char buf[64];
    ssize_t r;
    do {
        r = read(fd, buf, sizeof(buf) - 1);
    } while (r < 0 && errno == EINTR);
    close(fd);
    if (r <= 0) return false;
    buf[r] = '\0';
    size_t n = strcspn(buf, " \t\r\n");
    buf[n] = '\0';
    return parse_uint(buf, out);
}

static int set_remaining(const char *tail, uint64_t val) {
    char path[MAX_PATH_BUF];
    int pn = snprintf(path, sizeof(path), "%s/sq_%s", g_proc_dir, tail);
    if (pn < 0 || (size_t)pn >= sizeof(path)) return -1;
    /* Must already exist (kernel creates proc entry when iptables rule exists) */
    int fd = open(path, O_WRONLY | O_TRUNC);
    if (fd < 0) return -1;
    char buf[32];
    int n = snprintf(buf, sizeof(buf), "%" PRIu64 "\n", val);
    int rc = (n > 0 && write_all(fd, buf, (size_t)n) == 0) ? 0 : -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}

/* ---------- Quota accounting logic ---------- */

static void capture(void) {
    bool same_period = (strcmp(g_period, g_t_period) == 0);
    for (size_t i = 0; i < g_s_count; i++) {
        StateDev *d = &g_s_devs[i];
        d->used = d->charged;
        d->end = d->charged;
        d->live = 0;
        d->counter_missing = 0;

        if (same_period) {
            StatusDev *td = (i < g_t_count && strcmp(g_t_devs[i].key, d->key) == 0)
                            ? &g_t_devs[i] : find_t_dev(d->key);
            if (td) {
                d->used = td->used;
                d->end = td->end;
                d->live = td->live;
                if (d->live == 1) {
                    uint64_t rem = 0;
                    if (read_remaining(d->key + 6, &rem) && rem <= d->end) {
                        d->used = d->end - rem;
                    } else {
                        /* H1: Preserve live=1, used, and remaining balance; record
                         * missing/out-of-range counter separately for reconciliation. */
                        d->counter_missing = 1;
                    }
                }
            }
        }
    }
}

static void period_check(void) {
    char now[16];
    if (!now_period(now)) return;
    if (g_period[0] == '\0') {
        copy_str(g_period, sizeof(g_period), now);
    } else if (period_newer(now, g_period)) {
        copy_str(g_period, sizeof(g_period), now);
        for (size_t i = 0; i < g_s_count; i++) {
            g_s_devs[i].charged = 0;
            g_s_devs[i].used = 0;
            g_s_devs[i].end = 0;
            g_s_devs[i].live = 0;
        }
    }
}

/* Keep usage above a lowered quota: increasing it later cannot erase usage. */
static void reserve_dev(StateDev *d) {
    uint64_t end = d->charged;
    if (end > d->total) end = d->total;
    if (d->used >= d->total) {
        end = d->used;
    } else if (end <= d->used) {
        end = ((d->used / BLOCK_BYTES) + 1ULL) * BLOCK_BYTES;
        if (end > d->total) end = d->total;
    }
    if (d->charged < end) d->charged = end;
    d->end = end;
}

/* ---------- iptables rule management ---------- */

static int ipt_v(bool quiet_err, char *capture_buf, size_t cap_sz, const char *table, ...) {
    char *argv[32];
    int argc = 0;
    argv[argc++] = (char *)g_ipt_bin;
    argv[argc++] = (char *)"-w";
    argv[argc++] = (char *)"-t";
    argv[argc++] = (char *)table;

    va_list ap;
    va_start(ap, table);
    const char *arg;
    while ((arg = va_arg(ap, const char *)) != NULL && argc < 31) {
        argv[argc++] = (char *)arg;
    }
    va_end(ap);
    argv[argc] = NULL;

    return run_cmd(argv, quiet_err, capture_buf, cap_sz);
}

static bool line_jumps_to(const char *line, const char *chain, const char *target) {
    if (strncmp(line, "-A ", 3) != 0) return false;
    size_t clen = strlen(chain);
    if (strncmp(line + 3, chain, clen) != 0 || line[3 + clen] != ' ') return false;
    char needle[128];
    int nn = snprintf(needle, sizeof(needle), " -j %s", target);
    if (nn <= 0 || (size_t)nn >= sizeof(needle)) return false;
    const char *hit = strstr(line + 3 + clen, needle);
    if (!hit) return false;
    char after = hit[nn];
    return (after == '\0' || after == ' ' || after == '\t' || after == '\r');
}

static int delete_rule_line(const char *table, const char *line) {
    char copy[256];
    copy_str(copy, sizeof(copy), line);
    char *argv[48];
    int argc = 0;
    argv[argc++] = (char *)g_ipt_bin;
    argv[argc++] = (char *)"-w";
    argv[argc++] = (char *)"-t";
    argv[argc++] = (char *)table;
    argv[argc++] = (char *)"-D";

    char *tok_save = NULL;
    char *tok = strtok_r(copy + 3, " \t\r", &tok_save);
    while (tok && argc < 47) {
        argv[argc++] = tok;
        tok = strtok_r(NULL, " \t\r", &tok_save);
    }
    argv[argc] = NULL;
    return run_cmd(argv, false, NULL, 0);
}

static size_t extract_line(const char *p, char *dst, size_t dst_sz, const char **next_out) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    *next_out = nl ? (nl + 1) : (p + len);
    while (len > 0 && (p[len - 1] == '\r' || p[len - 1] == ' ' || p[len - 1] == '\t')) len--;
    if (len >= dst_sz) len = dst_sz - 1;
    memcpy(dst, p, len);
    dst[len] = '\0';
    return len;
}

static int delete_jumps(const char *table, const char *chain, const char *target) {
    if (ipt_v(true, g_scratch, sizeof(g_scratch), table, "-S", chain, NULL) != 0) {
        return 0; /* Chain absent or empty */
    }

    const char *p = g_scratch;
    while (*p != '\0') {
        char line[256];
        const char *next = NULL;
        extract_line(p, line, sizeof(line), &next);
        p = next;
        if (line_jumps_to(line, chain, target)) {
            if (delete_rule_line(table, line) != 0) return -1;
        }
    }
    return 0;
}

static bool is_device_chain(const char *name) {
    if (strncmp(name, "SHAPER_Q_", 9) != 0) return false;
    const char *p = name + 9;
    if (*p == '\0') return false;
    for (; *p != '\0'; p++) {
        if (!is_hex_lower(*p)) return false;
    }
    return true;
}

static void flush_rules(void) {
    if (ipt_v(true, g_scratch, sizeof(g_scratch), "filter", "-S", NULL) == 0) {
        bool has_parent = false;
        bool has_legacy = false;
        const char *p = g_scratch;
        while (*p != '\0') {
            char line[256];
            const char *next = NULL;
            extract_line(p, line, sizeof(line), &next);
            p = next;
            if (strcmp(line, "-N " PARENT_CHAIN) == 0) {
                has_parent = true;
            } else if (strcmp(line, "-N SHAPER_Q_UPLOAD") == 0) {
                has_legacy = true;
            } else if (line_jumps_to(line, "FORWARD", PARENT_CHAIN) ||
                       line_jumps_to(line, "FORWARD", "SHAPER_Q_UPLOAD")) {
                (void)delete_rule_line("filter", line);
            }
        }
        if (has_parent) {
            (void)ipt_v(true, NULL, 0, "filter", "-F", PARENT_CHAIN, NULL);
            (void)ipt_v(true, NULL, 0, "filter", "-X", PARENT_CHAIN, NULL);
        }
        if (has_legacy) {
            (void)ipt_v(true, NULL, 0, "filter", "-F", "SHAPER_Q_UPLOAD", NULL);
            (void)ipt_v(true, NULL, 0, "filter", "-X", "SHAPER_Q_UPLOAD", NULL);
        }
        p = g_scratch;
        while (*p != '\0') {
            char line[256];
            const char *next = NULL;
            extract_line(p, line, sizeof(line), &next);
            p = next;
            if (strncmp(line, "-N ", 3) == 0 && is_device_chain(line + 3)) {
                (void)ipt_v(true, NULL, 0, "filter", "-F", line + 3, NULL);
                (void)ipt_v(true, NULL, 0, "filter", "-X", line + 3, NULL);
            }
        }
    }

    if (ipt_v(true, g_scratch, sizeof(g_scratch), "mangle", "-S", NULL) == 0) {
        bool has_mark = false;
        const char *p = g_scratch;
        while (*p != '\0') {
            char line[256];
            const char *next = NULL;
            extract_line(p, line, sizeof(line), &next);
            p = next;
            if (strcmp(line, "-N " MARK_CHAIN) == 0) {
                has_mark = true;
            } else if (line_jumps_to(line, "PREROUTING", MARK_CHAIN)) {
                (void)delete_rule_line("mangle", line);
            }
        }
        if (has_mark) {
            (void)ipt_v(true, NULL, 0, "mangle", "-F", MARK_CHAIN, NULL);
            (void)ipt_v(true, NULL, 0, "mangle", "-X", MARK_CHAIN, NULL);
        }
    }
}

static bool guard_present(void) {
    return (ipt_v(true, NULL, 0, "filter", "-C", "FORWARD", "-j", GUARD_CHAIN, NULL) == 0);
}

static bool hooks_intact(void) {
    if (ipt_v(true, NULL, 0, "filter", "-C", "FORWARD", "-j", PARENT_CHAIN, NULL) != 0)
        return false;
    if (ipt_v(true, NULL, 0, "mangle", "-C", "PREROUTING", "-j", MARK_CHAIN, NULL) != 0)
        return false;
    return true;
}

static bool cfg_has_quota(void) {
    for (size_t i = 0; i < g_cfg_count; i++) {
        if (g_cfg_devs[i].total > 0) return true;
    }
    return false;
}

static int guard_on(bool guard_was_present) {
    if (ipt_v(true, NULL, 0, "filter", "-N", GUARD_CHAIN, NULL) != 0) {
        if (ipt_v(false, NULL, 0, "filter", "-F", GUARD_CHAIN, NULL) != 0) return -1;
    }
    if (ipt_v(false, NULL, 0, "filter", "-A", GUARD_CHAIN, "-i", g_lan_dev, "-o", g_lan_dev, "-j", "RETURN", NULL) != 0 ||
        ipt_v(false, NULL, 0, "filter", "-A", GUARD_CHAIN, "!", "-i", g_lan_dev, "!", "-o", g_lan_dev, "-j", "RETURN", NULL) != 0 ||
        ipt_v(false, NULL, 0, "filter", "-A", GUARD_CHAIN, "-j", "DROP", NULL) != 0) {
        return -1;
    }

    if (!guard_was_present) {
        if (ipt_v(false, NULL, 0, "filter", "-I", "FORWARD", "1", "-j", GUARD_CHAIN, NULL) != 0) return -1;
        return 0;
    }

    bool first_is_guard = false;
    int guard_count = 0;
    if (ipt_v(true, g_scratch, sizeof(g_scratch), "filter", "-S", "FORWARD", NULL) == 0) {
        bool seen_rule = false;
        const char *p = g_scratch;
        while (*p != '\0') {
            char line[256];
            const char *next = NULL;
            extract_line(p, line, sizeof(line), &next);
            p = next;
            if (strncmp(line, "-A FORWARD ", 11) != 0) continue;
            bool is_guard = line_jumps_to(line, "FORWARD", GUARD_CHAIN);
            if (!seen_rule) {
                seen_rule = true;
                first_is_guard = is_guard;
            }
            if (is_guard) guard_count++;
        }
    }
    if (!first_is_guard || guard_count != 1) {
        if (delete_jumps("filter", "FORWARD", GUARD_CHAIN) != 0) return -1;
        if (ipt_v(false, NULL, 0, "filter", "-I", "FORWARD", "1", "-j", GUARD_CHAIN, NULL) != 0) return -1;
    }
    return 0;
}

static int guard_off(void) {
    if (delete_jumps("filter", "FORWARD", GUARD_CHAIN) != 0) return -1;
    (void)ipt_v(true, NULL, 0, "filter", "-F", GUARD_CHAIN, NULL);
    (void)ipt_v(true, NULL, 0, "filter", "-X", GUARD_CHAIN, NULL);
    return 0;
}

static int build_rules(void) {
    if (ipt_v(false, NULL, 0, "mangle", "-N", MARK_CHAIN, NULL) != 0) return -1;
    /* Short-circuit non-LAN packets (e.g., WAN downloads) before scanning MAC rules. */
    if (ipt_v(false, NULL, 0, "mangle", "-A", MARK_CHAIN, "!", "-i", g_lan_dev, "-j", "RETURN", NULL) != 0) return -1;
    if (ipt_v(false, NULL, 0, "filter", "-N", PARENT_CHAIN, NULL) != 0) return -1;
    /* Single FORWARD jump policy: skip LAN<->LAN and traffic where neither side is LAN. */
    if (ipt_v(false, NULL, 0, "filter", "-A", PARENT_CHAIN, "-i", g_lan_dev, "-o", g_lan_dev, "-j", "RETURN", NULL) != 0 ||
        ipt_v(false, NULL, 0, "filter", "-A", PARENT_CHAIN, "!", "-i", g_lan_dev, "!", "-o", g_lan_dev, "-j", "RETURN", NULL) != 0) {
        return -1;
    }

    for (size_t i = 0; i < g_s_count; i++) {
        StateDev *d = &g_s_devs[i];
        if (!d->active) continue;

        const char *tail = d->key + 6;
        char qname[24], chain[24], mark[24], mark_mask[40], rem_str[32];
        snprintf(qname, sizeof(qname), "sq_%s", tail);
        snprintf(chain, sizeof(chain), "SHAPER_Q_%s", tail);
        make_mark(tail, mark);
        snprintf(mark_mask, sizeof(mark_mask), "%s/0xffffffff", mark);
        uint64_t rem = (d->end > d->used) ? (d->end - d->used) : 0;
        snprintf(rem_str, sizeof(rem_str), "%" PRIu64, rem);

        if (ipt_v(false, NULL, 0, "filter", "-N", chain, NULL) != 0 ||
            ipt_v(false, NULL, 0, "filter", "-A", chain, "-m", "quota2", "--name", qname, "--quota", rem_str, "-j", "RETURN", NULL) != 0 ||
            ipt_v(false, NULL, 0, "filter", "-A", chain, "-j", "DROP", NULL) != 0 ||
            ipt_v(false, NULL, 0, "filter", "-A", PARENT_CHAIN, "-m", "connmark", "--mark", mark_mask, "-j", chain, NULL) != 0 ||
            ipt_v(false, NULL, 0, "mangle", "-A", MARK_CHAIN, "-m", "mac", "--mac-source", d->mac, "-j", "CONNMARK", "--set-xmark", mark_mask, NULL) != 0) {
            return -1;
        }
        d->live = 1;
    }

    if (ipt_v(false, NULL, 0, "mangle", "-I", "PREROUTING", "1", "-j", MARK_CHAIN, NULL) != 0) {
        return -1;
    }
    return 0;
}

static void modprobe_best_effort(const char *mod) {
    char path[64];
    int n = snprintf(path, sizeof(path), "/sys/module/%s", mod);
    if (n > 0 && (size_t)n < sizeof(path) && access(path, F_OK) == 0) {
        return;
    }
    char *argv[] = {(char *)g_modprobe_bin, (char *)mod, NULL};
    (void)run_cmd(argv, true, NULL, 0);
}

/* ---------- Core commands ---------- */

static int apply_locked_ex(const char *reset_key) {
    if (reset_key) {
        load_state();
        (void)load_status();
        if (!find_s_dev(reset_key)) {
            fprintf(stderr, "no quota history for this MAC\n");
            return -1;
        }
        if (load_config() != 0) return -1;
    } else {
        if (load_config() != 0) return -1;
        load_state();
        (void)load_status();
    }

    bool need = cfg_has_quota();
    bool guard_was_present = guard_present();
    bool guard_installed = false;
    if (need || g_s_count > 0) {
        if (write_retry_intent(RETRY_APPLY) != 0) return -1;
        if (guard_on(guard_was_present) != 0) return -1;
        guard_installed = true;
    }

    capture();
    if (reset_key) {
        StateDev *target = find_s_dev(reset_key);
        if (!target) {
            if (guard_installed && !guard_was_present) (void)guard_off();
            return -1;
        }
        target->charged = 0;
        target->used = 0;
        target->end = 0;
        target->live = 0;
    }

    char prev_period[16];
    copy_str(prev_period, sizeof(prev_period), g_period);
    uint64_t prev_end[MAX_DEVS];
    uint8_t prev_live[MAX_DEVS];
    size_t prev_count = g_s_count;
    for (size_t i = 0; i < prev_count; i++) {
        prev_end[i] = g_s_devs[i].end;
        prev_live[i] = g_s_devs[i].live;
    }

    period_check();
    bool period_changed = (strcmp(prev_period, g_period) != 0);

    for (size_t i = 0; i < g_s_count; i++) {
        g_s_devs[i].active = 0;
    }

    for (size_t i = 0; i < g_cfg_count; i++) {
        const CfgDev *c = &g_cfg_devs[i];
        StateDev *d = find_s_dev(c->key);
        if (!d) {
            if (c->total == 0) continue;
            if (g_s_count >= MAX_DEVS) continue;
            d = &g_s_devs[g_s_count++];
            memset(d, 0, sizeof(*d));
            copy_str(d->mac, sizeof(d->mac), c->mac);
            copy_str(d->key, sizeof(d->key), c->key);
        }
        d->total = c->total;
        if (g_enabled && g_routed && c->total > 0) {
            reserve_dev(d);
            d->active = 1;
        }
    }

    /* Prune removed devices that no longer carry any usage or reserved bytes.
     * H1: For same-period active devices whose block end did not change, keep live=1
     * in the pre-flush snapshot so transient build_rules() failures never flip live to 0. */
    size_t keep = 0;
    bool any_active = false;
    for (size_t i = 0; i < g_s_count; i++) {
        StateDev *d = &g_s_devs[i];
        bool keep_live = (!period_changed && d->active && i < prev_count &&
                          prev_live[i] == 1 && d->end == prev_end[i]);
        d->live = keep_live ? 1 : 0;
        if (find_c_dev(d->key)) {
            if (keep != i) g_s_devs[keep] = *d;
            if (g_s_devs[keep].active) any_active = true;
            keep++;
        } else if (d->charged > 0 || d->used > 0) {
            d->total = 0;
            d->active = 0;
            d->live = 0;
            if (keep != i) g_s_devs[keep] = *d;
            keep++;
        }
    }
    g_s_count = keep;

    if (save_state() != 0 || save_status() != 0) {
        if (guard_installed && !guard_was_present) (void)guard_off();
        return -1;
    }

    flush_rules();

    if (any_active) {
        modprobe_best_effort("xt_quota2");
        modprobe_best_effort("xt_connmark");
        modprobe_best_effort("xt_mac");

        if (build_rules() != 0) {
            log_msg("quota install failed; quota guard retained");
            return -1;
        }
        /* Single jump right beneath SHAPER_Q_GUARD -> becomes FORWARD pos 1 once guard_off() runs. */
        if (ipt_v(false, NULL, 0, "filter", "-I", "FORWARD", "2", "-j", PARENT_CHAIN, NULL) != 0) return -1;
    }

    if (save_status() != 0) return -1;
    if (guard_off() != 0) return -1;
    if (read_retry_intent() == RETRY_APPLY) unlink(g_retry_file);
    return 0;
}

static int apply_locked(void) {
    return apply_locked_ex(NULL);
}

static int tick_locked(int check_period) {
    /* Never fabricate a live=0 status snapshot when status is missing (ENOENT);
     * let periodic reconciliation restore rules+status if enabled & routed. */
    if (!load_status()) {
        g_last_live = 0;
        if (check_period && load_config() == 0 && g_enabled && g_routed && cfg_has_quota()) {
            log_msg("quota status missing; reconciling rules");
            return apply_locked();
        }
        return 0;
    }

    load_state();
    capture();

    /* H1 Layer 1 (instant, zero fork): missing/corrupt /proc counter for a live device.
     * Reconcile immediately without writing live=0 or losing used/remaining balance. */
    bool any_missing = false;
    bool any_live = false;
    for (size_t i = 0; i < g_s_count; i++) {
        if (g_s_devs[i].counter_missing) any_missing = true;
        if (g_s_devs[i].live == 1) any_live = true;
    }
    g_last_live = any_live ? 1 : 0;
    if (any_missing) {
        log_msg("quota counter missing; reconciling rules");
        return apply_locked();
    }

    if (check_period) {
        char now[16];
        if (now_period(now) && (g_period[0] == '\0' || period_newer(now, g_period))) {
            if (any_live) {
                return apply_locked();
            }
            /* Not live (e.g. intentionally flushed / disabled / no quotas):
             * update period & reset counters in state/status without re-enabling iptables. */
            bool is_rollover = (g_period[0] != '\0');
            copy_str(g_period, sizeof(g_period), now);
            if (g_s_count == 0) {
                return status_unchanged() ? 0 : save_status();
            }
            if (is_rollover) {
                for (size_t i = 0; i < g_s_count; i++) {
                    g_s_devs[i].charged = 0;
                    g_s_devs[i].used = 0;
                    g_s_devs[i].end = 0;
                    g_s_devs[i].live = 0;
                }
                if (load_config() == 0) {
                    size_t keep = 0;
                    for (size_t i = 0; i < g_s_count; i++) {
                        if (find_c_dev(g_s_devs[i].key)) {
                            if (keep != i) g_s_devs[keep] = g_s_devs[i];
                            keep++;
                        }
                    }
                    g_s_count = keep;
                }
            }
            if (save_state() != 0) return -1;
            return save_status();
        }
        /* H1 Layer 2 (periodic 30s): detect missing FORWARD or PREROUTING hook. */
        if (any_live && !hooks_intact()) {
            log_msg("quota iptables hook missing; reconciling rules");
            return apply_locked();
        }
    }

    /*
     * Batched + Piggyback Refill:
     *   batch_mode[i] == 1: depleted device (end == used && total > used)
     *   batch_mode[i] == 2: near-empty device piggybacking on this flash write
     *                       (end - used <= COALESCE_THRESHOLD && end < total)
     */
    uint8_t batch_mode[MAX_DEVS];
    uint64_t old_end[MAX_DEVS];
    memset(batch_mode, 0, sizeof(batch_mode));
    size_t depleted = 0;

    for (size_t i = 0; i < g_s_count; i++) {
        StateDev *d = &g_s_devs[i];
        old_end[i] = d->end;
        if (d->live == 1 && d->total > d->used && d->end == d->used) {
            batch_mode[i] = 1;
            depleted++;
        }
    }

    if (depleted > 0) {
        /* Reserve next block for all depleted devices */
        for (size_t i = 0; i < g_s_count; i++) {
            if (batch_mode[i] == 1) {
                reserve_dev(&g_s_devs[i]);
            }
        }

        /* Piggyback near-empty active devices in the same single flash write,
         * strictly preserving (new_end - used) <= BLOCK_BYTES (32 MiB max loss). */
        for (size_t i = 0; i < g_s_count; i++) {
            if (batch_mode[i] != 0) continue;
            StateDev *d = &g_s_devs[i];
            if (d->live == 1 && d->total > d->used && d->end > d->used &&
                d->end < d->total && (d->end - d->used) <= COALESCE_THRESHOLD) {
                uint64_t new_end = d->used + BLOCK_BYTES;
                if (new_end > d->total) new_end = d->total;
                if (new_end > d->end) {
                    d->end = new_end;
                    if (d->charged < new_end) d->charged = new_end;
                    batch_mode[i] = 2;
                }
            }
        }

        /* Persist the entire batch to flash in ONE atomic write before raising /proc */
        if (save_state() != 0) return -1;
        if (write_retry_intent(RETRY_APPLY) != 0) return -1;

        for (size_t i = 0; i < g_s_count; i++) {
            if (batch_mode[i] != 0) g_s_devs[i].live = 0;
        }
        if (save_status() != 0) return -1;

        /* Update kernel /proc counters for the batch */
        for (size_t i = 0; i < g_s_count; i++) {
            if (batch_mode[i] == 0) continue;
            StateDev *d = &g_s_devs[i];
            if (batch_mode[i] == 2) {
                /* Re-read live /proc counter to account for bytes sent during fsync() */
                uint64_t cur_rem = 0;
                if (read_remaining(d->key + 6, &cur_rem) && cur_rem <= old_end[i]) {
                    uint64_t actual_used = old_end[i] - cur_rem;
                    if (actual_used > d->used) d->used = actual_used;
                }
            }
            uint64_t new_rem = (d->end > d->used) ? (d->end - d->used) : 0;
            if (set_remaining(d->key + 6, new_rem) != 0) {
                for (size_t j = 0; j <= i; j++) {
                    if (batch_mode[j] != 0) (void)set_remaining(g_s_devs[j].key + 6, 0);
                }
                /* Preserve already-saved pre-refill live=0 snapshot; .retry=apply reconciles cleanly. */
                g_last_live = 1;
                return -1;
            }
        }

        for (size_t i = 0; i < g_s_count; i++) {
            if (batch_mode[i] != 0) g_s_devs[i].live = 1;
        }
        if (save_status() != 0) {
            for (size_t i = 0; i < g_s_count; i++) {
                if (batch_mode[i] != 0) (void)set_remaining(g_s_devs[i].key + 6, 0);
            }
            g_last_live = 1;
            return -1;
        }
        if (read_retry_intent() == RETRY_APPLY) unlink(g_retry_file);
        return 0;
    }

    if (status_unchanged()) {
        return 0;
    }
    return save_status();
}

static int reset_locked(const char *raw_mac) {
    char mac[32];
    lowercase_str(mac, sizeof(mac), raw_mac);
    if (!is_mac(mac)) {
        fprintf(stderr, "invalid MAC\n");
        return -1;
    }
    char key[13];
    mac_to_key(mac, key);

    if (apply_locked_ex(key) != 0) return -1;
    printf("reset %s\n", mac);
    return 0;
}

static int flush_locked(void) {
    if (write_retry_intent(RETRY_FLUSH) != 0) return -1;
    if (load_config() != 0) {
        copy_str(g_lan_dev, sizeof(g_lan_dev), "br-lan");
    }
    load_state();
    (void)load_status();
    bool guard_was_present = guard_present();
    if (guard_on(guard_was_present) != 0) return -1;
    capture();
    for (size_t i = 0; i < g_s_count; i++) g_s_devs[i].live = 0;
    if (save_status() != 0) {
        if (!guard_was_present) (void)guard_off();
        return -1;
    }
    flush_rules();
    if (guard_off() != 0) return -1;
    unlink(g_retry_file);
    return 0;
}

static int cmd_status(void) {
    int fd = open(g_status_file, O_RDONLY);
    if (fd < 0) return (errno == ENOENT) ? 0 : -1;
    for (;;) {
        ssize_t r = read(fd, g_scratch, sizeof(g_scratch));
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        if (write_all(STDOUT_FILENO, g_scratch, (size_t)r) != 0) {
            close(fd);
            return -1;
        }
    }
    close(fd);
    return 0;
}

static bool status_has_live(void) {
    if (read_file_to_scratch(g_status_file) < 0) return false;
    const char *p = g_scratch;
    while (*p != '\0') {
        char line[256];
        const char *next = NULL;
        size_t len = extract_line(p, line, sizeof(line), &next);
        p = next;
        if (len >= 2 && line[len - 2] == ' ' && line[len - 1] == '1') {
            return true;
        }
    }
    return false;
}

static int daemon_check_ms(void) {
    const char *v = getenv("SHAPER_CHECK_MS");
    if (!v || v[0] == '\0') return 30000;
    uint64_t n = 0;
    if (!parse_uint(v, &n) || n < 100) return 30000;
    if (n > 3600000) n = 3600000;
    return (int)n;
}

static int cmd_daemon(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    int check_interval_ms = daemon_check_ms();
    int elapsed_ms = 0;
    int fail_streak = 0;
    while (!g_stop) {
        int check = (elapsed_ms >= check_interval_ms) ? 1 : 0;
        bool locked = false;
        int rc = 0;

        if (acquire_lock(1) == 0) {
            locked = true;
            if (check) elapsed_ms = 0;
            RetryIntent pending = read_retry_intent();
            if (pending == RETRY_FLUSH) {
                rc = flush_locked();
                if (rc != 0) {
                    (void)write_retry_intent(RETRY_FLUSH);
                    if (fail_streak < 3) log_msg("quota flush retry failed; will retry flush");
                }
            } else if (pending == RETRY_APPLY) {
                rc = apply_locked();
                if (rc != 0) {
                    (void)write_retry_intent(RETRY_APPLY);
                    if (fail_streak < 3) log_msg("quota apply retry failed; will retry apply");
                }
            } else if (check && guard_present()) {
                if (status_has_live()) {
                    rc = apply_locked();
                    if (rc != 0) (void)write_retry_intent(RETRY_APPLY);
                } else if (access(g_status_file, F_OK) == 0) {
                    rc = flush_locked();
                    if (rc != 0) (void)write_retry_intent(RETRY_FLUSH);
                } else if (load_config() == 0 && g_enabled && g_routed && cfg_has_quota()) {
                    rc = apply_locked();
                    if (rc != 0) (void)write_retry_intent(RETRY_APPLY);
                } else {
                    rc = flush_locked();
                    if (rc != 0) (void)write_retry_intent(RETRY_FLUSH);
                }
                if (rc != 0 && fail_streak < 3) log_msg("quota guard recovery failed; will retry");
            } else {
                rc = tick_locked(check);
                if (rc != 0) {
                    if (g_last_live != 0) (void)write_retry_intent(RETRY_APPLY);
                    if (fail_streak < 3) log_msg("quota tick failed; will retry apply");
                }
            }
            if (rc == 0) {
                fail_streak = 0;
            } else if (fail_streak < 1000) {
                fail_streak++;
            }
            release_lock();
        }

        if (g_stop) break;
        /* H1 Backoff on consecutive failures: 500ms -> 2s -> 5s. */
        int sleep_ms = 500;
        if (fail_streak == 1) {
            sleep_ms = 500;
        } else if (fail_streak == 2) {
            sleep_ms = 2000;
        } else if (fail_streak >= 3) {
            sleep_ms = 5000;
        } else if (locked && rc == 0) {
            if (g_last_live == 0 && access(g_retry_file, F_OK) != 0) {
                sleep_ms = (check_interval_ms < 5000) ? check_interval_ms : 5000;
            }
        } else if (!locked && access(g_retry_file, F_OK) != 0 && !status_has_live()) {
            sleep_ms = (check_interval_ms < 5000) ? check_interval_ms : 5000;
        }
        elapsed_ms += sleep_ms;
        struct timespec ts;
        ts.tv_sec = sleep_ms / 1000;
        ts.tv_nsec = (long)(sleep_ms % 1000) * 1000000L;
        nanosleep(&ts, NULL);
    }
    return 0;
}

int main(int argc, char **argv) {
    init_paths();
    openlog("shaper-quota", LOG_PID, LOG_DAEMON);

    const char *cmd = (argc >= 2) ? argv[1] : "";
    int tries = cli_lock_tries();
    int rc = 1;

    if (strcmp(cmd, "status") == 0) {
        rc = (cmd_status() == 0) ? 0 : 1;
        closelog();
        return rc;
    } else if (strcmp(cmd, "apply") == 0) {
        if (acquire_lock(tries) == 0) {
            if (read_retry_intent() == RETRY_FLUSH) {
                rc = (flush_locked() == 0) ? 0 : 1;
                if (rc != 0) (void)write_retry_intent(RETRY_FLUSH);
            } else {
                rc = (apply_locked() == 0) ? 0 : 1;
                if (rc != 0) (void)write_retry_intent(RETRY_APPLY);
            }
            release_lock();
        } else {
            write_retry_if_absent(RETRY_APPLY);
        }
    } else if (strcmp(cmd, "flush") == 0) {
        if (acquire_lock(tries) == 0) {
            rc = (flush_locked() == 0) ? 0 : 1;
            if (rc != 0) (void)write_retry_intent(RETRY_FLUSH);
            release_lock();
        } else {
            (void)write_retry_intent(RETRY_FLUSH);
        }
    } else if (strcmp(cmd, "checkpoint") == 0 ||
               strcmp(cmd, "tick") == 0 ||
               strcmp(cmd, "rollover") == 0) {
        if (acquire_lock(tries) == 0) {
            RetryIntent pending = read_retry_intent();
            if (pending == RETRY_FLUSH) {
                rc = (flush_locked() == 0) ? 0 : 1;
                if (rc != 0) (void)write_retry_intent(RETRY_FLUSH);
            } else if (pending == RETRY_APPLY) {
                rc = (apply_locked() == 0) ? 0 : 1;
                if (rc != 0) (void)write_retry_intent(RETRY_APPLY);
            } else {
                rc = (tick_locked(1) == 0) ? 0 : 1;
                if (rc != 0 && g_last_live != 0) (void)write_retry_intent(RETRY_APPLY);
            }
            release_lock();
        } else {
            write_retry_if_absent(RETRY_APPLY);
        }
    } else if (strcmp(cmd, "reset") == 0) {
        if (argc == 3) {
            if (acquire_lock(tries) == 0) {
                if (read_retry_intent() == RETRY_FLUSH) {
                    if (flush_locked() != 0) (void)write_retry_intent(RETRY_FLUSH);
                    fprintf(stderr, "quota flush pending; retry reset\n");
                    rc = 1;
                } else {
                    rc = (reset_locked(argv[2]) == 0) ? 0 : 1;
                }
                release_lock();
            } else {
                write_retry_if_absent(RETRY_APPLY);
            }
        }
    } else if (strcmp(cmd, "daemon") == 0) {
        rc = (cmd_daemon() == 0) ? 0 : 1;
        closelog();
        return rc;
    } else {
        fprintf(stderr, "usage: %s {apply|flush|checkpoint|rollover|reset MAC|daemon|status}\n", argv[0]);
        closelog();
        return 1;
    }

    closelog();
    return rc;
}
