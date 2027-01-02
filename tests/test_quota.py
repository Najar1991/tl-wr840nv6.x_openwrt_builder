#!/usr/bin/env python3
"""Stateful quota & shaper integration tests. No root, network or kernel modules needed.

QUOTA_TEST_SHELL='busybox sh' python3 tests/test_quota.py runs the shell scripts
under ash. The packet model checks mangle CONNMARK and filter quota2 rule direction
and quota behavior; it does not replace validation on the router's actual Kernel 4.14.
"""
import fcntl
import json
import os
from pathlib import Path
import shlex
import signal
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC_C = ROOT / 'src/shaper-quota.c'
BLOCK = 32 * 1024 * 1024
MB = 1024 * 1024
MAC1 = 'aa:bb:cc:dd:ee:01'
MAC2 = 'aa:bb:cc:dd:ee:02'
MAC3 = 'aa:bb:cc:dd:ee:03'

_COMPILED_BIN = None
_MOCK_IPT_CLIENT = None
_BUILD_TMPDIR = None

_MOCK_IPT_CLIENT_C = r'''
#include <arpa/inet.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int write_all(int fd, const void *buf, size_t len) {
    const unsigned char *p = (const unsigned char *)buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)n;
        len -= (size_t)n;
    }
    return 0;
}

int main(int argc, char **argv) {
    const char *sock_path = getenv("QUOTA_TEST_SOCK");
    if (!sock_path || !sock_path[0]) return 125;

    int fd = socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) return 124;

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (strlen(sock_path) >= sizeof(addr.sun_path)) {
        close(fd);
        return 123;
    }
    strcpy(addr.sun_path, sock_path);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        close(fd);
        return 122;
    }

    char pidbuf[32];
    int pidlen = snprintf(pidbuf, sizeof(pidbuf), "%ld", (long)getpid());
    if (pidlen <= 0 || (size_t)pidlen >= sizeof(pidbuf)) {
        close(fd);
        return 121;
    }

    size_t total = (size_t)pidlen + 1;
    for (int i = 1; i < argc; i++) {
        total += strlen(argv[i]) + 1;
    }
    uint32_t net_len = htonl((uint32_t)total);
    if (write_all(fd, &net_len, sizeof(net_len)) != 0 ||
        write_all(fd, pidbuf, (size_t)pidlen + 1) != 0) {
        close(fd);
        return 120;
    }
    for (int i = 1; i < argc; i++) {
        if (write_all(fd, argv[i], strlen(argv[i]) + 1) != 0) {
            close(fd);
            return 120;
        }
    }

    unsigned char rc = 1;
    for (;;) {
        ssize_t n = read(fd, &rc, 1);
        if (n < 0 && errno == EINTR) continue;
        if (n != 1) {
            close(fd);
            return 1;
        }
        break;
    }

    char buf[4096];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof(buf));
        if (n < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (n == 0) break;
        if (write_all(STDOUT_FILENO, buf, (size_t)n) != 0) break;
    }

    close(fd);
    return (int)rc;
}
'''

_MOCK_SH_SCRIPTS = {
    'logger': '#!/bin/sh\nexit 0\n',
    'modprobe': '#!/bin/sh\nexit 0\n',
    'date': '#!/bin/sh\ncat "$QUOTA_TEST_DIR/date"\n',
    'uci': '#!/bin/sh\necho dhcp\n',
    'sync': (
        '#!/bin/sh\n'
        'if [ -f "$QUOTA_TEST_DIR/slow-sync" ]; then\n'
        '    printf "%s" "$$" > "$QUOTA_TEST_DIR/sync-started"\n'
        '    sleep "$(cat "$QUOTA_TEST_DIR/slow-sync")"\n'
        'fi\n'
        '[ -f "$QUOTA_TEST_DIR/fail-sync" ] && exit 1\n'
        'if [ -f "$QUOTA_TEST_DIR/unlink-on-sync" ]; then\n'
        '    rm -f "$(cat "$QUOTA_TEST_DIR/unlink-on-sync")"\n'
        'fi\n'
        'printf "sync\\n" >> "$QUOTA_TEST_DIR/writes"\n'
        'exit 0\n'
    ),
}

_MOCK_TC_SCRIPT_TMPL = (
    '#!/bin/sh\n'
    'log={log}\n'
    'batch=0\n'
    'for a in "$@"; do\n'
    '    [ "$a" = "-batch" ] && batch=1\n'
    'done\n'
    'if [ "$batch" = "1" ]; then\n'
    '    while IFS= read -r line; do\n'
    '        [ -n "$line" ] && printf "%s\\n" "$line" >> "$log"\n'
    '    done\n'
    'else\n'
    '    printf "%s\\n" "$*" >> "$log"\n'
    'fi\n'
    'exit 0\n'
)


def _get_build_tmpdir():
    global _BUILD_TMPDIR
    if _BUILD_TMPDIR is None:
        _BUILD_TMPDIR = tempfile.TemporaryDirectory(prefix='shaper-quota-bin-')
    return Path(_BUILD_TMPDIR.name)


def get_quota_binary():
    global _COMPILED_BIN
    env_bin = os.environ.get('SHAPER_QUOTA_BIN')
    if env_bin:
        return Path(env_bin)
    if _COMPILED_BIN is None:
        out = _get_build_tmpdir() / 'shaper-quota'
        cc = os.environ.get('CC', 'gcc')
        subprocess.run(
            [cc, '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(out), str(SRC_C)],
            check=True,
        )
        _COMPILED_BIN = out
    return _COMPILED_BIN


def get_mock_ipt_client():
    global _MOCK_IPT_CLIENT
    if _MOCK_IPT_CLIENT is None:
        bdir = _get_build_tmpdir()
        src = bdir / 'mock-ipt-client.c'
        out = bdir / 'mock-ipt-client'
        src.write_text(_MOCK_IPT_CLIENT_C)
        cc = os.environ.get('CC', 'gcc')
        subprocess.run(
            [cc, '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(out), str(src)],
            check=True,
        )
        _MOCK_IPT_CLIENT = out
    return _MOCK_IPT_CLIENT


def _atomic_write_text(path, text):
    tmp = path.parent / f'.{path.name}.{threading.get_ident()}.tmp'
    tmp.write_text(text)
    os.replace(tmp, path)


def mock_iptables(base, args):
    """Apply an iptables command against base/iptables.json; returns (rc, stdout_str)."""
    if (base / 'log-iptables').exists():
        with (base / 'log-iptables').open('a') as lf:
            lf.write(f'{time.monotonic():.3f} {" ".join(args)}\n')
    failure = base / 'fail-iptables'
    if failure.exists() and failure.read_text() in ' '.join(args):
        return 1, ''
    dbfile = base / 'iptables.json'
    db = json.loads(dbfile.read_text()) if dbfile.exists() else {
        'filter': {'FORWARD': [['-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT']]},
        'mangle': {'PREROUTING': []},
    }
    args = list(args)
    while args and args[0] == '-w':
        args = args[1:]
    assert args and args[0] == '-t', args
    table, op, *args = args[1:]
    chains = db[table]
    chain = args[0] if args else None
    rule = args[1:]
    rc = 0
    out_lines = []
    if op == '-S':
        if chain and chain not in chains:
            return 1, ''
        for c, rules in chains.items():
            if chain and c != chain:
                continue
            if not chain:
                out_lines.append(('-P ' + c + ' ACCEPT') if c in ('FORWARD', 'PREROUTING') else '-N ' + c)
            for r in rules:
                out_lines.append('-A ' + c + ' ' + ' '.join(r))
    elif op == '-N':
        if chain in chains:
            return 1, ''
        chains[chain] = []
    elif chain not in chains:
        return 1, ''
    elif op == '-F':
        chains[chain] = []
    elif op == '-X':
        if chains[chain] or any('-j' in r and r[r.index('-j') + 1] == chain
                                for rules in chains.values() for r in rules):
            return 1, ''
        del chains[chain]
    elif op in ('-C', '-D'):
        if rule not in chains[chain]:
            return 1, ''
        if op == '-D':
            chains[chain].remove(rule)
    elif op in ('-A', '-I'):
        pos = len(chains[chain])
        if op == '-I':
            pos = 0
            if rule and rule[0].isdigit():
                idx = int(rule[0])
                # Real iptables rejects -I CHAIN N when N < 1 or N > len(chain) + 1.
                if idx < 1 or idx > len(chains[chain]) + 1:
                    return 1, ''
                pos = idx - 1
                rule = rule[1:]
        chains[chain].insert(pos, rule)
        if '--name' in rule:
            counter = base / 'proc' / rule[rule.index('--name') + 1]
            if not counter.exists():
                counter.write_text(rule[rule.index('--quota') + 1])
    else:
        raise AssertionError((op, args))
    active = {r[r.index('--name') + 1] for t in db.values()
              for rules in t.values() for r in rules if '--name' in r}
    for f in (base / 'proc').iterdir():
        if f.name not in active:
            f.unlink(missing_ok=True)
    _atomic_write_text(dbfile, json.dumps(db))
    return rc, ('\n'.join(out_lines) + '\n') if out_lines else ''


def _recv_exact(conn, n):
    chunks = []
    rem = n
    while rem > 0:
        chunk = conn.recv(rem)
        if not chunk:
            return None
        chunks.append(chunk)
        rem -= len(chunk)
    return b''.join(chunks)


class _IptHandler(socketserver.BaseRequestHandler):
    def handle(self):
        hdr = _recv_exact(self.request, 4)
        if hdr is None:
            return
        total = struct.unpack('!I', hdr)[0]
        payload = _recv_exact(self.request, total)
        if payload is None:
            return
        parts = payload.rstrip(b'\x00').decode('utf-8', 'surrogateescape').split('\x00')
        if not parts:
            return
        client_pid = int(parts[0])
        args = parts[1:]
        base = self.server.base_dir

        slow = base / 'slow-iptables'
        if slow.exists():
            try:
                time.sleep(float(slow.read_text().strip()))
            except (FileNotFoundError, ValueError):
                pass

        pause = base / 'pause-iptables'
        if pause.exists():
            try:
                needle = pause.read_text().strip()
            except FileNotFoundError:
                needle = ''
            if needle and needle in ' '.join(args):
                _atomic_write_text(base / 'iptables-paused', str(client_pid))
                for _ in range(600):
                    if not pause.exists():
                        break
                    try:
                        os.kill(client_pid, 0)
                    except ProcessLookupError:
                        return
                    time.sleep(0.025)

        with self.server.db_lock:
            rc, out_text = mock_iptables(base, args)
        try:
            self.request.sendall(bytes([rc & 0xff]) + out_text.encode('utf-8'))
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass


class IptablesMockServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, sock_path, base_dir):
        self.base_dir = base_dir
        self.db_lock = threading.Lock()
        super().__init__(str(sock_path), _IptHandler)


class QuotaTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='sq-')
        self.base = Path(self.temp.name)
        for d in ('bin', 'proc', 'run', 'etc'):
            (self.base / d).mkdir()
        self.helper = get_quota_binary()
        self.ipt_sock = self.base / 's'
        self.ipt_server = IptablesMockServer(self.ipt_sock, self.base)
        self.ipt_thread = threading.Thread(
            target=self.ipt_server.serve_forever, kwargs={'poll_interval': 0.05}, daemon=True
        )
        self.ipt_thread.start()

        os.symlink(str(get_mock_ipt_client()), str(self.base / 'bin/iptables'))
        for name, script in _MOCK_SH_SCRIPTS.items():
            p = self.base / 'bin' / name
            p.write_text(script)
            p.chmod(0o755)

        self.env = dict(
            os.environ,
            QUOTA_TEST_DIR=str(self.base),
            QUOTA_TEST_SOCK=str(self.ipt_sock),
            PATH=str(self.base / 'bin') + os.pathsep + os.environ['PATH'],
        )
        for key, value in {
            'FUNCTIONS': 'functions', 'STATE_FILE': 'etc/state',
            'STATUS_FILE': 'run/status', 'LOCK_FILE': 'run/lock',
            'MARKS_LOCK': 'run/marks.lock', 'INIT_LOCK': 'run/init.lock',
            'QUOTA_PROC': 'proc', 'IPT': 'bin/iptables', 'SYNC': 'bin/sync',
            'DATE': 'bin/date', 'MODPROBE': 'bin/modprobe',
            'CONFIG_SHAPER': 'etc/config.shaper',
            'CONFIG_NETWORK': 'etc/config.network',
        }.items():
            self.env['SHAPER_' + key] = str(self.base / value)
        self.env['QUOTA_TEST_CONFIG'] = str(self.base / 'config')
        (self.base / 'functions').write_text('config_load() { . "$QUOTA_TEST_CONFIG"; }\n')
        (self.base / 'date').write_text('2026-12')
        self.config()

    def tearDown(self):
        self.ipt_server.shutdown()
        self.ipt_server.server_close()
        self.ipt_thread.join(timeout=5)
        self.temp.cleanup()

    def _shell(self):
        return shlex.split(os.environ.get('QUOTA_TEST_SHELL', 'sh'))

    def config(self, q1=256, q2=128, enabled=1, wan='auto', mac2=MAC2, devices=None, wan_proto='dhcp', lan=None):
        if devices is None:
            devices = [(MAC1, q1), (mac2, q2)]
        uci_lines = [
            "config shaper 'settings'",
            f"\toption enabled '{enabled}'",
            f"\toption wan '{wan}'",
        ]
        values = {'settings.enabled': enabled, 'settings.wan': wan}
        if lan is not None:
            uci_lines.append(f"\toption lan '{lan}'")
            values['settings.lan'] = lan
        uci_lines.append("")
        sec_names = []
        for idx, entry in enumerate(devices):
            if len(entry) == 3:
                mac, qmb, dev_en = entry
            else:
                mac, qmb = entry
                dev_en = 1
            sec = f'd{idx}'
            sec_names.append(sec)
            values[f'{sec}.mac'] = mac
            values[f'{sec}.quota_mb'] = qmb
            values[f'{sec}.enabled'] = dev_en
            uci_lines.extend([
                "config device",
                f"\toption mac '{mac}'",
                f"\toption quota_mb '{qmb}'",
                f"\toption enabled '{dev_en}'",
                "",
            ])
        (self.base / 'etc/config.shaper').write_text('\n'.join(uci_lines))
        (self.base / 'etc/config.network').write_text(
            f"config interface 'wan'\n\toption proto '{wan_proto}'\n"
        )
        text = 'config_get() { local __q; case "$2.$3" in\n'
        for key, value in values.items():
            text += shlex.quote(key) + ') __q=' + shlex.quote(str(value)) + ' ;;\n'
        text += '*) __q=${4:-} ;; esac; eval "$1=\\$__q"; }\n'
        text += (
            'config_get_bool() { local __v; config_get __v "$2" "$3" "${4:-0}"; '
            'case "$__v" in 1|on|true|yes|enabled) __v=1 ;; 0|off|false|no|disabled) __v=0 ;; '
            '*) __v=${4:-0} ;; esac; eval "$1=\\$__v"; }\n'
        )
        foreach_body = ' '.join(f'"$1" {s};' for s in sec_names) or ':'
        text += f'config_foreach() {{ {foreach_body} }}\n'
        (self.base / 'config').write_text(text)

    def runq(self, *args, ok=True, env=None):
        p = subprocess.run([str(self.helper), *args],
                           env=env if env is not None else self.env,
                           text=True, capture_output=True, timeout=30)
        if ok:
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        else:
            self.assertNotEqual(p.returncode, 0)
        return p

    def status(self, mac=MAC1):
        lines = (self.base / 'run/status').read_text().splitlines()
        return [int(x) for l in lines if (p := l.split())[:2] == ['dev', mac] for x in p[2:]][:]

    def counter(self, mac=MAC1):
        return self.base / 'proc' / ('sq_' + mac.replace(':', '')[-6:])

    def spend(self, size, mac=MAC1):
        p = self.counter(mac)
        before = int(p.read_text())
        p.write_text(str(max(before - size, 0)))
        return before >= size

    def writes(self):
        p = self.base / 'writes'
        return len(p.read_text().splitlines()) // 2 if p.exists() else 0

    def eval_mangle_connmark(self, mac, incoming='br-lan', db=None):
        """Evaluate mangle PREROUTING rules and return the resulting CONNMARK."""
        if db is None:
            db = json.loads((self.base / 'iptables.json').read_text())
        mark = 0
        mac_l = mac.lower()

        def walk(name):
            nonlocal mark
            for rule in db['mangle'].get(name, []):
                matched = True
                if '-i' in rule:
                    idx = rule.index('-i')
                    eq = (rule[idx + 1] == incoming)
                    if idx > 0 and rule[idx - 1] == '!':
                        eq = not eq
                    matched &= eq
                if '--mac-source' in rule:
                    matched &= (rule[rule.index('--mac-source') + 1].lower() == mac_l)
                if not matched:
                    continue
                target = rule[rule.index('-j') + 1]
                if target == 'RETURN':
                    return 'RETURN'
                if target == 'CONNMARK' and '--set-xmark' in rule:
                    spec = rule[rule.index('--set-xmark') + 1]
                    val_s, *mask_s = spec.split('/')
                    val = int(val_s, 0)
                    mask = int(mask_s[0], 0) if mask_s else 0xffffffff
                    mark = (mark & ~mask) ^ val
                    continue
                if target in db['mangle']:
                    walk(target)
            return None

        walk('PREROUTING')
        return mark

    def packet(self, direction, mac=MAC1, size=1500, incoming=None, outgoing=None, lan_dev='br-lan'):
        """Evaluate mangle PREROUTING (CONNMARK) + filter FORWARD (quota2) rules."""
        db = json.loads((self.base / 'iptables.json').read_text())
        if incoming is None or outgoing is None:
            incoming, outgoing = (lan_dev, 'eth0.2') if direction == 'up' else ('eth0.2', lan_dev)
            if direction == 'lan':
                incoming = outgoing = lan_dev
            elif direction == 'wan':
                incoming = outgoing = 'eth0.2'
        # LAN-initiated IPv4 flow gets its CONNMARK from mangle PREROUTING on LAN ingress.
        connmark = self.eval_mangle_connmark(mac, incoming=lan_dev, db=db)

        def chain(name):
            for rule in db['filter'][name]:
                matched = True
                for opt, value in (('-i', incoming), ('-o', outgoing)):
                    if opt in rule:
                        index = rule.index(opt)
                        equal = rule[index + 1] == value
                        if index > 0 and rule[index - 1] == '!':
                            equal = not equal
                        matched &= equal
                if '--mark' in rule:
                    spec = rule[rule.index('--mark') + 1]
                    val_s, *mask_s = spec.split('/')
                    val = int(val_s, 0)
                    mask = int(mask_s[0], 0) if mask_s else 0xffffffff
                    matched &= ((connmark & mask) == (val & mask))
                if not matched:
                    continue
                if '--name' in rule:
                    counter = self.base / 'proc' / rule[rule.index('--name') + 1]
                    before = int(counter.read_text())
                    cost = 1 if '--packets' in rule else size
                    if before < cost:
                        if '--no-change' not in rule:
                            counter.write_text('0')
                        continue
                    if '--no-change' not in rule:
                        counter.write_text(str(before - cost))
                target = rule[rule.index('-j') + 1]
                if target in ('ACCEPT', 'DROP', 'RETURN'):
                    return target
                result = chain(target)
                if result != 'RETURN':
                    return result
            return 'ACCEPT' if name == 'FORWARD' else 'RETURN'
        return chain('FORWARD')

    def test_packet_direction_counts_upload_and_download_and_blocks_both(self):
        self.config(q1=1)
        self.runq('apply')
        before = int(self.counter().read_text())
        self.assertEqual(self.packet('up', size=50000), 'ACCEPT')
        self.assertEqual(int(self.counter().read_text()), before - 50000)
        self.assertEqual(self.packet('down', size=10000), 'ACCEPT')
        self.assertEqual(int(self.counter().read_text()), before - 60000)
        self.assertEqual(self.packet('lan', size=10000), 'ACCEPT')
        self.assertEqual(int(self.counter().read_text()), before - 60000)
        self.spend(int(self.counter().read_text()) - 2000)
        self.assertEqual(self.packet('up', size=1500), 'ACCEPT')
        self.assertEqual(int(self.counter().read_text()), 500)
        self.assertEqual(self.packet('up', size=1500), 'DROP')
        self.assertEqual(self.packet('down'), 'DROP')
        self.assertEqual(self.packet('up'), 'DROP')
        self.assertEqual(self.packet('lan'), 'ACCEPT')
        self.assertEqual(self.packet('down', MAC2), 'ACCEPT')

    def test_init_applies_quota_without_rate_limits_and_on_disable(self):
        source = (ROOT / 'files/etc/init.d/shaper').read_text()
        source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
        init = self.base / 'init'
        wrapper = self.base / 'quota'
        wrapper.write_text('#!/bin/sh\nexec ' + shlex.quote(str(self.helper)) + ' "$@"\n')
        wrapper.chmod(0o755)
        init.write_text(source + '\nSTATE_FILE=' + shlex.quote(str(self.base / 'run/interfaces')) +
                        '\nMARKS=/nonexistent\nQUOTA=' + shlex.quote(str(wrapper)) + '\napply_all\n')
        shell = self._shell()
        for enabled in (1, 0):
            self.config(enabled=enabled)
            p = subprocess.run(shell + [str(init)], env=self.env, capture_output=True, text=True, timeout=30)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
            self.assertEqual(self.counter().exists(), bool(enabled))

    def test_initial_block_is_reserved_and_reapply_does_not_write(self):
        self.runq('apply')
        self.assertEqual(int(self.counter().read_text()), BLOCK)
        self.assertEqual(self.status()[:4], [256 * MB, 0, 256 * MB, 0])
        count = self.writes()
        self.runq('apply'); self.runq('tick')
        self.assertEqual(self.writes(), count)
        self.assertNotIn('dev   ', (self.base / 'etc/state').read_text())

    def test_usage_and_reservation_before_refill(self):
        self.runq('apply')
        self.assertTrue(self.spend(20 * MB))
        self.runq('tick')
        self.assertEqual(self.status()[1], 20 * MB)
        self.assertFalse(self.spend(80 * MB))
        self.assertFalse(self.spend(1))
        count = self.writes()
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1)
        self.assertEqual(self.status()[1], BLOCK)
        self.assertEqual(int(self.counter().read_text()), BLOCK)

    def test_independent_exhaustion_and_reset(self):
        self.config(q1=32)
        self.runq('apply'); self.spend(32 * MB); self.spend(10 * MB, MAC2)
        self.runq('tick')
        self.assertEqual(self.status()[2:4], [0, 1])
        self.runq('reset', MAC1)
        self.assertEqual(self.status()[1], 0)
        self.assertEqual(self.status(MAC2)[1], 10 * MB)

    def test_increase_decrease_unlimited_keeps_usage(self):
        self.runq('apply'); self.spend(25 * MB)
        self.config(q1=10); self.runq('apply')
        self.assertEqual(self.status()[1:4], [25 * MB, 0, 1])
        self.config(q1=0); self.runq('apply')
        self.assertFalse(self.counter().exists())
        self.config(q1=512); self.runq('apply')
        self.assertEqual(self.status()[1], 25 * MB)
        self.assertEqual(int(self.counter().read_text()), BLOCK - 25 * MB)

    def test_disabled_and_bridge_keep_snapshot(self):
        self.runq('apply'); self.spend(12 * MB)
        self.config(enabled=0); self.runq('apply'); self.runq('tick')
        self.assertFalse(self.counter().exists())
        self.config(wan='none'); self.runq('apply')
        self.assertEqual(self.status()[1], 12 * MB)
        self.config(); self.runq('apply')
        self.assertEqual(self.status()[1], 12 * MB)

    def test_firewall_reload_uses_ram_snapshot(self):
        self.runq('apply'); self.spend(17 * MB); self.runq('tick')
        (self.base / 'iptables.json').unlink()
        for p in (self.base / 'proc').iterdir():
            p.unlink()
        self.runq('apply')
        self.assertEqual(self.status()[1], 17 * MB)
        self.assertEqual(int(self.counter().read_text()), BLOCK - 17 * MB)

    def test_power_cut_charges_reserved_block(self):
        self.runq('apply'); self.spend(1 * MB)
        (self.base / 'run/status').unlink()
        (self.base / 'iptables.json').unlink()
        for p in (self.base / 'proc').iterdir():
            p.unlink()
        self.runq('apply')
        self.assertEqual(self.status()[1], BLOCK)
        self.assertEqual(int(self.counter().read_text()), BLOCK)

    def test_rollover_once_backward_and_pre_ntp_clock(self):
        self.runq('apply'); self.spend(19 * MB)
        (self.base / 'date').write_text('2027-01')
        self.runq('rollover')
        self.assertEqual(self.status()[1], 0)
        self.spend(3 * MB)
        self.runq('rollover')
        self.assertEqual(self.status()[1], 3 * MB)
        count = self.writes()
        for date in ('2026-12', '1970-01', 'nonsense', '2027-13'):
            (self.base / 'date').write_text(date)
            self.runq('tick')
            self.assertEqual(self.status()[1], 3 * MB)
        self.assertEqual(self.writes(), count)
        self.runq('apply')
        self.assertEqual(self.status()[1], 3 * MB)

    def test_initial_ntp_does_not_reset_pre_clock_usage(self):
        (self.base / 'date').write_text('1970-01')
        self.runq('apply'); self.spend(11 * MB)
        (self.base / 'date').write_text('2026-12')
        self.runq('tick')
        self.assertEqual(self.status()[1], 11 * MB)

    def test_write_failure_cannot_release_next_block(self):
        self.runq('apply'); self.spend(BLOCK)
        (self.base / 'fail-sync').touch()
        self.runq('tick', ok=False)
        self.assertEqual(int(self.counter().read_text()), 0)
        (self.base / 'fail-sync').unlink()
        self.runq('tick')
        self.assertEqual(int(self.counter().read_text()), BLOCK)

    def test_failed_rollover_preserves_counters_and_period(self):
        self.runq('apply'); self.spend(9 * MB)
        (self.base / 'date').write_text('2027-01')
        (self.base / 'fail-sync').touch()
        self.runq('rollover', ok=False)
        self.assertEqual(int(self.counter().read_text()), BLOCK - 9 * MB)
        self.assertTrue((self.base / 'etc/state').read_text().startswith('period 2026-12'))
        (self.base / 'fail-sync').unlink()
        self.runq('apply')
        self.assertEqual(self.status()[1], 0)

    def test_rule_failure_retains_guard_and_retry_recovers(self):
        (self.base / 'fail-iptables').write_text('--name')
        self.runq('apply', ok=False)
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db['filter']['FORWARD'][0], ['-j', 'SHAPER_Q_GUARD'])
        self.assertEqual(sum(1 for r in db['filter']['FORWARD'] if r[-1] == 'SHAPER_Q_GUARD'), 1)
        self.assertEqual(self.packet('down'), 'DROP')
        self.assertEqual(self.packet('up'), 'DROP')
        self.assertEqual(self.packet('lan'), 'ACCEPT')
        self.assertEqual(self.packet('wan'), 'ACCEPT')
        (self.base / 'fail-iptables').unlink()
        self.runq('apply')
        self.assertEqual(self.status()[1], 0)

    def test_hook_precedes_established_and_does_not_match_lan(self):
        self.runq('apply')
        db = json.loads((self.base / 'iptables.json').read_text())
        rules = db['filter']['FORWARD']
        self.assertEqual(rules[0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(rules[1][-1], 'ACCEPT')
        self.assertEqual(sum(1 for r in rules if r[-1] == 'SHAPER_QUOTA'), 1)
        self.assertNotIn('SHAPER_Q_GUARD', db['filter'])
        self.assertNotIn('SHAPER_Q_UPLOAD', db['filter'])
        marks = db['mangle']['SHAPER_Q_MARK']
        # Rule 1 short-circuits WAN/non-LAN packets; remaining rules set CONNMARK by MAC.
        self.assertEqual(marks[0], ['!', '-i', 'br-lan', '-j', 'RETURN'])
        self.assertEqual(len(marks), 3)
        self.assertTrue(all('--mac-source' in r and r[r.index('-j') + 1] == 'CONNMARK' for r in marks[1:]))
        # Verify mangle short-circuit: WAN ingress gets mark 0, LAN ingress gets device mark.
        self.assertEqual(self.eval_mangle_connmark(MAC1, incoming='eth0.2', db=db), 0)
        self.assertEqual(self.eval_mangle_connmark(MAC1, incoming='br-lan', db=db), 0x51ddee01)
        parent_rules = db['filter']['SHAPER_QUOTA']
        self.assertEqual(parent_rules[0], ['-i', 'br-lan', '-o', 'br-lan', '-j', 'RETURN'])
        self.assertEqual(parent_rules[1], ['!', '-i', 'br-lan', '!', '-o', 'br-lan', '-j', 'RETURN'])
        self.assertEqual(len(parent_rules), 4)
        self.assertTrue(all('-m' in r and r[1] == 'connmark' for r in parent_rules[2:]))
        quota_rules = [r for c, rs in db['filter'].items() for r in rs if '--name' in r]
        self.assertEqual(len(quota_rules), 2)
        self.assertTrue(all('--no-change' not in r and '--packets' not in r for r in quota_rules))

    def test_idle_tick_skips_status_rewrite(self):
        self.runq('apply')
        st_path = self.base / 'run/status'
        ino_before = st_path.stat().st_ino
        self.runq('tick')
        self.assertEqual(st_path.stat().st_ino, ino_before, 'idle tick should not recreate status tmpfile')

    def test_removed_zero_usage_device_is_pruned(self):
        self.runq('apply'); self.spend(5 * MB)
        self.config(devices=[(MAC1, 256)])
        (self.base / 'date').write_text('2027-01')
        self.runq('apply')
        self.assertNotIn(MAC2, (self.base / 'etc/state').read_text())
        self.assertNotIn(MAC2, (self.base / 'run/status').read_text())
        self.assertIn(MAC1, (self.base / 'etc/state').read_text())

    def test_deterministic_marks_pppoe_wan_and_wired_download_shaping(self):
        cfg = (
            'config_get() { local __q; case "$2.$3" in\n'
            'settings.enabled) __q=1 ;;\n'
            'settings.wan) __q=auto ;;\n'
            'settings.default_down) __q=0 ;;\n'
            'settings.default_up) __q=0 ;;\n'
            f'a.mac) __q={shlex.quote(MAC1)} ;;\n'
            'a.down) __q=5000 ;;\n'
            'a.up) __q=2000 ;;\n'
            f'b.mac) __q={shlex.quote(MAC2)} ;;\n'
            'b.down) __q=3000 ;;\n'
            'b.up) __q=1000 ;;\n'
            '*) __q=${4:-} ;; esac; eval "$1=\\$__q"; }\n'
            'config_get_bool() { config_get "$@"; }\n'
            'config_foreach() { "$1" a; "$1" b; }\n'
        )
        (self.base / 'config').write_text(cfg)
        marks_helper = ROOT / 'files/usr/sbin/shaper-marks'
        shell = self._shell()
        p = subprocess.run(shell + [str(marks_helper)], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        db = json.loads((self.base / 'iptables.json').read_text())
        mrules = db['mangle']['SHAPER_MARK']
        self.assertEqual(mrules[0], ['!', '-i', 'br-lan', '-j', 'RETURN'])
        self.assertEqual(len(mrules), 3)
        self.assertIn('0x53ddee01/0xffffffff', mrules[1])
        self.assertIn('0x53ddee02/0xffffffff', mrules[2])

        tc_log = self.base / 'tc.log'
        mock_tc = self.base / 'bin/tc'
        mock_tc.write_text(_MOCK_TC_SCRIPT_TMPL.format(log=shlex.quote(str(tc_log))))
        mock_tc.chmod(0o755)
        mock_net = self.base / 'network.sh'
        mock_net.write_text('network_get_device() { eval "$1=pppoe-wan"; return 0; }\n')
        mock_uci = self.base / 'bin/uci'
        mock_uci.write_text(
            '#!/bin/sh\n'
            'case "$*" in\n'
            '  *network.wan.proto*) echo pppoe ;;\n'
            '  *network.lan.ipaddr*) echo 192.168.0.1 ;;\n'
            '  *network.lan.netmask*) echo 255.255.255.0 ;;\n'
            '  *) echo "" ;;\n'
            'esac\n'
        )
        mock_uci.chmod(0o755)

        fake_sys = self.base / 'sysnet'
        for iface in ('pppoe-wan', 'wlan0', 'eth0.1'):
            (fake_sys / iface).mkdir(parents=True)
        (fake_sys / 'br-lan/brif/eth0.1').mkdir(parents=True)
        (fake_sys / 'br-lan/brif/wlan0').mkdir(parents=True)
        source = (ROOT / 'files/etc/init.d/shaper').read_text()
        source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
        source = source.replace('/sys/class/net/', str(fake_sys) + '/')
        init = self.base / 'init-wired'
        init.write_text(
            source + '\n'
            f'TC={shlex.quote(str(mock_tc))}\n'
            f'STATE_FILE={shlex.quote(str(self.base / "run/interfaces"))}\n'
            'MARKS=/nonexistent\nQUOTA=/nonexistent\n'
            'apply_all\n'
        )
        env2 = dict(self.env, SHAPER_NETWORK_SH=str(mock_net))
        p2 = subprocess.run(shell + [str(init)], env=env2, text=True, capture_output=True, timeout=30)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        tc_lines = tc_log.read_text().splitlines()
        self.assertTrue(any('dev pppoe-wan' in l and 'handle 0x53ddee01 fw' in l for l in tc_lines), tc_lines)
        self.assertTrue(any('dev pppoe-wan' in l and 'handle 0x53ddee02 fw' in l for l in tc_lines), tc_lines)
        for dev in ('wlan0', 'eth0.1'):
            # Dedicated prio 0 leaf bypass class 1:3 for LAN CIDR (prio 1) + ARP (prio 2)
            self.assertTrue(any(f'dev {dev}' in l and 'classid 1:3' in l and 'prio 0' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and 'prio 1 flower src_ip 192.168.0.0/24 classid 1:3' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and 'protocol arp prio 2 flower classid 1:3' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and f'prio 3 flower dst_mac {MAC1}' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and f'prio 3 flower dst_mac {MAC2}' in l for l in tc_lines), tc_lines)
            # Default 1:2 keeps 800/512; >=3000 kbit device leaves use tuned 400/256
            self.assertTrue(any(f'dev {dev}' in l and 'parent 1:2' in l and 'fq_codel limit 800 flows 512 quantum 300 target 5ms interval 100ms' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and 'fq_codel limit 400 flows 256 quantum 300 target 5ms interval 100ms' in l for l in tc_lines), tc_lines)
        # Upload classes (2000 & 1000 kbit/s < 3000) use low-rate tuned 250/128 target 12ms
        self.assertTrue(any('dev pppoe-wan' in l and 'fq_codel limit 250 flows 128 quantum 300 target 12ms interval 100ms' in l for l in tc_lines), tc_lines)
        # Explicit HTB quantum present on device classes
        self.assertTrue(any('dev pppoe-wan' in l and 'quantum ' in l and 'htb' in l for l in tc_lines), tc_lines)

    def test_flush_preserves_exact_usage(self):
        self.runq('apply'); self.spend(23 * MB)
        self.runq('flush')
        self.assertFalse(self.counter().exists())
        self.runq('apply')
        self.assertEqual(self.status()[1], 23 * MB)

    def test_no_quota_and_collision_are_safe(self):
        self.config(q1=0, q2=0); self.runq('apply'); self.runq('tick')
        self.assertEqual(list((self.base / 'proc').iterdir()), [])
        self.config(mac2='11:22:33:dd:ee:01'); self.runq('apply')
        self.assertEqual(len(list((self.base / 'proc').iterdir())), 1)

    def test_invalid_reset_returns_failure(self):
        self.runq('reset', 'invalid', ok=False)
        self.runq('reset', MAC1, ok=False)

    def test_concurrent_depletion_batches_into_single_flash_write(self):
        self.config(q1=256, q2=256)
        self.runq('apply')
        self.spend(BLOCK, MAC1)
        self.spend(BLOCK, MAC2)
        count = self.writes()
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1, 'concurrently depleted devices must share 1 flash write')
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)
        self.assertEqual(self.status(MAC2)[1], BLOCK)
        self.assertEqual(int(self.counter(MAC2).read_text()), BLOCK)

    def test_piggyback_coalescing_tops_up_near_empty_device_within_block_limit(self):
        self.config(devices=[(MAC1, 256), (MAC2, 256), (MAC3, 256)])
        self.runq('apply')
        self.spend(BLOCK, MAC1)
        self.spend(28 * MB, MAC2)
        self.spend(10 * MB, MAC3)
        count = self.writes()
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1, 'depleted + piggyback devices must share 1 flash write')
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)
        self.assertEqual(self.status(MAC2)[1], 28 * MB)
        self.assertEqual(self.status(MAC2)[4], 60 * MB)
        self.assertEqual(int(self.counter(MAC2).read_text()), BLOCK)
        self.assertEqual(self.status(MAC3)[1], 10 * MB)
        self.assertEqual(self.status(MAC3)[4], BLOCK)
        self.assertEqual(int(self.counter(MAC3).read_text()), 22 * MB)
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1)
        (self.base / 'run/status').unlink()
        (self.base / 'iptables.json').unlink()
        for p in (self.base / 'proc').iterdir():
            p.unlink()
        self.runq('apply')
        self.assertEqual(self.status(MAC2)[1], 60 * MB)

    def test_uci_shaper_settings_section_enabled_lan_and_wan(self):
        self.config(q1=256, q2=128, enabled=1, wan='auto', lan='br-lan2')
        self.assertIn("config shaper 'settings'", (self.base / 'etc/config.shaper').read_text())
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        db = json.loads((self.base / 'iptables.json').read_text())
        fwd = db['filter']['FORWARD']
        self.assertEqual(fwd[0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(sum(1 for r in fwd if r[-1] == 'SHAPER_QUOTA'), 1)
        parent = db['filter']['SHAPER_QUOTA']
        self.assertEqual(parent[0], ['-i', 'br-lan2', '-o', 'br-lan2', '-j', 'RETURN'])
        self.assertEqual(parent[1], ['!', '-i', 'br-lan2', '!', '-o', 'br-lan2', '-j', 'RETURN'])
        marks = db['mangle']['SHAPER_Q_MARK']
        self.assertEqual(marks[0], ['!', '-i', 'br-lan2', '-j', 'RETURN'])
        self.assertEqual(self.eval_mangle_connmark(MAC1, incoming='br-lan2', db=db), 0x51ddee01)
        self.assertEqual(self.eval_mangle_connmark(MAC1, incoming='eth0.2', db=db), 0)

        self.spend(7 * MB, MAC1)
        self.config(q1=256, q2=128, enabled=0, wan='auto', lan='br-lan2')
        self.runq('apply')
        self.assertFalse(self.counter(MAC1).exists())
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db['filter'])
        self.assertNotIn('SHAPER_Q_MARK', db['mangle'])
        self.assertEqual(self.status(MAC1)[1], 7 * MB)

        self.config(q1=256, q2=128, enabled=1, wan='none', lan='br-lan2')
        self.runq('apply')
        self.assertFalse(self.counter(MAC1).exists())

        self.config(q1=256, q2=128, enabled=1, wan='eth0.2', wan_proto='none', lan='br-lan2')
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 7 * MB)

        self.config(q1=256, q2=128, enabled=1, wan='auto', lan='br lan!')
        self.runq('apply', ok=False)

    def _write_marks_config(self, lan=None, enabled=1, wan='auto', extra_devs=None):
        devs = extra_devs if extra_devs is not None else [
            ('a', MAC1, 2000, 1),
            ('b', MAC2, 1000, 1),
        ]
        lines = [
            'config_get() { local __q; case "$2.$3" in',
            f'settings.enabled) __q={shlex.quote(str(enabled))} ;;',
            f'settings.wan) __q={shlex.quote(str(wan))} ;;',
        ]
        if lan is not None:
            lines.append(f'settings.lan) __q={shlex.quote(str(lan))} ;;')
        for sec, mac, up, dev_en in devs:
            lines.append(f'{sec}.mac) __q={shlex.quote(mac)} ;;')
            lines.append(f'{sec}.up) __q={shlex.quote(str(up))} ;;')
            lines.append(f'{sec}.enabled) __q={shlex.quote(str(dev_en))} ;;')
        lines.append('*) __q=${4:-} ;; esac; eval "$1=\\$__q"; }')
        lines.append(
            'config_get_bool() { local __v; config_get __v "$2" "$3" "${4:-0}"; '
            'case "$__v" in 1|on|true|yes|enabled) __v=1 ;; 0|off|false|no|disabled) __v=0 ;; '
            '*) __v=${4:-0} ;; esac; eval "$1=\\$__v"; }'
        )
        foreach_body = ' '.join(f'"$1" {sec};' for sec, _, _, _ in devs) or ':'
        lines.append(f'config_foreach() {{ {foreach_body} }}')
        (self.base / 'config').write_text('\n'.join(lines) + '\n')

    def test_shaper_marks_parallel_locking_no_duplicates(self):
        self._write_marks_config()
        (self.base / 'slow-iptables').write_text('0.08')
        marks_helper = ROOT / 'files/usr/sbin/shaper-marks'
        shell = self._shell()
        p1 = subprocess.Popen(shell + [str(marks_helper)], env=self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        p2 = subprocess.Popen(shell + [str(marks_helper)], env=self.env, text=True,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        out1, err1 = p1.communicate(timeout=30)
        out2, err2 = p2.communicate(timeout=30)
        self.assertEqual(p1.returncode, 0, out1 + err1)
        self.assertEqual(p2.returncode, 0, out2 + err2)
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db['mangle']['PREROUTING'].count(['-j', 'SHAPER_MARK']), 1)
        mrules = db['mangle']['SHAPER_MARK']
        self.assertEqual(mrules[0], ['!', '-i', 'br-lan', '-j', 'RETURN'])
        self.assertEqual(len(mrules), 3, mrules)
        self.assertIn('0x53ddee01/0xffffffff', mrules[1])
        self.assertIn('0x53ddee02/0xffffffff', mrules[2])

    def test_flock_auto_release_on_sigkill(self):
        self._write_marks_config()
        marks_helper = ROOT / 'files/usr/sbin/shaper-marks'
        shell = self._shell()
        env_nowait = dict(self.env, SHAPER_LOCK_TRIES='1', SHAPER_MARKS_LOCK_TRIES='1')

        l1_path = self.base / 'run/init.lock'
        l2_path = self.base / 'run/marks.lock'
        l3_path = self.base / 'run/lock'
        ready = self.base / 'locks-held'
        holder_code = (
            'import fcntl, pathlib, time\n'
            f'f1 = open({str(l1_path)!r}, "w"); fcntl.flock(f1, fcntl.LOCK_EX)\n'
            f'f2 = open({str(l2_path)!r}, "w"); fcntl.flock(f2, fcntl.LOCK_EX)\n'
            f'f3 = open({str(l3_path)!r}, "w"); fcntl.flock(f3, fcntl.LOCK_EX)\n'
            f'pathlib.Path({str(ready)!r}).write_text("1")\n'
            'time.sleep(60)\n'
        )
        holder = subprocess.Popen([sys.executable, '-c', holder_code])
        try:
            deadline = time.monotonic() + 5.0
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(ready.exists(), 'lock holder did not acquire locks')
            holder.send_signal(signal.SIGKILL)
            holder.wait(timeout=5)
        finally:
            if holder.poll() is None:
                holder.kill()
                holder.wait(timeout=5)

        for lp in (l1_path, l2_path, l3_path):
            with open(lp, 'r+') as f:
                fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(f, fcntl.LOCK_UN)

        source = (ROOT / 'files/etc/init.d/shaper').read_text()
        source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
        init_test = self.base / 'init-sigkill-lock'
        init_test.write_text(source + '\nacquire_lock || exit 42\nrelease_lock\n')
        p_init = subprocess.run(shell + [str(init_test)], env=env_nowait,
                                text=True, capture_output=True, timeout=30)
        self.assertEqual(p_init.returncode, 0, p_init.stdout + p_init.stderr)

        p_marks = subprocess.run(shell + [str(marks_helper)], env=env_nowait,
                                 text=True, capture_output=True, timeout=30)
        self.assertEqual(p_marks.returncode, 0, p_marks.stdout + p_marks.stderr)

        p_quota = subprocess.run([str(self.helper), 'apply'], env=env_nowait,
                                 text=True, capture_output=True, timeout=30)
        self.assertEqual(p_quota.returncode, 0, p_quota.stdout + p_quota.stderr)

    def test_lock_timeout_fails_cleanly_without_stealing(self):
        self._write_marks_config()
        self.runq('apply')
        snap_before = (self.base / 'iptables.json').read_text()

        marks_helper = ROOT / 'files/usr/sbin/shaper-marks'
        shell = self._shell()
        env_fast = dict(self.env, SHAPER_LOCK_TRIES='1', SHAPER_MARKS_LOCK_TRIES='1')

        l1_path = self.base / 'run/init.lock'
        l2_path = self.base / 'run/marks.lock'
        l3_path = self.base / 'run/lock'
        with open(l1_path, 'w') as f1, open(l2_path, 'w') as f2, open(l3_path, 'w') as f3:
            fcntl.flock(f1, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f2, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(f3, fcntl.LOCK_EX | fcntl.LOCK_NB)

            p_marks = subprocess.run(shell + [str(marks_helper)], env=env_fast,
                                     text=True, capture_output=True, timeout=10)
            self.assertNotEqual(p_marks.returncode, 0)

            p_quota = subprocess.run([str(self.helper), 'apply'], env=env_fast,
                                     text=True, capture_output=True, timeout=10)
            self.assertNotEqual(p_quota.returncode, 0)

            source = (ROOT / 'files/etc/init.d/shaper').read_text()
            source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
            init_test = self.base / 'init-lock-test'
            init_test.write_text(source + '\nacquire_lock || exit 42\nrelease_lock\n')
            p_init = subprocess.run(shell + [str(init_test)], env=env_fast,
                                    text=True, capture_output=True, timeout=10)
            self.assertEqual(p_init.returncode, 42, p_init.stdout + p_init.stderr)

            self.assertEqual((self.base / 'iptables.json').read_text(), snap_before)

    def test_retry_marker_updated_inside_flock(self):
        self.runq('apply')
        retry = self.base / 'run/status.retry'
        retry.write_text('flush\n')

        l3_path = self.base / 'run/lock'
        env_fast = dict(self.env, SHAPER_LOCK_TRIES='1')
        with open(l3_path, 'w') as f3:
            fcntl.flock(f3, fcntl.LOCK_EX | fcntl.LOCK_NB)
            p = subprocess.run([str(self.helper), 'apply'], env=env_fast,
                               text=True, capture_output=True, timeout=10)
            self.assertNotEqual(p.returncode, 0)
        self.assertTrue(retry.exists())
        self.assertEqual(retry.read_text(), 'flush\n')

        self.runq('apply')
        self.assertFalse(retry.exists())
        self.assertEqual(self.status(MAC1)[5], 0)
        self.runq('apply')
        self.assertEqual(self.status(MAC1)[5], 1)

    def test_sigterm_during_slow_sync_exits_cleanly(self):
        self.runq('apply')
        self.spend(BLOCK, MAC1)
        (self.base / 'slow-sync').write_text('0.4')
        started = self.base / 'sync-started'

        daemon = subprocess.Popen([str(self.helper), 'daemon'], env=self.env,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 5.0
            while not started.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(started.exists(), 'daemon did not enter save_state sync')
            daemon.send_signal(signal.SIGTERM)
            out, err = daemon.communicate(timeout=10)
            self.assertEqual(daemon.returncode, 0, out + err)
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)

        stray_etc = [p.name for p in (self.base / 'etc').iterdir() if '.tmp.' in p.name]
        stray_run = [p.name for p in (self.base / 'run').iterdir() if '.tmp.' in p.name]
        self.assertEqual(stray_etc, [])
        self.assertEqual(stray_run, [])
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)

    def test_init_procd_respawn_bounded_and_valid(self):
        init_quota = (ROOT / 'files/etc/init.d/shaper-quota').read_text()
        self.assertIn('procd_set_param respawn 300 10 5', init_quota)

        shell = self._shell()
        scripts = [
            ROOT / 'files/etc/init.d/shaper',
            ROOT / 'files/etc/init.d/shaper-quota',
            ROOT / 'files/usr/sbin/shaper-marks',
            ROOT / 'files/etc/shaper.firewall',
            ROOT / 'files/etc/hotplug.d/iface/95-shaper',
            ROOT / 'files/etc/hotplug.d/net/95-shaper',
            ROOT / 'files/etc/uci-defaults/90-shaper-ucitrack',
            ROOT / 'files/etc/uci-defaults/91-shaper-firewall',
            ROOT / 'files/etc/uci-defaults/92-shaper-dhcp-fix',
            ROOT / 'files/etc/uci-defaults/93-shaper-no-flowoffload',
        ]
        for script in scripts:
            p = subprocess.run(shell + ['-n', str(script)], text=True, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0, f'syntax error in {script}: {p.stdout}{p.stderr}')

    def _run_daemon_until(self, predicate, timeout=45.0, env=None):
        daemon = subprocess.Popen([str(self.helper), 'daemon'], env=env or self.env,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                if predicate():
                    break
                time.sleep(0.05)
            self.assertTrue(predicate(), 'daemon did not reach expected state in time')
            daemon.send_signal(signal.SIGTERM)
            out, err = daemon.communicate(timeout=15)
            self.assertEqual(daemon.returncode, 0, out + err)
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)
            for stream in (daemon.stdout, daemon.stderr):
                if stream is not None and not stream.closed:
                    stream.close()

    def test_single_forward_jump_and_no_double_counting(self):
        self.config(q1=1)
        self.runq('apply')
        db = json.loads((self.base / 'iptables.json').read_text())
        fwd = db['filter']['FORWARD']
        self.assertEqual(fwd[0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(sum(1 for r in fwd if r[-1] == 'SHAPER_QUOTA'), 1)

        c = int(self.counter(MAC1).read_text())
        self.assertEqual(self.packet('down', MAC1, size=4000, incoming='eth0.2', outgoing='br-lan'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c - 4000)
        c -= 4000
        self.assertEqual(self.packet('up', MAC1, size=3000, incoming='br-lan', outgoing='eth0.2'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c - 3000)
        c -= 3000
        self.assertEqual(self.packet('lan', MAC1, size=5000, incoming='br-lan', outgoing='br-lan'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c)
        self.assertEqual(self.packet('wan', MAC1, size=5000, incoming='eth0.2', outgoing='eth0.2'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c)
        self.assertEqual(self.packet('up', MAC1, size=2500, incoming='br-lan', outgoing='tun0'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c - 2500)
        c -= 2500
        self.assertEqual(self.packet('down', MAC1, size=1500, incoming='tun0', outgoing='br-lan'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c - 1500)
        c -= 1500
        self.assertEqual(self.packet('wan', MAC1, size=5000, incoming='tun0', outgoing='eth0.2'), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), c)

        self.spend(c, MAC1)
        self.assertEqual(self.packet('down', MAC1, incoming='eth0.2', outgoing='br-lan'), 'DROP')
        self.assertEqual(self.packet('up', MAC1, incoming='br-lan', outgoing='eth0.2'), 'DROP')
        self.assertEqual(self.packet('up', MAC1, incoming='br-lan', outgoing='tun0'), 'DROP')
        self.assertEqual(self.packet('down', MAC1, incoming='tun0', outgoing='br-lan'), 'DROP')
        self.assertEqual(self.packet('lan', MAC1, incoming='br-lan', outgoing='br-lan'), 'ACCEPT')
        self.assertEqual(self.packet('wan', MAC1, incoming='eth0.2', outgoing='eth0.2'), 'ACCEPT')
        self.assertEqual(self.packet('wan', MAC1, incoming='tun0', outgoing='eth0.2'), 'ACCEPT')

    def test_forward_jump_inserted_at_pos1_above_foreign_rules(self):
        db = {
            'filter': {'FORWARD': [
                ['-j', 'MINIUPNPD'],
                ['-i', 'wg0', '-j', 'ACCEPT'],
                ['-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT'],
            ]},
            'mangle': {'PREROUTING': []},
        }
        (self.base / 'iptables.json').write_text(json.dumps(db))
        self.runq('apply')
        self.runq('apply')
        fwd = json.loads((self.base / 'iptables.json').read_text())['filter']['FORWARD']
        self.assertEqual(fwd[0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(fwd[1], ['-j', 'MINIUPNPD'])
        self.assertEqual(fwd[2], ['-i', 'wg0', '-j', 'ACCEPT'])
        self.assertEqual(sum(1 for r in fwd if r[-1] == 'SHAPER_QUOTA'), 1)

    def test_sigkill_mid_apply_recovers_and_removes_guard(self):
        self.runq('apply')
        self.spend(11 * MB, MAC1)

        (self.base / 'pause-iptables').write_text('--name')
        paused = self.base / 'iptables-paused'
        proc = subprocess.Popen([str(self.helper), 'apply'], env=self.env,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 15.0
            while not paused.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(paused.exists(), 'apply did not pause inside build_rules')
            child_pid = int(paused.read_text().strip())
            proc.send_signal(signal.SIGKILL)
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        finally:
            (self.base / 'pause-iptables').unlink(missing_ok=True)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdout.close()
            proc.stderr.close()

        retry = self.base / 'run/status.retry'
        self.assertTrue(retry.exists())
        self.assertEqual(retry.read_text(), 'apply\n')
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db['filter']['FORWARD'][0], ['-j', 'SHAPER_Q_GUARD'])

        def recovered():
            if retry.exists():
                return False
            d = json.loads((self.base / 'iptables.json').read_text())
            return 'SHAPER_Q_GUARD' not in d['filter'] and d['filter']['FORWARD'][0] == ['-j', 'SHAPER_QUOTA']

        self._run_daemon_until(recovered)
        self.assertEqual(self.status(MAC1)[1], 11 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 11 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 11 * MB)

    def test_sigkill_mid_flush_completes_flush_without_reenabling(self):
        self.config(q1=256, q2=128, enabled=1)
        self.runq('apply')
        self.spend(14 * MB, MAC1)

        (self.base / 'pause-iptables').write_text('-F SHAPER_QUOTA')
        paused = self.base / 'iptables-paused'
        proc = subprocess.Popen([str(self.helper), 'flush'], env=self.env,
                                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 15.0
            while not paused.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(paused.exists(), 'flush did not pause inside flush_rules')
            child_pid = int(paused.read_text().strip())
            proc.send_signal(signal.SIGKILL)
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=5)
        finally:
            (self.base / 'pause-iptables').unlink(missing_ok=True)
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)
            proc.stdout.close()
            proc.stderr.close()

        retry = self.base / 'run/status.retry'
        self.assertTrue(retry.exists())
        self.assertEqual(retry.read_text(), 'flush\n')
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db['filter']['FORWARD'][0], ['-j', 'SHAPER_Q_GUARD'])

        def flushed():
            if retry.exists():
                return False
            d = json.loads((self.base / 'iptables.json').read_text())
            return 'SHAPER_Q_GUARD' not in d['filter'] and 'SHAPER_QUOTA' not in d['filter']

        self._run_daemon_until(flushed)
        self.assertFalse(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 14 * MB)
        self.assertEqual(self.status(MAC1)[5], 0)

        daemon2 = subprocess.Popen([str(self.helper), 'daemon'], env=self.env,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(1.2)
            daemon2.send_signal(signal.SIGTERM)
            out, err = daemon2.communicate(timeout=10)
            self.assertEqual(daemon2.returncode, 0, out + err)
        finally:
            if daemon2.poll() is None:
                daemon2.kill()
                daemon2.wait(timeout=5)

        db2 = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_Q_GUARD', db2['filter'])
        self.assertNotIn('SHAPER_QUOTA', db2['filter'])
        self.assertFalse(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 14 * MB)
        self.assertEqual(self.status(MAC1)[5], 0)

    def test_sigkill_mid_tick_refill_recovers_live_state(self):
        self.runq('apply')
        self.spend(BLOCK, MAC1)
        self.runq('tick')
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        st_path = self.base / 'run/status'
        lines = st_path.read_text().splitlines()
        corrupted = []
        for l in lines:
            parts = l.split()
            if parts[:2] == ['dev', MAC1]:
                parts[-1] = '0'
                corrupted.append(' '.join(parts))
            else:
                corrupted.append(l)
        st_path.write_text('\n'.join(corrupted) + '\n')
        retry = self.base / 'run/status.retry'
        retry.write_text('apply\n')
        writes_before = self.writes()

        self._run_daemon_until(lambda: not retry.exists() and self.status(MAC1)[5] == 1)
        self.assertEqual(self.writes(), writes_before, 'recovery must not trigger extra flash write')
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - BLOCK)
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)

    def test_retry_apply_respects_enabled_zero(self):
        self.runq('apply')
        self.spend(8 * MB, MAC1)
        self.runq('tick')
        self.config(q1=256, q2=128, enabled=0)
        db = json.loads((self.base / 'iptables.json').read_text())
        db['filter']['SHAPER_Q_GUARD'] = [
            ['-i', 'br-lan', '-o', 'br-lan', '-j', 'RETURN'],
            ['!', '-i', 'br-lan', '!', '-o', 'br-lan', '-j', 'RETURN'],
            ['-j', 'DROP'],
        ]
        db['filter']['FORWARD'].insert(0, ['-j', 'SHAPER_Q_GUARD'])
        (self.base / 'iptables.json').write_text(json.dumps(db))
        retry = self.base / 'run/status.retry'
        retry.write_text('apply\n')

        def cleared():
            if retry.exists():
                return False
            d = json.loads((self.base / 'iptables.json').read_text())
            return 'SHAPER_Q_GUARD' not in d['filter'] and 'SHAPER_QUOTA' not in d['filter']

        self._run_daemon_until(cleared)
        self.assertFalse(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 8 * MB)
        self.assertEqual(self.status(MAC1)[5], 0)

    def test_reset_save_failure_removes_guard(self):
        self.runq('apply')
        # Advance past first 32 MiB block so charged becomes 2*BLOCK and reset must write flash
        self.spend(BLOCK, MAC1)
        self.runq('tick')
        self.spend(5 * MB, MAC1)
        (self.base / 'fail-sync').touch()

        self.runq('reset', MAC1, ok=False)
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_Q_GUARD', db['filter'])
        self.assertEqual(db['filter']['FORWARD'][0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(self.packet('down', MAC1, size=1000), 'ACCEPT')

        (self.base / 'date').write_text('2027-01')
        self.runq('rollover', ok=False)
        db2 = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_Q_GUARD', db2['filter'])
        self.assertEqual(db2['filter']['FORWARD'][0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(self.packet('up', MAC1, size=1000), 'ACCEPT')

    def test_reconcile_missing_proc_counter_preserves_live_and_used(self):
        self.runq('apply')
        self.spend(13 * MB, MAC1)
        self.runq('tick')
        self.assertEqual(self.status(MAC1)[1], 13 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)

        self.counter(MAC1).unlink()
        self.assertFalse(self.counter(MAC1).exists())
        writes_before = self.writes()

        self.runq('tick')
        self.assertEqual(self.writes(), writes_before, 'reconciliation must not trigger extra flash write')
        self.assertTrue(self.counter(MAC1).exists())
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 13 * MB)
        self.assertEqual(self.status(MAC1)[1], 13 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 13 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertFalse((self.base / 'run/status.retry').exists())

    def test_reconcile_missing_forward_or_mangle_hook(self):
        self.runq('apply')
        self.spend(9 * MB, MAC1)
        self.runq('tick')
        writes_before = self.writes()

        db = json.loads((self.base / 'iptables.json').read_text())
        db['filter']['FORWARD'] = [r for r in db['filter']['FORWARD'] if r[-1] != 'SHAPER_QUOTA']
        (self.base / 'iptables.json').write_text(json.dumps(db))
        self.runq('tick')
        db_after = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db_after['filter']['FORWARD'][0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(self.status(MAC1)[1], 9 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 9 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 9 * MB)
        self.assertEqual(self.writes(), writes_before)

        db2 = json.loads((self.base / 'iptables.json').read_text())
        db2['mangle']['PREROUTING'] = []
        (self.base / 'iptables.json').write_text(json.dumps(db2))
        self.runq('tick')
        db2_after = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db2_after['mangle']['PREROUTING'][0], ['-j', 'SHAPER_Q_MARK'])
        self.assertEqual(self.status(MAC1)[1], 9 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 9 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(self.writes(), writes_before)

    def test_reconcile_missing_status_and_guard_scenarios(self):
        env_fast = dict(self.env, SHAPER_CHECK_MS='300')
        self.runq('apply')
        self.spend(6 * MB, MAC1)
        self.runq('tick')

        st_path = self.base / 'run/status'
        st_path.unlink()
        self._run_daemon_until(lambda: st_path.exists() and self.status(MAC1)[5] == 1, env=env_fast)
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db['filter']['FORWARD'][0], ['-j', 'SHAPER_QUOTA'])
        self.assertNotIn('SHAPER_Q_GUARD', db['filter'])

        self.runq('flush')
        db = json.loads((self.base / 'iptables.json').read_text())
        db['filter']['SHAPER_Q_GUARD'] = [['-j', 'DROP']]
        db['filter']['FORWARD'].insert(0, ['-j', 'SHAPER_Q_GUARD'])
        (self.base / 'iptables.json').write_text(json.dumps(db))
        self._run_daemon_until(
            lambda: 'SHAPER_Q_GUARD' not in json.loads((self.base / 'iptables.json').read_text())['filter'],
            env=env_fast,
        )
        db_b = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db_b['filter'])
        self.assertEqual(self.status(MAC1)[5], 0)

        retry = self.base / 'run/status.retry'
        retry.write_text('apply\n')
        self._run_daemon_until(
            lambda: not retry.exists() and 'SHAPER_QUOTA' in json.loads((self.base / 'iptables.json').read_text())['filter'],
            env=env_fast,
        )
        self.assertEqual(self.status(MAC1)[5], 1)

    def test_reconcile_respects_intentional_flush_and_disabled(self):
        env_fast = dict(self.env, SHAPER_CHECK_MS='300')
        self.runq('apply')
        self.spend(10 * MB, MAC1)

        self.runq('flush')
        daemon = subprocess.Popen([str(self.helper), 'daemon'], env=env_fast,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(1.2)
            daemon.send_signal(signal.SIGTERM)
            out, err = daemon.communicate(timeout=10)
            self.assertEqual(daemon.returncode, 0, out + err)
        finally:
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db['filter'])
        self.assertFalse(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 10 * MB)
        self.assertEqual(self.status(MAC1)[5], 0)

        self.runq('apply')
        self.config(q1=256, q2=128, enabled=0)
        self.runq('apply')
        daemon2 = subprocess.Popen([str(self.helper), 'daemon'], env=env_fast,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            time.sleep(1.2)
            daemon2.send_signal(signal.SIGTERM)
            out, err = daemon2.communicate(timeout=10)
            self.assertEqual(daemon2.returncode, 0, out + err)
        finally:
            if daemon2.poll() is None:
                daemon2.kill()
                daemon2.wait(timeout=5)
        db2 = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db2['filter'])
        self.assertEqual(self.status(MAC1)[1], 10 * MB)
        self.assertEqual(self.status(MAC1)[5], 0)

    def test_reconcile_preserves_live_and_backoff_across_repeated_failures(self):
        self.runq('apply')
        self.spend(12 * MB, MAC1)
        self.runq('tick')
        writes_before = self.writes()

        self.counter(MAC1).unlink()
        (self.base / 'fail-iptables').write_text('--name')
        log_path = self.base / 'log-iptables'
        log_path.write_text('')
        retry = self.base / 'run/status.retry'

        def parse_attempts():
            checks, ends = [], []
            for line in log_path.read_text().splitlines():
                parts = line.split(' ', 1)
                if len(parts) != 2:
                    continue
                ts = float(parts[0])
                cmd = parts[1]
                if ('-C FORWARD -j SHAPER_Q_GUARD' in cmd or
                        '-S FORWARD' in cmd):
                    checks.append(ts)
                elif '--name' in cmd:
                    ends.append(ts)
            gaps = []
            for e in ends[:-1]:
                nxt = next((c for c in checks if c > e), None)
                if nxt is not None:
                    gaps.append(nxt - e)
            return ends, gaps

        daemon = subprocess.Popen([str(self.helper), 'daemon'], env=self.env,
                                  text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 90.0
            while time.monotonic() < deadline:
                ends, gaps = parse_attempts()
                if len(ends) >= 4 and len(gaps) >= 3:
                    break
                time.sleep(0.05)
            ends, gaps = parse_attempts()
            self.assertGreaterEqual(len(ends), 4, f'expected >=4 failed attempts, got {len(ends)}')
            self.assertGreaterEqual(len(gaps), 3, f'expected >=3 backoff gaps, got {gaps}')

            self.assertTrue(retry.exists())
            self.assertEqual(retry.read_text(), 'apply\n')
            db_mid = json.loads((self.base / 'iptables.json').read_text())
            self.assertEqual(db_mid['filter']['FORWARD'][0], ['-j', 'SHAPER_Q_GUARD'])
            self.assertEqual(self.status(MAC1)[1], 12 * MB)
            self.assertEqual(self.status(MAC1)[2], 256 * MB - 12 * MB)
            self.assertEqual(self.status(MAC1)[5], 1)

            gap1, gap2, gap3 = gaps[0], gaps[1], gaps[2]
            self.assertGreaterEqual(gap1, 0.35, gaps)
            self.assertLess(gap1, 1.8, gaps)
            self.assertGreaterEqual(gap2, 1.7, gaps)
            self.assertLess(gap2, 4.0, gaps)
            self.assertGreaterEqual(gap3, 4.5, gaps)

            (self.base / 'fail-iptables').unlink()
            deadline = time.monotonic() + 30.0
            while time.monotonic() < deadline:
                if not retry.exists():
                    break
                time.sleep(0.05)
            self.assertFalse(retry.exists(), 'daemon did not recover after fail-iptables cleared')

            daemon.send_signal(signal.SIGTERM)
            out, err = daemon.communicate(timeout=10)
            self.assertEqual(daemon.returncode, 0, out + err)
        finally:
            (self.base / 'fail-iptables').unlink(missing_ok=True)
            if daemon.poll() is None:
                daemon.kill()
                daemon.wait(timeout=5)

        db_ok = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_Q_GUARD', db_ok['filter'])
        self.assertEqual(db_ok['filter']['FORWARD'][0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(self.writes(), writes_before)
        self.assertEqual(self.status(MAC1)[1], 12 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 12 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 12 * MB)
        self.assertEqual(self.packet('down', MAC1, size=4000), 'ACCEPT')
        self.assertEqual(self.packet('up', MAC1, size=3000), 'ACCEPT')
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 12 * MB - 7000)

    def test_sigkill_during_reconciliation_recovers_on_daemon_restart(self):
        self.runq('apply')
        self.spend(15 * MB, MAC1)
        self.runq('tick')
        writes_before = self.writes()

        self.counter(MAC1).unlink()
        (self.base / 'pause-iptables').write_text('--name')
        paused = self.base / 'iptables-paused'
        daemon1 = subprocess.Popen([str(self.helper), 'daemon'], env=self.env,
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 20.0
            while not paused.exists() and time.monotonic() < deadline:
                time.sleep(0.02)
            self.assertTrue(paused.exists(), 'daemon did not pause mid-reconciliation')
            child_pid = int(paused.read_text().strip())
            daemon1.send_signal(signal.SIGKILL)
            try:
                os.kill(child_pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            daemon1.wait(timeout=5)
        finally:
            (self.base / 'pause-iptables').unlink(missing_ok=True)
            if daemon1.poll() is None:
                daemon1.kill()
                daemon1.wait(timeout=5)
            daemon1.stdout.close()
            daemon1.stderr.close()

        retry = self.base / 'run/status.retry'
        self.assertTrue(retry.exists())
        self.assertEqual(retry.read_text(), 'apply\n')
        db_mid = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db_mid['filter']['FORWARD'][0], ['-j', 'SHAPER_Q_GUARD'])
        self.assertEqual(self.status(MAC1)[1], 15 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)

        def recovered():
            if retry.exists():
                return False
            d = json.loads((self.base / 'iptables.json').read_text())
            return 'SHAPER_Q_GUARD' not in d['filter'] and d['filter']['FORWARD'][0] == ['-j', 'SHAPER_QUOTA']

        self._run_daemon_until(recovered)
        self.assertEqual(self.writes(), writes_before)
        self.assertEqual(self.status(MAC1)[1], 15 * MB)
        self.assertEqual(self.status(MAC1)[2], 256 * MB - 15 * MB)
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK - 15 * MB)

    # ---------- Phase 2 New Regression & Coverage Tests ----------

    def test_native_time_fsync_and_status_cli(self):
        env_native = dict(self.env)
        env_native.pop('SHAPER_DATE', None)
        env_native.pop('SHAPER_SYNC', None)
        self.runq('apply', env=env_native)
        p = self.runq('status', env=env_native)
        self.assertIn(f'dev {MAC1} {256 * MB} 0 {256 * MB} 0 {BLOCK} 1', p.stdout)
        # Missing subcommand returns non-zero with usage text
        bad = self.runq('bogus-cmd', ok=False, env=env_native)
        self.assertIn('usage:', bad.stderr)

    def test_reset_single_flash_write_and_first_block_zero_writes(self):
        self.config(q1=256, q2=128)
        self.runq('apply')
        # Inside first 32 MiB block: charged is already BLOCK; reset re-reserves BLOCK -> 0 flash writes!
        self.spend(10 * MB, MAC1)
        writes_before = self.writes()
        self.runq('reset', MAC1)
        self.assertEqual(self.writes(), writes_before, 'reset inside first block should need 0 flash writes')
        self.assertEqual(self.status(MAC1)[1], 0)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)

        # Advance into second block (charged = 2*BLOCK), then reset -> at most 1 flash write!
        self.spend(BLOCK, MAC1)
        self.runq('tick')
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        writes_before = self.writes()
        self.runq('reset', MAC1)
        self.assertEqual(self.writes(), writes_before + 1, 'reset past first block must take exactly 1 flash write')
        self.assertEqual(self.status(MAC1)[1], 0)
        self.assertEqual(self.status(MAC1)[4], BLOCK)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)

    def test_set_remaining_failure_preserves_status_for_other_devices(self):
        self.config(q1=256, q2=256)
        self.runq('apply')
        self.spend(BLOCK, MAC1)
        self.spend(5 * MB, MAC2)
        # Simulate concurrent fw3 reload deleting /proc counter during save_state() fsync
        # so set_remaining() fails with ENOENT (works identically as root or non-root).
        c1 = self.counter(MAC1)
        unlink_hook = self.base / 'unlink-on-sync'
        unlink_hook.write_text(str(c1))
        try:
            self.runq('tick', ok=False)
            # Status file must NOT be unlinked, and MAC2 must keep exact 5 MiB used (not 32 MiB charged!)
            self.assertTrue((self.base / 'run/status').exists())
            self.assertEqual(self.status(MAC1)[5], 0)
            self.assertEqual(self.status(MAC2)[1], 5 * MB)
            self.assertEqual(self.status(MAC2)[5], 1)
        finally:
            unlink_hook.unlink(missing_ok=True)
        self.runq('apply')
        self.assertEqual(self.status(MAC2)[1], 5 * MB)
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(self.status(MAC1)[5], 1)

    def test_rollover_after_intentional_flush_does_not_reenable(self):
        self.config(q1=256, q2=128, enabled=1)
        self.runq('apply')
        self.spend(15 * MB, MAC1)
        self.runq('flush')
        self.assertEqual(self.status(MAC1)[5], 0)
        (self.base / 'date').write_text('2027-01')
        self.runq('tick')
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db['filter'])
        self.assertFalse(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 0)
        self.assertEqual(self.status(MAC1)[5], 0)
        self.assertTrue((self.base / 'etc/state').read_text().startswith('period 2027-01'))

    def test_reset_with_pending_retry_flush_returns_error(self):
        self.runq('apply')
        self.spend(5 * MB, MAC1)
        retry = self.base / 'run/status.retry'
        retry.write_text('flush\n')
        self.runq('reset', MAC1, ok=False)
        self.assertFalse(retry.exists())
        self.assertEqual(self.status(MAC1)[5], 0)
        self.assertEqual(self.status(MAC1)[1], 5 * MB, 'pending flush must not fake a reset')

    def test_displaced_guard_repositioned_to_forward_pos1(self):
        self.runq('apply')
        # Inject a displaced SHAPER_Q_GUARD below a foreign rule in FORWARD
        db = json.loads((self.base / 'iptables.json').read_text())
        db['filter']['SHAPER_Q_GUARD'] = [
            ['-i', 'br-lan', '-o', 'br-lan', '-j', 'RETURN'],
            ['!', '-i', 'br-lan', '!', '-o', 'br-lan', '-j', 'RETURN'],
            ['-j', 'DROP'],
        ]
        db['filter']['FORWARD'] = [
            ['-j', 'MINIUPNPD'],
            ['-j', 'SHAPER_Q_GUARD'],
            ['-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT'],
        ]
        (self.base / 'iptables.json').write_text(json.dumps(db))
        self.runq('apply')
        fwd = json.loads((self.base / 'iptables.json').read_text())['filter']['FORWARD']
        self.assertEqual(fwd[0], ['-j', 'SHAPER_QUOTA'])
        self.assertEqual(fwd[1], ['-j', 'MINIUPNPD'])

    def test_disabled_or_zero_quota_device_does_not_block_tail_collision(self):
        # First device shares MAC1 tail (ddee01) but is disabled/quota=0 -> must NOT block MAC1!
        self.config(devices=[
            ('11:22:33:dd:ee:01', 256, 0),
            ('44:55:66:dd:ee:02', 0, 1),
            (MAC1, 256, 1),
            (MAC2, 128, 1),
        ])
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        self.assertTrue(self.counter(MAC2).exists())
        self.assertEqual(self.status(MAC1)[5], 1)
        self.assertEqual(self.status(MAC2)[5], 1)

    def test_flush_succeeds_even_with_missing_or_corrupt_config(self):
        self.runq('apply')
        self.spend(8 * MB, MAC1)
        (self.base / 'etc/config.shaper').unlink()
        self.runq('flush')
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db['filter'])
        self.assertNotIn('SHAPER_Q_GUARD', db['filter'])
        self.assertFalse((self.base / 'run/status.retry').exists())
        self.assertEqual(self.status(MAC1)[5], 0)
        self.assertEqual(self.status(MAC1)[1], 8 * MB)

    def test_non_block_aligned_quota_uppercase_mac_and_device_disabled(self):
        # 40 MiB quota (32 MiB first block + 8 MiB second block), uppercase MAC
        self.config(devices=[(MAC1.upper(), 40, 1), (MAC2, 128, 0)])
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        self.assertFalse(self.counter(MAC2).exists())
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)
        self.spend(BLOCK, MAC1)
        self.runq('tick')
        self.assertEqual(int(self.counter(MAC1).read_text()), 8 * MB)
        self.assertEqual(self.status(MAC1)[4], 40 * MB)
        self.spend(8 * MB, MAC1)
        self.runq('tick')
        self.assertEqual(self.status(MAC1)[2:4], [0, 1])
        self.assertEqual(self.packet('down', MAC1), 'DROP')
        # Reset accepts uppercase MAC
        self.runq('reset', MAC1.upper())
        self.assertEqual(self.status(MAC1)[1], 0)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)

    def test_shaper_routed_wan_down_no_bridge_fallback_and_ap_bridge_mode(self):
        shell = self._shell()
        tc_log = self.base / 'tc.log'
        mock_tc = self.base / 'bin/tc'
        mock_tc.write_text(_MOCK_TC_SCRIPT_TMPL.format(log=shlex.quote(str(tc_log))))
        mock_tc.chmod(0o755)
        fake_sys = self.base / 'sysnet'
        for iface in ('wlan0', 'eth0.1'):
            (fake_sys / iface).mkdir(parents=True)
        (fake_sys / 'br-lan/brif/eth0.1').mkdir(parents=True)
        (fake_sys / 'br-lan/brif/wlan0').mkdir(parents=True)

        source = (ROOT / 'files/etc/init.d/shaper').read_text()
        source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
        source = source.replace('/sys/class/net/', str(fake_sys) + '/')

        # Case 1: Router/NAT mode (proto=pppoe) while WAN is down (network_get_device fails):
        # MUST NOT fall back to AP/bridge upload shaping on eth0.1!
        mock_net = self.base / 'network-down.sh'
        mock_net.write_text('network_get_device() { return 1; }\n')
        mock_uci = self.base / 'bin/uci'
        mock_uci.write_text(
            '#!/bin/sh\n'
            'case "$*" in\n'
            '  *network.wan.proto*) echo pppoe ;;\n'
            '  *network.wan.ifname*) echo eth0.2 ;;\n'
            '  *network.lan.ipaddr*) echo 192.168.0.1/24 ;;\n'
            '  *) echo "" ;;\n'
            'esac\n'
        )
        mock_uci.chmod(0o755)
        cfg = (
            'config_get() { local __q; case "$2.$3" in\n'
            'settings.enabled) __q=1 ;;\n'
            'settings.wan) __q=auto ;;\n'
            f'a.mac) __q={shlex.quote(MAC1)} ;;\n'
            'a.down) __q=4000 ;;\n'
            'a.up) __q=1500 ;;\n'
            '*) __q=${4:-} ;; esac; eval "$1=\\$__q"; }\n'
            'config_get_bool() { config_get "$@"; }\n'
            'config_foreach() { "$1" a; }\n'
        )
        (self.base / 'config').write_text(cfg)
        init1 = self.base / 'init-routed-down'
        init1.write_text(
            source + '\n'
            f'TC={shlex.quote(str(mock_tc))}\n'
            f'STATE_FILE={shlex.quote(str(self.base / "run/interfaces"))}\n'
            'MARKS=/nonexistent\nQUOTA=/nonexistent\n'
            'apply_all\n'
        )
        env1 = dict(self.env, SHAPER_NETWORK_SH=str(mock_net))
        p1 = subprocess.run(shell + [str(init1)], env=env1, text=True, capture_output=True, timeout=30)
        self.assertEqual(p1.returncode, 0, p1.stdout + p1.stderr)
        tc1 = tc_log.read_text().splitlines()
        self.assertFalse(any('dev eth0.1' in l and 'src_mac' in l for l in tc1), tc1)
        self.assertTrue(any('dev eth0.1' in l and f'dst_mac {MAC1}' in l for l in tc1), tc1)
        self.assertTrue(any('dev wlan0' in l and f'dst_mac {MAC1}' in l for l in tc1), tc1)

        # Case 2: AP/Bridge mode (wan='none'): upload on eth0.1 via flower src_mac,
        # eth0.1 NOT shaped for download (only wlan0 gets download shaping), and stop() cleans up.
        tc_log.write_text('')
        cfg2 = cfg.replace('settings.wan) __q=auto ;;', 'settings.wan) __q=none ;;')
        (self.base / 'config').write_text(cfg2)
        init2 = self.base / 'init-ap'
        init2.write_text(
            source + '\n'
            f'TC={shlex.quote(str(mock_tc))}\n'
            f'STATE_FILE={shlex.quote(str(self.base / "run/interfaces"))}\n'
            'MARKS=/nonexistent\nQUOTA=/nonexistent\n'
            'apply_all\n'
            'cleanup_previous\n'
        )
        p2 = subprocess.run(shell + [str(init2)], env=env1, text=True, capture_output=True, timeout=30)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        tc2 = tc_log.read_text().splitlines()
        self.assertTrue(any('dev eth0.1' in l and f'src_mac {MAC1}' in l for l in tc2), tc2)
        self.assertFalse(any('dev eth0.1' in l and f'dst_mac {MAC1}' in l for l in tc2), tc2)
        self.assertTrue(any('dev wlan0' in l and f'dst_mac {MAC1}' in l for l in tc2), tc2)
        self.assertTrue(any('qdisc del dev eth0.1 root' in l for l in tc2), tc2)
        self.assertTrue(any('qdisc del dev wlan0 root' in l for l in tc2), tc2)
        self.assertFalse((self.base / 'run/interfaces').exists())

    def test_shaper_marks_short_circuit_flush_and_edge_cases(self):
        shell = self._shell()
        marks_helper = ROOT / 'files/usr/sbin/shaper-marks'

        # Custom LAN, disabled device, MAC tail collision, and uppercase MAC
        self._write_marks_config(
            lan='br-lan2',
            extra_devs=[
                ('a', MAC1.upper(), 2000, 1),
                ('b', '11:22:33:dd:ee:01', 1000, 1),  # tail collision -> ignored
                ('c', MAC2, 1000, 0),                 # disabled -> ignored
                ('d', MAC3, 0, 1),                    # up=0 -> ignored
            ],
        )
        p = subprocess.run(shell + [str(marks_helper)], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        db = json.loads((self.base / 'iptables.json').read_text())
        mrules = db['mangle']['SHAPER_MARK']
        self.assertEqual(mrules[0], ['!', '-i', 'br-lan2', '-j', 'RETURN'])
        self.assertEqual(len(mrules), 2, mrules)
        self.assertIn('0x53ddee01/0xffffffff', mrules[1])

        # Duplicate PREROUTING jumps must all be cleaned on flush
        db['mangle']['PREROUTING'].append(['-j', 'SHAPER_MARK'])
        (self.base / 'iptables.json').write_text(json.dumps(db))
        p2 = subprocess.run(shell + [str(marks_helper), 'flush'], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        db2 = json.loads((self.base / 'iptables.json').read_text())
        self.assertEqual(db2['mangle']['PREROUTING'].count(['-j', 'SHAPER_MARK']), 0)
        self.assertNotIn('SHAPER_MARK', db2['mangle'])

        # COUNT=0 drops/skips chain cleanly
        self._write_marks_config(extra_devs=[('a', MAC1, 0, 1)])
        p3 = subprocess.run(shell + [str(marks_helper)], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p3.returncode, 0, p3.stdout + p3.stderr)
        db3 = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_MARK', db3['mangle'])

    def _install_stateful_uci_mock(self, initial):
        uci_db = self.base / 'uci.db'
        uci_commits = self.base / 'uci.commits'
        uci_db.write_text(''.join(f'{k}={v}\n' for k, v in initial.items()))
        uci_commits.write_text('')
        mock_uci = self.base / 'bin/uci'
        mock_uci.write_text(
            '#!/bin/sh\n'
            f'db={shlex.quote(str(uci_db))}\n'
            f'commits={shlex.quote(str(uci_commits))}\n'
            '[ "$1" = "-q" ] && shift\n'
            'cmd="$1"; shift\n'
            'case "$cmd" in\n'
            '  get)\n'
            '    key="$1"\n'
            '    awk -v k="$key" \'index($0, k "=") == 1 { v = substr($0, length(k) + 2); f = 1 } '
            'END { if (!f) exit 1; print v }\' "$db"\n'
            '    exit $?\n'
            '    ;;\n'
            '  set)\n'
            '    kv="$1"\n'
            '    key="${kv%%=*}"\n'
            '    awk -v k="$key" \'index($0, k "=") != 1 { print }\' "$db" > "${db}.tmp" 2>/dev/null || true\n'
            '    printf "%s\\n" "$kv" >> "${db}.tmp"\n'
            '    mv "${db}.tmp" "$db"\n'
            '    ;;\n'
            '  add)\n'
            '    printf "%s.@%s[0]=%s\\n" "$1" "$2" "$2" >> "$db"\n'
            '    ;;\n'
            '  commit)\n'
            '    printf "%s\\n" "$1" >> "$commits"\n'
            '    ;;\n'
            'esac\n'
            'exit 0\n'
        )
        mock_uci.chmod(0o755)
        return uci_db, uci_commits

    def test_uci_defaults_idempotency_and_dhcp_fix(self):
        shell = self._shell()

        # 1. keep.d/shaper-quota must preserve /etc/shaper-quota.state
        keep_lines = (ROOT / 'files/lib/upgrade/keep.d/shaper-quota').read_text().splitlines()
        self.assertIn('/etc/shaper-quota.state', keep_lines)

        # 2. 93-shaper-no-flowoffload: commits once, then 0 commits on rerun
        uci_db, uci_commits = self._install_stateful_uci_mock({
            'firewall.@defaults[0].flow_offloading': '1',
            'firewall.@defaults[0].flow_offloading_hw': '1',
        })
        s93 = ROOT / 'files/etc/uci-defaults/93-shaper-no-flowoffload'
        p = subprocess.run(shell + [str(s93)], env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(uci_commits.read_text().splitlines(), ['firewall'])
        p2 = subprocess.run(shell + [str(s93)], env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        self.assertEqual(uci_commits.read_text().splitlines(), ['firewall'], '93-shaper-no-flowoffload must be idempotent')

        # 3. 91-shaper-firewall: registers once, then 0 commits on rerun
        uci_db, uci_commits = self._install_stateful_uci_mock({})
        s91 = ROOT / 'files/etc/uci-defaults/91-shaper-firewall'
        p = subprocess.run(shell + [str(s91)], env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn('firewall.shaper_include.path=/etc/shaper.firewall', uci_db.read_text())
        self.assertEqual(uci_commits.read_text().splitlines(), ['firewall'])
        p2 = subprocess.run(shell + [str(s91)], env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        self.assertEqual(uci_commits.read_text().splitlines(), ['firewall'], '91-shaper-firewall must be idempotent')

        # 4. 92-shaper-dhcp-fix: repairs in-pool, router-collision, duplicate, and out-of-subnet leases
        uci_db, uci_commits = self._install_stateful_uci_mock({})
        dhcp_funcs = self.base / 'dhcp-funcs.sh'
        dhcp_funcs.write_text(
            'config_load() { CUR_CFG="$1"; }\n'
            'config_get() {\n'
            '  local __v=""\n'
            '  case "$CUR_CFG.$2.$3" in\n'
            '    network.lan.ipaddr) __v="192.168.0.1" ;;\n'
            '    network.lan.netmask) __v="255.255.255.0" ;;\n'
            '    dhcp.lan.start) __v="100" ;;\n'
            '    dhcp.lan.limit) __v="150" ;;\n'
            '    dhcp.lan.ignore) __v="0" ;;\n'
            '    dhcp.h0.ip) __v="192.168.0.120" ;;\n'  # inside dynamic pool -> .50
            '    dhcp.h1.ip) __v="192.168.0.1" ;;\n'    # router IP collision -> .51
            '    dhcp.h2.ip) __v="192.168.0.20" ;;\n'   # valid outside pool -> keep
            '    dhcp.h3.ip) __v="192.168.0.20" ;;\n'   # duplicate of h2 -> .52
            '    dhcp.h4.ip) __v="10.0.0.5" ;;\n'       # out of subnet -> .53
            '    *) __v="${4:-}" ;;\n'
            '  esac\n'
            '  eval "$1=\\$__v"\n'
            '}\n'
            'config_get_bool() { config_get "$@"; }\n'
            'config_foreach() { "$1" h0; "$1" h1; "$1" h2; "$1" h3; "$1" h4; }\n'
        )
        s92 = ROOT / 'files/etc/uci-defaults/92-shaper-dhcp-fix'
        env_dhcp = dict(self.env, SHAPER_FUNCTIONS=str(dhcp_funcs))
        p = subprocess.run(shell + [str(s92)], env=env_dhcp, text=True, capture_output=True, timeout=15)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        db_txt = uci_db.read_text()
        self.assertIn('dhcp.@host[0].ip=192.168.0.50', db_txt)
        self.assertIn('dhcp.@host[1].ip=192.168.0.51', db_txt)
        self.assertNotIn('dhcp.@host[2].ip=', db_txt)
        self.assertIn('dhcp.@host[3].ip=192.168.0.52', db_txt)
        self.assertIn('dhcp.@host[4].ip=192.168.0.53', db_txt)
        self.assertEqual(uci_commits.read_text().splitlines(), ['dhcp'])

        # Clean leases -> 0 uci commits
        uci_db, uci_commits = self._install_stateful_uci_mock({})
        dhcp_funcs.write_text(
            'config_load() { CUR_CFG="$1"; }\n'
            'config_get() {\n'
            '  local __v=""\n'
            '  case "$CUR_CFG.$2.$3" in\n'
            '    network.lan.ipaddr) __v="192.168.0.1/24" ;;\n'
            '    dhcp.lan.start) __v="100" ;;\n'
            '    dhcp.lan.limit) __v="150" ;;\n'
            '    dhcp.lan.ignore) __v="0" ;;\n'
            '    dhcp.h0.ip) __v="192.168.0.50" ;;\n'
            '    *) __v="${4:-}" ;;\n'
            '  esac\n'
            '  eval "$1=\\$__v"\n'
            '}\n'
            'config_get_bool() { config_get "$@"; }\n'
            'config_foreach() { "$1" h0; }\n'
        )
        p_clean = subprocess.run(shell + [str(s92)], env=env_dhcp, text=True, capture_output=True, timeout=15)
        self.assertEqual(p_clean.returncode, 0, p_clean.stdout + p_clean.stderr)
        self.assertEqual(uci_commits.read_text().splitlines(), [])

    def test_hotplug_and_firewall_include_scripts(self):
        shell = self._shell()
        call_log = self.base / 'calls.log'
        fake_shaper = self.base / 'bin/fake-shaper'
        fake_shaper.write_text(
            '#!/bin/sh\n'
            f'printf "shaper %s\\n" "$*" >> {shlex.quote(str(call_log))}\n'
            'exit 0\n'
        )
        fake_shaper.chmod(0o755)
        fake_marks = self.base / 'bin/fake-marks'
        fake_marks.write_text(
            '#!/bin/sh\n'
            f'printf "marks %s\\n" "$*" >> {shlex.quote(str(call_log))}\n'
            'exit 0\n'
        )
        fake_marks.chmod(0o755)
        fake_quota = self.base / 'bin/fake-quota'
        fake_quota.write_text(
            '#!/bin/sh\n'
            f'printf "quota %s\\n" "$*" >> {shlex.quote(str(call_log))}\n'
            'exit 1\n'
        )
        fake_quota.chmod(0o755)

        # Firewall include runs shaper-marks then shaper-quota apply and still exits 0 on failure
        fw_src = (ROOT / 'files/etc/shaper.firewall').read_text()
        fw_test = self.base / 'shaper.firewall'
        fw_test.write_text(
            fw_src.replace('/usr/sbin/shaper-marks', str(fake_marks))
                  .replace('/usr/sbin/shaper-quota', str(fake_quota))
        )
        pfw = subprocess.run(shell + [str(fw_test)], env=self.env, text=True, capture_output=True, timeout=15)
        self.assertEqual(pfw.returncode, 0, pfw.stdout + pfw.stderr)
        fw_lines = [l.strip() for l in call_log.read_text().splitlines()]
        self.assertEqual(fw_lines, ['marks', 'quota apply'])

        # Hotplug iface/95-shaper: ignores ifdown and lan; coalesces burst ifup wan events
        call_log.write_text('')
        hp_iface = ROOT / 'files/etc/hotplug.d/iface/95-shaper'
        hp_lock = self.base / 'run/hotplug.lock'
        base_hp_env = dict(
            self.env,
            SHAPER_INIT=str(fake_shaper),
            SHAPER_HOTPLUG_LOCK=str(hp_lock),
            SHAPER_HOTPLUG_DELAY='0',
        )
        for act, iface in (('ifdown', 'wan'), ('ifup', 'lan')):
            env_hp = dict(base_hp_env, ACTION=act, INTERFACE=iface)
            p = subprocess.run(shell + [str(hp_iface)], env=env_hp, text=True, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(call_log.read_text().strip(), '')

        env_wan_burst = dict(base_hp_env, ACTION='ifup', INTERFACE='wan', SHAPER_HOTPLUG_DELAY='0.25')
        burst_procs = [
            subprocess.Popen(shell + [str(hp_iface)], env=env_wan_burst, text=True,
                             stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            for _ in range(4)
        ]
        for bp in burst_procs:
            out, err = bp.communicate(timeout=10)
            self.assertEqual(bp.returncode, 0, out + err)
        deadline = time.monotonic() + 5.0
        while 'shaper reload' not in call_log.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        time.sleep(0.35)
        reloads = [l for l in call_log.read_text().splitlines() if l.strip() == 'shaper reload']
        self.assertEqual(len(reloads), 1, f'burst hotplug events must coalesce to 1 reload, got {reloads}')

        # Hotplug net/95-shaper: ignores eth0 and remove; triggers reload on add wlan0
        call_log.write_text('')
        hp_net = ROOT / 'files/etc/hotplug.d/net/95-shaper'
        for act, iface in (('remove', 'wlan0'), ('add', 'eth0')):
            env_hp = dict(base_hp_env, ACTION=act, INTERFACE=iface)
            p = subprocess.run(shell + [str(hp_net)], env=env_hp, text=True, capture_output=True, timeout=10)
            self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(call_log.read_text().strip(), '')

        env_wlan = dict(base_hp_env, ACTION='add', INTERFACE='wlan0')
        p = subprocess.run(shell + [str(hp_net)], env=env_wlan, text=True, capture_output=True, timeout=10)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        deadline = time.monotonic() + 5.0
        while 'shaper reload' not in call_log.read_text() and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIn('shaper reload', call_log.read_text())


if __name__ == '__main__':
    unittest.main(verbosity=2)
