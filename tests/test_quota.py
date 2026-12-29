#!/usr/bin/env python3
"""Stateful quota integration tests. No root, network or kernel modules needed.

QUOTA_TEST_SHELL='busybox sh' python3 tests/test_quota.py runs the same helper
under ash. The packet model checks installed rule direction and quota behavior;
it does not replace validation on the router's actual Kernel 4.14.
"""
import json
import inspect
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SRC_C = ROOT / 'src/shaper-quota.c'
BLOCK = 32 * 1024 * 1024
MB = 1024 * 1024
MAC1 = 'aa:bb:cc:dd:ee:01'
MAC2 = 'aa:bb:cc:dd:ee:02'
MAC3 = 'aa:bb:cc:dd:ee:03'

_COMPILED_BIN = None
_BUILD_TMPDIR = None


def get_quota_binary():
    global _COMPILED_BIN, _BUILD_TMPDIR
    env_bin = os.environ.get('SHAPER_QUOTA_BIN')
    if env_bin:
        return Path(env_bin)
    if _COMPILED_BIN is None:
        _BUILD_TMPDIR = tempfile.TemporaryDirectory(prefix='shaper-quota-bin-')
        out = Path(_BUILD_TMPDIR.name) / 'shaper-quota'
        cc = os.environ.get('CC', 'gcc')
        subprocess.run(
            [cc, '-O2', '-Wall', '-Wextra', '-Werror', '-o', str(out), str(SRC_C)],
            check=True,
        )
        _COMPILED_BIN = out
    return _COMPILED_BIN


def mock_main(name):
    base = Path(os.environ['QUOTA_TEST_DIR'])
    args = sys.argv[1:]
    if name == 'date':
        print((base / 'date').read_text().strip())
    elif name == 'sync':
        if (base / 'fail-sync').exists():
            return 1
        with (base / 'writes').open('a') as f:
            f.write('sync\n')
    elif name == 'uci':
        print('dhcp')
    elif name == 'iptables':
        return mock_iptables(base, args)
    return 0


def mock_iptables(base, args):
    failure = base / 'fail-iptables'
    if failure.exists() and failure.read_text() in ' '.join(args):
        return 1
    dbfile = base / 'iptables.json'
    db = json.loads(dbfile.read_text()) if dbfile.exists() else {
        'filter': {'FORWARD': [['-m', 'conntrack', '--ctstate', 'ESTABLISHED', '-j', 'ACCEPT']]},
        'mangle': {'PREROUTING': []}}
    while args and args[0] == '-w':
        args = args[1:]
    assert args[0] == '-t', args
    table, op, *args = args[1:]
    chains = db[table]
    chain = args[0] if args else None
    rule = args[1:]
    rc = 0
    if op == '-S':
        if chain and chain not in chains:
            return 1
        for c, rules in chains.items():
            if chain and c != chain:
                continue
            if not chain:
                print(('-P ' + c + ' ACCEPT') if c in ('FORWARD', 'PREROUTING') else '-N ' + c)
            for r in rules:
                print('-A ' + c + ' ' + ' '.join(r))
    elif op == '-N':
        if chain in chains:
            return 1
        chains[chain] = []
    elif chain not in chains:
        return 1
    elif op == '-F':
        chains[chain] = []
    elif op == '-X':
        if chains[chain] or any('-j' in r and r[r.index('-j') + 1] == chain
                                for rules in chains.values() for r in rules):
            return 1
        del chains[chain]
    elif op in ('-C', '-D'):
        if rule not in chains[chain]:
            return 1
        if op == '-D':
            chains[chain].remove(rule)
    elif op in ('-A', '-I'):
        pos = len(chains[chain])
        if op == '-I':
            pos = 0
            if rule and rule[0].isdigit():
                pos = int(rule[0]) - 1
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
            f.unlink()
    dbfile.write_text(json.dumps(db))
    return rc


class QuotaTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='shaper-quota-')
        self.base = Path(self.temp.name)
        for d in ('bin', 'proc', 'run', 'etc'):
            (self.base / d).mkdir()
        self.helper = get_quota_binary()
        for name in ('iptables', 'uci', 'sync', 'date', 'logger', 'modprobe'):
            p = self.base / 'bin' / name
            p.write_text('#!' + sys.executable + '\nimport json,os,sys\nfrom pathlib import Path\n'
                         + inspect.getsource(mock_iptables) + '\n' + inspect.getsource(mock_main) + '\n'
                         'sys.exit(mock_main(' + repr(name) + '))\n')
            p.chmod(0o755)
        self.env = dict(os.environ, QUOTA_TEST_DIR=str(self.base),
                        PATH=str(self.base / 'bin') + os.pathsep + os.environ['PATH'])
        for key, value in {
            'FUNCTIONS': 'functions', 'STATE_FILE': 'etc/state',
            'STATUS_FILE': 'run/status', 'LOCK_FILE': 'run/lock',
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
        self.temp.cleanup()

    def config(self, q1=256, q2=128, enabled=1, wan='auto', mac2=MAC2, devices=None, wan_proto='dhcp', lan=None):
        if devices is None:
            devices = [(MAC1, q1), (mac2, q2)]
        # Write authentic OpenWrt UCI config files for the pure-C shaper-quota binary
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
        for idx, (mac, qmb) in enumerate(devices):
            sec = f'd{idx}'
            sec_names.append(sec)
            values[f'{sec}.mac'] = mac
            values[f'{sec}.quota_mb'] = qmb
            uci_lines.extend([
                "config device",
                f"\toption mac '{mac}'",
                f"\toption quota_mb '{qmb}'",
                "\toption enabled '1'",
                "",
            ])
        (self.base / 'etc/config.shaper').write_text('\n'.join(uci_lines))
        (self.base / 'etc/config.network').write_text(
            f"config interface 'wan'\n\toption proto '{wan_proto}'\n"
        )
        # Also write shell config helper for init.d/shaper & shaper-marks tests
        text = 'config_get() { local __q; case "$2.$3" in\n'
        for key, value in values.items():
            text += shlex.quote(key) + ') __q=' + shlex.quote(str(value)) + ' ;;\n'
        text += '*) __q=${4:-} ;; esac; eval "$1=\\$__q"; }\n'
        text += 'config_get_bool() { config_get "$@"; }\n'
        foreach_body = ' '.join(f'"$1" {s};' for s in sec_names) or ':'
        text += f'config_foreach() {{ {foreach_body} }}\n'
        (self.base / 'config').write_text(text)

    def runq(self, *args, ok=True):
        p = subprocess.run([str(self.helper), *args],
                           env=self.env, text=True, capture_output=True, timeout=30)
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

    def packet(self, direction, mac=MAC1, size=1500):
        """Evaluate emitted filter rules, including quota2 match semantics."""
        db = json.loads((self.base / 'iptables.json').read_text())
        incoming, outgoing = ('br-lan', 'eth0.2') if direction == 'up' else ('eth0.2', 'br-lan')
        if direction == 'lan':
            incoming = outgoing = 'br-lan'
        mark = hex(0x51000000 + int(mac.replace(':', '')[-6:], 16))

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
                    matched &= rule[rule.index('--mark') + 1].split('/')[0] == mark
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
        # An upload-only transfer can consume the remainder and block both
        # directions; LAN and other devices stay unaffected.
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
        for enabled in (1, 0):
            self.config(enabled=enabled)
            p = subprocess.run(['sh', str(init)], env=self.env, capture_output=True, text=True, timeout=30)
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
        # No tick: the kernel cannot spend bytes from the next block.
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
        self.assertEqual(db['filter']['FORWARD'][0][-1], 'SHAPER_Q_GUARD')
        self.assertEqual(db['filter']['FORWARD'][1][-1], 'SHAPER_Q_GUARD')
        self.assertEqual(self.packet('down'), 'DROP')
        self.assertEqual(self.packet('up'), 'DROP')
        self.assertEqual(self.packet('lan'), 'ACCEPT')
        (self.base / 'fail-iptables').unlink()
        self.runq('apply')
        self.assertEqual(self.status()[1], 0)

    def test_hook_precedes_established_and_does_not_match_lan(self):
        self.runq('apply')
        db = json.loads((self.base / 'iptables.json').read_text())
        rules = db['filter']['FORWARD']
        self.assertEqual(rules[0], ['!', '-i', 'br-lan', '-o', 'br-lan', '-j', 'SHAPER_QUOTA'])
        self.assertEqual(rules[1], ['-i', 'br-lan', '!', '-o', 'br-lan', '-j', 'SHAPER_QUOTA'])
        self.assertEqual(rules[2][-1], 'ACCEPT')
        self.assertNotIn('SHAPER_Q_GUARD', db['filter'])
        self.assertNotIn('SHAPER_Q_UPLOAD', db['filter'])
        marks = db['mangle']['SHAPER_Q_MARK']
        self.assertTrue(all('--mac-source' in r and r[r.index('-j') + 1] == 'CONNMARK' for r in marks))
        self.assertEqual(len(db['filter']['SHAPER_QUOTA']), 2)
        self.assertTrue(all('-m' in r and r[1] == 'connmark' for r in db['filter']['SHAPER_QUOTA']))
        # Each device has exactly one xt_quota2 rule in the entire filter table.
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
        # Remove MAC2 (which still has reserved block charged=BLOCK), then roll month -> MAC2 pruned.
        self.config(devices=[(MAC1, 256)])
        (self.base / 'date').write_text('2027-01')
        self.runq('apply')
        self.assertNotIn(MAC2, (self.base / 'etc/state').read_text())
        self.assertNotIn(MAC2, (self.base / 'run/status').read_text())
        self.assertIn(MAC1, (self.base / 'etc/state').read_text())

    def test_deterministic_marks_pppoe_wan_and_wired_download_shaping(self):
        # 1. Verify shaper-marks produces deterministic MAC-tail marks (0x53000000 + tail)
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
        shell = shlex.split(os.environ.get('QUOTA_TEST_SHELL', 'sh'))
        p = subprocess.run(shell + [str(marks_helper)], env=self.env, text=True, capture_output=True, timeout=30)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        db = json.loads((self.base / 'iptables.json').read_text())
        mrules = db['mangle']['SHAPER_MARK']
        self.assertEqual(len(mrules), 2)
        self.assertIn('0x53ddee01/0xffffffff', mrules[0])
        self.assertIn('0x53ddee02/0xffffffff', mrules[1])

        # 2. Verify init.d/shaper resolves PPPoE WAN via network_get_device,
        # matches 0x53ddee01/0x53ddee02 fw marks, and shapes BOTH wlan0 and eth0.1
        # downloads with a prio 1 LAN CIDR bypass.
        tc_log = self.base / 'tc.log'
        mock_tc = self.base / 'bin/tc'
        mock_tc.write_text('#!/bin/sh\necho "$*" >> ' + shlex.quote(str(tc_log)) + '\nexit 0\n')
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
        source = (ROOT / 'files/etc/init.d/shaper').read_text()
        source = source.replace('. /lib/functions.sh', '. "$SHAPER_FUNCTIONS"')
        source = source.replace('/sys/class/net/', str(fake_sys) + '/')
        init = self.base / 'init-wired'
        init.write_text(
            source + '\n'
            f'TC={shlex.quote(str(mock_tc))}\n'
            f'STATE_FILE={shlex.quote(str(self.base / "run/interfaces"))}\n'
            'MARKS=/nonexistent\nQUOTA=/nonexistent\n'
            'detect_wlans() { echo wlan0; }\n'
            'detect_uplinks() { echo eth0.1; }\n'
            'apply_all\n'
        )
        env2 = dict(self.env, SHAPER_NETWORK_SH=str(mock_net))
        p2 = subprocess.run(shell + [str(init)], env=env2, text=True, capture_output=True, timeout=30)
        self.assertEqual(p2.returncode, 0, p2.stdout + p2.stderr)
        tc_lines = tc_log.read_text().splitlines()
        # Upload on pppoe-wan uses deterministic fw marks matching shaper-marks
        self.assertTrue(any('dev pppoe-wan' in l and 'handle 0x53ddee01 fw' in l for l in tc_lines), tc_lines)
        self.assertTrue(any('dev pppoe-wan' in l and 'handle 0x53ddee02 fw' in l for l in tc_lines), tc_lines)
        # Download on BOTH wlan0 and wired eth0.1 has prio 1 LAN bypass and prio 2 dst_mac
        for dev in ('wlan0', 'eth0.1'):
            self.assertTrue(any(f'dev {dev}' in l and 'prio 1 flower src_ip 192.168.0.0/24 classid 1:1' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and f'prio 2 flower dst_mac {MAC1}' in l for l in tc_lines), tc_lines)
            self.assertTrue(any(f'dev {dev}' in l and f'prio 2 flower dst_mac {MAC2}' in l for l in tc_lines), tc_lines)
            # Tuned fq_codel: >=3000 kbit/s uses limit 800 flows 512 quantum 300 target 5ms
            self.assertTrue(any(f'dev {dev}' in l and 'fq_codel limit 800 flows 512 quantum 300 target 5ms interval 100ms' in l for l in tc_lines), tc_lines)
        # Upload classes (2000 & 1000 kbit/s < 3000) use low-rate target 12ms
        self.assertTrue(any('dev pppoe-wan' in l and 'fq_codel limit 400 flows 256 quantum 300 target 12ms interval 100ms' in l for l in tc_lines), tc_lines)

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
        # MAC1 depleted (0 left); MAC2 near-empty (4 MiB left <= 8 MiB threshold);
        # MAC3 healthy (22 MiB left > 8 MiB threshold).
        self.spend(BLOCK, MAC1)
        self.spend(28 * MB, MAC2)
        self.spend(10 * MB, MAC3)
        count = self.writes()
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1, 'depleted + piggyback devices must share 1 flash write')
        # MAC1: refilled to next 32 MiB block (used=32M, end=64M, proc=32M)
        self.assertEqual(self.status(MAC1)[1], BLOCK)
        self.assertEqual(self.status(MAC1)[4], 2 * BLOCK)
        self.assertEqual(int(self.counter(MAC1).read_text()), BLOCK)
        # MAC2: piggyback topped up to used + 32 MiB (used=28M, end=60M, proc=32M)
        self.assertEqual(self.status(MAC2)[1], 28 * MB)
        self.assertEqual(self.status(MAC2)[4], 60 * MB)
        self.assertEqual(int(self.counter(MAC2).read_text()), BLOCK)
        # MAC3: left untouched (used=10M, end=32M, proc=22M)
        self.assertEqual(self.status(MAC3)[1], 10 * MB)
        self.assertEqual(self.status(MAC3)[4], BLOCK)
        self.assertEqual(int(self.counter(MAC3).read_text()), 22 * MB)
        # Idle tick writes nothing
        self.runq('tick')
        self.assertEqual(self.writes(), count + 1)
        # Simulate power cut: MAC2 loses at most 32 MiB (60M charged vs 28M used)
        (self.base / 'run/status').unlink()
        (self.base / 'iptables.json').unlink()
        for p in (self.base / 'proc').iterdir():
            p.unlink()
        self.runq('apply')
        self.assertEqual(self.status(MAC2)[1], 60 * MB)

    def test_uci_shaper_settings_section_enabled_lan_and_wan(self):
        # 1. Verify authentic "config shaper 'settings'" is parsed for custom lan
        self.config(q1=256, q2=128, enabled=1, wan='auto', lan='br-lan2')
        self.assertIn("config shaper 'settings'", (self.base / 'etc/config.shaper').read_text())
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        db = json.loads((self.base / 'iptables.json').read_text())
        fwd = db['filter']['FORWARD']
        self.assertEqual(fwd[0], ['!', '-i', 'br-lan2', '-o', 'br-lan2', '-j', 'SHAPER_QUOTA'])
        self.assertEqual(fwd[1], ['-i', 'br-lan2', '!', '-o', 'br-lan2', '-j', 'SHAPER_QUOTA'])
        marks = db['mangle']['SHAPER_Q_MARK']
        self.assertTrue(marks and all(r[:2] == ['-i', 'br-lan2'] for r in marks), marks)

        # 2. Verify enabled='0' inside "config shaper 'settings'" disables quota enforcement
        self.spend(7 * MB, MAC1)
        self.config(q1=256, q2=128, enabled=0, wan='auto', lan='br-lan2')
        self.runq('apply')
        self.assertFalse(self.counter(MAC1).exists())
        db = json.loads((self.base / 'iptables.json').read_text())
        self.assertNotIn('SHAPER_QUOTA', db['filter'])
        self.assertNotIn('SHAPER_Q_MARK', db['mangle'])
        self.assertEqual(self.status(MAC1)[1], 7 * MB)

        # 3. Verify wan='none' inside "config shaper 'settings'" disables routed quota
        self.config(q1=256, q2=128, enabled=1, wan='none', lan='br-lan2')
        self.runq('apply')
        self.assertFalse(self.counter(MAC1).exists())

        # 4. Verify explicit wan='eth0.2' overrides network.wan.proto='none'
        self.config(q1=256, q2=128, enabled=1, wan='eth0.2', wan_proto='none', lan='br-lan2')
        self.runq('apply')
        self.assertTrue(self.counter(MAC1).exists())
        self.assertEqual(self.status(MAC1)[1], 7 * MB)

        # 5. Verify invalid lan inside "config shaper 'settings'" fails closed
        self.config(q1=256, q2=128, enabled=1, wan='auto', lan='br lan!')
        self.runq('apply', ok=False)


if __name__ == '__main__':
    unittest.main(verbosity=2)
