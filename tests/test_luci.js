'use strict';
// Exercise unit conversion, validation, XSS escaping, client discovery, dashboard view,
// theme assets, inline header scripts, menu/RPCD ACL JSON, LuCI 19.07 option API,
// RPC error preservation, and Reset RPC behavior.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const source = fs.readFileSync(path.join(ROOT, 'files/www/luci-static/resources/view/shaper.js'), 'utf8');

// Helper extraction with mock uci for validate_mac duplicate checking
let mockUciSections = [
	{ '.name': 'sec1', mac: 'aa:bb:cc:dd:ee:01' },
	{ '.name': 'sec2', mac: 'aa:bb:cc:dd:ee:02' }
];
const fakeDoc = { createTextNode: (s) => ({ nodeType: 3, textContent: String(s) }) };
const functions = new Function('_', 'uci', 'document', source.slice(0, source.indexOf('return view.extend')) +
	'return { txt, validate_mac, validate_rate, mb_to_gb, gb_to_mb, validate_quota, format_bytes, format_rate, parse_status, parse_leases, parse_arp, merge_clients, summarize_dashboard, usage_info, parse_hash_mac, find_unmanaged_clients, matches_device_filter, SPEED_PRESETS, QUOTA_PRESETS };')(
	s => s,
	{ sections: () => mockUciSections },
	fakeDoc
);

// Unit conversion & quota validation
for (const mb of [0, 1, 17, 1023, 1024, 1025, 10240, 102400000])
	assert.equal(functions.gb_to_mb(functions.mb_to_gb(mb)), mb);
for (const value of ['0', '10', '1.5', '100000'])
	assert.equal(functions.validate_quota(null, value), true);
for (const value of ['-1', '100001', 'NaN', '1e3', '0.00001'])
	assert.notEqual(functions.validate_quota(null, value), true);

// MAC validation (format, unicast zero/broadcast rejection, duplicate detection)
assert.equal(functions.validate_mac('sec1', 'AA:BB:CC:DD:EE:01'), true, 'self MAC must be allowed');
assert.equal(functions.validate_mac('sec3', 'aa:bb:cc:dd:ee:03'), true);
assert.notEqual(functions.validate_mac('sec3', 'AA:BB:CC:DD:EE:01'), true, 'duplicate MAC must be rejected');
assert.notEqual(functions.validate_mac('sec3', '00:00:00:00:00:00'), true, 'all-zero MAC must be rejected');
assert.notEqual(functions.validate_mac('sec3', 'FF:FF:FF:FF:FF:FF'), true, 'broadcast MAC must be rejected');
assert.notEqual(functions.validate_mac('sec3', 'not-a-mac'), true);

// Rate validation
for (const v of [null, '', '0', '500', '100000'])
	assert.equal(functions.validate_rate('sec1', v), true);
for (const v of ['-1', '100001', '1.5', 'abc', '1e4'])
	assert.notEqual(functions.validate_rate('sec1', v), true);

// Formatting helpers & XSS txt()
assert.equal(functions.format_rate(0), 'Default');
assert.equal(functions.format_rate(500), '500 kbit/s');
assert.equal(functions.format_rate(5000), '5 Mbps (5000 kbit/s)');
assert.equal(functions.format_rate(2500), '2.5 Mbps (2500 kbit/s)');
assert.equal(functions.format_bytes(0), '0 B');
assert.equal(functions.format_bytes(-5), '0 B');
assert.equal(functions.format_bytes(1536), '1.5 KB');
assert.equal(functions.format_bytes(2 * 1048576), '2.0 MB');
assert.equal(functions.format_bytes(1.5 * 1073741824), '1.50 GB');
const xssNode = functions.txt('<img src=x onerror=alert(1)>');
assert.equal(xssNode.nodeType, 3, 'txt() must produce a DOM Text node when document.createTextNode exists');
assert.equal(xssNode.textContent, '<img src=x onerror=alert(1)>');

// Presets sanity checks
assert.ok(functions.SPEED_PRESETS.some(p => p.value === '5000'));
assert.ok(functions.QUOTA_PRESETS.some(p => p.value === '10'));
for (const p of functions.QUOTA_PRESETS)
	assert.equal(functions.validate_quota(null, p.value), true);

// Hash MAC deep-link parsing
assert.equal(functions.parse_hash_mac('#mac=AA%3ABB%3ACC%3ADD%3AEE%3A01'), 'aa:bb:cc:dd:ee:01');
assert.equal(functions.parse_hash_mac('#mac=not-a-mac'), '');
assert.equal(functions.parse_hash_mac(''), '');

String.prototype.format = function(...args) {
	let index = 0;
	return this.replace(/%[shd]/g, () => String(args[index++]));
};

// Status parsing & usage_info states
const stSample = functions.parse_status(
	'period 2026-12\n' +
	'dev aa:bb:cc:dd:ee:01 1024 1024 0 1 1024 1\n' +
	'dev aa:bb:cc:dd:ee:02 1000 800 200 0 1000 1\n' +
	'dev aa:bb:cc:dd:ee:03 1000 960 40 0 1000 1\n' +
	'dev aa:bb:cc:dd:ee:04 1000 200 800 0 1000 1\n'
);
assert.equal(stSample.period, '2026-12');
assert.equal(stSample.dev['aa:bb:cc:dd:ee:01'].blocked, true);
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:01', 1024, false).state, 'disabled');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:01', 0, true).state, 'unlimited');
assert.equal(functions.usage_info(stSample, 'bad-mac', 1024, true).state, 'idle');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:99', 1024, true).state, 'idle');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:04', 1024, true).state, 'ok');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:02', 1024, true).state, 'warn');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:03', 1024, true).state, 'danger');
assert.equal(functions.usage_info(stSample, 'aa:bb:cc:dd:ee:01', 1024, true).blocked, true);

const leases = functions.parse_leases(
	'1766620000 AA:BB:CC:DD:EE:01 192.168.0.105 LivingTV 01:aa\n' +
	'1766620000 aa:bb:cc:dd:ee:02 192.168.0.106 * 01:bb\n'
);
const arp = functions.parse_arp(
	'IP address       HW type     Flags       HW address            Mask     Device\n' +
	'192.168.0.105    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n' +
	'192.168.0.109    0x1         0x2         aa:bb:cc:dd:ee:09     *        br-lan\n' +
	'192.168.0.110    0x1         0x0         aa:bb:cc:dd:ee:10     *        br-lan\n' +
	'192.168.1.1      0x1         0x2         cc:dd:ee:ff:00:01     *        eth0.2\n' +
	'192.168.1.200    0x1         0x2         cc:dd:ee:ff:00:02     *        eth0.2\n'
);
assert.equal(arp['cc:dd:ee:ff:00:01'], undefined, 'WAN gateway eth0.2 ARP entry must be excluded');
assert.equal(arp['cc:dd:ee:ff:00:02'], undefined, 'WAN neighbor eth0.2 ARP entry must be excluded');
const merged = functions.merge_clients(leases, arp);
assert.equal(merged.length, 3, 'incomplete 0x0 and WAN eth0.2 ARP entries must be skipped');
assert.ok(merged.some(c => c.mac === 'aa:bb:cc:dd:ee:01' && c.label.includes('LivingTV (192.168.0.105)')));
assert.ok(merged.some(c => c.mac === 'aa:bb:cc:dd:ee:09' && c.label.includes('192.168.0.109')));

const unmanaged = functions.find_unmanaged_clients(merged, [{ mac: 'aa:bb:cc:dd:ee:01' }]);
assert.equal(unmanaged.length, 2);
assert.ok(!unmanaged.some(c => c.mac === 'aa:bb:cc:dd:ee:01'));

const clientByMac = Object.fromEntries(merged.map(c => [c.mac, c]));
const secBlocked = { enabled: '1', name: '', mac: 'aa:bb:cc:dd:ee:01', quota_mb: '1024' };
const secPaused = { enabled: '0', name: 'Guest Phone', mac: 'aa:bb:cc:dd:ee:02', quota_mb: '2048' };
assert.equal(functions.matches_device_filter(secBlocked, stSample, clientByMac, 'living', 'all'), true);
assert.equal(functions.matches_device_filter(secBlocked, stSample, clientByMac, '', 'blocked'), true);
assert.equal(functions.matches_device_filter(secBlocked, stSample, clientByMac, '', 'disabled'), false);
assert.equal(functions.matches_device_filter(secPaused, stSample, clientByMac, 'guest', 'disabled'), true);
assert.equal(functions.matches_device_filter(secPaused, stSample, clientByMac, '', 'active'), false);

const summary = functions.summarize_dashboard(stSample, [secBlocked, secPaused]);
assert.deepEqual(summary, { devices: 2, quotas: 1, blocked: 1, used: 1824 });

// Menu JSON, RPCD ACL JSON & Theme Assets checks
const menuJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'files/usr/share/luci/menu.d/luci-app-shaper.json'), 'utf8'));
assert.equal(menuJson['admin/dashboard'].order, 1);
assert.equal(menuJson['admin/dashboard'].action.path, 'dashboard');
assert.equal(menuJson['admin/shaper'].order, 5);
assert.equal(menuJson['admin/shaper'].action.path, 'shaper');
assert.equal(menuJson['admin/services/shaper'].action.type, 'alias');
assert.equal(menuJson['admin/services/shaper'].action.path, 'admin/shaper');

const aclJson = JSON.parse(fs.readFileSync(path.join(ROOT, 'files/usr/share/rpcd/acl.d/luci-app-shaper.json'), 'utf8'));
const acl = aclJson['luci-app-shaper'];
assert.ok(acl && acl.read && acl.write, 'RPCD ACL must define read and write sections');
for (const p of ['/var/run/shaper-quota.status', '/tmp/dhcp.leases', '/proc/net/arp'])
	assert.deepEqual(acl.read.file[p], ['read'], `RPCD ACL missing file read for ${p}`);
assert.deepEqual(acl.write.file['/usr/sbin/shaper-quota'], ['exec'], 'RPCD ACL missing shaper-quota exec');
for (const cfg of ['shaper', 'firewall', 'network'])
	assert.ok(acl.read.uci.includes(cfg), `RPCD ACL missing read.uci for ${cfg}`);
assert.ok(acl.write.uci.includes('shaper'), 'RPCD ACL missing write.uci for shaper');
assert.deepEqual(acl.read.ubus.system, ['board', 'info']);
assert.deepEqual(acl.read.ubus['network.interface'], ['dump']);
assert.deepEqual(acl.read.ubus['luci-rpc'], ['getWirelessDevices']);
assert.deepEqual(acl.read.ubus.iwinfo, ['assoclist']);

const headerHtm = fs.readFileSync(path.join(ROOT, 'files/usr/lib/lua/luci/view/themes/bootstrap/header.htm'), 'utf8');
assert.match(headerHtm, /width=device-width, initial-scale=1\.0/);
assert.match(headerHtm, /modern\.css/);
assert.match(headerHtm, /wr-login/);
assert.match(headerHtm, /id="wr-theme-toggle"/);
assert.match(headerHtm, /prefers-color-scheme: dark/);
assert.match(headerHtm, /Escape/, 'header dropdowns must close on Escape key');
assert.doesNotMatch(headerHtm, /:scope\s*>/, 'avoid :scope selector for older mobile WebViews');
// Syntax-check all inline <script> blocks in header.htm
const inlineScripts = [...headerHtm.matchAll(/<script>([\s\S]*?)<\/script>/g)].map(m => m[1]);
assert.ok(inlineScripts.length >= 2, 'header.htm must contain theme init and nav inline scripts');
for (const js of inlineScripts)
	new Function(js);

const footerHtm = fs.readFileSync(path.join(ROOT, 'files/usr/lib/lua/luci/view/themes/bootstrap/footer.htm'), 'utf8');
assert.match(footerHtm, /Openwrt-Tp840n/);
assert.match(footerHtm, /L\.require\('menu-bootstrap'\)/);
assert.doesNotMatch(footerHtm, /Powered by/);

const modernCss = fs.readFileSync(path.join(ROOT, 'files/www/luci-static/bootstrap/modern.css'), 'utf8');
assert.match(modernCss, /\[data-theme="dark"\]/);
assert.match(modernCss, /color-scheme:\s*dark/);
assert.match(modernCss, /body\.wr-login/);
assert.match(modernCss, /\.tr\[data-title\]::before/);
assert.match(modernCss, /header \.nav \.dropdown-menu\s*\{[^}]*display:\s*none\s*!important/, 'dropdown menus must be hidden by default');
assert.match(modernCss, /header \.container::before/, 'flex header must neutralize cascade.css table pseudo-elements');
assert.match(modernCss, /header \.nav:empty\s*\{[^}]*display:\s*none\s*!important/, 'empty topmenu must stay hidden on login page');
assert.match(modernCss, /#maincontent\.container\s*\{[^}]*margin-top:\s*0\s*!important/, 'must neutralize mobile.css double top margin');
assert.match(modernCss, /\.cbi-section-table \.tr:hover \.td/, 'table hover must not turn white in dark mode');
assert.match(modernCss, /\.ifacebadge\s*\{/, 'interface badges must be themed for dark mode');
assert.match(modernCss, /\.zonebadge\s*\{[^}]*color:\s*#0f172a\s*!important/, 'firewall zone badges must keep dark text over pastel fills');
assert.match(modernCss, /\.alert-message\.notice/, 'notice alerts must override cascade.css light gradient');
assert.match(modernCss, /\.uci-change-list ins/, 'UCI change diff must be themed for dark mode');
assert.match(modernCss, /\.cbi-progressbar::after/, 'progressbar label must stay legible without white text-shadow');
assert.doesNotMatch(modernCss, /backdrop-filter:/, 'header backdrop-filter breaks fixed dropdown containing block');
assert.doesNotMatch(modernCss, /header \.nav\s*\{[^}]*overflow-x:\s*auto/, 'overflow-x:auto on header .nav clips dropdown menus');
assert.match(source, /gridSection\.addedSection\s*=\s*sid/, 'quick-add modal must track addedSection for clean Dismiss cleanup');

// Dashboard view unit & render checks
const dashSource = fs.readFileSync(path.join(ROOT, 'files/www/luci-static/resources/view/dashboard.js'), 'utf8');
const dashFns = new Function('_', 'rpc', 'document', dashSource.slice(0, dashSource.indexOf('return view.extend')) +
	'return { txt, format_uptime, format_load, format_speed_short, calc_memory, parse_arp, extract_wan_lan, extract_wifi_summary, build_client_rows, summarize_shaper, shaper_mac_url };')(
	s => s,
	{ declare: () => () => Promise.resolve({}) },
	fakeDoc
);
const dashXss = dashFns.txt('<script>alert(1)</script>');
assert.equal(dashXss.nodeType, 3);
assert.equal(dashXss.textContent, '<script>alert(1)</script>');
assert.equal(dashFns.format_speed_short(0, 0), 'Default');
assert.equal(dashFns.format_speed_short(5000, 500), '↓5M / ↑500k');

const dashArp = dashFns.parse_arp(
	'IP address HW type Flags HW address Mask Device\n' +
	'192.168.0.105 0x1 0x2 aa:bb:cc:dd:ee:01 * br-lan\n' +
	'192.168.1.1 0x1 0x2 cc:dd:ee:ff:00:01 * eth0.2\n',
	'br-lan'
);
assert.ok(dashArp['aa:bb:cc:dd:ee:01']);
assert.equal(dashArp['cc:dd:ee:ff:00:01'], undefined, 'dashboard parse_arp must exclude WAN eth0.2 entries');

assert.equal(dashFns.format_uptime(90061), '1d 1h 1m');
assert.equal(dashFns.format_uptime(125), '2m 5s');
assert.equal(dashFns.format_uptime(-1), '—');
assert.equal(dashFns.format_load([65536, 32768, 16384]), '1.00 / 0.50 / 0.25');
assert.equal(dashFns.format_load(null), '—');
assert.deepEqual(dashFns.calc_memory({ total: 1000, free: 200, buffered: 100, cached: 200 }), {
	total: 1000, used: 500, free: 500, pct: 50
});
const netInfo = dashFns.extract_wan_lan({
	interface: [
		{ interface: 'wan', up: true, proto: 'pppoe', uptime: 3600, 'ipv4-address': [{ address: '100.64.1.2' }], route: [{ target: '0.0.0.0', nexthop: '100.64.0.1' }] },
		{ interface: 'lan', up: true, 'ipv4-address': [{ address: '192.168.0.1' }] }
	]
});
assert.equal(netInfo.wanUp, true);
assert.equal(netInfo.wanProto, 'PPPOE');
assert.equal(netInfo.wanIp, '100.64.1.2');
assert.equal(netInfo.wanGw, '100.64.0.1');
assert.equal(netInfo.lanIp, '192.168.0.1');
const netOffline = dashFns.extract_wan_lan({ interface: [{ interface: 'lan', up: true, 'ipv4-address': [{ address: '192.168.0.1' }] }] });
assert.equal(netOffline.wanUp, false);
assert.equal(netOffline.wanIp, '—');

// extract_wifi_summary: prefers live iw.channel over config 'auto' & skips disabled VAPs / down radios
const wifiInfo = dashFns.extract_wifi_summary(
	{
		radio0: {
			up: true,
			config: { channel: 'auto' },
			interfaces: [
				{ ifname: 'wlan0', config: { ssid: 'HomeWiFi' }, iwinfo: { ssid: 'HomeWiFi', channel: 6 } },
				{ ifname: 'wlan0-1', config: { ssid: 'DisabledGuest', disabled: '1' }, iwinfo: { ssid: 'DisabledGuest', channel: 6 } }
			]
		},
		radio1: {
			up: false,
			config: { channel: '36' },
			interfaces: [{ ifname: 'wlan1', config: { ssid: 'Down5G' }, iwinfo: { ssid: 'Down5G', channel: 36 } }]
		}
	},
	{ wlan0: [{ mac: 'AA:BB:CC:DD:EE:01', signal: -52 }] }
);
assert.equal(wifiInfo.up, true);
assert.equal(wifiInfo.ssids, 'HomeWiFi', 'disabled VAP and down radio SSIDs must be excluded');
assert.equal(wifiInfo.channel, '6', 'live channel must replace config auto');
assert.equal(wifiInfo.clients, 1);

const dashRows = dashFns.build_client_rows(leases, arp, wifiInfo.wifiMacs, [secBlocked], stSample, true);
assert.equal(dashRows.length, 3);
assert.equal(dashRows[0].mac, 'aa:bb:cc:dd:ee:01', 'blocked client should sort first');
assert.equal(dashRows[0].conn, 'Wi-Fi');
assert.equal(dashRows[0].status, 'blocked');
assert.equal(dashRows[1].status, 'unmanaged');

// When shaperEnabled === false, managed devices show 'paused' (not blocked/shaped)
const dashRowsPaused = dashFns.build_client_rows(leases, arp, wifiInfo.wifiMacs, [secBlocked], stSample, false);
const dev01Paused = dashRowsPaused.find(r => r.mac === 'aa:bb:cc:dd:ee:01');
assert.equal(dev01Paused.status, 'paused', 'managed client must show paused when shaper is globally disabled');
assert.equal(dev01Paused.blocked, false);

// When qdev.total == 0, row.total falls back to qmb * 1048576
const zeroTotalStatus = { period: '2026-12', dev: { 'aa:bb:cc:dd:ee:01': { total: 0, used: 1048576, rem: 0, blocked: false } } };
const dashRowsFallback = dashFns.build_client_rows(leases, arp, wifiInfo.wifiMacs, [secBlocked], zeroTotalStatus, true);
assert.equal(dashRowsFallback.find(r => r.mac === 'aa:bb:cc:dd:ee:01').total, 1024 * 1048576);
assert.equal(dashFns.shaper_mac_url('/cgi-bin/luci/admin/shaper', 'AA:BB:CC:DD:EE:01'), '/cgi-bin/luci/admin/shaper#mac=aa%3Abb%3Acc%3Add%3Aee%3A01');

// Full View render + interactive/error-handling tests
const values = { enabled: '1', name: '', mac: 'aa:bb:cc:dd:ee:01', quota_mb: '10240', down: '2000', up: '500' };
const options = [];
const calls = [];
const notices = [];
let reloads = 0;
let rpcCode = 0;
let execReject = false;
let confirmAnswer = true;
let flowOffload = '0';
const uci = {
	load: () => Promise.resolve(),
	unload: () => {},
	get: (config, sid, option) => {
		if (config === 'shaper') {
			if (sid === 'settings' && option === 'enabled') return '1';
			if (sid === 'settings' && option === 'wan') return 'auto';
			return values[option];
		}
		if (config === 'network' && sid === 'wan' && option === 'proto') return 'dhcp';
		if (config === 'firewall' && sid === '@defaults[0]') return flowOffload;
		return '0';
	},
	sections: (config, type) => (config === 'shaper' && type === 'device') ? [{ '.name': 'client', ...values }] : []
};
class Map {
	constructor() { this.data = { set: (config, sid, key, value) => { values[key] = value; } }; }
	section() {
		return { option: (type, name) => {
			assert.ok(type, 'LuCI 19.07 option class must exist');
			const choices = [];
			const option = {
				option: name, map: this, type,
				enabled: type === form.Flag ? '1' : undefined,
				choices,
				value: (k, v) => choices.push([k, v])
			};
			options.push(option);
			return option;
		} };
	}
	render() {
		const inserted = [];
		return Promise.resolve({
			firstChild: null,
			inserted,
			insertBefore: (el) => inserted.push(el)
		});
	}
}
const form = { Map, NamedSection: {}, GridSection: {}, Value: {}, Flag: {}, DummyValue: {}, Button: {} };
const mockFs = {
	read: (filePath) => {
		if (filePath === '/var/run/shaper-quota.status')
			return Promise.resolve('period 2026-12\ndev aa:bb:cc:dd:ee:01 10737418240 1048576 10736369664 0 33554432 1\n');
		if (filePath === '/tmp/dhcp.leases')
			return Promise.resolve('1766620000 aa:bb:cc:dd:ee:01 192.168.0.105 LivingTV 01:aa\n');
		if (filePath === '/proc/net/arp')
			return Promise.resolve('IP address HW type Flags HW address Mask Device\n192.168.0.109 0x1 0x2 aa:bb:cc:dd:ee:09 * br-lan\n');
		return Promise.reject(new Error('unexpected read ' + filePath));
	},
	exec: (command, args) => {
		calls.push([command, args]);
		if (execReject) return Promise.reject(new Error('ubus timeout'));
		return Promise.resolve({ code: rpcCode, stderr: 'failed' });
	}
};
const view = new Function('_', 'view', 'form', 'uci', 'fs', 'ui', 'E', 'window', source)(
	s => s, { extend: v => v }, form, uci, mockFs,
	{ addNotification: (...args) => notices.push(args) },
	(...args) => args,
	{ confirm: () => confirmAnswer, location: { hash: '', reload: () => { reloads++; } } }
);

let boardCalls = 0;
let failSystemInfo = false;
function makeEl(tag, attrs, children) {
	const el = {
		tag,
		attrs: attrs || {},
		style: { display: '' },
		children: Array.isArray(children) ? children.slice() : (children != null ? [children] : []),
		get firstChild() { return this.children[0] || null; },
		appendChild(c) { this.children.push(c); return c; },
		removeChild(c) {
			const idx = this.children.indexOf(c);
			if (idx >= 0) this.children.splice(idx, 1);
			return c;
		}
	};
	return el;
}
let intervalCalls = 0;
const dashView = new Function('_', 'view', 'rpc', 'uci', 'fs', 'E', 'L', 'window', 'setInterval', 'clearInterval', dashSource)(
	s => s,
	{ extend: v => v },
	{
		declare: ({ object, method }) => () => {
			if (object === 'system' && method === 'board') {
				boardCalls++;
				return Promise.resolve({ hostname: 'WR840N', model: 'TP-Link TL-WR840N v6.2', kernel: '4.14.241', release: { description: 'OpenWrt 19.07.10' } });
			}
			if (object === 'system' && method === 'info') {
				if (failSystemInfo) return Promise.reject(new Error('rpc down'));
				return Promise.resolve({ uptime: 7200, load: [6553, 3276, 1638], memory: { total: 64000000, free: 32000000, buffered: 4000000, cached: 8000000 } });
			}
			if (object === 'network.interface' && method === 'dump')
				return Promise.resolve({ interface: [{ interface: 'wan', up: true, proto: 'dhcp', 'ipv4-address': [{ address: '192.168.1.50' }] }, { interface: 'lan', up: true, 'ipv4-address': [{ address: '192.168.0.1' }] }] });
			if (object === 'luci-rpc' && method === 'getWirelessDevices')
				return Promise.resolve({ radio0: { up: true, config: { channel: 'auto' }, interfaces: [{ ifname: 'wlan0', iwinfo: { ssid: 'WR840N-Net', channel: 11 } }] } });
			if (object === 'iwinfo' && method === 'assoclist')
				return Promise.resolve([{ mac: 'aa:bb:cc:dd:ee:01', signal: -48 }]);
			return Promise.resolve({});
		}
	},
	uci,
	mockFs,
	makeEl,
	{ url: p => '/cgi-bin/luci/' + p },
	{},
	() => { intervalCalls++; return 1; },
	() => {}
);

(async () => {
	// Dashboard load + render: autoRefresh defaults OFF (0 setInterval calls on initial load)
	const dashData = await dashView.load();
	assert.equal(boardCalls, 1);
	const dashRoot = dashView.render(dashData);
	assert.equal(intervalCalls, 0, 'Dashboard autoRefresh must default to OFF');
	const dashSerialized = JSON.stringify(dashRoot);
	assert.match(dashSerialized, /WR840N/);
	assert.match(dashSerialized, /WR840N-Net/);
	assert.match(dashSerialized, /192\.168\.1\.50/);
	assert.match(dashSerialized, /admin\/shaper#mac=aa%3Abb%3Acc%3Add%3Aee%3A01/);
	assert.match(dashSerialized, /Quick Actions/);
	assert.match(dashSerialized, /Auto-refresh: OFF/);
	assert.doesNotMatch(dashSerialized, /admin\/network\/firewall/, 'firewall app is not installed and must not be linked');

	// Dashboard board caching on auto refresh + RPC error preservation
	const state = {
		autoRefresh: false,
		loading: false,
		timer: null,
		lastData: dashData,
		syncTimer: () => {},
		errBanner: { style: { display: 'none' } },
		dynamicMount: makeEl('div', {}, []),
		heroSub: makeEl('div', {}, []),
		heroTitle: { textContent: '' },
		urlFn: p => '/cgi-bin/luci/' + p
	};
	await dashView.refreshNow(state, false);
	assert.equal(boardCalls, 1, 'non-manual refresh must reuse cached system.board');
	assert.equal(state.errBanner.style.display, 'none');

	failSystemInfo = true;
	const prevLastData = state.lastData;
	await dashView.refreshNow(state, false);
	assert.equal(state.errBanner.style.display, '', 'RPC error must show warning banner');
	assert.strictEqual(state.lastData, prevLastData, 'RPC error must preserve last valid dashboard data');
	failSystemInfo = false;

	// Shaper view render (including Flow Offloading warning banner check)
	flowOffload = '1';
	const root = await view.render();
	assert.ok(root.inserted.length >= 4, 'style, flow-offload warning, dashboard and discovery strip must be inserted');
	const serialized = JSON.stringify(root.inserted);
	assert.match(serialized, /Flow Offloading is enabled/);
	assert.match(serialized, /Period: 2026-12/);
	assert.match(serialized, /Router\/NAT \(Wi-Fi \+ Wired\)/);
	assert.match(serialized, /aa:bb:cc:dd:ee:09/, 'unmanaged online client should appear in quick-add strip');

	const devEnabled = options.filter(o => o.option === 'enabled')[1];
	assert.equal(devEnabled.type, form.Flag);
	assert.equal(devEnabled.editable, true);

	const devName = options.find(o => o.option === 'name');
	assert.match(JSON.stringify(devName.textvalue('client')), /LivingTV/, 'blank name should display DHCP hostname');

	const macOpt = options.find(o => o.option === 'mac');
	assert.equal(macOpt.choices.length, 2, 'MAC combobox should list DHCP + ARP clients');
	macOpt.write('client', ' AA:BB:CC:DD:EE:01 ');
	assert.equal(values.mac, 'aa:bb:cc:dd:ee:01', 'MAC write must trim and lowercase');

	const downOpt = options.find(o => o.option === 'down');
	assert.equal(downOpt.textvalue('client'), '2 Mbps (2000 kbit/s)');

	const quota = options.find(o => o.option === 'quota_mb');
	assert.equal(quota.load('client'), '10');
	assert.equal(quota.textvalue('client'), '10 GB');
	quota.write('client', '1.5');
	assert.equal(values.quota_mb, '1536');
	assert.equal(values.down, '2000');
	assert.equal(values.up, '500');

	const status = options.find(o => o.option === '_quota_status');
	assert.match(await status.load('client'), /1.0 MB.*10.00 GB/);
	assert.match(JSON.stringify(status.textvalue('client')), /sq-bar/);

	const reset = options.find(o => o.option === '_quota_reset');
	assert.equal(reset.editable, true, 'GridSection must render the Reset button');
	await reset.parse('client');

	// Confirm cancelled -> no RPC call
	confirmAnswer = false;
	await reset.onclick({}, 'client');
	assert.equal(calls.length, 0, 'cancelled confirm must not call shaper-quota');
	confirmAnswer = true;

	// Happy path
	const resetBtn = { disabled: false };
	await reset.onclick({ currentTarget: resetBtn }, 'client');
	assert.deepEqual(calls[0], ['/usr/sbin/shaper-quota', ['reset', values.mac]]);
	assert.equal(reloads, 1);

	// Non-zero exit code -> re-enables button, adds notification, no reload
	rpcCode = 1;
	resetBtn.disabled = false;
	await reset.onclick({ currentTarget: resetBtn }, 'client');
	assert.equal(reloads, 1, 'failed Reset must not reload as a success');
	assert.equal(resetBtn.disabled, false, 'failed Reset must re-enable button');
	assert.equal(notices.length, 1);

	// Rejected fs.exec Promise -> re-enables button, adds notification, no reload
	execReject = true;
	resetBtn.disabled = false;
	await reset.onclick({ currentTarget: resetBtn }, 'client');
	assert.equal(reloads, 1);
	assert.equal(resetBtn.disabled, false);
	assert.equal(notices.length, 2);
	execReject = false;

	// Invalid MAC -> error notification, no RPC call
	const prevCalls = calls.length;
	values.mac = 'invalid-mac';
	await reset.onclick({}, 'client');
	assert.equal(calls.length, prevCalls);
	assert.equal(notices.length, 3);

	console.log('LuCI theme, ACL, Dashboard, Shaper, validation, XSS, RPC fallback and Reset checks passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
