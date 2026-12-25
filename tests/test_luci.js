'use strict';
// Exercise unit conversion, client discovery, dashboard stats, LuCI 19.07 option API and Reset RPC behavior.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/view/shaper.js'), 'utf8');
const functions = new Function('_', source.slice(0, source.indexOf('return view.extend')) +
	'return { mb_to_gb, gb_to_mb, validate_quota, format_rate, parse_status, parse_leases, parse_arp, merge_clients, summarize_dashboard, usage_info };')(s => s);

for (const mb of [0, 1, 17, 1023, 1024, 1025, 10240, 102400000])
	assert.equal(functions.gb_to_mb(functions.mb_to_gb(mb)), mb);
for (const value of ['0', '10', '1.5', '100000'])
	assert.equal(functions.validate_quota(null, value), true);
for (const value of ['-1', '100001', 'NaN', '1e3', '0.00001'])
	assert.notEqual(functions.validate_quota(null, value), true);
assert.equal(functions.format_rate(0), 'Default');
assert.equal(functions.format_rate(500), '500 kbit/s');
assert.equal(functions.format_rate(5000), '5 Mbps (5000 kbit/s)');
assert.equal(functions.format_rate(2500), '2.5 Mbps (2500 kbit/s)');

const stSample = functions.parse_status('period 2026-12\ndev aa:bb:cc:dd:ee:01 1024 1024 0 1 1024 1\n');
assert.equal(stSample.period, '2026-12');
assert.equal(stSample.dev['aa:bb:cc:dd:ee:01'].blocked, true);

const leases = functions.parse_leases(
	'1766620000 AA:BB:CC:DD:EE:01 192.168.0.105 LivingTV 01:aa\n' +
	'1766620000 aa:bb:cc:dd:ee:02 192.168.0.106 * 01:bb\n'
);
const arp = functions.parse_arp(
	'IP address       HW type     Flags       HW address            Mask     Device\n' +
	'192.168.0.105    0x1         0x2         aa:bb:cc:dd:ee:01     *        br-lan\n' +
	'192.168.0.109    0x1         0x2         aa:bb:cc:dd:ee:09     *        br-lan\n' +
	'192.168.0.110    0x1         0x0         aa:bb:cc:dd:ee:10     *        br-lan\n'
);
const merged = functions.merge_clients(leases, arp);
assert.equal(merged.length, 3, 'incomplete 0x0 ARP entry must be skipped');
assert.ok(merged.some(c => c.mac === 'aa:bb:cc:dd:ee:01' && c.label.includes('LivingTV (192.168.0.105)')));
assert.ok(merged.some(c => c.mac === 'aa:bb:cc:dd:ee:09' && c.label.includes('192.168.0.109')));

const summary = functions.summarize_dashboard(stSample, [
	{ enabled: '1', mac: 'aa:bb:cc:dd:ee:01', quota_mb: '1024' },
	{ enabled: '0', mac: 'aa:bb:cc:dd:ee:02', quota_mb: '2048' }
]);
assert.deepEqual(summary, { devices: 2, quotas: 1, blocked: 1, used: 1024 });

String.prototype.format = function(...args) {
	let index = 0;
	return this.replace(/%[sh]/g, () => String(args[index++]));
};
const values = { enabled: '1', name: '', mac: 'aa:bb:cc:dd:ee:01', quota_mb: '10240', down: '2000', up: '500' };
const options = [];
const calls = [];
const notices = [];
let reloads = 0;
let rpcCode = 0;
const uci = {
	load: () => Promise.resolve(),
	get: (config, sid, option) => {
		if (config === 'shaper') {
			if (sid === 'settings' && option === 'enabled') return '1';
			if (sid === 'settings' && option === 'wan') return 'auto';
			return values[option];
		}
		if (config === 'network' && sid === 'wan' && option === 'proto') return 'dhcp';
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
// These are the actual public export names in LuCI 19.07 form.js.
const form = { Map, NamedSection: {}, GridSection: {}, Value: {}, Flag: {}, DummyValue: {}, Button: {} };
const view = new Function('_', 'view', 'form', 'uci', 'fs', 'ui', 'E', 'window', source)(
	s => s, { extend: v => v }, form, uci,
	{
		read: (filePath) => {
			if (filePath === '/var/run/shaper-quota.status')
				return Promise.resolve('period 2026-12\ndev aa:bb:cc:dd:ee:01 10737418240 1048576 10736369664 0 67108864 1\n');
			if (filePath === '/tmp/dhcp.leases')
				return Promise.resolve('1766620000 aa:bb:cc:dd:ee:01 192.168.0.105 LivingTV 01:aa\n');
			if (filePath === '/proc/net/arp')
				return Promise.resolve('IP address HW type Flags HW address Mask Device\n192.168.0.109 0x1 0x2 aa:bb:cc:dd:ee:09 * br-lan\n');
			return Promise.reject(new Error('unexpected read ' + filePath));
		},
		exec: (command, args) => { calls.push([command, args]); return Promise.resolve({ code: rpcCode, stderr: 'failed' }); }
	},
	{ addNotification: (...args) => notices.push(args) },
	(...args) => args,
	{ confirm: () => true, location: { reload: () => { reloads++; } } }
);
(async () => {
	const root = await view.render();
	assert.ok(root.inserted.length >= 2, 'style and dashboard header must be inserted');
	const serialized = JSON.stringify(root.inserted);
	assert.match(serialized, /Period: 2026-12/);
	assert.match(serialized, /Router\/NAT \(Wi-Fi \+ Wired\)/);

	const devEnabled = options.filter(o => o.option === 'enabled')[1];
	assert.equal(devEnabled.type, form.Flag);
	assert.equal(devEnabled.editable, true);

	const devName = options.find(o => o.option === 'name');
	assert.match(JSON.stringify(devName.textvalue('client')), /LivingTV/, 'blank name should display DHCP hostname');

	const macOpt = options.find(o => o.option === 'mac');
	assert.equal(macOpt.choices.length, 2, 'MAC combobox should list DHCP + ARP clients');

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
	await reset.onclick({}, 'client');
	assert.deepEqual(calls[0], ['/usr/sbin/shaper-quota', ['reset', values.mac]]);
	assert.equal(reloads, 1);
	rpcCode = 1;
	await reset.onclick({}, 'client');
	assert.equal(reloads, 1, 'failed Reset must not reload as a success');
	assert.equal(notices.length, 1);
	console.log('LuCI dashboard, client picker, quota conversion, option API and Reset checks passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
