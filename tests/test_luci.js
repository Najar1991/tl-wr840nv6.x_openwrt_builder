'use strict';
// Exercise unit conversion, the LuCI 19.07 option API and Reset RPC behavior.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../files/www/luci-static/resources/view/shaper.js'), 'utf8');
const functions = new Function('_', source.slice(0, source.indexOf('return view.extend')) +
	'return { mb_to_gb, gb_to_mb, validate_quota, parse_status };')(s => s);

for (const mb of [0, 1, 17, 1023, 1024, 1025, 10240, 102400000])
	assert.equal(functions.gb_to_mb(functions.mb_to_gb(mb)), mb);
for (const value of ['0', '10', '1.5', '100000'])
	assert.equal(functions.validate_quota(null, value), true);
for (const value of ['-1', '100001', 'NaN', '1e3', '0.00001'])
	assert.notEqual(functions.validate_quota(null, value), true);
assert.equal(functions.parse_status('period 2026-12\ndev aa:bb:cc:dd:ee:01 1024 1024 0 1 1024 1\n')
	.dev['aa:bb:cc:dd:ee:01'].blocked, true);

String.prototype.format = function(...args) {
	let index = 0;
	return this.replace(/%[sh]/g, () => String(args[index++]));
};
const values = { mac: 'aa:bb:cc:dd:ee:01', quota_mb: '10240', down: '2000', up: '500' };
const options = [];
const calls = [];
const notices = [];
let reloads = 0;
let rpcCode = 0;
const uci = {
	load: () => Promise.resolve(),
	get: (config, sid, option) => config === 'shaper' ? values[option] : '0',
	sections: () => []
};
class Map {
	constructor() { this.data = { set: (config, sid, key, value) => { values[key] = value; } }; }
	section() {
		return { option: (type, name) => {
			assert.ok(type, 'LuCI 19.07 option class must exist');
			const option = { option: name, map: this, type };
			options.push(option);
			return option;
		} };
	}
	render() { return Promise.resolve({}); }
}
// These are the actual public export names in LuCI 19.07 form.js.
const form = { Map, NamedSection: {}, GridSection: {}, Value: {}, Flag: {}, DummyValue: {}, Button: {} };
const view = new Function('_', 'view', 'form', 'uci', 'fs', 'ui', 'E', 'window', source)(
	s => s, { extend: v => v }, form, uci,
	{
		read: () => Promise.resolve('period 2026-12\ndev aa:bb:cc:dd:ee:01 10737418240 1048576 10736369664 0 67108864 1\n'),
		exec: (command, args) => { calls.push([command, args]); return Promise.resolve({ code: rpcCode, stderr: 'failed' }); }
	},
	{ addNotification: (...args) => notices.push(args) },
	(...args) => args,
	{ confirm: () => true, location: { reload: () => { reloads++; } } }
);
(async () => {
	await view.render();
	const quota = options.find(o => o.option === 'quota_mb');
	assert.equal(quota.load('client'), '10');
	quota.write('client', '1.5');
	assert.equal(values.quota_mb, '1536');
	assert.equal(values.down, '2000');
	assert.equal(values.up, '500');
	const status = options.find(o => o.option === '_quota_status');
	assert.match(await status.load('client'), /1.0 MB.*10.00 GB/);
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
	console.log('LuCI quota conversion, option API and Reset checks passed');
})().catch(err => { console.error(err); process.exitCode = 1; });
