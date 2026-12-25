'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require ui';

var MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

function trim(s) {
	return String(s == null ? '' : s).replace(/^\s+|\s+$/g, '');
}

function validate_mac(section_id, value) {
	var mac = trim(value).toLowerCase();
	if (!MAC_RE.test(mac))
		return _('Enter a MAC address like aa:bb:cc:dd:ee:ff.');

	var sections = uci.sections('shaper', 'device');
	for (var i = 0; i < sections.length; i++) {
		if (sections[i]['.name'] === section_id)
			continue;
		if (trim(sections[i].mac).toLowerCase() === mac)
			return _('This MAC address is already in the list.');
	}
	return true;
}

function validate_rate(section_id, value) {
	if (value == null || value === '')
		return true;

	var s = trim(value);
	if (!/^[0-9]+$/.test(s))
		return _('Enter a whole number in kbit/s (0 = unlimited).');

	var n = Number(s);
	if (!isFinite(n) || n > 100000)
		return _('Maximum is 100000 kbit/s (100 Mbit/s).');

	return true;
}

function validate_quota(section_id, value) {
	if (value == null || trim(value) === '')
		return true;

	var s = trim(value);
	if (!/^[0-9]+(?:\.[0-9]+)?$/.test(s))
		return _('Enter the monthly quota in GB (for example 10 or 1.5), or 0 for unlimited.');

	var gb = Number(s);
	if (!isFinite(gb) || gb < 0)
		return _('Enter a non-negative number of GB.');

	if (gb > 100000)
		return _('Maximum quota is 100000 GB.');

	var mb = Math.round(gb * 1024);
	if (gb > 0 && mb < 1)
		return _('Minimum quota is 1 MiB (about 0.001 GB); enter 0 for unlimited.');

	return true;
}

// Format an integer number of MiB as an exact GB decimal string.
function mb_to_gb(mb) {
	var n = parseInt(mb, 10);
	if (!isFinite(n) || n <= 0)
		return '0';

	var whole = Math.floor(n / 1024);
	var rem = n - whole * 1024;
	if (rem === 0)
		return String(whole);

	// 1 MiB = 1/1024 GB = 0.0009765625 GB, so rem/1024 has at most 10 decimals.
	var frac = String(rem * 9765625);
	while (frac.length < 10)
		frac = '0' + frac;
	frac = frac.replace(/0+$/, '');

	return String(whole) + '.' + frac;
}

function gb_to_mb(str) {
	var gb = Number(trim(str));
	if (!isFinite(gb) || gb < 0)
		return 0;
	return Math.round(gb * 1024);
}

function format_bytes(bytes) {
	var n = Number(bytes);
	if (!isFinite(n) || n < 0)
		n = 0;
	if (n >= 1073741824)
		return (n / 1073741824).toFixed(2) + ' GB';
	if (n >= 1048576)
		return (n / 1048576).toFixed(1) + ' MB';
	if (n >= 1024)
		return (n / 1024).toFixed(1) + ' KB';
	return Math.round(n) + ' B';
}

function format_rate(kbit) {
	var n = parseInt(kbit, 10);
	if (!isFinite(n) || n <= 0)
		return _('Default');
	if (n >= 1000) {
		var mbps = (n / 1000).toFixed(n % 1000 === 0 ? 0 : 1);
		return mbps + ' Mbps (' + n + ' kbit/s)';
	}
	return n + ' kbit/s';
}

function parse_status(text) {
	var res = { period: null, dev: {} };
	var lines = String(text == null ? '' : text).split(/\r?\n/);
	for (var i = 0; i < lines.length; i++) {
		var p = trim(lines[i]).split(/\s+/);
		if (p[0] === 'period' && p[1]) {
			res.period = p[1];
		}
		else if (p[0] === 'dev' && p.length >= 6) {
			res.dev[p[1].toLowerCase()] = {
				total: Number(p[2]) || 0,
				used: Number(p[3]) || 0,
				rem: Number(p[4]) || 0,
				blocked: p[5] === '1'
			};
		}
	}
	return res;
}

function parse_leases(text) {
	var map = {};
	var lines = String(text == null ? '' : text).split(/\r?\n/);
	for (var i = 0; i < lines.length; i++) {
		var p = trim(lines[i]).split(/\s+/);
		if (p.length < 4)
			continue;
		var mac = p[1].toLowerCase();
		if (!MAC_RE.test(mac))
			continue;
		map[mac] = {
			ip: p[2] || '',
			name: (p[3] && p[3] !== '*') ? p[3] : ''
		};
	}
	return map;
}

function parse_arp(text) {
	var map = {};
	var lines = String(text == null ? '' : text).split(/\r?\n/);
	for (var i = 1; i < lines.length; i++) {
		var p = trim(lines[i]).split(/\s+/);
		if (p.length < 6)
			continue;
		var flags = p[2];
		var mac = p[3].toLowerCase();
		if (flags === '0x0' || !MAC_RE.test(mac) || mac === '00:00:00:00:00:00')
			continue;
		map[mac] = { ip: p[0], dev: p[5] };
	}
	return map;
}

function merge_clients(leases, arp) {
	var seen = {};
	var list = [];
	var mac;

	function add(m, ip, name) {
		if (!MAC_RE.test(m))
			return;
		if (!seen[m]) {
			seen[m] = { mac: m, ip: ip || '', name: name || '' };
			list.push(seen[m]);
		}
		else {
			if (!seen[m].ip && ip)
				seen[m].ip = ip;
			if (!seen[m].name && name)
				seen[m].name = name;
		}
	}

	if (leases) {
		for (mac in leases)
			if (leases.hasOwnProperty(mac))
				add(mac, leases[mac].ip, leases[mac].name);
	}
	if (arp) {
		for (mac in arp)
			if (arp.hasOwnProperty(mac))
				add(mac, arp[mac].ip, '');
	}

	list.sort(function(a, b) {
		var an = (a.name || a.ip || a.mac).toLowerCase();
		var bn = (b.name || b.ip || b.mac).toLowerCase();
		return an < bn ? -1 : (an > bn ? 1 : 0);
	});

	for (var i = 0; i < list.length; i++) {
		var c = list[i];
		var head = c.name ? (c.ip ? c.name + ' (' + c.ip + ')' : c.name) : c.ip;
		c.label = head ? (head + ' — ' + c.mac) : c.mac;
	}
	return list;
}

function flag_enabled(v, defaultVal) {
	if (v == null || v === '')
		return !!defaultVal;
	return v === '1' || v === 'on' || v === 'true' || v === 'yes';
}

function summarize_dashboard(st, sections) {
	var totalDevs = sections ? sections.length : 0;
	var activeQuotas = 0;
	var blocked = 0;
	var totalUsed = 0;
	var seen = {};

	if (sections) {
		for (var i = 0; i < sections.length; i++) {
			var sec = sections[i];
			var devOn = flag_enabled(sec.enabled, true);
			var qmb = parseInt(sec.quota_mb, 10);
			var mac = trim(sec.mac).toLowerCase();
			if (devOn && isFinite(qmb) && qmb > 0)
				activeQuotas++;
			if (MAC_RE.test(mac) && st && st.dev && st.dev[mac] && !seen[mac]) {
				seen[mac] = true;
				totalUsed += st.dev[mac].used || 0;
				if (devOn && isFinite(qmb) && qmb > 0 && st.dev[mac].blocked)
					blocked++;
			}
		}
	}
	return {
		devices: totalDevs,
		quotas: activeQuotas,
		blocked: blocked,
		used: totalUsed
	};
}

function usage_info(st, mac, qmb, devEnabled) {
	if (!devEnabled)
		return { state: 'disabled', pct: 0, text: _('Paused'), sub: '' };
	if (!isFinite(qmb) || qmb <= 0)
		return { state: 'unlimited', pct: 0, text: _('Unlimited'), sub: '' };
	if (!MAC_RE.test(mac))
		return { state: 'idle', pct: 0, text: _('Enter a MAC address to track usage.'), sub: '' };
	var d = st && st.dev ? st.dev[mac] : null;
	if (!d)
		return { state: 'idle', pct: 0, text: _('No usage data yet'), sub: '' };

	var pct = d.total > 0 ? Math.min(100, Math.round((d.used / d.total) * 100)) : 100;
	var state = d.blocked || pct >= 95 ? 'danger' : (pct >= 75 ? 'warn' : 'ok');
	var text = _('%s of %s used (%s remaining)').format(
		format_bytes(d.used), format_bytes(d.total), format_bytes(d.rem));
	if (d.blocked)
		text += ' — ' + _('Blocked');
	return {
		state: state,
		pct: pct,
		blocked: d.blocked,
		text: text,
		sub: format_bytes(d.used) + ' / ' + format_bytes(d.total) + ' (' + pct + '%)'
	};
}

var SHAPER_CSS = [
	'.sq-dash{margin:0 0 14px 0;padding:12px 14px;border:1px solid #ddd;border-radius:6px;background:#f8f9fb;}',
	'.sq-dash-top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:8px;margin-bottom:10px;}',
	'.sq-pills{display:flex;flex-wrap:wrap;align-items:center;gap:6px;}',
	'.sq-pill{display:inline-block;padding:2px 9px;border-radius:12px;font-size:12px;font-weight:600;line-height:1.5;}',
	'.sq-pill-ok{background:#e6f4ea;color:#137333;border:1px solid #b7dfc2;}',
	'.sq-pill-warn{background:#fef7e0;color:#b06000;border:1px solid #f6d57a;}',
	'.sq-pill-off{background:#fce8e6;color:#c5221f;border:1px solid #f4b7b2;}',
	'.sq-pill-info{background:#e8f0fe;color:#1967d2;border:1px solid #bdd4fb;}',
	'.sq-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:8px;}',
	'.sq-card{background:#fff;border:1px solid #e3e6ea;border-radius:5px;padding:8px 10px;}',
	'.sq-card-lbl{font-size:11px;color:#666;text-transform:uppercase;letter-spacing:.03em;}',
	'.sq-card-val{font-size:17px;font-weight:700;color:#222;margin-top:2px;}',
	'.sq-card-val.sq-danger{color:#c5221f;}',
	'.sq-usage{min-width:135px;}',
	'.sq-bar{height:6px;background:#e6e8ec;border-radius:3px;overflow:hidden;margin:3px 0;}',
	'.sq-fill{height:100%;border-radius:3px;transition:width .2s ease;}',
	'.sq-fill-ok{background:#1e8e3e;}',
	'.sq-fill-warn{background:#f29900;}',
	'.sq-fill-danger{background:#d93025;}',
	'.sq-sub{font-size:11px;color:#555;white-space:nowrap;}',
	'.sq-muted{color:#777;font-size:12px;}',
	'.sq-tag{display:inline-block;padding:1px 6px;border-radius:10px;font-size:11px;font-weight:600;}',
	'.sq-tag-danger{background:#fce8e6;color:#c5221f;margin-left:4px;}',
	'.sq-tag-muted{background:#eef0f3;color:#555;}'
].join('');

return view.extend({
	render: function() {
		function read_status() {
			return fs.read('/var/run/shaper-quota.status').then(
				parse_status,
				function() { return { period: null, dev: {} }; }
			);
		}

		function read_leases() {
			return fs.read('/tmp/dhcp.leases').then(
				parse_leases,
				function() { return {}; }
			);
		}

		function read_arp() {
			return fs.read('/proc/net/arp').then(
				parse_arp,
				function() { return {}; }
			);
		}

		return Promise.all([
			uci.load('shaper').catch(function() {}),
			uci.load('firewall').catch(function() {}),
			uci.load('network').catch(function() {}),
			read_status(),
			read_leases(),
			read_arp()
		]).then(function(results) {
			var currentStatus = results[3];
			var leases = results[4];
			var arp = results[5];
			var clients = merge_clients(leases, arp);
			var clientByMac = {};
			for (var i = 0; i < clients.length; i++)
				clientByMac[clients[i].mac] = clients[i];

			var flow_offloading = flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading'), false) ||
				flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading_hw'), false);
			var shaperEnabled = flag_enabled(uci.get('shaper', 'settings', 'enabled'), true);
			var wanOpt = trim(uci.get('shaper', 'settings', 'wan') || 'auto');
			var wanProto = trim(uci.get('network', 'wan', 'proto') || '');
			var isRouted = (wanOpt !== 'none') && !((wanOpt === '' || wanOpt === 'auto') && (wanProto === '' || wanProto === 'none'));

			var usageCells = {};
			var dashMount = null;

			function make_usage_node(section_id) {
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				var qmb = parseInt(uci.get('shaper', section_id, 'quota_mb'), 10);
				var devOn = flag_enabled(uci.get('shaper', section_id, 'enabled'), true);
				var info = usage_info(currentStatus, mac, qmb, devOn);

				if (info.state === 'unlimited' || info.state === 'disabled' || info.state === 'idle') {
					return E('span', { 'class': 'sq-tag sq-tag-muted' }, info.text);
				}

				var children = [
					E('div', { 'class': 'sq-bar' }, [
						E('div', {
							'class': 'sq-fill sq-fill-' + info.state,
							'style': 'width:' + info.pct + '%'
						})
					]),
					E('div', { 'class': 'sq-sub' }, [
						info.sub,
						info.blocked ? E('span', { 'class': 'sq-tag sq-tag-danger' }, _('Blocked')) : ''
					])
				];
				return E('div', { 'class': 'sq-usage', 'title': info.text }, children);
			}

			function render_dashboard() {
				var sections = uci.sections('shaper', 'device') || [];
				var sum = summarize_dashboard(currentStatus, sections);
				var refreshBtn = E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						var btn = ev && ev.currentTarget;
						if (btn) btn.disabled = true;
						read_status().then(function(st) {
							currentStatus = st;
							if (dashMount && dashMount.parentNode) {
								var next = render_dashboard();
								dashMount.parentNode.replaceChild(next, dashMount);
								dashMount = next;
							}
							for (var sid in usageCells) {
								if (usageCells.hasOwnProperty(sid) && usageCells[sid]) {
									var cell = usageCells[sid];
									while (cell.firstChild)
										cell.removeChild(cell.firstChild);
									cell.appendChild(make_usage_node(sid));
								}
							}
						}).then(function() {
							if (btn) btn.disabled = false;
						}, function() {
							if (btn) btn.disabled = false;
						});
					}
				}, _('Refresh usage'));

				var periodPill = currentStatus.period
					? E('span', { 'class': 'sq-pill sq-pill-info' }, _('Period: %s').format(currentStatus.period))
					: E('span', { 'class': 'sq-pill sq-pill-warn' }, _('Period: waiting for NTP'));

				return E('div', { 'class': 'sq-dash' }, [
					E('div', { 'class': 'sq-dash-top' }, [
						E('div', { 'class': 'sq-pills' }, [
							E('span', {
								'class': 'sq-pill ' + (shaperEnabled ? 'sq-pill-ok' : 'sq-pill-off')
							}, shaperEnabled ? _('Shaper active') : _('Shaper disabled')),
							E('span', { 'class': 'sq-pill sq-pill-info' },
								isRouted ? _('Mode: Router/NAT (Wi-Fi + Wired)') : _('Mode: AP/Bridge (Wi-Fi only)')),
							periodPill
						]),
						refreshBtn
					]),
					E('div', { 'class': 'sq-cards' }, [
						E('div', { 'class': 'sq-card' }, [
							E('div', { 'class': 'sq-card-lbl' }, _('Devices')),
							E('div', { 'class': 'sq-card-val' }, String(sum.devices))
						]),
						E('div', { 'class': 'sq-card' }, [
							E('div', { 'class': 'sq-card-lbl' }, _('Active Quotas')),
							E('div', { 'class': 'sq-card-val' }, String(sum.quotas))
						]),
						E('div', { 'class': 'sq-card' }, [
							E('div', { 'class': 'sq-card-lbl' }, _('Blocked')),
							E('div', { 'class': 'sq-card-val' + (sum.blocked > 0 ? ' sq-danger' : '') }, String(sum.blocked))
						]),
						E('div', { 'class': 'sq-card' }, [
							E('div', { 'class': 'sq-card-lbl' }, _('Month Total')),
							E('div', { 'class': 'sq-card-val' }, format_bytes(sum.used))
						])
					])
				]);
			}

			var m, s, o;

			m = new form.Map('shaper', _('Bandwidth Shaper'),
				_('Per-device download/upload speed limits and monthly IPv4 traffic quotas. In Router/NAT mode, Internet downloads are shaped for both Wi-Fi and wired LAN devices while local LAN and router LuCI traffic remain at full speed; uploads are shaped on WAN egress.'));

			s = m.section(form.NamedSection, 'settings', 'shaper', _('General Settings'));
			s.addremove = false;
			s.anonymous = true;

			o = s.option(form.Flag, 'enabled', _('Enable shaper'));
			o.rmempty = false;
			o.default = o.enabled;

			o = s.option(form.Value, 'default_down', _('Default download limit (kbit/s)'),
				_('Applies to clients without their own download limit (e.g. 5000 = 5 Mbps; 0 = unlimited).'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			o = s.option(form.Value, 'default_up', _('Default upload limit (kbit/s)'),
				_('Applies to clients without their own upload limit (e.g. 2000 = 2 Mbps; 0 = unlimited).'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			s = m.section(form.GridSection, 'device', _('Per-Device Limits'),
				_('Pick a connected device from the MAC list or enter any MAC address. Enter 0 kbit/s to use the default speed limit above. Monthly quotas count routed IPv4 upload + download traffic in Router/NAT mode (with Flow Offloading disabled) and reset automatically each calendar month; enter 0 GB for unlimited.'));
			s.addremove = true;
			s.anonymous = true;
			s.sortable = true;
			s.addbtntitle = _('Add device');

			o = s.option(form.Flag, 'enabled', _('Enable'));
			o.rmempty = false;
			o.default = o.enabled;
			o.editable = true;

			o = s.option(form.Value, 'name', _('Name'));
			o.optional = true;
			o.placeholder = _('e.g. Living Room TV');
			o.textvalue = function(section_id) {
				var custom = trim(uci.get('shaper', section_id, 'name'));
				if (custom)
					return custom;
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				var info = clientByMac[mac];
				if (info && (info.name || info.ip))
					return E('span', { 'class': 'sq-muted' }, info.name || info.ip);
				return E('em', { 'class': 'sq-muted' }, '—');
			};

			o = s.option(form.Value, 'mac', _('MAC address'));
			o.rmempty = false;
			o.placeholder = 'aa:bb:cc:dd:ee:ff';
			o.datatype = 'macaddr';
			o.validate = validate_mac;
			if (typeof o.value === 'function') {
				for (i = 0; i < clients.length; i++)
					o.value(clients[i].mac, clients[i].label);
			}

			o = s.option(form.Value, 'down', _('Download (kbit/s)'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;
			o.textvalue = function(section_id) {
				return format_rate(uci.get('shaper', section_id, 'down'));
			};

			o = s.option(form.Value, 'up', _('Upload (kbit/s)'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;
			o.textvalue = function(section_id) {
				return format_rate(uci.get('shaper', section_id, 'up'));
			};

			o = s.option(form.Value, 'quota_mb', _('Quota (GB/month)'),
				_('Monthly upload + download quota in GB (0 = unlimited). Reserved in 64 MiB blocks for power-loss safety.'));
			o.datatype = 'ufloat';
			o.placeholder = '0';
			o.validate = validate_quota;
			o.load = function(section_id) {
				return mb_to_gb(uci.get('shaper', section_id, 'quota_mb'));
			};
			o.write = function(section_id, formvalue) {
				return this.map.data.set('shaper', section_id, 'quota_mb', String(gb_to_mb(formvalue)));
			};
			o.textvalue = function(section_id) {
				var qmb = parseInt(uci.get('shaper', section_id, 'quota_mb'), 10);
				if (!isFinite(qmb) || qmb <= 0)
					return _('Unlimited');
				return mb_to_gb(qmb) + ' GB';
			};

			o = s.option(form.DummyValue, '_quota_status', _('Usage'));
			o.load = function(section_id) {
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				var qmb = parseInt(uci.get('shaper', section_id, 'quota_mb'), 10);
				var devOn = flag_enabled(uci.get('shaper', section_id, 'enabled'), true);
				return Promise.resolve(usage_info(currentStatus, mac, qmb, devOn).text);
			};
			o.textvalue = function(section_id) {
				var holder = E('div', { 'class': 'sq-usage-wrap' }, [ make_usage_node(section_id) ]);
				usageCells[section_id] = holder;
				return holder;
			};

			o = s.option(form.Button, '_quota_reset', _('Reset'));
			o.editable = true;
			o.inputtitle = _('Reset');
			o.inputstyle = 'negative';
			o.load = function() { return ''; };
			o.write = function() {};
			o.remove = function() {};
			o.parse = function() { return Promise.resolve(); };
			o.onclick = function(ev, section_id) {
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				if (!MAC_RE.test(mac)) {
					ui.addNotification(null, E('p', _('Enter and save a valid MAC address first.')), 'error');
					return;
				}
				if (!window.confirm(_('Reset quota usage for %s?').format(mac)))
					return;
				return fs.exec('/usr/sbin/shaper-quota', [ 'reset', mac ]).then(function(res) {
					if (res && res.code !== 0) {
						var msg = (res.stderr ? trim(res.stderr) : '') || _('Reset failed');
						ui.addNotification(null, E('p', msg), 'error');
						return;
					}
					window.location.reload();
				}, function(err) {
					var msg = (err && err.message) ? err.message : String(err);
					ui.addNotification(null, E('p', _('Reset failed: %s').format(msg)), 'error');
				});
			};

			return m.render().then(function(node) {
				var styleEl = E('style', {}, SHAPER_CSS);
				dashMount = render_dashboard();

				if (node && typeof node.insertBefore === 'function') {
					node.insertBefore(dashMount, node.firstChild);
					if (flow_offloading) {
						var warn = E('div', {
							'class': 'alert-message warning',
							'style': 'margin-bottom: 1em'
						}, [
							E('strong', {}, _('Flow Offloading is enabled.')),
							' ',
							_('Quota accounting requires Flow Offloading to be disabled in Network → Firewall.')
						]);
						node.insertBefore(warn, node.firstChild);
					}
					node.insertBefore(styleEl, node.firstChild);
				}
				return node;
			});
		});
	}
});
