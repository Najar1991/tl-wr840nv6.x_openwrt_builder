'use strict';
'require view';
'require form';
'require uci';
'require fs';
'require ui';

var MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

var SPEED_PRESETS = [
	{ label: '1 Mbps', value: '1000' },
	{ label: '2 Mbps', value: '2000' },
	{ label: '5 Mbps', value: '5000' },
	{ label: '10 Mbps', value: '10000' },
	{ label: 'Unlimited', value: '0' }
];

var QUOTA_PRESETS = [
	{ label: '5 GB', value: '5' },
	{ label: '10 GB', value: '10' },
	{ label: '25 GB', value: '25' },
	{ label: '50 GB', value: '50' },
	{ label: 'Unlimited', value: '0' }
];

function trim(s) {
	return String(s == null ? '' : s).replace(/^\s+|\s+$/g, '');
}

function txt(s) {
	var str = String(s == null ? '' : s);
	return (typeof document !== 'undefined' && typeof document.createTextNode === 'function')
		? document.createTextNode(str)
		: str;
}

function validate_mac(section_id, value) {
	var mac = trim(value).toLowerCase();
	if (!MAC_RE.test(mac))
		return _('Enter a MAC address like aa:bb:cc:dd:ee:ff.');
	if (mac === '00:00:00:00:00:00' || mac === 'ff:ff:ff:ff:ff:ff')
		return _('Enter a valid unicast device MAC address.');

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

function parse_arp(text, lanDev) {
	var map = {};
	var targetDev = trim(lanDev || 'br-lan');
	var lines = String(text == null ? '' : text).split(/\r?\n/);
	for (var i = 1; i < lines.length; i++) {
		var p = trim(lines[i]).split(/\s+/);
		if (p.length < 6)
			continue;
		var flags = p[2];
		var mac = p[3].toLowerCase();
		var dev = p[5];
		if (flags === '0x0' || !MAC_RE.test(mac) || mac === '00:00:00:00:00:00')
			continue;
		if (targetDev && dev !== targetDev)
			continue;
		map[mac] = { ip: p[0], dev: dev };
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

function parse_hash_mac(hash) {
	var m = /[&#?]mac=([^&]+)/i.exec(String(hash || ''));
	if (!m)
		return '';
	try {
		var mac = trim(decodeURIComponent(m[1])).toLowerCase();
		return MAC_RE.test(mac) ? mac : '';
	}
	catch (e) {
		return '';
	}
}

function find_unmanaged_clients(clients, sections) {
	var configured = {};
	if (Array.isArray(sections)) {
		for (var i = 0; i < sections.length; i++) {
			var m = trim(sections[i] && sections[i].mac).toLowerCase();
			if (MAC_RE.test(m))
				configured[m] = true;
		}
	}
	var out = [];
	if (Array.isArray(clients)) {
		for (var j = 0; j < clients.length; j++) {
			if (clients[j] && !configured[clients[j].mac])
				out.push(clients[j]);
		}
	}
	return out;
}

function matches_device_filter(sec, st, clientByMac, query, filterMode) {
	var devOn = flag_enabled(sec && sec.enabled, true);
	var mac = trim(sec && sec.mac).toLowerCase();
	var qmb = parseInt(sec && sec.quota_mb, 10) || 0;
	var qdev = (st && st.dev && MAC_RE.test(mac)) ? st.dev[mac] : null;
	var isBlocked = !!(devOn && qmb > 0 && qdev && qdev.blocked);

	if (filterMode === 'active' && !devOn)
		return false;
	if (filterMode === 'disabled' && devOn)
		return false;
	if (filterMode === 'blocked' && !isBlocked)
		return false;

	var q = trim(query).toLowerCase();
	if (!q)
		return true;

	var info = clientByMac && clientByMac[mac] ? clientByMac[mac] : null;
	var hay = [
		trim(sec && sec.name),
		mac,
		info ? info.name : '',
		info ? info.ip : ''
	].join(' ').toLowerCase();

	return hay.indexOf(q) !== -1;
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
	'.sq-dash{margin:0 0 16px 0;padding:15px 16px;border:1px solid var(--wr-border,#e2e8f0);border-radius:var(--wr-radius,12px);background:var(--wr-surface,#ffffff);box-shadow:var(--wr-shadow,0 1px 3px rgba(0,0,0,.06));}',
	'.sq-dash-top{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:10px;margin-bottom:12px;}',
	'.sq-pills{display:flex;flex-wrap:wrap;align-items:center;gap:6px;}',
	'.sq-pill{display:inline-flex;align-items:center;padding:3px 10px;border-radius:999px;font-size:12px;font-weight:600;line-height:1.45;border:1px solid transparent;}',
	'.sq-pill-ok{background:var(--wr-success-bg,#dcfce7);color:var(--wr-success-text,#15803d);border-color:var(--wr-success-border,#bbf7d0);}',
	'.sq-pill-warn{background:var(--wr-warn-bg,#fef3c7);color:var(--wr-warn-text,#b45309);border-color:var(--wr-warn-border,#fde68a);}',
	'.sq-pill-off{background:var(--wr-danger-bg,#fee2e2);color:var(--wr-danger-text,#b91c1c);border-color:var(--wr-danger-border,#fecaca);}',
	'.sq-pill-info{background:var(--wr-accent-soft,#eff6ff);color:var(--wr-accent,#2563eb);border-color:var(--wr-accent-border,#bfdbfe);}',
	'.sq-cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(135px,1fr));gap:10px;}',
	'.sq-card{background:var(--wr-surface-2,#f8fafc);border:1px solid var(--wr-border,#e2e8f0);border-radius:var(--wr-radius-sm,8px);padding:10px 12px;}',
	'.sq-card-lbl{font-size:11px;font-weight:700;color:var(--wr-text-muted,#64748b);text-transform:uppercase;letter-spacing:.04em;}',
	'.sq-card-val{font-size:20px;font-weight:800;color:var(--wr-text,#0f172a);margin-top:2px;}',
	'.sq-card-val.sq-danger{color:var(--wr-danger-text,#b91c1c);}',
	'.sq-usage{min-width:135px;}',
	'.sq-bar{height:7px;background:var(--wr-surface-2,#e6e8ec);border:1px solid var(--wr-border,#e2e8f0);border-radius:999px;overflow:hidden;margin:3px 0;}',
	'.sq-fill{height:100%;border-radius:999px;transition:width .2s ease;}',
	'.sq-fill-ok{background:var(--wr-success,#16a34a);}',
	'.sq-fill-warn{background:var(--wr-warn,#d97706);}',
	'.sq-fill-danger{background:var(--wr-danger,#dc2626);}',
	'.sq-sub{font-size:11.5px;color:var(--wr-text-muted,#64748b);display:flex;flex-wrap:wrap;align-items:center;gap:4px;white-space:normal;}',
	'.sq-muted{color:var(--wr-text-muted,#64748b);font-size:12px;}',
	'.sq-tag{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:600;}',
	'.sq-tag-danger{background:var(--wr-danger-bg,#fee2e2);color:var(--wr-danger-text,#b91c1c);}',
	'.sq-tag-muted{background:var(--wr-surface-2,#eef0f3);color:var(--wr-text-muted,#64748b);border:1px solid var(--wr-border,#e2e8f0);}',
	'.sq-disc{margin:0 0 16px 0;padding:13px 16px;border:1px solid var(--wr-border,#e2e8f0);border-radius:var(--wr-radius,12px);background:var(--wr-surface,#ffffff);box-shadow:var(--wr-shadow,none);}',
	'.sq-disc-hd{display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px;font-weight:700;text-transform:uppercase;letter-spacing:.04em;color:var(--wr-text-muted,#64748b);}'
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

		function read_arp_raw() {
			return fs.read('/proc/net/arp').then(
				function(t) { return t; },
				function() { return ''; }
			);
		}

		return Promise.all([
			uci.load('shaper').catch(function() {}),
			uci.load('firewall').catch(function() {}),
			uci.load('network').catch(function() {}),
			read_status(),
			read_leases(),
			read_arp_raw()
		]).then(function(results) {
			var currentStatus = results[3];
			var leases = results[4];
			var lanDev = trim(uci.get('shaper', 'settings', 'lan') || 'br-lan');
			var arp = parse_arp(results[5], lanDev);
			var clients = merge_clients(leases, arp);
			var clientByMac = {};
			for (var i = 0; i < clients.length; i++)
				clientByMac[clients[i].mac] = clients[i];

			var flow_offloading = flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading'), false) ||
				flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading_hw'), false);
			var wanOpt = trim(uci.get('shaper', 'settings', 'wan') || 'auto');
			var wanProto = trim(uci.get('network', 'wan', 'proto') || '');
			var isRouted = (wanOpt !== 'none') && !((wanOpt === '' || wanOpt === 'auto') && (wanProto === '' || wanProto === 'none'));
			var targetMac = parse_hash_mac(typeof window !== 'undefined' && window.location ? window.location.hash : '');

			var usageCells = {};
			var dashMount = null;
			var discMount = null;
			var autoRefresh = false;
			var refreshing = false;
			var addingClient = false;
			var refreshTimer = null;
			var modalObs = null;
			var filterQuery = '';
			var filterMode = 'all';
			var mapNode = null;
			var gridSection = null;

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

			function apply_table_filter() {
				if (!mapNode || typeof mapNode.querySelectorAll !== 'function')
					return;
				var rows = mapNode.querySelectorAll('tr.cbi-section-table-row[data-sid], .tr.cbi-section-table-row[data-sid]');
				var sections = uci.sections('shaper', 'device') || [];
				var secMap = {};
				for (var i = 0; i < sections.length; i++)
					secMap[sections[i]['.name']] = sections[i];

				for (var j = 0; j < rows.length; j++) {
					var r = rows[j];
					var sid = r.getAttribute('data-sid');
					var sec = secMap[sid];
					if (!sec) continue;
					var show = matches_device_filter(sec, currentStatus, clientByMac, filterQuery, filterMode);
					r.style.display = show ? '' : 'none';
					var rowMac = trim(sec.mac).toLowerCase();
					if (r.classList)
						r.classList.toggle('wr-row-hi', !!(targetMac && rowMac === targetMac));
				}
			}

			function is_enoent(err) {
				var msg = (err && err.message) ? err.message : String(err || '');
				return /not found|ENOENT|No such file/i.test(msg);
			}

			function refresh_usage(btn) {
				if (refreshing)
					return Promise.resolve();
				refreshing = true;
				if (btn) btn.disabled = true;
				return fs.read('/var/run/shaper-quota.status').then(function(text) {
					return { ok: true, status: parse_status(text) };
				}, function(err) {
					if (is_enoent(err))
						return { ok: true, status: { period: null, dev: {} } };
					return { ok: false, err: err };
				}).then(function(res) {
					refreshing = false;
					if (btn) btn.disabled = false;
					if (!res.ok) {
						if (autoRefresh) {
							autoRefresh = false;
							sync_timer();
							if (dashMount && dashMount.parentNode) {
								var pausedDash = render_dashboard();
								dashMount.parentNode.replaceChild(pausedDash, dashMount);
								dashMount = pausedDash;
							}
						}
						if (btn && typeof ui !== 'undefined' && ui && typeof ui.addNotification === 'function')
							ui.addNotification(null, E('p', txt(_('Failed to refresh quota status.'))), 'warning');
						return;
					}
					currentStatus = res.status;
					if (dashMount && dashMount.parentNode) {
						var next = render_dashboard();
						dashMount.parentNode.replaceChild(next, dashMount);
						dashMount = next;
					}
					for (var sid in usageCells) {
						if (!usageCells.hasOwnProperty(sid)) continue;
						var cell = usageCells[sid];
						if (!cell || !cell.parentNode) {
							delete usageCells[sid];
							continue;
						}
						while (cell.firstChild)
							cell.removeChild(cell.firstChild);
						cell.appendChild(make_usage_node(sid));
					}
					apply_table_filter();
				});
			}

			function sync_timer() {
				if (refreshTimer) {
					clearInterval(refreshTimer);
					refreshTimer = null;
				}
				if (autoRefresh && typeof setInterval === 'function') {
					refreshTimer = setInterval(function() {
						if (typeof document !== 'undefined' && document.hidden)
							return;
						if (!dashMount || !dashMount.parentNode) {
							clearInterval(refreshTimer);
							refreshTimer = null;
							return;
						}
						refresh_usage(null);
					}, 10000);
				}
			}

			function ensure_toolbar() {
				if (!mapNode || typeof mapNode.querySelector !== 'function')
					return;
				if (!mapNode.querySelector('.wr-toolbar')) {
					var gridTbl = mapNode.querySelector('.cbi-section-table');
					if (gridTbl && gridTbl.parentNode)
						gridTbl.parentNode.insertBefore(render_toolbar(), gridTbl);
				}
			}

			function sync_after_modal() {
				addingClient = false;
				if (dashMount && dashMount.parentNode) {
					var nextDash = render_dashboard();
					dashMount.parentNode.replaceChild(nextDash, dashMount);
					dashMount = nextDash;
				}
				if (discMount && discMount.parentNode) {
					var nextDisc = render_discovery();
					discMount.parentNode.replaceChild(nextDisc, discMount);
					discMount = nextDisc;
				}
				if (mapNode) {
					ensure_toolbar();
					inject_presets(mapNode);
					apply_table_filter();
				}
			}

			function quick_add_client(client) {
				if (addingClient || !client || !MAC_RE.test(client.mac))
					return;
				if (typeof uci.add !== 'function' || typeof uci.set !== 'function')
					return;
				var existing = (uci.sections('shaper', 'device') || []).filter(function(s) {
					return trim(s && s.mac).toLowerCase() === client.mac;
				})[0];
				if (existing) {
					if (gridSection && typeof gridSection.renderMoreOptionsModal === 'function')
						gridSection.renderMoreOptionsModal(existing['.name']);
					return;
				}
				addingClient = true;
				var sid = uci.add('shaper', 'device');
				uci.set('shaper', sid, 'enabled', '1');
				if (client.name)
					uci.set('shaper', sid, 'name', client.name);
				uci.set('shaper', sid, 'mac', client.mac);
				uci.set('shaper', sid, 'down', '0');
				uci.set('shaper', sid, 'up', '0');
				uci.set('shaper', sid, 'quota_mb', '0');
				if (gridSection && typeof gridSection.renderMoreOptionsModal === 'function') {
					gridSection.addedSection = sid;
					Promise.resolve(gridSection.renderMoreOptionsModal(sid)).then(function() {
						addingClient = false;
					}, function() {
						addingClient = false;
					});
				}
				else {
					addingClient = false;
					if (m && typeof m.render === 'function')
						window.location.reload();
				}
			}

			function render_discovery() {
				var sections = uci.sections('shaper', 'device') || [];
				var unmanaged = find_unmanaged_clients(clients, sections);
				if (targetMac && !unmanaged.some(function(c) { return c.mac === targetMac; }) &&
					!sections.some(function(s) { return trim(s.mac).toLowerCase() === targetMac; })) {
					unmanaged.unshift({ mac: targetMac, ip: '', name: '' });
				}
				if (unmanaged.length === 0)
					return E('div', { 'style': 'display:none' });

				var pills = unmanaged.map(function(c) {
					var label = c.name ? (c.name + (c.ip ? ' · ' + c.ip : '')) : (c.ip || c.mac);
					var isTarget = targetMac && c.mac === targetMac;
					return E('div', { 'class': 'wr-dev-pill' + (isTarget ? ' wr-row-hi' : '') }, [
						E('div', {}, [
							E('div', { 'style': 'font-weight:600' }, txt(label)),
							E('div', { 'class': 'wr-mono' }, txt(c.mac))
						]),
						E('button', {
							'type': 'button',
							'class': 'cbi-button cbi-button-action',
							'click': function() { quick_add_client(c); }
						}, _('+ Limit'))
					]);
				});

				return E('div', { 'class': 'sq-disc' }, [
					E('div', { 'class': 'sq-disc-hd' }, [
						E('span', {}, _('Online Unmanaged Devices (%d)').format(unmanaged.length)),
						E('span', { 'class': 'sq-muted', 'style': 'text-transform:none;font-weight:400' },
							_('Click + Limit to add a speed limit or monthly quota, then Save & Apply'))
					]),
					E('div', { 'class': 'wr-dev-strip' }, pills)
				]);
			}

			function render_toolbar() {
				var searchInput = E('input', {
					'type': 'search',
					'class': 'wr-search',
					'placeholder': _('Search devices by name, MAC or IP...'),
					'value': filterQuery,
					'input': function(ev) {
						filterQuery = ev && ev.target ? ev.target.value : '';
						apply_table_filter();
					}
				});

				var modes = [
					{ id: 'all', label: _('All') },
					{ id: 'active', label: _('Active') },
					{ id: 'blocked', label: _('Blocked') },
					{ id: 'disabled', label: _('Paused') }
				];

				var chips = E('div', { 'class': 'wr-chips' }, modes.map(function(md) {
					return E('button', {
						'type': 'button',
						'class': 'wr-chip' + (filterMode === md.id ? ' wr-chip-on' : ''),
						'click': function(ev) {
							filterMode = md.id;
							var parent = ev && ev.currentTarget ? ev.currentTarget.parentNode : null;
							if (parent) {
								var btns = parent.querySelectorAll('.wr-chip');
								for (var k = 0; k < btns.length; k++)
									btns[k].classList.remove('wr-chip-on');
							}
							if (ev && ev.currentTarget)
								ev.currentTarget.classList.add('wr-chip-on');
							apply_table_filter();
						}
					}, md.label);
				}));

				return E('div', { 'class': 'wr-toolbar' }, [ searchInput, chips ]);
			}

			function inject_presets(container) {
				if (!container || typeof container.querySelectorAll !== 'function')
					return;
				var fields = [
					{ suffix: '.down', presets: SPEED_PRESETS },
					{ suffix: '.up', presets: SPEED_PRESETS },
					{ suffix: '.default_down', presets: SPEED_PRESETS },
					{ suffix: '.default_up', presets: SPEED_PRESETS },
					{ suffix: '.quota_mb', presets: QUOTA_PRESETS }
				];
				for (var f = 0; f < fields.length; f++) {
					var sel = 'input[id$="' + fields[f].suffix + '"]';
					var inputs = container.querySelectorAll(sel);
					for (var k = 0; k < inputs.length; k++) {
						var inp = inputs[k];
						var parent = inp.parentNode;
						if (!parent || parent.querySelector('.wr-preset-row'))
							continue;
						var row = E('div', { 'class': 'wr-preset-row' }, fields[f].presets.map(function(p) {
							return E('button', {
								'type': 'button',
								'class': 'wr-preset-btn',
								'click': (function(targetInp, val) {
									return function() {
										targetInp.value = val;
										if (typeof Event === 'function') {
											targetInp.dispatchEvent(new Event('input', { bubbles: true }));
											targetInp.dispatchEvent(new Event('change', { bubbles: true }));
											targetInp.dispatchEvent(new Event('blur', { bubbles: true }));
										}
									};
								})(inp, p.value)
							}, p.label);
						}));
						parent.appendChild(row);
					}
				}
			}

			function render_dashboard() {
				var shaperEnabled = flag_enabled(uci.get('shaper', 'settings', 'enabled'), true);
				var sections = uci.sections('shaper', 'device') || [];
				var sum = summarize_dashboard(currentStatus, sections);
				var autoBtn = E('button', {
					'type': 'button',
					'class': 'wr-chip' + (autoRefresh ? ' wr-chip-on' : ''),
					'click': function() {
						autoRefresh = !autoRefresh;
						sync_timer();
						if (dashMount && dashMount.parentNode) {
							var next = render_dashboard();
							dashMount.parentNode.replaceChild(next, dashMount);
							dashMount = next;
						}
					}
				}, autoRefresh ? _('Auto-refresh: ON') : _('Auto-refresh: OFF'));

				var refreshBtn = E('button', {
					'type': 'button',
					'class': 'cbi-button cbi-button-action',
					'click': function(ev) {
						refresh_usage(ev && ev.currentTarget);
					}
				}, _('Refresh usage'));

				var periodPill = currentStatus.period
					? E('span', { 'class': 'sq-pill sq-pill-info' }, txt(_('Period: %s').format(currentStatus.period)))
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
						E('div', { 'class': 'wr-actions' }, [ autoBtn, refreshBtn ])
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
			if (typeof s.handleModalSave === 'function') {
				var origModalSave = s.handleModalSave;
				s.handleModalSave = function() {
					return Promise.resolve(origModalSave.apply(this, arguments)).then(function(res) {
						sync_after_modal();
						return res;
					});
				};
			}
			if (typeof s.handleModalCancel === 'function') {
				var origModalCancel = s.handleModalCancel;
				s.handleModalCancel = function() {
					return Promise.resolve(origModalCancel.apply(this, arguments)).then(function(res) {
						sync_after_modal();
						return res;
					});
				};
			}
			if (typeof s.handleRemove === 'function') {
				var origRemove = s.handleRemove;
				s.handleRemove = function() {
					return Promise.resolve(origRemove.apply(this, arguments)).then(function(res) {
						sync_after_modal();
						return res;
					});
				};
			}
			gridSection = s;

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
					return txt(custom);
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				var info = clientByMac[mac];
				if (info && (info.name || info.ip))
					return E('span', { 'class': 'sq-muted' }, txt(info.name || info.ip));
				return E('em', { 'class': 'sq-muted' }, '—');
			};

			o = s.option(form.Value, 'mac', _('MAC address'));
			o.rmempty = false;
			o.placeholder = 'aa:bb:cc:dd:ee:ff';
			o.datatype = 'macaddr';
			o.validate = validate_mac;
			o.write = function(section_id, formvalue) {
				return this.map.data.set('shaper', section_id, 'mac', trim(formvalue).toLowerCase());
			};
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
				_('Monthly upload + download quota in GB (0 = unlimited). Reserved in 32 MiB blocks for power-loss safety.'));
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
				var btn = ev && ev.currentTarget;
				if (btn && btn.disabled)
					return;
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				if (!MAC_RE.test(mac)) {
					ui.addNotification(null, E('p', _('Enter and save a valid MAC address first.')), 'error');
					return;
				}
				if (!window.confirm(_('Reset quota usage for %s?').format(mac)))
					return;
				if (btn) btn.disabled = true;
				return fs.exec('/usr/sbin/shaper-quota', [ 'reset', mac ]).then(function(res) {
					if (!res || res.code !== 0) {
						if (btn) btn.disabled = false;
						var msg = (res && res.stderr ? trim(res.stderr) : '') || _('Reset failed');
						ui.addNotification(null, E('p', txt(msg)), 'error');
						return;
					}
					window.location.reload();
				}, function(err) {
					if (btn) btn.disabled = false;
					var msg = (err && err.message) ? err.message : String(err);
					ui.addNotification(null, E('p', txt(_('Reset failed: %s').format(msg))), 'error');
				});
			};

			return m.render().then(function(node) {
				mapNode = node;
				var styleEl = E('style', {}, SHAPER_CSS);
				dashMount = render_dashboard();
				discMount = render_discovery();

				if (node && typeof node.insertBefore === 'function') {
					node.insertBefore(discMount, node.firstChild);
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

				// Attach search/filter bar above the GridSection table & wire preset buttons
				if (node && typeof node.querySelector === 'function') {
					ensure_toolbar();
					inject_presets(node);
					apply_table_filter();
					if (targetMac) {
						var hi = node.querySelector('.wr-row-hi');
						if (hi && typeof hi.scrollIntoView === 'function')
							hi.scrollIntoView({ behavior: 'smooth', block: 'center' });
					}
				}
				if (typeof document !== 'undefined' && document.body && typeof MutationObserver === 'function') {
					var attachModalObserver = function(targetEl, watchingOverlay) {
						if (modalObs) modalObs.disconnect();
						modalObs = new MutationObserver(function() {
							var overlay = document.getElementById('modal_overlay');
							if (!watchingOverlay && overlay) {
								attachModalObserver(overlay, true);
							}
							var modal = overlay ? overlay.querySelector('.modal') : document.querySelector('.modal');
							if (modal) inject_presets(modal);
						});
						modalObs.observe(targetEl, { childList: true });
					};
					var existingOverlay = document.getElementById('modal_overlay');
					attachModalObserver(existingOverlay || document.body, !!existingOverlay);
				}
				if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
					window.addEventListener('pagehide', function() {
						if (refreshTimer) { clearInterval(refreshTimer); refreshTimer = null; }
						if (modalObs) { modalObs.disconnect(); modalObs = null; }
					});
				}
				return node;
			});
		});
	}
});
