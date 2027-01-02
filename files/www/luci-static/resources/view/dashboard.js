'use strict';
'require view';
'require rpc';
'require uci';
'require fs';

var MAC_RE = /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/;

function trim(s) {
	return String(s == null ? '' : s).replace(/^\s+|\s+$/g, '');
}

function txt(s) {
	var str = String(s == null ? '' : s);
	return (typeof document !== 'undefined' && typeof document.createTextNode === 'function')
		? document.createTextNode(str)
		: str;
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

function format_uptime(sec) {
	var s = parseInt(sec, 10);
	if (!isFinite(s) || s < 0)
		return '—';
	var d = Math.floor(s / 86400);
	var h = Math.floor((s % 86400) / 3600);
	var m = Math.floor((s % 3600) / 60);
	if (d > 0)
		return d + 'd ' + h + 'h ' + m + 'm';
	if (h > 0)
		return h + 'h ' + m + 'm';
	return m + 'm ' + (s % 60) + 's';
}

function format_load(loadArr) {
	if (!Array.isArray(loadArr) || loadArr.length < 3)
		return '—';
	return [0, 1, 2].map(function(i) {
		var v = Number(loadArr[i]);
		return isFinite(v) ? (v / 65536).toFixed(2) : '0.00';
	}).join(' / ');
}

function calc_memory(mem) {
	var total = Number(mem && mem.total) || 0;
	var free = Number(mem && mem.free) || 0;
	var buffered = Number(mem && mem.buffered) || 0;
	var cached = Number(mem && mem.cached) || 0;
	var avail = free + buffered + cached;
	if (avail > total)
		avail = total;
	var used = Math.max(0, total - avail);
	var pct = total > 0 ? Math.min(100, Math.round((used / total) * 100)) : 0;
	return { total: total, used: used, free: avail, pct: pct };
}

function flag_enabled(v, defaultVal) {
	if (v == null || v === '')
		return !!defaultVal;
	return v === '1' || v === 'on' || v === 'true' || v === 'yes';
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

function extract_wan_lan(dump) {
	var list = (dump && Array.isArray(dump.interface)) ? dump.interface : [];
	var wan = null;
	var lan = null;
	for (var i = 0; i < list.length; i++) {
		var it = list[i];
		if (!it || !it.interface)
			continue;
		if (it.interface === 'wan')
			wan = it;
		else if (!wan && it.interface === 'wan6')
			wan = it;
		else if (it.interface === 'lan')
			lan = it;
	}
	function pick_ip(iface) {
		if (!iface) return '—';
		if (Array.isArray(iface['ipv4-address']) && iface['ipv4-address'][0])
			return iface['ipv4-address'][0].address;
		if (Array.isArray(iface['ipv6-address']) && iface['ipv6-address'][0])
			return iface['ipv6-address'][0].address;
		return '—';
	}
	function pick_gw(iface) {
		if (!iface || !Array.isArray(iface.route)) return '—';
		for (var j = 0; j < iface.route.length; j++) {
			var r = iface.route[j];
			if (r && r.target === '0.0.0.0' && r.nexthop)
				return r.nexthop;
		}
		return '—';
	}
	return {
		wanUp: !!(wan && wan.up),
		wanProto: (wan && wan.proto) ? String(wan.proto).toUpperCase() : '—',
		wanIp: pick_ip(wan),
		wanGw: pick_gw(wan),
		lanIp: pick_ip(lan),
		lanDev: (lan && (lan.l3_device || lan.device)) || 'br-lan'
	};
}

function extract_wifi_summary(radios, assocByIfname) {
	var ssids = [];
	var channels = [];
	var activeRadios = 0;
	var wifiMacs = {};
	var totalClients = 0;

	if (radios && typeof radios === 'object') {
		for (var rkey in radios) {
			if (!radios.hasOwnProperty(rkey))
				continue;
			var radio = radios[rkey] || {};
			if (!radio.up)
				continue;
			activeRadios++;
			var liveFound = false;
			var ifaces = Array.isArray(radio.interfaces) ? radio.interfaces : [];
			for (var i = 0; i < ifaces.length; i++) {
				var wif = ifaces[i] || {};
				var cfg = wif.config || {};
				if (flag_enabled(cfg.disabled, false))
					continue;
				var iw = wif.iwinfo || {};
				var ssid = iw.ssid || cfg.ssid || '';
				if (ssid && ssids.indexOf(ssid) === -1)
					ssids.push(ssid);
				if (iw.channel) {
					liveFound = true;
					if (channels.indexOf(String(iw.channel)) === -1)
						channels.push(String(iw.channel));
				}
			}
			if (!liveFound && radio.config && radio.config.channel && channels.indexOf(String(radio.config.channel)) === -1)
				channels.push(String(radio.config.channel));
		}
	}

	if (assocByIfname && typeof assocByIfname === 'object') {
		for (var dev in assocByIfname) {
			if (!assocByIfname.hasOwnProperty(dev))
				continue;
			var arr = Array.isArray(assocByIfname[dev]) ? assocByIfname[dev] : [];
			for (var j = 0; j < arr.length; j++) {
				var entry = arr[j];
				var mac = entry && entry.mac ? String(entry.mac).toLowerCase() : '';
				if (MAC_RE.test(mac)) {
					if (!wifiMacs[mac])
						totalClients++;
					wifiMacs[mac] = { dev: dev, signal: entry.signal };
				}
			}
		}
	}

	return {
		up: activeRadios > 0,
		ssids: ssids.length ? ssids.join(', ') : '—',
		channel: channels.length ? channels.join(', ') : '—',
		clients: totalClients,
		wifiMacs: wifiMacs
	};
}

function format_speed_short(down, up) {
	var d = parseInt(down, 10) || 0;
	var u = parseInt(up, 10) || 0;
	function fmt(k) {
		if (k <= 0) return 'Def';
		return k >= 1000 ? (k / 1000).toFixed(k % 1000 === 0 ? 0 : 1) + 'M' : k + 'k';
	}
	if (d <= 0 && u <= 0)
		return 'Default';
	return '↓' + fmt(d) + ' / ↑' + fmt(u);
}

function build_client_rows(leases, arp, wifiMacs, shaperSections, quotaStatus, shaperEnabled) {
	var globalOn = (shaperEnabled === undefined) ? true : !!shaperEnabled;
	var byMac = {};
	var ruleByMac = {};
	var mac;

	if (Array.isArray(shaperSections)) {
		for (var i = 0; i < shaperSections.length; i++) {
			var sec = shaperSections[i];
			var smac = trim(sec && sec.mac).toLowerCase();
			if (MAC_RE.test(smac))
				ruleByMac[smac] = sec;
		}
	}

	function ensure(m) {
		if (!byMac[m]) {
			byMac[m] = {
				mac: m,
				ip: '',
				name: '',
				online: false,
				conn: 'LAN',
				signal: null
			};
		}
		return byMac[m];
	}

	if (leases) {
		for (mac in leases) {
			if (leases.hasOwnProperty(mac) && MAC_RE.test(mac)) {
				var c = ensure(mac);
				c.ip = leases[mac].ip || c.ip;
				c.name = leases[mac].name || c.name;
				c.online = true;
			}
		}
	}
	if (arp) {
		for (mac in arp) {
			if (arp.hasOwnProperty(mac) && MAC_RE.test(mac)) {
				var a = ensure(mac);
				if (!a.ip && arp[mac].ip) a.ip = arp[mac].ip;
				a.online = true;
			}
		}
	}
	if (wifiMacs) {
		for (mac in wifiMacs) {
			if (wifiMacs.hasOwnProperty(mac) && MAC_RE.test(mac)) {
				var w = ensure(mac);
				w.conn = 'Wi-Fi';
				w.signal = wifiMacs[mac].signal;
				w.online = true;
			}
		}
	}

	var rows = [];
	for (mac in byMac) {
		if (!byMac.hasOwnProperty(mac))
			continue;
		var row = byMac[mac];
		var rule = ruleByMac[mac] || null;
		var qdev = (quotaStatus && quotaStatus.dev) ? quotaStatus.dev[mac] : null;
		var ruleEnabled = rule ? flag_enabled(rule.enabled, true) : false;
		var qmb = rule ? (parseInt(rule.quota_mb, 10) || 0) : 0;

		if (rule && trim(rule.name))
			row.name = trim(rule.name);

		row.managed = !!rule;
		row.ruleEnabled = ruleEnabled;
		row.speedLabel = rule ? format_speed_short(rule.down, rule.up) : '—';
		row.quotaMb = qmb;
		row.used = qdev ? (qdev.used || 0) : 0;
		row.total = (qdev && qdev.total > 0) ? qdev.total : (qmb * 1048576);
		row.blocked = !!(globalOn && ruleEnabled && qmb > 0 && qdev && qdev.blocked);
		row.pct = (row.total > 0) ? Math.min(100, Math.round((row.used / row.total) * 100)) : 0;

		if (!rule)
			row.status = 'unmanaged';
		else if (!globalOn || !ruleEnabled)
			row.status = 'paused';
		else if (row.blocked)
			row.status = 'blocked';
		else
			row.status = 'shaped';

		rows.push(row);
	}

	rows.sort(function(a, b) {
		var rank = { blocked: 0, shaped: 1, paused: 2, unmanaged: 3 };
		if (rank[a.status] !== rank[b.status])
			return rank[a.status] - rank[b.status];
		var an = (a.name || a.ip || a.mac).toLowerCase();
		var bn = (b.name || b.ip || b.mac).toLowerCase();
		return an < bn ? -1 : (an > bn ? 1 : 0);
	});

	return rows;
}

function summarize_shaper(sections, quotaStatus) {
	var total = Array.isArray(sections) ? sections.length : 0;
	var activeQuotas = 0;
	var blocked = 0;
	var used = 0;
	var seen = {};
	if (Array.isArray(sections)) {
		for (var i = 0; i < sections.length; i++) {
			var s = sections[i];
			var on = flag_enabled(s.enabled, true);
			var qmb = parseInt(s.quota_mb, 10) || 0;
			var mac = trim(s.mac).toLowerCase();
			if (on && qmb > 0)
				activeQuotas++;
			if (MAC_RE.test(mac) && quotaStatus && quotaStatus.dev && quotaStatus.dev[mac] && !seen[mac]) {
				seen[mac] = true;
				used += quotaStatus.dev[mac].used || 0;
				if (on && qmb > 0 && quotaStatus.dev[mac].blocked)
					blocked++;
			}
		}
	}
	return { devices: total, quotas: activeQuotas, blocked: blocked, used: used };
}

function shaper_mac_url(baseUrl, mac) {
	return String(baseUrl || '') + '#mac=' + encodeURIComponent(String(mac || '').toLowerCase());
}

var callSystemBoard = rpc.declare({ object: 'system', method: 'board' });
var callSystemInfo = rpc.declare({ object: 'system', method: 'info' });
var callInterfaceDump = rpc.declare({ object: 'network.interface', method: 'dump' });
var callWirelessDevices = rpc.declare({ object: 'luci-rpc', method: 'getWirelessDevices' });
var callAssocList = rpc.declare({ object: 'iwinfo', method: 'assoclist', params: [ 'device' ], expect: { results: [] } });

return view.extend({
	handleSaveApply: null,
	handleSave: null,
	handleReset: null,

	load: function() {
		return this.fetchData(null, false);
	},

	fetchData: function(cachedBoard, isManual) {
		var boardP = (cachedBoard && cachedBoard.hostname && !isManual)
			? Promise.resolve(cachedBoard)
			: callSystemBoard().catch(function() { return cachedBoard || {}; });
		if (isManual && typeof uci.unload === 'function')
			uci.unload('shaper');
		var infoOk = true;
		var ifaceOk = true;
		var uciOk = true;
		return Promise.all([
			boardP,
			callSystemInfo().catch(function() { infoOk = false; return {}; }),
			callInterfaceDump().catch(function() { ifaceOk = false; return { interface: [] }; }),
			callWirelessDevices().catch(function() { return {}; }),
			uci.load('shaper').catch(function() { uciOk = false; }),
			fs.read('/var/run/shaper-quota.status').then(parse_status, function() { return { period: null, dev: {} }; }),
			fs.read('/tmp/dhcp.leases').then(parse_leases, function() { return {}; }),
			fs.read('/proc/net/arp').then(function(t) { return t; }, function() { return ''; })
		]).then(function(res) {
			var rpcError = !infoOk || !ifaceOk || !uciOk;
			var lanDev = extract_wan_lan(res[2] || { interface: [] }).lanDev || 'br-lan';
			var arpMap = parse_arp(res[7], lanDev);
			var radios = res[3] || {};
			var ifnames = [];
			var seenIf = {};
			for (var rk in radios) {
				if (!radios.hasOwnProperty(rk)) continue;
				var r = radios[rk];
				if (!r || !r.up) continue;
				var ifs = Array.isArray(r.interfaces) ? r.interfaces : [];
				for (var i = 0; i < ifs.length; i++) {
					var wif = ifs[i];
					var disabled = wif && wif.config ? flag_enabled(wif.config.disabled, false) : false;
					if (wif && wif.ifname && !disabled && !seenIf[wif.ifname]) {
						seenIf[wif.ifname] = true;
						ifnames.push(wif.ifname);
					}
				}
			}
			return Promise.all(ifnames.map(function(dev) {
				return callAssocList(dev).then(
					function(list) { return { dev: dev, list: Array.isArray(list) ? list : [] }; },
					function() { return { dev: dev, list: [] }; }
				);
			})).then(function(assocRes) {
				var assocMap = {};
				for (var j = 0; j < assocRes.length; j++)
					assocMap[assocRes[j].dev] = assocRes[j].list;
				return {
					board: res[0] || {},
					info: res[1] || {},
					ifaces: res[2] || { interface: [] },
					radios: radios,
					assocMap: assocMap,
					quotaStatus: res[5],
					leases: res[6],
					arp: arpMap,
					rpcError: rpcError
				};
			});
		});
	},

	buildDynamicParts: function(data, urlFn) {
		var board = data.board || {};
		var info = data.info || {};
		var net = extract_wan_lan(data.ifaces);
		var wifi = extract_wifi_summary(data.radios, data.assocMap);
		var mem = calc_memory(info.memory || {});
		var shaperEnabled = flag_enabled(uci.get('shaper', 'settings', 'enabled'), true);
		var sections = uci.sections('shaper', 'device') || [];
		var shaperSum = summarize_shaper(sections, data.quotaStatus);
		var clientRows = build_client_rows(data.leases, data.arp, wifi.wifiMacs, sections, data.quotaStatus, shaperEnabled);

		var rel = (board.release && board.release.description) ? board.release.description : 'OpenWrt 19.07';
		var memClass = mem.pct >= 85 ? 'wr-danger' : (mem.pct >= 70 ? 'wr-warn' : 'wr-ok');
		var shaperUrl = urlFn('admin/shaper');

		var heroSubItems = [
			E('span', {}, txt(rel)),
			E('span', {}, txt(_('Uptime: %s').format(format_uptime(info.uptime)))),
			E('span', {}, txt(_('Online Clients: %d').format(clientRows.length)))
		];

		var cards = E('div', { 'class': 'wr-grid wr-grid-4' }, [
			// Internet / WAN Card
			E('div', { 'class': 'wr-card' }, [
				E('div', { 'class': 'wr-card-hd' }, [
					E('div', { 'class': 'wr-card-title' }, _('Internet (WAN)')),
					E('span', { 'class': 'wr-badge ' + (net.wanUp ? 'wr-badge-ok' : 'wr-badge-danger') },
						net.wanUp ? _('Online') : _('Offline'))
				]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('WAN IP')), E('span', { 'class': 'wr-kv-v' }, txt(net.wanIp)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Protocol')), E('span', { 'class': 'wr-kv-v' }, txt(net.wanProto)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Gateway')), E('span', { 'class': 'wr-kv-v' }, txt(net.wanGw)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('LAN IP')), E('span', { 'class': 'wr-kv-v' }, txt(net.lanIp)) ])
			]),
			// Wireless Card
			E('div', { 'class': 'wr-card' }, [
				E('div', { 'class': 'wr-card-hd' }, [
					E('div', { 'class': 'wr-card-title' }, _('Wireless')),
					E('span', { 'class': 'wr-badge ' + (wifi.up ? 'wr-badge-ok' : 'wr-badge-muted') },
						wifi.up ? _('Active') : _('Disabled'))
				]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('SSID')), E('span', { 'class': 'wr-kv-v' }, txt(wifi.ssids)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Channel')), E('span', { 'class': 'wr-kv-v' }, txt(wifi.channel)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Wi-Fi Clients')), E('span', { 'class': 'wr-kv-v' }, String(wifi.clients)) ]),
				E('div', { 'class': 'wr-kv' }, [
					E('span', { 'class': 'wr-kv-k' }, _('Settings')),
					E('a', { 'class': 'wr-kv-v', 'href': urlFn('admin/network/wireless') }, _('Manage Wi-Fi →'))
				])
			]),
			// System Health Card
			E('div', { 'class': 'wr-card' }, [
				E('div', { 'class': 'wr-card-hd' }, [
					E('div', { 'class': 'wr-card-title' }, _('System Health')),
					E('span', { 'class': 'wr-badge wr-badge-info' }, 'RAM ' + mem.pct + '%')
				]),
				E('div', { 'class': 'wr-bar' }, [
					E('div', { 'class': 'wr-bar-fill ' + memClass, 'style': 'width:' + mem.pct + '%' })
				]),
				E('div', { 'class': 'wr-sub', 'style': 'margin-bottom:6px' },
					format_bytes(mem.used) + ' / ' + format_bytes(mem.total) + ' ' + _('used')),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('CPU Load')), E('span', { 'class': 'wr-kv-v' }, format_load(info.load)) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Kernel')), E('span', { 'class': 'wr-kv-v' }, txt(board.kernel || '—')) ])
			]),
			// Shaper & Quota Summary Card
			E('div', { 'class': 'wr-card' }, [
				E('div', { 'class': 'wr-card-hd' }, [
					E('div', { 'class': 'wr-card-title' }, _('Shaper & Quota')),
					E('span', { 'class': 'wr-badge ' + (shaperEnabled ? (shaperSum.blocked > 0 ? 'wr-badge-danger' : 'wr-badge-ok') : 'wr-badge-muted') },
						!shaperEnabled ? _('Disabled') : (shaperSum.blocked > 0 ? _('%d Blocked').format(shaperSum.blocked) : _('Active')))
				]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Billing Period')), E('span', { 'class': 'wr-kv-v' }, txt((data.quotaStatus && data.quotaStatus.period) || _('Waiting NTP'))) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Managed / Quotas')), E('span', { 'class': 'wr-kv-v' }, shaperSum.devices + ' / ' + shaperSum.quotas) ]),
				E('div', { 'class': 'wr-kv' }, [ E('span', { 'class': 'wr-kv-k' }, _('Month Total')), E('span', { 'class': 'wr-kv-v' }, format_bytes(shaperSum.used)) ]),
				E('div', { 'class': 'wr-kv' }, [
					E('span', { 'class': 'wr-kv-k' }, _('Controls')),
					E('a', { 'class': 'wr-kv-v', 'href': shaperUrl }, _('Open Shaper →'))
				])
			])
		]);

		var tbodyRows = [];
		if (clientRows.length === 0) {
			tbodyRows.push(E('tr', {}, [
				E('td', { 'colspan': '6', 'class': 'wr-sub' }, _('No active LAN or Wi-Fi clients detected yet.'))
			]));
		}
		else {
			for (var i = 0; i < clientRows.length; i++) {
				var c = clientRows[i];
				var statusBadge = c.status === 'blocked'
					? E('span', { 'class': 'wr-badge wr-badge-danger' }, _('Quota Exceeded'))
					: (c.status === 'shaped'
						? E('span', { 'class': 'wr-badge wr-badge-ok' }, _('Shaped'))
						: (c.status === 'paused'
							? E('span', { 'class': 'wr-badge wr-badge-warn' }, _('Paused'))
							: E('span', { 'class': 'wr-badge wr-badge-muted' }, _('Unmanaged'))));

				var quotaCell;
				if (c.managed && c.quotaMb > 0) {
					var barCls = (c.blocked || c.pct >= 95) ? 'wr-danger' : (c.pct >= 75 ? 'wr-warn' : 'wr-ok');
					quotaCell = E('div', { 'style': 'min-width:120px' }, [
						E('div', { 'class': 'wr-bar' }, [ E('div', { 'class': 'wr-bar-fill ' + barCls, 'style': 'width:' + c.pct + '%' }) ]),
						E('div', { 'class': 'wr-sub' }, format_bytes(c.used) + ' / ' + format_bytes(c.total) + ' (' + c.pct + '%)')
					]);
				}
				else {
					quotaCell = E('span', { 'class': 'wr-sub' }, c.managed ? _('Unlimited') : '—');
				}

				tbodyRows.push(E('tr', {}, [
					E('td', {}, [
						E('div', { 'style': 'font-weight:600' }, txt(c.name || c.ip || c.mac)),
						E('div', { 'class': 'wr-mono' }, txt(c.mac))
					]),
					E('td', {}, [
						E('div', {}, txt(c.ip || '—')),
						E('span', { 'class': 'wr-badge ' + (c.conn === 'Wi-Fi' ? 'wr-badge-info' : 'wr-badge-muted') },
							c.conn === 'Wi-Fi' && c.signal != null ? ('Wi-Fi ' + c.signal + ' dBm') : c.conn)
					]),
					E('td', {}, statusBadge),
					E('td', {}, c.speedLabel),
					E('td', {}, quotaCell),
					E('td', { 'style': 'text-align:right;white-space:nowrap' }, [
						E('a', {
							'class': 'cbi-button ' + (c.managed ? '' : 'cbi-button-action'),
							'href': shaper_mac_url(shaperUrl, c.mac)
						}, c.managed ? _('Manage') : _('Set Limit'))
					])
				]));
			}
		}

		var devicesCard = E('div', { 'class': 'wr-card' }, [
			E('div', { 'class': 'wr-card-hd' }, [
				E('div', { 'class': 'wr-card-title' }, _('Connected Devices (%d)').format(clientRows.length)),
				E('a', { 'href': shaperUrl, 'class': 'wr-sub' }, _('Manage all limits →'))
			]),
			E('div', { 'class': 'wr-table-wrap' }, [
				E('table', { 'class': 'wr-table' }, [
					E('thead', {}, [
						E('tr', {}, [
							E('th', {}, _('Device')),
							E('th', {}, _('IP / Link')),
							E('th', {}, _('Status')),
							E('th', {}, _('Speed')),
							E('th', {}, _('Monthly Quota')),
							E('th', { 'style': 'text-align:right' }, _('Action'))
						])
					]),
					E('tbody', {}, tbodyRows)
				])
			])
		]);

		return { heroSubItems: heroSubItems, cards: cards, devicesCard: devicesCard };
	},

	buildContent: function(data, state) {
		var self = this;
		var urlFn = (typeof L !== 'undefined' && L && typeof L.url === 'function')
			? function(p) { return L.url(p); }
			: function(p) { return '/cgi-bin/luci/' + p; };

		var board = data.board || {};
		var model = board.model || 'TL-WR840N v6.2';
		var hostname = board.hostname || 'OpenWrt';
		var parts = this.buildDynamicParts(data, urlFn);

		var autoBtn = E('button', {
			'type': 'button',
			'class': 'wr-chip' + (state.autoRefresh ? ' wr-chip-on' : ''),
			'click': function() {
				state.autoRefresh = !state.autoRefresh;
				state.syncTimer();
				self.syncAutoBtn(state);
			}
		}, state.autoRefresh ? _('Auto-refresh: ON (30s)') : _('Auto-refresh: OFF'));

		var refreshBtn = E('button', {
			'type': 'button',
			'class': 'cbi-button cbi-button-action',
			'click': function(ev) {
				var b = ev && ev.currentTarget;
				if (b) b.disabled = true;
				self.refreshNow(state, true).then(function() {
					if (b) b.disabled = false;
				}, function() {
					if (b) b.disabled = false;
				});
			}
		}, _('Refresh'));

		var heroSub = E('div', { 'class': 'wr-hero-sub' }, parts.heroSubItems);
		var heroTitle = E('h2', { 'class': 'wr-hero-title' }, txt(hostname + ' — ' + model));
		var hero = E('div', { 'class': 'wr-hero' }, [
			E('div', {}, [ heroTitle, heroSub ]),
			E('div', { 'class': 'wr-actions' }, [ autoBtn, refreshBtn ])
		]);

		var errBanner = E('div', {
			'class': 'alert-message warning',
			'style': data.rpcError ? 'margin-bottom:16px' : 'display:none;margin-bottom:16px'
		}, txt(_('Failed to refresh router status (connection lost or session expired).')));

		var dynamicMount = E('div', { 'class': 'wr-dynamic' }, [ parts.cards, parts.devicesCard ]);

		// Quick Actions Grid (verified installed OpenWrt 19.07 routes)
		var quickLinks = [
			{ title: _('Bandwidth Shaper'), desc: _('Speed limits & monthly quotas'), path: 'admin/shaper' },
			{ title: _('Wi-Fi Settings'), desc: _('SSID, password & channel'), path: 'admin/network/wireless' },
			{ title: _('Internet & LAN'), desc: _('WAN, PPPoE & LAN IP'), path: 'admin/network/network' },
			{ title: _('DHCP & DNS'), desc: _('Static leases & DNS'), path: 'admin/network/dhcp' },
			{ title: _('Diagnostics'), desc: _('Ping & Traceroute tools'), path: 'admin/network/diagnostics' },
			{ title: _('Password & SSH'), desc: _('Router password & Dropbear'), path: 'admin/system/admin' },
			{ title: _('Backup & Flash'), desc: _('Sysupgrade & config backup'), path: 'admin/system/flash' },
			{ title: _('Reboot Router'), desc: _('Safe system restart'), path: 'admin/system/reboot' }
		];

		var quickCard = E('div', { 'class': 'wr-card' }, [
			E('div', { 'class': 'wr-card-hd' }, [
				E('div', { 'class': 'wr-card-title' }, _('Quick Actions'))
			]),
			E('div', { 'class': 'wr-quick-grid' }, quickLinks.map(function(q) {
				return E('a', { 'class': 'wr-quick-tile', 'href': urlFn(q.path) }, [
					E('strong', {}, q.title),
					E('span', {}, q.desc)
				]);
			}))
		]);

		state.urlFn = urlFn;
		state.autoBtn = autoBtn;
		state.heroTitle = heroTitle;
		state.heroSub = heroSub;
		state.errBanner = errBanner;
		state.dynamicMount = dynamicMount;

		return E('div', { 'class': 'wr-dashboard' }, [ hero, errBanner, dynamicMount, quickCard ]);
	},

	syncAutoBtn: function(state) {
		if (!state.autoBtn) return;
		if (state.autoBtn.classList)
			state.autoBtn.classList.toggle('wr-chip-on', !!state.autoRefresh);
		if ('textContent' in state.autoBtn)
			state.autoBtn.textContent = state.autoRefresh ? _('Auto-refresh: ON (30s)') : _('Auto-refresh: OFF');
	},

	setErrorBanner: function(state, show) {
		if (!state.errBanner || !state.errBanner.style) return;
		state.errBanner.style.display = show ? '' : 'none';
	},

	updateDynamic: function(data, state) {
		if (!state.dynamicMount) return;
		var prevWrap = (typeof state.dynamicMount.querySelector === 'function')
			? state.dynamicMount.querySelector('.wr-table-wrap') : null;
		var prevScroll = prevWrap ? prevWrap.scrollLeft : 0;

		var parts = this.buildDynamicParts(data, state.urlFn);
		if (state.heroTitle && data.board && data.board.hostname) {
			var model = data.board.model || 'TL-WR840N v6.2';
			if ('textContent' in state.heroTitle)
				state.heroTitle.textContent = data.board.hostname + ' — ' + model;
		}
		if (state.heroSub) {
			while (state.heroSub.firstChild)
				state.heroSub.removeChild(state.heroSub.firstChild);
			for (var i = 0; i < parts.heroSubItems.length; i++)
				state.heroSub.appendChild(parts.heroSubItems[i]);
		}
		while (state.dynamicMount.firstChild)
			state.dynamicMount.removeChild(state.dynamicMount.firstChild);
		state.dynamicMount.appendChild(parts.cards);
		state.dynamicMount.appendChild(parts.devicesCard);

		if (prevScroll > 0 && typeof state.dynamicMount.querySelector === 'function') {
			var nextWrap = state.dynamicMount.querySelector('.wr-table-wrap');
			if (nextWrap) nextWrap.scrollLeft = prevScroll;
		}
	},

	refreshNow: function(state, isManual) {
		var self = this;
		if (state.loading)
			return Promise.resolve();
		state.loading = true;
		var cachedBoard = state.lastData ? state.lastData.board : null;
		return this.fetchData(cachedBoard, !!isManual).then(function(data) {
			state.loading = false;
			if (data && data.rpcError) {
				self.setErrorBanner(state, true);
				if (state.autoRefresh) {
					state.autoRefresh = false;
					state.syncTimer();
					self.syncAutoBtn(state);
				}
				return;
			}
			self.setErrorBanner(state, false);
			state.lastData = data;
			self.updateDynamic(data, state);
		}, function() {
			state.loading = false;
			self.setErrorBanner(state, true);
			if (state.autoRefresh) {
				state.autoRefresh = false;
				state.syncTimer();
				self.syncAutoBtn(state);
			}
		});
	},

	render: function(initialData) {
		var self = this;
		var data = initialData || {};
		var state = {
			autoRefresh: false,
			loading: false,
			timer: null,
			lastData: data,
			root: E('div', { 'id': 'wr-dashboard-root' })
		};

		state.syncTimer = function() {
			if (state.timer) {
				clearInterval(state.timer);
				state.timer = null;
			}
			if (state.autoRefresh && typeof setInterval === 'function') {
				state.timer = setInterval(function() {
					if (typeof document !== 'undefined' && document.hidden)
						return;
					if (!state.root || !state.root.parentNode) {
						clearInterval(state.timer);
						state.timer = null;
						return;
					}
					self.refreshNow(state, false);
				}, 30000);
			}
		};

		state.root.appendChild(this.buildContent(data, state));
		state.syncTimer();
		if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
			window.addEventListener('pagehide', function() {
				if (state.timer) { clearInterval(state.timer); state.timer = null; }
			});
		}
		return state.root;
	}
});
