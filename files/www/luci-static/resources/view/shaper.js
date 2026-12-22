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

function flag_enabled(v) {
	return v === '1' || v === 'on' || v === 'true' || v === 'yes';
}

return view.extend({
	render: function() {
		var m, s, o, status_promise = null;

		function load_status() {
			if (!status_promise) {
				status_promise = fs.read('/var/run/shaper-quota.status').then(
					parse_status,
					function() { return { period: null, dev: {} }; }
				);
			}
			return status_promise;
		}

		function build_form() {
			var flow_offloading = flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading')) ||
				flag_enabled(uci.get('firewall', '@defaults[0]', 'flow_offloading_hw'));

			m = new form.Map('shaper', _('Bandwidth Shaper'),
				_('Per-device download and upload bandwidth limits. Download is shaped on wireless egress by destination MAC. Upload is shaped on WAN egress in Router/NAT mode (by source-MAC firewall mark that survives NAT) or on the bridge uplink in AP/bridge mode. Wired LAN clients switched directly between LAN ports are not download-shaped.'));

			s = m.section(form.NamedSection, 'settings', 'shaper', _('General Settings'));
			s.addremove = false;
			s.anonymous = true;

			o = s.option(form.Flag, 'enabled', _('Enable shaper'));
			o.rmempty = false;
			o.default = o.enabled;

			o = s.option(form.Value, 'default_down', _('Default download limit (kbit/s)'),
				_('Used for wireless clients without their own download limit. 0 = unlimited.'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			o = s.option(form.Value, 'default_up', _('Default upload limit (kbit/s)'),
				_('Used for clients without their own upload limit. 0 = unlimited.'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			s = m.section(form.GridSection, 'device', _('Per-Device Limits'),
				_('Download is shaped on wireless egress by destination MAC; upload is shaped on the WAN (Router/NAT) or bridge uplink (AP/bridge) by source MAC. Enter 0 kbit/s to use the default speed limit above. The monthly quota counts routed IPv4 upload and download traffic, is enforced in Router/NAT mode with Flow Offloading disabled, and resets automatically each month; enter 0 GB for an unlimited quota.'));
			s.addremove = true;
			s.anonymous = true;
			s.sortable = true;
			s.addbtntitle = _('Add device');

			o = s.option(form.Value, 'mac', _('MAC address'));
			o.rmempty = false;
			o.placeholder = 'aa:bb:cc:dd:ee:ff';
			o.datatype = 'macaddr';
			o.validate = validate_mac;

			o = s.option(form.Value, 'down', _('Download (kbit/s)'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			o = s.option(form.Value, 'up', _('Upload (kbit/s)'));
			o.datatype = 'uinteger';
			o.placeholder = '0';
			o.validate = validate_rate;

			o = s.option(form.Value, 'quota_mb', _('Quota (GB/month)'),
				_('Monthly upload + download quota in GB; 0 = unlimited. Reserved in 64 MiB blocks for power-loss safety.'));
			o.datatype = 'ufloat';
			o.placeholder = '0';
			o.validate = validate_quota;
			o.load = function(section_id) {
				return mb_to_gb(uci.get('shaper', section_id, 'quota_mb'));
			};
			o.write = function(section_id, formvalue) {
				return this.map.data.set('shaper', section_id, 'quota_mb', String(gb_to_mb(formvalue)));
			};

			o = s.option(form.DummyValue, '_quota_status', _('Usage'));
			o.load = function(section_id) {
				var mac = trim(uci.get('shaper', section_id, 'mac')).toLowerCase();
				var qmb = parseInt(uci.get('shaper', section_id, 'quota_mb'), 10);
				if (!isFinite(qmb) || qmb <= 0)
					return _('Unlimited');
				if (!MAC_RE.test(mac))
					return _('Enter a MAC address to track usage.');
				return load_status().then(function(st) {
					var d = st.dev[mac];
					if (!d)
						return _('No usage data yet');
					var text = _('%s of %s used (%s remaining)').format(
						format_bytes(d.used), format_bytes(d.total), format_bytes(d.rem));
					if (d.blocked)
						text += ' — ' + _('Blocked');
					return text;
				});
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
				return node;
			});
		}

		return uci.load('firewall').then(build_form, build_form);
	}
});
