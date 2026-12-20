'use strict';
'require view';
'require form';
'require uci';

function trim(s) {
	return String(s == null ? '' : s).replace(/^\s+|\s+$/g, '');
}

function validate_mac(section_id, value) {
	var mac = trim(value).toLowerCase();
	if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(mac))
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

return view.extend({
	render: function() {
		var m, s, o;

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
			_('Download is shaped on wireless egress by destination MAC; upload is shaped on the WAN (Router/NAT) or bridge uplink (AP/bridge) by source MAC. Enter 0 to use the default limit above.'));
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

		return m.render();
	}
});
