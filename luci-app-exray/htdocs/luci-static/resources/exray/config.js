'use strict';
'require baseclass';
'require form';
'require uci';
return baseclass.extend({
	render(title, fields, configure) {
		const map = new form.Map('exray', title);
		const section = map.section(form.NamedSection, 'main', 'settings', '');
		for (const field of fields) {
			const [key, label, kind, value, choices, description] = field;
			const option = section.option(kind === 'flag' ? form.Flag :
				kind === 'list' ? form.ListValue : kind === 'json' ? form.TextValue : form.Value, key, _(label), description);
			if (kind === 'password') option.password = true;
			if (value != null) option.default = value;
			if (choices) for (const [k,v] of choices) option.value(k,_(v));
			if (kind === 'port') option.datatype = 'port';
			if (kind === 'number') option.datatype = 'uinteger';
			if (kind === 'flag') option.rmempty = false;
			if (kind === 'json') {
				option.rows = 12;
				option.validate = (s,v) => {
					if (!v) return true;
					try { return Array.isArray(JSON.parse(v)) || _('Expected a JSON array'); }
					catch (_) { return _('Invalid JSON'); }
				};
			}
		}
		if (configure) configure(map);
		return map.render();
	}
});
