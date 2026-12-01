'use strict';
'require view';
'require form';
'require uci';
'require rpc';
return view.extend({
	load() { return Promise.all([uci.load('exray'),L.resolveDefault(rpc.declare({object:'luci.exray',method:'node_list',expect:{'':{nodes:[]}}})(),{nodes:[]})]); },
	render(data) {
		const m = new form.Map('exray', _('Node groups'));
		let s = m.section(form.NamedSection, 'main', 'settings');
		let o = s.option(form.ListValue, 'group', _('Active group'));
		o.value('', _('Use selected node'));
		uci.sections('exray','group', g => o.value(g['.name'],g.label || g['.name']));
		s = m.section(form.GridSection, 'group', _('Groups'));
		s.addremove = true;
		s.anonymous = false;
		o = s.option(form.Value,'label',_('Name'));
		o = s.option(form.DynamicList,'members',_('Member nodes'));
		uci.sections('exray','node', n => o.value(n['.name'],n.label || n['.name']));
		for (const node of data[1].nodes || []) o.value(node.id,node.label || ((node.source === 'subscription' ? _('Subscription node') : _('Imported node')) + ' #' + node.index + ' · ' + node.protocol + ' · ' + node.server));
		o = s.option(form.ListValue,'strategy',_('Strategy'));
		o.value('random',_('Random'));
		o.value('roundRobin',_('Round robin'));
		o.value('leastPing',_('Lowest latency'));
		o.default = 'roundRobin';
		return m.render();
	}
});
