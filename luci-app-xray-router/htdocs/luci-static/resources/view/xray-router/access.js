'use strict';
'require view';
'require form';
return view.extend({
	render() {
		const map = new form.Map('xray-router',_('Access control'),
			_('Device rules apply at LAN ingress before destination rules. A MAC rule takes precedence over source CIDR rules.'));
		const section = map.section(form.GridSection,'acl',_('Device rules'));
		section.addremove = true;
		section.anonymous = false;
		let option = section.option(form.Value,'source',_('Source CIDR'));
		option.datatype = 'cidr';
		option = section.option(form.Value,'mac',_('Source MAC'));
		option.datatype = 'macaddr';
		option = section.option(form.ListValue,'action',_('Action'));
		option.value('direct',_('Direct'));
		option.value('block',_('Block'));
		option.default = 'direct';
		return map.render();
	}
});
