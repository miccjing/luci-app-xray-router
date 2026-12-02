'use strict';
'require view';
'require form';
'require xray-router.orderedgrid as OrderedGrid';
'require uci';
'require xray-router.exits as exits';
'require xray-router.rulevalidation as rules';

return view.extend({
	load() { return exits.load(); },
	render(data) {
		const map = new form.Map('xray-router', _('Routing rules'),
			_('从上到下匹配，使用首条命中规则。只填写需要限制的条件，表中 none 表示该字段未参与匹配，端口 any 表示匹配所有目标端口。同一规则中已填的条件必须同时满足；default 的 any 匹配剩余流量。'));
		const section = map.section(OrderedGrid.Section, 'rule', _('Traffic rules'));
		section.addremove = true;
		section.anonymous = true;
		section.sortable = true;
		section.nodescriptions = true;
		section.addbtntitle = _('Add rule');
		section.matchFields = ['label', 'domain', 'ip', 'port', 'network'];
		const showCondition = (option, empty = 'none') => {
			option.textvalue = function(id) {
				if (id === section.defaultId()) return 'any';
				const value = this.cfgvalue(id);
				if (this.option === 'port' && ['any', '0-65535'].includes(value)) return 'any';
				return (Array.isArray(value) ? value.join('、') : value === 'tcp,udp' || value === 'udp,tcp' ? 'any' : value) || empty;
			};
			return option;
		};
		let option = section.option(form.Value, 'label', _('Name'));
		option.rmempty = false;
		option.validate = function(id) {
			const hasCondition = ['domain', 'ip', 'port', 'network'].some(name => {
				const binding = this.map.lookupOption(name, id);
				const value = binding?.[0].formvalue(binding[1]);
				return (Array.isArray(value) ? value : [value]).some(item => String(item ?? "").trim() && (name === "ip" || item !== "any"));
			});
			return hasCondition || _('请至少填写一个匹配条件。');
		};
		option = showCondition(section.option(form.DynamicList, 'domain', _('Domain'),
			_('添加需要匹配的域名，例如 domain:youtube.com。列表为空时跳过域名判断。')));
		option.placeholder = '';
		option.validate = (id, value) => rules.domain(value, false);
		option = showCondition(section.option(form.DynamicList, 'ip', _('IP or CIDR'),
			_('可添加 IP、CIDR、GeoIP 分类，或用 any 匹配全部 IPv4 和 IPv6 地址。')));
		option.placeholder = 'none';
		option.validate = (id, value) => rules.ip(value);
		const writeIPs = option.write;
		option.write = function(id, value) {
			const addresses = L.toArray(value);
			return writeIPs.call(this, id, addresses.some(address => /^any$/i.test(address.trim()))
				? ['0.0.0.0/0', '::/0'] : addresses);
		};
		const displayIPs = option.textvalue;
		option.textvalue = function(id) {
			const addresses = L.toArray(this.cfgvalue(id));
			return addresses.includes('0.0.0.0/0') && addresses.includes('::/0')
				? 'any' : displayIPs.call(this, id);
		};
		option = showCondition(section.option(form.Value, 'port', _('Destination port'),
			_('留空时匹配所有目标端口。可填写端口和范围，多个条件用空格或逗号分隔，例如 53,443,1000-2000。')), 'any');
		option.validate = (id, value) => {
			const text = String(value ?? '').trim();
			if (!text || text === 'any') return true;
			return text.split(',').every(group => group.trim() && group.trim().split(/ +/).every(item => {
				const match = /^(\d+)(?:-(\d+))?$/.exec(item);
				return match && +match[1] <= +(match[2] ?? match[1]) && +(match[2] ?? match[1]) <= 65535;
			})) || _('请输入有效的目标端口或端口范围。');
		};
		option.placeholder = 'any';
		option = showCondition(section.option(form.ListValue, 'network', _('Network')), 'any');
		option.value('', 'any');
		option.value('tcp', 'TCP');
		option.value('udp', 'UDP');
		option = section.option(form.ListValue, 'action', _('出口节点'));
		exits.populate(option, data[1]);
		option.rmempty = false;
		return map.render();
	}
});
