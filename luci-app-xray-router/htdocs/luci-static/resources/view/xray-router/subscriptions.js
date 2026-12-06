'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';
'require xray-router.subscription as subscription';

const listNodes = rpc.declare({object:'luci.xray-router',method:'node_list',expect:{'':{nodes:[]}}});

return view.extend({
	load() { return Promise.all([uci.load('xray-router'),L.resolveDefault(listNodes(),{nodes:[]})]); },
	render(data) {
		const nodes = (data[1].nodes || []).filter(node => node.source?.startsWith('subscription'));
		const status = E('span', {'role':'status'}, _('已加载 %d 个订阅节点').format(nodes.length));
		let updating = false;
		const update = async (section = '') => {
			if (updating) return;
			updating = true;
			status.textContent = _('正在更新订阅…');
			try {
				const result = await subscription.update(section, waiting => {
					status.textContent = waiting ? _('已有订阅更新正在运行，正在等待…') : _('正在更新订阅…');
				});
				const data = await listNodes();
				const count = (data.nodes || []).filter(node => node.source?.startsWith('subscription')).length;
				status.textContent = result.success
					? (result.joined ? _('现有更新已完成，已加载 %d 个订阅节点') :
						_('更新完成，已加载 %d 个订阅节点')).format(count)
					: _('部分或全部订阅更新失败，失败的订阅保留原节点。');
			} catch (error) {
				status.textContent = _('无法读取订阅更新状态：%s').format(error.message);
			} finally {
				updating = false;
			}
		};
		const refresh = E('button', {type:'button', class:'cbi-button cbi-button-action',
			click: ui.createHandlerFn(this, () => update())
		}, _('更新全部'));
		const map = new form.Map('xray-router');
		const settings = map.section(form.NamedSection, 'main', 'settings');
		const interval = settings.option(form.Value, 'subscription_interval', _('更新间隔（秒，0 为关闭，最少 300）'));
		interval.datatype = 'uinteger';
		interval.validate = (id, value) => Number(value) === 0 || Number(value) >= 300 || _('更新间隔至少为 300 秒');
		interval.default = '0';
		const subscriptions = map.section(form.GridSection, 'subscription');
		subscriptions.anonymous = true;
		subscriptions.addremove = true;
		subscriptions.option(form.Value, 'label', _('名称（节点分组）')).rmempty = false;
		const url = subscriptions.option(form.Value, 'url', _('订阅链接'));
		url.rmempty = false;
		url.validate = (id, value) => {
			try {
				const parsed = new URL(value);
				if (parsed.protocol === 'https:' && !parsed.username && !parsed.password) return true;
			} catch (_) {}
			return _('请输入 HTTPS 订阅链接');
		};
		subscriptions.renderRowActions = function(id) {
			const cell = form.GridSection.prototype.renderRowActions.call(this, id);
			cell.firstElementChild.prepend(E('button', {
				type:'button', class:'cbi-button',
				click:ui.createHandlerFn(this, () => update(id))
			}, _('更新')));
			return cell;
		};
		return map.render().then(content => E('div',{},[
			E('div',{class:'cbi-section'},[
				E('h3',{},_('当前订阅')),
				E('div',{class:'cbi-value'},[status,refresh]),
				E('p',{class:'cbi-value-description'},_('更新失败时保留上次成功获取的节点。'))
			]),
			content
		]));
	}
});
