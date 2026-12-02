'use strict';
'require view';
'require rpc';
'require poll';
'require uci';
'require ui';
'require exray.subscription as subscription';
'require form';
'require tools.widgets as widgets';

const status = rpc.declare({
	object: 'luci.exray',
	method: 'status',
	expect: { '': {} }
});

return view.extend({
	load() {
		return Promise.all([L.resolveDefault(status(), null), uci.load('exray')]);
	},

	async render(data) {
		const map = new form.Map('exray', _('基本设置'));
		const main = map.section(form.NamedSection, 'main', 'settings', _('General'));

		let option = main.option(form.Flag, 'enabled', _('Enable exray'));
		option.default = option.disabled;
		option.rmempty = false;

		option = main.option(form.Flag, 'socks_enabled', _('启用本地 SOCKS'));
		option.default = option.disabled;
		option.rmempty = false;
		option = main.option(form.Value, 'socks_port', _('Local SOCKS port'));
		option.datatype = 'port';
		option.default = '10808';
		option.depends('socks_enabled', '1');
		option.rmempty = false;
		option = main.option(form.Flag, 'ipv6', _('Allow IPv6 through the proxy'));
		option.default = option.enabled;
		option.rmempty = false;

		const ebpf = map.section(form.NamedSection, 'main', 'settings', _('eBPF settings'));
		ebpf.render = function(...args) {
			return Promise.resolve(form.NamedSection.prototype.render.apply(this, args)).then(node => {
				const section = node.querySelector('[data-section-id="main"]');
				if (section) section.id = 'cbi-exray-ebpf';
				else node.id = 'cbi-exray-ebpf';
				return node;
			});
		};
		option = ebpf.option(form.Flag, 'ebpf_enabled', _('Enable eBPF interception'));
		option.default = option.enabled;
		option.rmempty = false;

		option = ebpf.option(form.ListValue, 'transparent_backend', _('Transparent proxy backend'));
		option.value('xray-rust', 'TCX + xray-rust TUN');
		option.value('rust-socket', 'TCX + xray-rust Socket');
		option.default = 'rust-socket';
		option.rmempty = false;
		option.load = function(id) {
			const value = form.ListValue.prototype.load.call(this, id);
			return Promise.resolve(value).then(backend => backend === 'xray-rust' ? 'xray-rust' : 'rust-socket');
		};

		option = ebpf.option(widgets.DeviceSelect, 'lan_interface', _('LAN interface'));
		option.default = 'br-lan';
		option.noaliases = true;
		option.rmempty = false;
		const xraySettings = map.section(form.NamedSection, 'main', 'settings', _('Xray 设置'));
		xraySettings.render = async function(...args) {
			const node = await form.NamedSection.prototype.render.apply(this, args);
			(node.querySelector('[data-section-id="main"]') || node).id = 'cbi-exray-xray';
			return node;
		};
		for (const [key, label, initial, datatype] of [
			['socket_mark', _('Outbound socket mark (decimal)'), '0', 'uinteger']
		]) {
			option = xraySettings.option(form.Value, key, label);
			option.default = initial;
			option.datatype = datatype;

		}
		option = xraySettings.option(form.ListValue, 'loglevel', _('Xray log level'));
		for (const [key, label] of [['warning', _('Warning')], ['error', _('Error')],
			['info', _('Info')], ['debug', _('Debug')], ['none', _('None')]])
			option.value(key, label);
		option.default = 'warning';

		const service = E('strong');
		const xray = E('strong');
		const geosite = E('strong');
		const geoip = E('strong');
		const ebpfState = E('strong');
		const renderStatus = state => {
			service.textContent = !state ? _('Status unavailable') :
				state.running ? _('Running') :
				state.registered ? _('Stopped') :
				state.installed ? _('Not registered with procd') : _('Backend not installed');
			xray.textContent = !state ? _('Status unavailable') :
				state.xray_running ? _('Running') : state.xray_installed ? _('Stopped') : _('Not installed');
			const dataStatus = installed => !state ? _('Status unavailable') : installed ? _('Installed') : _('Not installed');
			geosite.textContent = dataStatus(state?.geosite_installed);
			geoip.textContent = dataStatus(state?.geoip_installed);
			ebpfState.textContent = !state ? _('Status unavailable') :
				state.capture_backend === 'tcx-rust-tun' ? 'TCX + xray-rust TUN' :
				state.capture_backend === 'tcx-xray-rust-socket' ? 'TCX + xray-rust Socket' :
				state.ebpf_active ? _('接管中（后端未知）') : !state.ebpf_installed ? _('Not installed') :
				state.ebpf_enabled ? _('未接管') : _('Disabled');
		};
		renderStatus(data[0]);
		poll.add(() => L.resolveDefault(status(), null).then(renderStatus), 10);

		const row = (label, value) => E('tr', { class: 'tr' }, [
			E('th', {
				class: 'th', scope: 'row',
				style: 'color:var(--fm-text, CanvasText); opacity:1; text-transform:none; letter-spacing:normal; font-size:inherit'
			}, label),
			E('td', { class: 'td' }, value)
		]);
		return E('div', {}, [E('h2', {}, _('exray overview')),
			E('div', { class: 'cbi-page-actions' }, (uci.get('exray','main','enabled') === '1' ? ['start', 'stop', 'restart', 'check', 'subscription_update'] : ['check', 'subscription_update']).map(method =>
				E('button', { class: 'cbi-button', type: 'button',
					click: ui.createHandlerFn(this, async () => {
						if (method === 'subscription_update' && !uci.get('exray','main','subscription_url') && !uci.sections('exray','subscription').length) {
                            ui.addNotification(null, E('p', {}, [
                                _('Save a subscription URL first.'), ' ',
                                E('a', {href:L.url('admin','services','exray','nodes','subscriptions')}, _('Subscriptions'))
                            ]));
                            return;
                        }
                        let result;
						try {
							result = method === 'subscription_update' ? await subscription.update()
								: await rpc.declare({object: 'luci.exray', method, reject: true})();
						} catch (error) {
							ui.addNotification(null, E('p', {}, error.message));
							return;
						}
						ui.addNotification(null, E('p', {}, result.success ? _('Command completed') : ({check:_('Configuration validation failed.'),start:_('Service start failed.'),restart:_('Service restart failed.'),stop:_('Service stop failed.'),subscription_update:_('Subscription update failed.')})[method]));
						renderStatus(await status());
					})
				}, {start: _('Start'), stop: _('Stop'), restart: _('Restart'), check: _('Check configuration'), subscription_update: _('Update subscription')}[method]))),
			E('div', { class: 'cbi-section' }, [
				E('table', { class: 'table' }, [
					row(_('exray service'), service),
					row('xray-rust', xray),
					row('GeoSite', geosite),
					row('GeoIP', geoip),
					row(_('eBPF 接管'), ebpfState),
					row(_('Saved service setting'), uci.get('exray', 'main', 'enabled') === '1' ?
						_('Enabled') : _('Disabled'))
				])
			])
            ,await map.render()
        ]);
    }
});
