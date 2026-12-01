'use strict';
'require view';
'require exray.config as exconfig';
return view.extend({
	render() {
		return exconfig.render(_('Advanced settings'),[
			['api_port',_('Local Xray API port'),'port','10809'],
			['mtu',_('TUN MTU'),'number','1500'],
			['socket_mark',_('Outbound socket mark (decimal)'),'number','0'],
			['loglevel',_('Xray log level'),'list','warning',
				[['warning','Warning'],['error','Error'],['info','Info'],['debug','Debug'],['none','None']]],
			['fail_open',_('Allow direct fallback after proxy failure'),'flag','0']
		]);
	}
});
