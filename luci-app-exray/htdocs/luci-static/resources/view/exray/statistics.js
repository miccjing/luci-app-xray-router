'use strict';
'require view';
'require rpc';
'require poll';
'require dom';
const query = rpc.declare({object: 'luci.exray', method: 'statistics', expect: {'': {}}});
return view.extend({
	render() {
		const table = E('table', {class: 'table'});
		const dnsPaths = E('table', {class: 'table'});
		const fields = {
			proxy_upload_bytes: _('Proxy upload bytes'), proxy_download_bytes: _('Proxy download bytes'),
			proxy_upload_bytes_per_second: _('Proxy upload bytes/s'), proxy_download_bytes_per_second: _('Proxy download bytes/s'),
			dns_cache_hits: _('DNS cache hits'),
			direct_packets: _('Direct packets'), direct_bytes: _('Direct bytes'),
			proxy_packets: _('Proxy packets'), proxy_bytes: _('Proxy bytes'),
			block_packets: _('Blocked packets'), block_bytes: _('Blocked bytes'),
			dns_queries: _('DNS queries'), dns_failures: _('DNS failures')
		};
		const update = async () => {
			const data = await L.resolveDefault(query(), {});
			dom.content(table, Object.entries(fields).map(([key, label]) =>
				E('tr', {class: 'tr'}, [E('th', {class: 'th'}, label),
					E('td', {class: 'td'}, data[key] == null ? '—' : String(data[key]))])));
			const header = [_('规则'), _('DNS 上游'), _('出口'), _('查询'), _('超时'), _('通信错误'),
				_('无效响应'), _('最近响应码'), _('最近耗时')];
			const paths = Array.isArray(data.dns_paths) ? data.dns_paths : [];
			dom.content(dnsPaths, [
				E('thead', {}, E('tr', {class:'tr'}, header.map(label => E('th', {class:'th', scope:'col'}, label)))),
				E('tbody', {}, paths.length ? paths.map(path => E('tr', {class:'tr'},
					[path.rule ?? '—', path.upstream, path.exit, path.requests, path.timeouts, path.upstream_errors,
						path.invalid_responses, path.last_response_code || '—', path.last_ms + ' ms']
						.map(value => E('td', {class:'td'}, String(value)))))
					: E('tr', {class:'tr'}, E('td', {class:'td', colspan:header.length}, _('暂无 DNS 上游请求记录'))))
			]);
		};
		poll.add(update, 5);
		update();
		return E('div', {class: 'cbi-map'}, [E('h2', {}, _('Statistics')),
			E('p', {}, _('Counters cover intercepted LAN ingress traffic since service start. They do not include return traffic.')), table, E('h3', {}, _('DNS 上游诊断')), dnsPaths]);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
