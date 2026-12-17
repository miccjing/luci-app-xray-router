'use strict';
'require view';
'require rpc';
'require poll';
'require dom';
const query = rpc.declare({object: 'luci.xray-router', method: 'statistics', expect: {'': {}}});
const number = new Intl.NumberFormat(undefined, {maximumFractionDigits: 2});

function formatQuantity(value, unit) {
	if (typeof value !== 'number' || !Number.isFinite(value))
		return '—';

	return _('%s %s').format(number.format(value), unit);
}

function formatTraffic(value, rate) {
	if (typeof value !== 'number' || !Number.isFinite(value))
		return '—';

	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
	let index = 0;
	while (value >= 1024 && index < units.length - 1) {
		value /= 1024;
		index++;
	}
	return formatQuantity(value, units[index] + (rate ? '/s' : ''));
}

return view.extend({
	render() {
		const table = E('table', {class: 'table'});
		const dnsPaths = E('table', {class: 'table', style: 'white-space:nowrap;width:max-content;min-width:100%'});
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
				E('tr', {class: 'tr'}, [E('th', {class: 'th', scope: 'row'}, label),
					E('td', {class: 'td'}, key.includes('_bytes') ? formatTraffic(data[key], key.endsWith('_per_second')) :
						formatQuantity(data[key], key.endsWith('_packets') ? _('包') : _('次')))])));
			const header = [_('规则'), _('DNS 上游'), _('出口'), _('已完成'), _('成功率'), _('慢响应切换'), _('超时'), _('通信错误'),
				_('无效响应'), _('异常应答'), _('最近响应码'), _('最近耗时')];
			const paths = Array.isArray(data.dns_paths) ? data.dns_paths : [];
			dom.content(dnsPaths, [
				E('thead', {}, E('tr', {class:'tr'}, header.map(label => E('th', {class:'th', scope:'col'}, label)))),
				E('tbody', {}, paths.length ? paths.map(path => E('tr', {class:'tr'},
					[path.rule == null ? '—' : String(path.rule) + (path.backup ? _('备') : _('主')), path.upstream, path.exit, formatQuantity(path.requests, _('次')),
                        path.requests ? (100 * (1 - path.failures / path.requests)).toFixed(1) + '%' : '—',
                        formatQuantity(path.slow || 0, _('次')), formatQuantity(path.timeouts, _('次')),
						formatQuantity(path.upstream_errors, _('次')), formatQuantity(path.invalid_responses, _('次')),
						formatQuantity(path.rejected || 0, _('次')), path.last_response_code || '—', path.requests ? formatQuantity(path.last_ms, 'ms') : '—']
						.map(value => E('td', {class:'td'}, String(value)))))
					: E('tr', {class:'tr'}, E('td', {class:'td', colspan:header.length}, _('暂无 DNS 上游请求记录'))))
			]);
		};
		poll.add(update, 5);
		update();
		const panel = content => E('div', {class: 'cbi-section-node xray-router-traffic-panel'}, content);
		return E('div', {class: 'cbi-map xray-router-traffic'}, [
			E('style', {}, `
				.xray-router-traffic-panel {
					color: var(--fm-text, CanvasText);
					overflow-x: auto;
					margin-bottom: 1rem;
				}
				.xray-router-traffic-panel .table { margin: 0; }
				.xray-router-traffic-panel .table :is(.th, .td) {
					color: inherit;
					opacity: 1;
					text-transform: none;
					letter-spacing: normal;
					font-size: inherit;
				}
				.xray-router-traffic-panel th[scope="row"] { font-weight: 500; }
				.xray-router-traffic-panel .td { font-variant-numeric: tabular-nums; }
			`),
			E('h2', {}, _('Statistics')),
			E('p', {}, _('代理流量按接管的 LAN 连接统计，包含上传和下载。')),
			panel(table), E('h3', {}, _('DNS 上游诊断')), panel(dnsPaths)
		]);
	},
	handleSave: null, handleSaveApply: null, handleReset: null
});
