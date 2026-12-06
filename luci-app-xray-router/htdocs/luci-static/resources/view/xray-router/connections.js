'use strict';
'require view';
'require rpc';
'require poll';

const readConnections = rpc.declare({
	object: 'luci.xray-router',
	method: 'connections',
	reject: true
});

const actions = [_('Direct'), _('TUN'), _('Block')];
const states = ['—', 'SYN', _('Established'), _('Closing'), _('Closed')];

function endpoint(address, port) {
	if (!address)
		return '—';
	if (!port)
		return address;
	return (address.includes(':') ? '[' + address + ']' : address) + ':' + port;
}

function bytes(value) {
	if (value == null || !Number.isFinite(Number(value)))
		return '—';
	let size = Number(value);
	const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB'];
	let unit = 0;
	while (size >= 1024 && unit < units.length - 1) {
		size /= 1024;
		unit++;
	}
	return size.toLocaleString(undefined, { maximumFractionDigits: 1 }) + ' ' + units[unit];
}

return view.extend({
	render() {
		const body = E('tbody');
		const status = E('p', { role: 'status' }, _('Loading…'));
		const search = E('input', { type: 'search', class: 'cbi-input-text',
			placeholder: _('Filter by address, port or protocol'), 'aria-label': _('Filter by address, port or protocol') });
		let rows = null;
		function redraw() {
			const query = search.value.trim().toLowerCase();
			const filtered = (rows || []).filter(row => row.join(' ').toLowerCase().includes(query));
			body.replaceChildren(...filtered.map(row => E('tr', { class: 'tr' }, row.map((cell, i) =>
				E('td', { class: 'td', style: i < 2 ? 'overflow-wrap:anywhere' : 'white-space:nowrap' }, cell)
			))));
			if (rows)
				status.textContent = filtered.length ? _('%d of %d connections').format(filtered.length, rows.length) : _('No matching connections');
		}
		search.addEventListener('input', redraw);
		const update = async () => {
			try {
				const data = await readConnections();
				if (!data.available || !Array.isArray(data.connections))
					throw new Error('Connections unavailable');
				rows = data.connections.slice().sort((a, b) => Number(b.bytes || 0) - Number(a.bytes || 0)).map(row => [
					endpoint(row.source || row.src, row.source_port || row.sport),
					endpoint(row.destination || row.dst, row.destination_port || row.dport),
					({6: 'TCP', 17: 'UDP'})[row.protocol] || String(row.protocol || '—').toUpperCase(),
					actions[row.action] || '—', states[row.state] || '—',
					row.packets == null ? '—' : Number(row.packets).toLocaleString(), bytes(row.bytes)
				]);
				redraw();
			} catch (_) {
				status.textContent = _('Data unavailable');
			}
		};
		poll.add(update, 5);
		update();
		return E('div', { class: 'cbi-map' }, [
			E('h2', {}, _('Connections')),
			search, status,
			E('div', { style: 'overflow-x:auto' }, E('table', { class: 'table cbi-section-table' }, [
				E('thead', {}, E('tr', { class: 'tr table-titles' }, [
					_('Source'), _('Destination'), _('Protocol'), _('Action'), _('State'), _('Packets'), _('Bytes')
				].map(label => E('th', { class: 'th', scope: 'col' }, label)))),
				body
			]))
		]);
	},
	handleSave: null,
	handleSaveApply: null,
	handleReset: null
});
