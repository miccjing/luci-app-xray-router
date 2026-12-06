'use strict';
'require view';
'require rpc';
'require poll';

const readLogs = rpc.declare({
    object: 'luci.xray-router',
    method: 'logs',
    expect: { '': {} }
});

const eventLabels = {
    service_started: _('Service started'),
    service_stopped: _('Service stopped'),
    configuration_check_failed: _('Configuration check failed'),
    scheduled_node_switched: _('Scheduled node switched'),
    scheduled_node_switch_failed: _('Scheduled node switch failed'),
    service_failed: _('Service failed'),
    xray_exited: _('Xray exited'),
    dns_exited: _('DNS exited'),
    subscription_updated: _('Subscription updated'),
    subscription_update_failed: _('Subscription update failed'),
    configuration_rolled_back: _('Configuration rolled back')
};

return view.extend({
    render() {
        const events = E('tbody');
        const core = E('pre', {
            style: 'white-space:pre-wrap;overflow-wrap:anywhere;max-height:48vh;overflow:auto;margin-top:0.75rem'
        }, _('Loading...'));
        const filter = E('input', {
            class: 'cbi-input-text', type: 'search', placeholder: _('Filter core logs'),
            'aria-label': _('Filter core logs')
        });
        let lines = [];
        function renderCore() {
            const query = filter.value.trim().toLowerCase();
            const matches = lines.filter(line => line.toLowerCase().includes(query));
            core.textContent = matches.join('\n') || (query && lines.length
                ? _('No matching core logs') : _('The core has not emitted any logs yet.'));
        }
        filter.addEventListener('input', renderCore);

        const update = async () => {
            try {
                const data = await readLogs();
                if (!Array.isArray(data.events) || !Array.isArray(data.core))
                    throw new Error('Invalid log response');
                const rows = data.events.slice().reverse().map(entry => E('tr', { class: 'tr' }, [
                    E('td', { class: 'td' }, new Date(entry.time * 1000).toLocaleString()),
                    E('td', { class: 'td' }, eventLabels[entry.event] || String(entry.event)),
                    E('td', { class: 'td', style: 'overflow-wrap:anywhere' }, entry.detail || '')
                ]));
                if (!rows.length)
                    rows.push(E('tr', { class: 'tr' }, E('td', { class: 'td', colspan: 3 }, _('No service events'))));
                events.replaceChildren(...rows);
                lines = data.core.filter(line => typeof line === 'string');
                renderCore();
            } catch (_) {
                core.textContent = _('Data unavailable');
            }
        };

        poll.add(update, 5);
        update();
        return E('div', { class: 'cbi-map' }, [
            E('h2', {}, _('Logs')),
            E('h3', {}, _('Service events')),
            E('table', { class: 'table' }, [
                E('thead', {}, E('tr', { class: 'tr table-titles' }, [
                    E('th', { class: 'th' }, _('Time')),
                    E('th', { class: 'th' }, _('Event')),
                    E('th', { class: 'th' }, _('Details'))
                ])),
                events
            ]),
            E('h3', {}, _('Core logs')),
            E('div', { class: 'cbi-section-actions' }, [
                filter,
                E('button', { class: 'btn cbi-button', type: 'button', click: update }, _('Refresh'))
            ]),
            core
        ]);
    },
    handleSave: null,
    handleSaveApply: null,
    handleReset: null
});
