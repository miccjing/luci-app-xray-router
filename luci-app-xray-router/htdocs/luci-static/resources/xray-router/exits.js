'use strict';
'require baseclass';
'require rpc';
'require uci';
const listNodes = rpc.declare({object:'luci.xray-router', method:'node_list', expect:{nodes:[]}});

return baseclass.extend({
    load() { return Promise.all([uci.load('xray-router'), listNodes()]); },
    populate(option, nodes) {
        const nodesById = new Map();
        for (const entry of nodes) {
            const key = entry.id.slice(1).replace(':', '_');
            nodesById.set('node:' + entry.id, uci.get('xray-router', key, 'label') || entry.label || entry.server || entry.id);
        }
        for (const entry of uci.sections('xray-router', 'node'))
            nodesById.set('node:' + entry['.name'], entry.label || entry['.name']);
        const labels = new Map([
            ['proxy', _('跟随默认节点')],
            ['direct', 'direct'],
            ['block', 'block'],
            ...nodesById
        ]);
        for (const [id, label] of labels) option.value(id, label);
        option.textvalue = function(id) {
            const value = this.cfgvalue(id);
            return labels.get(value) || value;
        };
        option.default = 'direct';
    }
});
