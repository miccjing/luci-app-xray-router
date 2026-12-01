'use strict';
'require baseclass';
'require rpc';
'require uci';
const listNodes = rpc.declare({object:'luci.exray', method:'node_list', expect:{nodes:[]}});

return baseclass.extend({
    load() { return Promise.all([uci.load('exray'), listNodes()]); },
    populate(option, nodes) {
        const nodesById = new Map();
        for (const entry of nodes) {
            const key = entry.id.slice(1).replace(':', '_');
            nodesById.set('node:' + entry.id, uci.get('exray', key, 'label') || entry.label || entry.server || entry.id);
        }
        for (const entry of uci.sections('exray', 'node'))
            nodesById.set('node:' + entry['.name'], entry.label || entry['.name']);
        const labels = new Map([
            ['proxy', _('跟随默认节点')],
            ['direct', 'direct'],
            ['block', 'block'],
            ...nodesById
        ]);
        for (const [id, label] of labels) option.value(id, label);
        const cfgvalue = option.cfgvalue;
        const field = option.option;
        const sectionType = option.section.sectiontype;
        option.cfgvalue = function(id, ...args) {
            const value = cfgvalue.call(this, id, ...args);
            if (args.length) return value;
            if (value !== 'follow') return value;

            const fallback = this.map.data.sections('exray', sectionType).slice().reverse()
                .find(section => section.match_all === '1');
            return fallback?.[field] || 'direct';
        };
        option.textvalue = function(id) {
            const value = this.cfgvalue(id);
            return labels.get(value) || value;
        };
        option.default = 'direct';
    }
});
