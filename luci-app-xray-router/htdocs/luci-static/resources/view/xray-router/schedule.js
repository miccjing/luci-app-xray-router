'use strict';
'require view';
'require form';
'require uci';
'require xray-router.exits as exits';

return view.extend({
    load() { return exits.load(); },
    render(data) {
        const map = new form.Map('xray-router');
        const main = map.section(form.NamedSection, 'main', 'settings');
        const scheduleEnabled = main.option(form.Flag, 'node_schedule_enabled', _('启用定时切换节点'));
        scheduleEnabled.default = scheduleEnabled.disabled;
        const schedules = map.section(form.GridSection, 'node_schedule', _('定时切换节点'),
            _('每天按路由器本地时间执行。多个时段时使用最近到达的一条。手动选择立即生效，下一次定时切换会接管。切换会重启代理。'));
        schedules.anonymous = true;
        schedules.addremove = true;
        schedules.addbtntitle = _('添加定时切换');
        const time = schedules.option(form.Value, 'time', _('指定时间'));
        time.placeholder = '23:30';
        time.rmempty = false;
        time.validate = (id, value) => /^(?:[01][0-9]|2[0-3]):[0-5][0-9]$/.test(value) ||
            _('请输入 HH:MM 格式的时间');
        const scheduledNode = schedules.option(form.ListValue, 'node', _('节点'));
        scheduledNode.rmempty = false;
        const labels = new Map();
        for (const entry of data[1]) {
            const key = entry.id.slice(1).replace(':', '_');
            const override = uci.get('xray-router', key, 'label');
            const label = override && override !== entry.server ? override : entry.label || override;
            labels.set(entry.id, label || entry.server || entry.id);
        }
        for (const entry of uci.sections('xray-router', 'node'))
            labels.set(entry['.name'], entry.label || entry['.name']);
        for (const [id, label] of labels)
            scheduledNode.value(id, label);
        scheduledNode.textvalue = function(sectionId) {
            const id = this.cfgvalue(sectionId);
            return labels.get(id) || id;
        };
        return map.render();
    }
});
