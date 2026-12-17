'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require xray-router.orderedgrid as OrderedGrid';
'require xray-router.exits as exits';
'require xray-router.rulevalidation as rules';
const cacheStatus = rpc.declare({object:'luci.xray-router', method:'dns_cache_status', expect:{'':{}}});
const cacheClear = rpc.declare({object:'luci.xray-router', method:'dns_cache_clear', expect:{'':{}}});
return view.extend({
    load() { return Promise.all([exits.load(), cacheStatus().catch(() => ({}))]); },
    async render([data, current]) {
        const count = E('span', {'aria-live':'polite'});
        function show(result) {
            if (!result.success) {
                count.textContent = _('暂不可用');
                return;
            }
            const entries = _('%d / %d 条').format(result.entries, result.capacity);
            const hitRate = result.queries > 0
                ? (100 * Math.min(result.hits, result.queries) / result.queries).toFixed(1) + '%'
                : '—';
            count.textContent = entries + ' · ' + _('命中率') + ' ' + hitRate;
        }
        show(current);
        const controls = E('div', {class:'cbi-section'}, [
            E('strong', {}, _('DNS 缓存')), ' ', count, ' ',
            E('button', {type:'button', class:'cbi-button', click:ui.createHandlerFn(this, async () => {
                show(await cacheStatus());
            })}, _('刷新')),
            ' ',
            E('button', {type:'button', class:'cbi-button', click:ui.createHandlerFn(this, async () => {
                const result = await cacheClear();
                if (!result.success) throw new Error(_('清空 DNS 缓存失败。'));
                show(result);
                ui.addNotification(null, E('p', {}, _('已清空 %d 条 DNS 缓存。').format(result.removed)));
            })}, _('清空缓存'))
        ]);
        const map = new form.Map('xray-router');
        const settings = map.section(form.NamedSection, 'main', 'settings', '');
        const capacity = settings.option(form.Value, 'dns_cache_capacity', _('DNS 缓存容量'),
            _('最多保留的缓存条目数。填 0 可关闭缓存。'));
        capacity.default = '512';
        capacity.datatype = 'and(uinteger,range(0,8192))';
        const section = map.section(OrderedGrid.Section, 'dns_rule', _('DNS 分流规则'),
            _('从上到下匹配，使用首条命中规则的 DNS 上游和查询出口。'));
        section.hideColumnDescriptions = true;
        section.anonymous = true;
        section.addremove = true;
        section.sortable = true;
        section.addbtntitle = _('添加 DNS 规则');
        section.matchFields = ['domain'];
        const domains = section.option(form.DynamicList, 'domain', _('匹配域名（任一）'),
            _('与 Xray 路由格式一致。domain: 匹配域名及子域，full: 精确匹配，无前缀按关键字匹配。'));
        domains.placeholder = 'geosite:cn';
        domains.rmempty = false;
        domains.validate = (id, value) => rules.domain(value, true);
        const domainText = domains.textvalue;
        domains.textvalue = function(id) {
            return this.map.data.get('xray-router', id, 'match_all') === '1' ? 'any' : (this.cfgvalue(id) ? domainText.call(this, id) : '—');
        };
        const presets = new Set([
            'https://223.5.5.5/dns-query',
            'https://doh.pub/dns-query',
            'https://doh.360.cn/dns-query',
            'https://1.1.1.1/dns-query',
            'https://8.8.8.8/dns-query'
        ]);
        const server = section.option(form.ListValue, 'upstream', _('主 DNS'));
        const backup = section.option(form.ListValue, 'backup_upstream', _('备用 DNS'),
            _('Disabled 仅使用主 DNS。Local 通过本机 dnsmasq 查询，不走代理。公共 DNS 使用所选查询出口。'));
        for (const option of [server, backup]) {
            option.rmempty = true;
            if (option === backup) option.value('', 'Disabled');
            option.value('localhost', 'Local');
            for (const url of presets) option.value(url, url);
        }
        server.default = 'localhost';
        server.rmempty = false;
        server.validate = (id, value) => value === 'localhost' || presets.has(value) || _('请选择有效的 DNS 上游');
        server.modalonly = true;
        backup.modalonly = true;
        backup.depends({path:'block','!reverse':true});
        // GridSection clones fields into the dialog. Read its live values, not the table.
        server.onchange = function(ev, id) {
            this.map.lookupOption('backup_upstream', id)?.[0].triggerValidation(id);
        };
        backup.validate = function(id, value) {
            const second = String(value || '').trim();
            if (!second) return true;
            const primary = this.section.children.find(option => option.option === 'upstream');
            const first = String(primary.formvalue(id) ?? primary.cfgvalue(id) ?? '').trim();
            if ((first || 'localhost') === second) return _('备用 DNS 与主 DNS 不能相同');
            return primary.validate(id, second);
        };
        const mode = section.option(form.ListValue, 'dns_mode', _('双 DNS 策略'),
            _('智能模式优先使用近期稳定、响应快的上游，响应慢时再请求另一个。主备模式仅在主 DNS 失败或超时后切换。并发模式同时请求两个上游，使用最先返回的有效响应。'));
        mode.modalonly = true;
        mode.depends({path:'block','!reverse':true});
        mode.value('smart', _('智能'));
        mode.value('failover', _('主备'));
        mode.value('parallel', _('并发'));
        mode.default = 'smart';
        const preference = section.option(form.ListValue, 'answer_preference', _('DNS 返回偏好'),
            _('首选类型有地址时，另一类型返回空答案。首选类型没有地址时，照常返回另一类型。'));
        preference.value('default', _('默认'));
        preference.value('a', 'A');
        preference.value('aaaa', 'AAAA');
        preference.default = 'default';
        preference.depends({path:'block','!reverse':true});
        const path = section.option(form.ListValue, 'path', _('查询出口'));
        exits.populate(path, data[1]);
        server.depends({path:'block','!reverse':true});
        path.default = 'direct';
        path.rmempty = false;
        return E('div', {}, [controls, await map.render()]);
    }
});
