'use strict';
'require baseclass';
'require validation';

function hostname(value) {
    const labels = value.replace(/\.$/, '').split('.');
    return value.length <= 254 && labels.every(label =>
        /^[\p{L}\p{N}_](?:[\p{L}\p{N}_-]{0,61}[\p{L}\p{N}_])?$/u.test(label));
}

return baseclass.extend({
    domain(value, dns) {
        if (Array.isArray(value)) return value.map(item => this.domain(item, dns)).find(result => result !== true) ?? true;
        const text = String(value ?? "").trim();
        if (!text) return true;
        const split = text.indexOf(':');
        const kind = split < 0 ? 'plain' : text.slice(0, split);
        const data = split < 0 ? text : text.slice(split + 1);
        if (data && !/\s/.test(data)) {
            if (kind === 'regexp') {
                if (!dns || !/\(\?(?:[=!]|<[=!])|\\[1-9]/.test(data)) {
                    try { new RegExp(data); return true; } catch (_) {}
                }
            } else if (kind === 'keyword' || (kind === 'plain' && !/^[*.]|[/?#]/.test(data)) ||
                       (kind === 'dotless' && !data.includes('.'))) {
                return true;
            } else if (['plain', 'full', 'domain'].includes(kind) && hostname(data)) {
                return true;
            } else if (!dns && kind === 'ext' && /^[\w.-]+:[\w-]+(?:@[\w-]+)*$/.test(data)) {
                return true;
            } else if (kind === 'geosite' && /^[\w-]+(?:@[\w-]+)*$/.test(data)) {
                return true;
            }
        }
        return _('域名条件格式错误，请检查域名、规则前缀或正则表达式。');
    },
    ip(value) {
        if (Array.isArray(value)) return value.map(item => this.ip(item)).find(result => result !== true) ?? true;
        const text = String(value ?? "").trim();
        if (!text || /^ext:[\w.-]+:!?[\w-]+$/.test(text) || /^any$/i.test(text) || /^geoip:!?[\w-]+$/.test(text)) return true;
        const [address, prefix, extra] = text.split('/');
        const ipv4 = validation.parseIPv4(address);
        const ipv6 = !ipv4 && validation.parseIPv6(address);
        if ((ipv4 || ipv6) && extra == null &&
            (prefix == null || (/^\d{1,3}$/.test(prefix) && +prefix <= (ipv4 ? 32 : 128))))
            return true;
        return _('请输入有效的 IPv4、IPv6、CIDR 或 GeoIP 分类。');
    },
    upstream(value, localPort) {
        const text = String(value ?? "").trim();
        if (!text || text === 'localhost') return true;
        const literal = text.replace(/^\[|\]$/g, '');
        if (validation.parseIPv4(literal) || validation.parseIPv6(literal)) return true;
        const socket = /^(\d+\.\d+\.\d+\.\d+|\[[^\]]+\]):(\d+)$/.exec(text);
        let url;
        try {
            if (/\s/.test(text)) throw new Error();
            url = new URL(socket ? 'tcp://' + text : text);
            if (!/^(udp|tcp|https|tls|quic|h3):$/.test(url.protocol) ||
                !url.hostname || url.username || url.password || url.hash || url.port === '0')
                throw new Error();
            const host = url.hostname.replace(/^\[|\]$/g, '');
            const ip = validation.parseIPv4(host) || validation.parseIPv6(host);
            if ((!ip && !hostname(host)) || (url.protocol === 'udp:' && !ip) ||
                (socket && (!ip || !url.port)))
                throw new Error();
            if (+url.port === +localPort && /^(?:127\.|::1$|localhost\.?$)/i.test(host))
                return _('DNS 上游不能指向 Xray Router 自己的监听端口。');
        } catch (_) {
            return _('DNS 上游地址无效。请填写完整地址，UDP 上游必须使用 IP。');
        }
        return true;
    }
});
