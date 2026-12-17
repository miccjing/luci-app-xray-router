'use strict';
'require view';
'require form';
'require rpc';
'require ui';
'require uci';

const status = rpc.declare({object:'luci.xray-router', method:'status', expect:{'':{}}});
const localMinute = rpc.declare({object:'luci.xray-router', method:'local_minute', expect:{minute:''}});
const list = rpc.declare({object:'luci.xray-router', method:'node_list', expect:{'':{nodes:[]}}});
const getNode = rpc.declare({object:'luci.xray-router', method:'node_get', params:['node'], expect:{'':{}}});
const testNode = rpc.declare({object:'luci.xray-router', method:'node_test', params:['node'], expect:{'':{}}});
const pingNode = rpc.declare({object:'luci.xray-router', method:'node_ping', params:['node'], expect:{'':{}}});
const importNodes = rpc.declare({object:'luci.xray-router', method:'node_import', params:['content'], expect:{'':{}}});
const nodeSection = id => id.startsWith('@') ? id.slice(1).replace(':', '_') : id;
const chainOf = value => (value || '').split(/\s+/).filter(Boolean);
const frontProxyOf = id => uci.get('xray-router', nodeSection(id), 'front_proxy') || '';
const canUseFrontProxy = protocol => ['vless','vmess','trojan','shadowsocks','socks','http'].includes(protocol);
const protocols = ['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'wireguard', 'hysteria', 'masque'];

// Both the node table and the member editor use the same selection rules.
function groupSelector(showOnly = false) {
	const groups = [];
	const all = E('input', {type:'checkbox', 'aria-label':_('全选')});
	const count = E('span', {'aria-live':'polite'});
	function mark(box, n, total) {
		box.disabled = total === 0;
		box.checked = total > 0 && n === total;
		box.indeterminate = n > 0 && n < total;
	}
	function sync() {
		let selected = 0, total = 0;
		for (const group of groups) {
			const n = group.items.filter(input => input.checked).length;
			mark(group.box, n, group.items.length);
			if (group.only) group.only.disabled = !group.items.length;
			group.count.textContent = n + ' / ' + group.items.length;
			selected += n;
			total += group.items.length;
		}
		mark(all, selected, total);
		count.textContent = _('已选 %d / %d').format(selected, total);
	}
	function change(target, checked, exclusive = false) {
		for (const group of groups) {
			if (target && group !== target && !exclusive) continue;
			for (const input of group.items) input.checked = checked && (!target || group === target);
		}
		sync();
	}
	all.addEventListener('change', () => change(null, all.checked));
	function add(name, items) {
		const box = E('input', {type:'checkbox', 'aria-label':_('选择分组') + ' ' + name});
		const only = showOnly ? E('button', {type:'button', class:'cbi-button'}, _('只选本组')) : null;
		const group = {box, only, items, count:E('small', {})};
		groups.push(group);
		for (const input of items) input.addEventListener('change', sync);
		box.addEventListener('change', () => change(group, box.checked));
		if (only) only.addEventListener('click', () => change(group, true, true));
		return E('div', {style:'display:flex;align-items:center;flex-wrap:wrap;gap:.65em;padding:.3em 0'}, [
			box, E('strong', {style:'overflow-wrap:anywhere'}, name), group.count, ...(only ? [only] : [])
		]);
	}
	return {all, count, add, sync};
}

return view.extend({
	load() {
		return Promise.all([list(), uci.load('xray-router'), status().catch(() => ({}))]);
	},

	button(title, action) {
		return E('button', {type:'button', class:'cbi-button', click:ui.createHandlerFn(this, action)}, title);
	},

	async save() {
		await uci.save();
		ui.changes.apply(true);
	},

	async selectDefault(node) {
		const minute = await localMinute();
		if (!/^\d{11}$/.test(minute))
			throw new Error(_('无法读取路由器时间'));
		uci.set('xray-router', 'main', 'manual_node_minute', minute);
		if (node?.type === 'group') {
			uci.set('xray-router', 'main', 'group', node.id);
		} else {
			if (node) uci.set('xray-router', 'main', 'node', node.id);
			else uci.unset('xray-router', 'main', 'node');
			uci.unset('xray-router', 'main', 'group');
		}
		await uci.save();
		await ui.changes.init();
	},

	editor(entries, entry) {
		const isExistingGroup = entry?.type === 'group';
		const isExistingChain = !!entry?.chainMembers?.length;
		const currentFront = entry && !isExistingGroup ? frontProxyOf(entry.id) : '';
		const kinds = [];
		if (!isExistingGroup && !isExistingChain) kinds.push(E('option', {value:'node'}, 'Xray'));
		if (!entry || isExistingChain || currentFront) kinds.push(E('option', {value:'chain'}, _('链式代理')));
		if (!entry || isExistingGroup) kinds.push(E('option', {value:'group'}, _('Xray 负载均衡')));
		const kind = E('select', {class:'cbi-input-select', disabled:isExistingGroup || isExistingChain ? true : null}, kinds);
		if (currentFront) kind.value = 'chain';
		const label = E('input', {type:'text', value:entry?.label || '', required:true});
		const protocol = E('select', {class:'cbi-input-select'}, protocols.map(p => E('option', {value:p}, p)));
		const server = E('input', {type:'text'});
		const port = E('input', {type:'number', min:1, max:65535, value:443});
		const account = E('input', {type:'text'});
		const secret = E('input', {type:'password'});
		const cipher = E('select');
		const transport = E('select');
		const security = E('select');
		const encryptionMode = E('select', {}, [
			E('option', {value:'none'}, _('关闭')),
			E('option', {value:'custom'}, 'ML-KEM-768 + X25519')
		]);
		const encryption = E('input', {type:'text', placeholder:'mlkem768x25519plus.…', spellcheck:false});
		const endpoint = E('input', {type:'text', placeholder:'example.com:51820'});
		const peerKey = E('input', {type:'text'});
		const tunnelAddresses = E('input', {type:'text'});
		const allowedIPs = E('input', {type:'text'});
		const xhttpMode = E('select', {}, ['auto','packet-up','stream-up','stream-one']
			.map(value => E('option', {value}, value)));
		const serverName = E('input', {type:'text'});
		const path = E('input', {type:'text'});
		const host = E('input', {type:'text'});
		const fingerprint = E('input', {type:'text', placeholder:'chrome'});
		const publicKey = E('input', {type:'text'});
		const shortId = E('input', {type:'text', maxlength:16, spellcheck:false});
		const mldsa = E('input', {type:'text', spellcheck:false});
		const spider = E('input', {type:'text', placeholder:'/'});
		const alpn = E('input', {type:'text', placeholder:'h2, http/1.1'});
		const verifyName = E('input', {type:'text'});
		const certificatePin = E('input', {type:'text', spellcheck:false});
		const flow = E('select', {}, ['', 'xtls-rprx-vision', 'xtls-rprx-vision-udp443']
			.map(value => E('option', {value}, value || _('None'))));
		const json = E('textarea', {rows:12, style:'width:100%'}, entry?.outbound ? JSON.stringify(entry.outbound, null, 2) : '');
		const field = (title, input) => E('label', {
			class:'cbi-value',
			style:'margin:.4em 0'
		}, [E('span', {}, title), E('span', {style:'display:block'}, input)]);
		const section = (title, fields) => E('fieldset', {class:'cbi-section', style:'padding:.6em 0'}, [
			E('legend', {}, title), ...fields
		]);
		const accountField = field(_('用户名'), account);
		const secretTitle = E('span');
		const secretField = field(secretTitle, secret);
		const cipherField = field(_('加密方式'), cipher);
		const flowField = field('Flow', flow);
		const pathTitle = E('span');
		const pathField = field(pathTitle, path);
		const masqueHttp = E('select', {}, ['h3','h2'].map(value => E('option', {value}, value)));
		const masqueHttpField = field(_('MASQUE HTTP 版本'), masqueHttp);
		const hostField = field('Host', host);
		const sniField = field('SNI', serverName);
		const fingerprintField = field(_('指纹'), fingerprint);
		const publicKeyField = field(_('REALITY 公钥'), publicKey);
		const shortIdField = field(_('REALITY Short ID'), shortId);
		const serverField = field(_('服务器'), server);
		const portField = field(_('端口'), port);
		const encryptionModeField = field(_('VLESS 后量子加密'), encryptionMode);
		const encryptionField = field(_('VLESS 客户端加密串'), encryption);
		encryption.title = _('填写与服务器配置匹配的完整客户端 encryption 值');
		const realityOptions = [
			{input:mldsa, key:'mldsa65Verify', row:field(_('REALITY ML-DSA-65 验证公钥'), mldsa)},
			{input:spider, key:'spiderX', row:field(_('REALITY 初始路径'), spider)}
		];
		const tlsOptions = [
			{input:alpn, key:'alpn', row:field(_('TLS ALPN（逗号分隔）'), alpn)},
			{input:verifyName, key:'verifyPeerCertByName', row:field(_('TLS 证书校验名称'), verifyName)},
			{input:certificatePin, key:'pinnedPeerCertSha256', row:field(_('TLS 证书 SHA-256 指纹'), certificatePin)}
		];
		const modeField = field(_('XHTTP 模式'), xhttpMode);
		const wireguardFields = section('WireGuard', [
			field(_('对端地址和端口'), endpoint), field(_('对端公钥'), peerKey),
			field(_('隧道地址（逗号分隔）'), tunnelAddresses),
			field(_('允许的 IP 网段（逗号分隔）'), allowedIPs)
		]);
		const transportField = field(_('传输'), transport);
		const securityField = field(_('传输安全'), security);
		const streamFields = section(_('传输与安全'), [transportField, pathField, hostField, modeField,
			securityField, masqueHttpField, sniField, fingerprintField, publicKeyField, shortIdField,
			...realityOptions.map(option => option.row), ...tlsOptions.map(option => option.row)]);
		const validFront = id => {
			const seen = new Set([entry?.id]);
			while (id) {
				if (seen.has(id) || seen.size >= 8 || !entries.some(node => node.type === 'node' && node.id === id))
					return false;
				seen.add(id);
				id = frontProxyOf(id);
			}
			return true;
		};
		const frontProxy = E('select', {}, [
			E('option', {value:''}, _('None')),
			...entries.filter(node => node.type === 'node' && !node.chainMembers?.length && validFront(node.id))
				.map(node => E('option', {value:node.id}, node.label || node.id))
		]);
		const frontProxyField = field(_('前置代理'), frontProxy);
		const basic = E('div', {}, [
			section(_('连接'), [field(_('协议'), protocol), serverField, portField]),
			section(_('认证'), [accountField, secretField, cipherField, encryptionModeField, encryptionField, flowField]),
			wireguardFields, streamFields
		]);
		const orderedMembers = [...(entry?.chainMembers || [])];
		const availableMembers = entries.filter(node => node.type === 'node' && node.id !== entry?.id &&
			!node.chainMembers?.length && !frontProxyOf(node.id));
		const chainList = E('div', {style:'max-height:16em;overflow:auto'});
		const availableList = E('div', {style:'max-height:16em;overflow:auto'});
		const chainFields = E('div', {}, [
			field(_('可用节点'), availableList),
			field(_('链路顺序（首跳 → 出口）'), chainList)
		]);
		const refreshChain = () => {
			chainList.replaceChildren(...orderedMembers.map((id, index) => {
				const move = direction => {
					const destination = index + direction;
					[orderedMembers[index], orderedMembers[destination]] = [orderedMembers[destination], id];
					refreshChain();
				};
				const name = availableMembers.find(node => node.id === id)?.label || id;
				return E('div', {}, [
					E('span', {style:'margin-inline-end:.5em'}, name),
					E('button', {type:'button', disabled:index === 0 || null, 'aria-label':_('上移'),
						click:() => move(-1)}, '↑'),
					E('button', {type:'button', disabled:index === orderedMembers.length - 1 || null, 'aria-label':_('下移'),
						click:() => move(1)}, '↓'),
					this.button(_('移除'), () => { orderedMembers.splice(index, 1); refreshChain(); })
				]);
			}));
			availableList.replaceChildren(...availableMembers.map(node => {
				const input = E('input', {type:'checkbox'});
				input.checked = orderedMembers.includes(node.id);
				input.addEventListener('change', () => {
					if (input.checked) orderedMembers.push(node.id);
					else orderedMembers.splice(orderedMembers.indexOf(node.id), 1);
					refreshChain();
				});
				return field(node.label || node.id, input);
			}));
		};
		refreshChain();
		const memberOptions = entries.filter(n => n.type === 'node').map(n => {
			const input = E('input', {type:'checkbox', value:n.id});
			input.checked = entry?.members?.includes(n.id) || false;
			return {input, group:n.group || 'default', label:field(n.label || n.id, input)};
		});
		const picker = groupSelector(true);
		const byGroup = new Map();
		for (const option of memberOptions) {
			if (!byGroup.has(option.group)) byGroup.set(option.group, []);
			byGroup.get(option.group).push(option);
		}
		const rows = [];
		for (const [name, options] of byGroup)
			rows.push(picker.add(name, options.map(o => o.input)), ...options.map(o => o.label));
		picker.sync();
		const members = E('div', {}, [
			E('label', {}, [picker.all, ' ', _('全选'), ' ', picker.count]),
			E('div', {style:'max-height:20em;overflow:auto'}, rows)
		]);
		const strategy = E('select', {}, [
			E('option',{value:'roundRobin'},_('Round robin')),
			E('option',{value:'random'},_('Random')),
			E('option',{value:'leastPing'},_('Lowest latency')),
			E('option',{value:'leastLoad'},_('最稳定节点'))
		]);
		strategy.value = entry?.strategy || 'roundRobin';
		const groupFields = E('div', {}, [field(_('Member nodes'), members), field(_('Strategy'), strategy)]);
		const jsonStatus = E('p', {class:'cbi-value-description'});
		const jsonDetails = E('details', {open:true, style:'margin:.6em 0'}, [
			E('summary', {}, _('Xray 出站 JSON')), json
		]);
		const nodeFields = E('div', {}, [basic, jsonDetails, jsonStatus]);
		const changed = new Set();
		let original = null;
		const aliases = {raw:'tcp', websocket:'ws', splithttp:'xhttp', mkcp:'kcp'};
		const networkOf = stream => stream.method || stream.network || 'tcp';
		const normalized = value => aliases[value] || value;
		const targetOf = settings => settings?.address != null ? settings :
			settings?.vnext?.[0] || settings?.servers?.[0];
		const transportKeys = {tcp:['rawSettings','tcpSettings'], xhttp:['xhttpSettings','splithttpSettings']};
		const transportKey = (network, stream) => {
			const keys = transportKeys[network] || [network + 'Settings'];
			return keys.find(key => stream[key] != null) || keys[0];
		};
		const splitList = value => value.split(',').map(item => item.trim()).filter(Boolean);
		const hasAccount = name => ['socks','http','masque'].includes(name);
		const hasEncryption = () => encryptionMode.value === 'custom';
		const vlessEncryption = () => {
			if (!hasEncryption()) return 'none';
			const value = encryption.value.trim();
			if (!value.startsWith('mlkem768x25519plus.'))
				throw new Error(_('请填写完整的 VLESS 后量子加密串'));
			return value;
		};
		const canUseFlow = () => protocol.value === 'vless' &&
			((transport.value === 'tcp' && security.value !== 'none') || hasEncryption());
		const saveSecurityOptions = (options, fields, onlyChanged = false) => {
			for (const {input, key, row} of fields) {
				if (row.style.display === 'none' || (onlyChanged && !changed.has(input))) continue;
				const value = input.value.trim();
				if (key === 'spiderX' && value && !value.startsWith('/'))
					throw new Error(_('REALITY 初始路径须以 / 开头'));
				if (value) options[key] = key === 'alpn' ? splitList(value) : value;
				else delete options[key];
			}
		};
		const replaceOptions = (select, choices, fallback) => {
			const current = select.value;
			select.replaceChildren(...choices.map(value => E('option', {value}, value)));
			select.value = choices.includes(current) ? current : fallback || choices[0] || '';
		};
		const optionValue = (select, value) => {
			if (![...select.options].some(option => option.value === value))
				select.appendChild(E('option', {value}, value));
			select.value = value;
		};
		if (currentFront) optionValue(frontProxy, currentFront);
		const showConfig = config => {
			original = config;
			changed.clear();
			const settings = config.settings || {};
			const stream = config.streamSettings || {};
			const target = targetOf(settings) || {};
			const user = target === settings ? target : target.users?.[0] || {};
			const network = normalized(networkOf(stream));
			const auth = stream[stream.security + 'Settings'] || {};
			const transportSettings = stream[transportKey(network, stream)] || {};
			optionValue(protocol, config.protocol || 'vless');
			optionValue(transport, network);
			optionValue(security, stream.security || 'none');
			server.value = target.address || '';
			port.value = target.port || '';
			account.value = (config.protocol === 'masque' ? transportSettings.user : user.user) || '';
			secret.value = user.id ?? user.pass ?? target.password ?? settings.secretKey ??
				transportSettings.auth ?? transportSettings.pass ?? '';
			optionValue(cipher, (config.protocol === 'vmess' ? user.security : target.method) ||
				(config.protocol === 'vmess' ? 'auto' : 'aes-128-gcm'));
			optionValue(flow, user.flow || '');
			optionValue(xhttpMode, transportSettings.mode || 'auto');
			encryption.value = user.encryption === 'none' ? '' : user.encryption || '';
			encryptionMode.value = encryption.value ? 'custom' : 'none';
			endpoint.value = settings.peers?.[0]?.endpoint || '';
			peerKey.value = settings.peers?.[0]?.publicKey || '';
			tunnelAddresses.value = settings.address instanceof Array ? settings.address.join(', ') : '';
			allowedIPs.value = settings.peers?.[0]?.allowedIPs?.join(', ') || '';
			path.value = transportSettings.serviceName ?? transportSettings.path ?? '';
			host.value = transportSettings.authority ?? transportSettings.host ?? transportSettings.headers?.Host ?? '';
			serverName.value = auth.serverName || '';
			fingerprint.value = auth.fingerprint || '';
			publicKey.value = auth.password ?? auth.publicKey ?? '';
			shortId.value = auth.shortId || '';
			for (const {input, key} of [...realityOptions, ...tlsOptions]) {
				const value = auth[key];
				input.value = Array.isArray(value) ? value.join(', ') : value ?? '';
			}
			masqueHttp.value = auth.alpn?.includes('h2') && !auth.alpn.includes('h3') ? 'h2' : 'h3';
		};
		if (entry?.outbound) showConfig(entry.outbound);

		const editOutbound = () => {
			if (!changed.size) return original;
			if (changed.has(server) && !server.value.trim()) throw new Error(_('请输入服务器地址'));
			if (changed.has(port) && (!Number.isInteger(Number(port.value)) || Number(port.value) < 1 || Number(port.value) > 65535))
				throw new Error(_('请输入有效端口'));
			const config = JSON.parse(JSON.stringify(original));
			const name = config.protocol;
			const target = targetOf(config.settings);
			const sync = (input, owner, key, transform = value => value.trim()) => {
				if (changed.has(input) && !input.closest('label')?.style.getPropertyValue('display'))
					owner[key] = transform(input.value);
			};
			if (name === 'wireguard') {
				sync(secret, config.settings, 'secretKey');
				sync(tunnelAddresses, config.settings, 'address', splitList);
				const peer = config.settings.peers[0];
				sync(endpoint, peer, 'endpoint');
				sync(peerKey, peer, 'publicKey');
				sync(allowedIPs, peer, 'allowedIPs', splitList);
				return config;
			}
			sync(server, target, 'address');
			sync(port, target, 'port', Number);
			if (name === 'vless' || name === 'vmess') {
				const user = target === config.settings ? target : target.users[0];
				sync(secret, user, 'id');
				if (name === 'vmess') sync(cipher, user, 'security');
				if (name === 'vless') {
					if (changed.has(encryptionMode) || changed.has(encryption)) user.encryption = vlessEncryption();
					sync(flow, user, 'flow');
					if ([transport, security, encryption, encryptionMode].some(input => changed.has(input)) && !canUseFlow())
						delete user.flow;
				}
			} else if (name === 'socks' || name === 'http') {
				if (changed.has(account) && !account.value) {
					delete target.user;
					delete target.pass;
					delete target.users;
				} else if (target === config.settings) {
					sync(account, target, 'user');
					sync(secret, target, 'pass', value => value);
				} else if (changed.has(account) || changed.has(secret)) {
					const users = target.users ?? (target.users = []);
					if (!users.length) users.push({});
					sync(account, users[0], 'user');
					sync(secret, users[0], 'pass', value => value);
				}
			} else if (name === 'trojan' || name === 'shadowsocks') {
				sync(secret, target, 'password', value => value);
				sync(cipher, target, 'method');
			}
			const stream = config.streamSettings ?? (config.streamSettings = {});
			const network = transport.value;
			const storedNetwork = normalized(networkOf(stream));
			if (changed.has(transport) && storedNetwork !== network) {
				delete stream[transportKey(storedNetwork, stream)];
				stream[stream.method != null ? 'method' : 'network'] = network;
			}
			if (changed.has(security) && stream.security !== security.value) {
				delete stream[stream.security + 'Settings'];
				stream.security = security.value;
			}
			const key = transportKey(network, stream);
			const editedTransportField = [path, host, xhttpMode]
				.some(input => changed.has(input) && input.closest('label').style.display !== 'none');
			if (editedTransportField ||
				(changed.has(secret) && network === 'hysteria') ||
				([account, secret].some(input => changed.has(input)) && network === 'masque')) {
				const opts = stream[key] ?? (stream[key] = {});
				sync(path, opts, network === 'grpc' ? 'serviceName' : 'path');
				if (changed.has(host)) {
					if (network === 'ws' && opts.host == null && opts.headers?.Host != null)
						sync(host, opts.headers, 'Host');
					else sync(host, opts, network === 'grpc' ? 'authority' : 'host');
				}
				if (network === 'xhttp') sync(xhttpMode, opts, 'mode');
				if (network === 'hysteria') sync(secret, opts, 'auth', value => value);
				if (network === 'masque' && !opts.warp) {
					sync(account, opts, 'user');
					sync(secret, opts, 'pass', value => value);
				}
			}
			const mode = security.value;
			const extraSecurity = mode === 'tls' ? tlsOptions : realityOptions;
			if (mode !== 'none' && ([security, serverName, fingerprint, publicKey, shortId, masqueHttp]
				.some(input => changed.has(input)) || extraSecurity.some(({input}) => changed.has(input)))) {
				const opts = stream[mode + 'Settings'] ?? (stream[mode + 'Settings'] = {});
				sync(serverName, opts, 'serverName');
				sync(fingerprint, opts, 'fingerprint');
				saveSecurityOptions(opts, extraSecurity, true);
				if (network === 'masque' && changed.has(masqueHttp)) {
					opts.alpn = [masqueHttp.value];
					if (masqueHttp.value === 'h3') delete opts.fingerprint;
				}
				if (mode === 'reality' && changed.has(security)) {
					if (!serverName.value.trim() || !publicKey.value.trim())
						throw new Error(_('请填写 REALITY SNI 和公钥'));
					opts.serverName = serverName.value.trim();
					opts.publicKey = publicKey.value.trim();
					opts.shortId = shortId.value.trim();
					opts.fingerprint = fingerprint.value.trim() || 'chrome';
				}
				if (mode === 'reality') {
					sync(publicKey, opts, 'password' in opts ? 'password' : 'publicKey');
					sync(shortId, opts, 'shortId');
				}
			}
			return config;
		};

		const outbound = () => {
			const address = server.value.trim();
			const p = Number(port.value);
			const name = protocol.value;
			const password = secret.value;
			if (name === 'wireguard') {
				if (!password.trim() || !endpoint.value.trim() || !peerKey.value.trim())
					throw new Error(_('请填写 WireGuard 私钥、对端地址和公钥'));
				const peer = {endpoint:endpoint.value.trim(), publicKey:peerKey.value.trim()};
				const settings = {secretKey:password.trim(), peers:[peer]};
				if (tunnelAddresses.value.trim()) settings.address = splitList(tunnelAddresses.value);
				if (allowedIPs.value.trim()) peer.allowedIPs = splitList(allowedIPs.value);
				return {protocol:name, settings};
			}
			if (!address || !Number.isInteger(p) || p < 1 || p > 65535)
				throw new Error(_('请输入服务器地址和有效端口'));
			let settings;
			if (name === 'hysteria' || name === 'masque') {
				settings = {address, port:p};
				if (name === 'hysteria') settings.version = 2;
			} else if (name === 'vless' || name === 'vmess') {
				if (!password.trim()) throw new Error(_('请输入节点 ID'));
				const user = {id:password.trim()};
				if (name === 'vless') {
					user.encryption = vlessEncryption();
					if (canUseFlow() && flow.value) user.flow = flow.value;
				}
				else user.security = cipher.value;
				settings = {vnext:[{address, port:p, users:[user]}]};
			} else {
				const target = {address, port:p};
				if (name === 'trojan' || name === 'shadowsocks') {
					if (!password) throw new Error(_('请输入节点密码'));
					target.password = password;
					if (name === 'shadowsocks') target.method = cipher.value.trim();
				} else if (account.value) {
					if (!password) throw new Error(_('请输入节点密码'));
					target.users = [{user:account.value, pass:password}];
				}
				settings = {servers:[target]};
			}
			const result = {protocol:name, settings};
			const network = transport.value;
			const stream = {network, security:security.value};
			if (network === 'hysteria') {
				stream.hysteriaSettings = {version:2, auth:password};
			} else if (network === 'masque') {
				const opts = stream.masqueSettings = {};
				if (path.value.trim()) opts.path = path.value.trim();
				if (host.value.trim()) opts.host = host.value.trim();
				if (account.value) opts.user = account.value;
				if (password) opts.pass = password;
			} else if (network === 'grpc') {
				stream.grpcSettings = {serviceName:path.value.trim()};
				if (host.value.trim()) stream.grpcSettings.authority = host.value.trim();
			} else if (['ws','xhttp','httpupgrade'].includes(network)) {
				const opts = {path:path.value.trim() || '/'};
				if (host.value.trim()) opts.host = host.value.trim();
				if (network === 'xhttp') opts.mode = xhttpMode.value;
				stream[transportKey(network, stream)] = opts;
			}
			if (security.value === 'tls') {
				stream.tlsSettings = {serverName:serverName.value.trim() || address};
				if (network === 'masque') stream.tlsSettings.alpn = [masqueHttp.value];
				saveSecurityOptions(stream.tlsSettings, tlsOptions);
				if (fingerprintField.style.display !== 'none' && fingerprint.value.trim()) stream.tlsSettings.fingerprint = fingerprint.value.trim();
			} else if (security.value === 'reality') {
				if (!serverName.value.trim() || !publicKey.value.trim()) throw new Error(_('请填写 REALITY SNI 和公钥'));
				stream.realitySettings = {serverName:serverName.value.trim(), publicKey:publicKey.value.trim(),
					shortId:shortId.value.trim(), fingerprint:fingerprint.value.trim() || 'chrome'};
				saveSecurityOptions(stream.realitySettings, realityOptions);
			}
			result.streamSettings = stream;
			return result;
		};

		const display = (element, visible) => {
			if (visible) element.style.removeProperty('display');
			else element.style.setProperty('display', 'none', 'important');
		};
		const updateFields = () => {
			const isChain = kind.value === 'chain';
			const names = isChain && currentFront ? protocols.filter(canUseFrontProxy) : protocols;
			if (names.length !== protocol.options.length || names.some((name, index) => protocol.options[index]?.value !== name))
				replaceOptions(protocol, names);
			const name = protocol.value;
			const isGroup = kind.value === 'group';
			const wireguard = name === 'wireguard';
			const fixedTransport = ['hysteria','masque'].includes(name);
			const previousSecurity = security.value;
			const existingStream = original?.streamSettings || {};
			const existingWarp = existingStream.masqueSettings?.warp;
			const networks = wireguard ? [] : fixedTransport ? [name] : ['http','socks'].includes(name)
				? ['tcp'] : ['tcp','ws','grpc','xhttp','httpupgrade','kcp'];
			replaceOptions(transport, networks);
			const network = transport.value;
			const modes = wireguard ? [] : ['hysteria','masque'].includes(network) ? ['tls']
				: ['tcp','grpc','xhttp'].includes(network) && !['http','socks'].includes(name)
					? ['none','tls','reality'] : ['none','tls'];
			replaceOptions(security, modes, modes.includes('tls') && previousSecurity === 'reality' ? 'tls' : null);
			if (original && previousSecurity && previousSecurity !== security.value && changed.has(transport))
				changed.add(security);
			const ciphers = name === 'vmess' ? ['auto','aes-128-gcm','chacha20-poly1305'] : [
				'aes-128-gcm','aes-256-gcm','chacha20-ietf-poly1305','xchacha20-ietf-poly1305',
				'2022-blake3-aes-128-gcm','2022-blake3-aes-256-gcm','2022-blake3-chacha20-poly1305'
			];
			if (original && cipher.value && !ciphers.includes(cipher.value)) ciphers.push(cipher.value);
			replaceOptions(cipher, ciphers);
			const showBasic = !original || (wireguard ? Array.isArray(original.settings?.peers) && !!original.settings.peers[0] :
				!!targetOf(original.settings) && networks.includes(normalized(networkOf(existingStream))) &&
				(changed.has(transport) || changed.has(security) || modes.includes(existingStream.security || 'none')));
			display(groupFields, isGroup);
			display(nodeFields, !isGroup && (!isChain || !!currentFront));
			display(frontProxyField, isChain && !!currentFront);
			display(chainFields, isChain && !currentFront);
			display(basic, showBasic);
			if (!showBasic) jsonDetails.open = true;
			const usesNodeId = ['vless','vmess'].includes(name);
			secret.type = usesNodeId ? 'text' : 'password';
			secretTitle.textContent = usesNodeId ? _('节点 ID')
				: wireguard ? _('私钥') : _('密码');
			display(wireguardFields, wireguard);
			display(serverField, !wireguard);
			display(portField, !wireguard);
			display(streamFields, !wireguard);
			display(transportField, !fixedTransport && networks.length > 1);
			display(securityField, modes.length > 1);
			display(accountField, hasAccount(name) && !existingWarp);
			display(secretField, !existingWarp && (!['socks','http'].includes(name) || !!account.value));
			display(cipherField, ['vmess','shadowsocks'].includes(name));
			display(encryptionModeField, name === 'vless');
			display(encryptionField, name === 'vless' && hasEncryption());
			display(flowField, canUseFlow());
			pathTitle.textContent = network === 'grpc' ? _('服务名') : _('路径');
			display(pathField, ['ws','grpc','xhttp','httpupgrade','masque'].includes(network));
			display(hostField, ['ws','grpc','xhttp','httpupgrade','masque'].includes(network));
			display(modeField, network === 'xhttp');
			display(sniField, ['tls','reality'].includes(security.value));
			display(masqueHttpField, network === 'masque');
			display(fingerprintField, ['tls','reality'].includes(security.value) && network !== 'hysteria' &&
				(network !== 'masque' || masqueHttp.value === 'h2'));
			display(publicKeyField, security.value === 'reality');
			display(shortIdField, security.value === 'reality');
			for (const {row} of realityOptions) display(row, security.value === 'reality');
			for (const {key, row} of tlsOptions) display(row, security.value === 'tls' &&
				(key !== 'alpn' || !['hysteria','masque'].includes(network)));
		};
		let jsonEdited = false;
		const preview = event => {
			if (event.target === protocol) {
				original = null;
				changed.clear();
				account.value = '';
				secret.value = '';
				cipher.value = '';
				encryptionMode.value = 'none';
				encryption.value = '';
			}
			changed.add(event.target);
			if (original && event.target === transport) {
				const stream = original.streamSettings || {};
				const opts = stream[transportKey(transport.value, stream)] || {};
				path.value = opts.serviceName ?? opts.path ?? '';
				host.value = opts.authority ?? opts.host ?? opts.headers?.Host ?? '';
				optionValue(xhttpMode, opts.mode || 'auto');
				[path, host, xhttpMode].forEach(input => changed.delete(input));
			}
			updateFields();
			jsonEdited = false;
			try {
				json.value = JSON.stringify(original ? editOutbound() : outbound(), null, 2);
				jsonStatus.textContent = '';
			} catch (error) {
				jsonStatus.textContent = error.message;
			}
		};
		kind.addEventListener('change', () => {
			const previous = protocol.value;
			updateFields();
			if (protocol.value !== previous) preview({target:protocol});
		});
		basic.addEventListener('input', preview);
		json.addEventListener('input', () => { jsonEdited = true; });
		json.addEventListener('change', () => {
			try {
				const config = JSON.parse(json.value);
				if (!config || typeof config !== 'object' || Array.isArray(config))
					throw new Error(_('请输入有效的 Xray 出站配置'));
				showConfig(config);
				updateFields();
				jsonStatus.textContent = '';
			} catch (error) {
				jsonStatus.textContent = error.message;
			}
		});
		updateFields();

		ui.showModal(entry ? _('Edit') : _('添加'), [field(_('类型'), kind), frontProxyField, field(_('名称'), label),
			nodeFields, groupFields, chainFields, E('div', {class:'right'}, [
				this.button(_('Cancel'), () => ui.hideModal()),
				this.button(_('Save & Apply'), async () => {
					const name = label.value.trim();
					if (!name) throw new Error(_('请输入名称'));
					if (kind.value === 'group') {
						const selected = memberOptions.filter(option => option.input.checked).map(option => option.input.value);
						if (!selected.length || selected.length > 64) throw new Error(_('请选择 1 到 64 个节点'));
						const id = entry?.id || uci.add('xray-router', 'group');
						uci.set('xray-router', id, 'label', name);
						uci.set('xray-router', id, 'members', selected.join(' '));
						uci.set('xray-router', id, 'strategy', strategy.value);
					} else if (kind.value === 'chain' && !currentFront) {
						if (orderedMembers.length < 2 || orderedMembers.length > 8)
							throw new Error(_('请选择 2 到 8 个链路节点'));
						const nodes = orderedMembers.map(id => availableMembers.find(node => node.id === id));
						if (nodes.some(node => !node) || nodes.slice(1).some(node => !canUseFrontProxy(node.protocol)))
							throw new Error(_('请检查链路节点。WireGuard、Hysteria 和 MASQUE 仅可作为首跳'));
						const id = entry?.id || uci.add('xray-router', 'node');
						uci.set('xray-router', id, 'label', name);
						uci.set('xray-router', id, 'chain_members', orderedMembers.join(' '));
					} else {
						const config = jsonEdited ? JSON.parse(json.value) : original ? editOutbound() : outbound();
						if (!config || !protocols.includes(config.protocol) || !config.settings
							|| typeof config.settings !== 'object' || Array.isArray(config.settings) || config.proxySettings)
							throw new Error(_('请输入有效的 Xray 出站配置'));
						const upstream = kind.value === 'chain' ? frontProxy.value : '';
						if (kind.value === 'chain' && (!upstream || !canUseFrontProxy(config.protocol)))
							throw new Error(_('请选择前置代理和支持链式代理的协议'));
						if (upstream && config.streamSettings?.sockopt?.dialerProxy)
							throw new Error(_('前置代理与 JSON 中的 dialerProxy 冲突'));
						if (upstream && !validFront(upstream))
							throw new Error(_('前置代理不存在，或代理链包含循环或超过八个节点'));
						let id = entry?.id;
						if (id?.startsWith('@')) {
							id = nodeSection(id);
							if (!uci.get('xray-router', id)) uci.add('xray-router', 'node_override', id);
						} else if (!id) {
							id = uci.add('xray-router', 'node');
						}
						uci.set('xray-router', id, 'label', name);
						uci.set('xray-router', id, 'outbound', JSON.stringify(config));
						if (upstream) uci.set('xray-router', id, 'front_proxy', upstream);
						else uci.unset('xray-router', id, 'front_proxy');
					}
					await this.save();
				})
			])
		]);
	},

	async render(data) {
		const entries = [];
		for (const node of data[0].nodes || []) {
			const override = uci.get('xray-router', node.id.slice(1).replace(':', '_'), 'label');
			const displayName = override && override !== node.server ? override : node.label || override;
			entries.push({...node, type:'node', label:displayName || node.server || node.id});
		}
		for (const section of uci.sections('xray-router', 'node')) {
			const chainMembers = chainOf(section.chain_members);
			if (chainMembers.length) {
				entries.push({id:section['.name'], type:'node', label:section.label || section['.name'],
					protocol:_('链式代理'), chainMembers});
				continue;
			}
			let config;
			try { config = JSON.parse(section.outbound); } catch (_) {}
			entries.push({id:section['.name'], type:'node', label:section.label || section['.name'],
				server:config?.settings?.vnext?.[0]?.address || config?.settings?.servers?.[0]?.address ||
					(typeof config?.settings?.address === 'string' ? config.settings.address : config?.settings?.peers?.[0]?.endpoint),
				protocol:config?.protocol, outbound:config});
		}
		for (const group of uci.sections('xray-router', 'group')) {
			entries.push({id:group['.name'], type:'group', label:group.label || group['.name'],
				members:Array.isArray(group.members) ? group.members : (group.members || '').split(/\s+/).filter(Boolean),
				strategy:group.strategy});
		}
		const groups = new Map([['default', []]]);
		for (const entry of entries) {
			const group = entry.group || 'default';
			if (!groups.has(group)) groups.set(group, []);
			groups.get(group).push(entry);
		}
		const activeGroup = uci.get('xray-router','main','group');
		const activeNode = uci.get('xray-router','main','node');
		const frontReferences = new Set(['node','node_override'].flatMap(type =>
			uci.sections('xray-router', type).map(section => section.front_proxy)));
		const selection = new Map();
		const runs = new Map();
		const selected = () => Array.from(selection).filter(([, input]) => input.checked).map(([node]) => node);
		const runSelected = async mode => {
			const nodes = selected().filter(node => runs.has(node));
			if (!nodes.length) throw new Error(_('请先勾选要测试的节点'));
			for (const node of nodes) await runs.get(node)[mode]();
		};
		const picker = groupSelector();
		const selectAll = picker.all;
		const remove = nodes => {
			if (!nodes.length) throw new Error(_('请先勾选要删除的节点'));
			ui.showModal(_('删除节点'), [E('p', {}, _('删除 %d 个选中条目？').format(nodes.length)),
				this.button(_('Cancel'), () => ui.hideModal()),
				this.button(_('Delete'), async () => {
					const excluded = new Set((uci.get('xray-router','main','hidden_nodes') || '').split(/\s+/).filter(Boolean));
					for (const node of nodes) {
						if (node.id.startsWith('@')) excluded.add(node.id);
						else uci.remove('xray-router', node.id);
					}
					uci.set('xray-router','main','hidden_nodes',Array.from(excluded).join(' '));
					await this.save();
				})]);
		};
		const body = [];
		for (const [name, nodes] of groups) {
			if (!nodes.length) continue;
			const header = E('th', {class:'th', colspan:5, scope:'rowgroup'});
			body.push(E('tr', {class:'tr'}, header));
			for (const node of nodes) {
				const isGroup = node.type === 'group';
				const active = isGroup ? node.id === data[2].active_group : node.id === data[2].active_node;
				const actions = [];
				const edit = this.button(_('Edit'), async () => {
					if (!isGroup && !node.chainMembers?.length && !node.outbound) {
						node.outbound = await getNode(node.id);
						if (!node.outbound.protocol) throw new Error(_('无法读取节点'));
					}
					this.editor(entries, node);
				});
				if (!isGroup) {
					const resultButton = (title, test) => {
						const result = E('span', {'aria-live':'polite', style:'margin-inline:.35em'});
						let pending;
						const run = () => pending ??= (async () => {
							result.textContent = _('测试中…');
							try {
								const reply = await test(node.id);
								result.textContent = reply.success ?
									(reply.latency_ms == null ? _('成功') : '%s ms'.format(reply.latency_ms)) : _('失败');
							} catch (_) {
								result.textContent = _('失败');
							}
						})().finally(() => { pending = null; });
						return {run, element:E('span', {}, [this.button(title, run), result])};
					};
					const ping = resultButton(_('Ping'), pingNode);
					const connection = resultButton(_('真实连接'), testNode);
					runs.set(node, {ping:ping.run, connection:connection.run});
					actions.push(ping.element, connection.element);
				}
				if (!active || data[2].scheduled)
					actions.push(this.button(_('设为默认'), () => this.selectDefault(node)));
				else actions.push(this.button(_('取消默认'), () => {
					ui.showModal(_('取消默认'), [
						E('p', {}, _('取消后，跟随默认节点的分流和 DNS 规则会直接连接。')),
						this.button(_('Cancel'), () => ui.hideModal()),
						this.button(_('取消默认'), async () => {
							ui.hideModal();
							await this.selectDefault(null);
						})
					]);
				}));
				const scheduled = uci.sections('xray-router', 'node_schedule').some(rule => rule.node === node.id);
				const usedAsFront = frontReferences.has(node.id) || entries.some(item => item.chainMembers?.includes(node.id));
				const referenced = entries.some(item => item.members?.includes(node.id)) ||
					uci.sections('xray-router', 'rule').some(rule => rule.action === 'node:' + node.id) ||
					uci.sections('xray-router', 'dns_rule').some(rule => rule.path === 'node:' + node.id);
				actions.push(edit);
				const savedDefault = isGroup ? node.id === activeGroup : !activeGroup && node.id === activeNode;
				node.removable = !active && !savedDefault && !scheduled && !referenced && !usedAsFront;
				if (!isGroup || node.removable) {
					const checkbox = E('input', {type:'checkbox', 'aria-label':node.label});
					selection.set(node, checkbox);
				}
				if (node.removable) {
					actions.push(this.button(_('Delete'), () => remove([node])));
				} else {
					const reasons = [];
					if (active) reasons.push(_('当前生效'));
					if (savedDefault) reasons.push(_('已保存为默认'));
					if (scheduled) reasons.push(_('被定时任务引用'));
					if (usedAsFront) reasons.push(_('被用作前置代理'));
					if (referenced) reasons.push(_('被规则或分组引用'));
					actions.push(E('button', {type:'button', class:'cbi-button', disabled:true, title:reasons.join(' · ')}, _('Delete')));
				}
				if (active)
					actions.push(E('span', {class:'cbi-value-description'}, ' · ' + _('使用中')));
				const checkbox = selection.get(node);

				const members = isGroup ? node.members : node.chainMembers;
				const address = members ? members.map(id => entries.find(item => item.id === id)?.label || id)
					.join(isGroup ? '、' : ' → ') : node.server;
				body.push(E('tr', {class:'tr'}, [E('td',{class:'td'},checkbox), E('td',{class:'td'},[
					E('span', {title:node.label, style:'display:inline-block;max-width:min(24ch,35vw);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:middle'}, node.label),
					active ? ' · ' + _('Default') : ''
				]),
					E('td',{class:'td',style:'overflow-wrap:anywhere'},address || '—'),
					E('td',{class:'td'},isGroup ? _('Xray 负载均衡') : node.protocol || '—'),
					E('td',{class:'td'},actions)]));
			}
			header.appendChild(picker.add(name, nodes.map(node => selection.get(node)).filter(Boolean)));
		}
		picker.sync();
		const map = new form.Map('xray-router');
		const main = map.section(form.NamedSection,'main','settings');
		const bootstrapEnabled = main.option(form.Flag, 'bootstrap_enabled', _('启用引导 DNS'),
			_('连接代理节点前，用指定的 DNS 解析节点域名。关闭后使用系统 DNS，填写 IP 的节点无需解析。'));
		bootstrapEnabled.default = '1';
		bootstrapEnabled.rmempty = false;
		const bootstrap = main.option(form.Value, 'bootstrap_dns', _('引导 DNS（UDP 或 TCP）'));
		bootstrap.default = 'udp://223.5.5.5:53';
		bootstrap.depends('bootstrap_enabled', '1');
		bootstrap.retain = true;

		return E('div',{}, [await map.render(), E('div',{class:'cbi-section'},[
			this.button(_('添加'), () => this.editor(entries)),
			picker.count, ' ', this.button(_('Ping'), () => runSelected('ping')),
			this.button(_('真实连接'), () => runSelected('connection')),
			this.button(_('删除'), () => remove(selected().filter(node => node.removable))),
			this.button(_('Import nodes'), () => {
				const input = E('textarea',{rows:12,style:'width:100%'});
				ui.showModal(_('Import nodes'), [input,this.button(_('Cancel'), () => ui.hideModal()),
					this.button(_('Import'), async () => {
						const result = await importNodes(input.value);
						if (!result.success) throw new Error(_('Import rejected. Existing nodes were retained.'));
						window.location.reload();
					})]);
			}),
			E('table',{class:'table cbi-section-table'},[
				E('thead',{},E('tr',{class:'tr'},[selectAll,_('Name'),_('Server'),_('Protocol'),_('Actions')].map(title => E('th',{class:'th'},title)))),
				E('tbody',{},body)
			])
		])]);
	}
});
