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
const protocols = ['vless', 'vmess', 'trojan', 'shadowsocks', 'socks', 'http', 'wireguard', 'hysteria', 'masque'];

return view.extend({
	load() {
		return Promise.all([list(), uci.load('xray-router'), status().catch(() => ({}))]);
	},

	button(title, action) {
		return E('button', {type:'button', class:'cbi-button', click:ui.createHandlerFn(this, action)}, title);
	},

	async save() {
		await uci.save();
		await uci.apply();
		window.location.reload();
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
		await this.save();
	},

	editor(entries, entry) {
		const kind = E('select', {class:'cbi-input-select', disabled:entry ? true : null}, [
			E('option', {value:'node'}, 'Xray'),
			E('option', {value:'group'}, _('Xray 负载均衡'))
		]);
		if (entry?.type === 'group') kind.value = 'group';
		const label = E('input', {type:'text', value:entry?.label || '', required:true});
		const protocol = E('select', {class:'cbi-input-select'}, protocols.slice(0, 6).map(p => E('option', {value:p}, p)));
		const server = E('input', {type:'text'});
		const port = E('input', {type:'number', min:1, max:65535, value:443});
		const account = E('input', {type:'text'});
		const secret = E('input', {type:'password'});
		const cipher = E('input', {type:'text', value:'aes-128-gcm'});
		const transport = E('select', {}, ['tcp','ws','grpc','xhttp','httpupgrade'].map(value => E('option', {value}, value)));
		const security = E('select', {}, ['none','tls','reality'].map(value => E('option', {value}, value)));
		const serverName = E('input', {type:'text'});
		const path = E('input', {type:'text'});
		const host = E('input', {type:'text'});
		const fingerprint = E('input', {type:'text', placeholder:'chrome'});
		const publicKey = E('input', {type:'text'});
		const shortId = E('input', {type:'text'});
		const flow = E('input', {type:'text', placeholder:'xtls-rprx-vision'});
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
		const pathField = field(_('路径 / 服务名'), path);
		const hostField = field('Host', host);
		const sniField = field('SNI', serverName);
		const fingerprintField = field(_('指纹'), fingerprint);
		const publicKeyField = field(_('REALITY 公钥'), publicKey);
		const shortIdField = field(_('REALITY Short ID'), shortId);
		const basic = E('div', {}, [
			section(_('连接'), [field(_('协议'), protocol), field(_('服务器'), server), field(_('端口'), port)]),
			section(_('认证'), [accountField, secretField, cipherField, flowField]),
			section(_('传输与安全'), [field(_('传输'), transport), pathField, hostField,
				field(_('传输安全'), security), sniField, fingerprintField, publicKeyField, shortIdField])
		]);
		const memberOptions = entries.filter(n => n.type === 'node').map(n => {
			const input = E('input', {type:'checkbox', value:n.id});
			input.checked = entry?.members?.includes(n.id) || false;
			return {input, label:field(n.label || n.id, input)};
		});
		const members = E('div', {style:'max-height:16em;overflow:auto'}, memberOptions.map(option => option.label));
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
		const common = protocols.slice(0, 6);
		const optionValue = (select, value) => {
			if (![...select.options].some(option => option.value === value))
				select.appendChild(E('option', {value}, value));
			select.value = value;
		};
		const showConfig = config => {
			original = config;
			changed.clear();
			const settings = config.settings || {};
			const stream = config.streamSettings || {};
			const target = settings.vnext?.[0] || settings.servers?.[0] || {};
			const user = target.users?.[0] || {};
			const network = stream.network || 'tcp';
			const auth = stream[stream.security + 'Settings'] || {};
			const transportSettings = stream[network + 'Settings'] || {};
			optionValue(protocol, config.protocol || 'vless');
			optionValue(transport, network);
			optionValue(security, stream.security || 'none');
			server.value = target.address || '';
			port.value = target.port || '';
			account.value = user.user || '';
			secret.value = user.id ?? user.pass ?? target.password ?? '';
			cipher.value = target.method || '';
			flow.value = user.flow || '';
			path.value = transportSettings.serviceName ?? transportSettings.path ?? '';
			host.value = transportSettings.headers?.Host ?? transportSettings.host ?? '';
			serverName.value = auth.serverName || '';
			fingerprint.value = auth.fingerprint || '';
			publicKey.value = auth.password ?? auth.publicKey ?? '';
			shortId.value = auth.shortId || '';
		};
		if (entry?.outbound) showConfig(entry.outbound);

		const editOutbound = () => {
			if (!changed.size) return original;
			if (changed.has(server) && !server.value.trim()) throw new Error(_('请输入服务器地址'));
			if (changed.has(port) && (!Number.isInteger(Number(port.value)) || Number(port.value) < 1 || Number(port.value) > 65535))
				throw new Error(_('请输入有效端口'));
			const config = JSON.parse(JSON.stringify(original));
			const name = config.protocol;
			const target = config.settings.vnext?.[0] || config.settings.servers?.[0];
			const sync = (input, owner, key, transform = value => value.trim()) => {
				if (changed.has(input)) owner[key] = transform(input.value);
			};
			sync(server, target, 'address');
			sync(port, target, 'port', Number);
			if (name === 'vless' || name === 'vmess') {
				sync(secret, target.users[0], 'id');
				sync(flow, target.users[0], 'flow');
			} else if (name === 'socks' || name === 'http') {
				if (changed.has(account) || changed.has(secret)) {
					const users = target.users ?? (target.users = []);
					if (!users.length) users.push({});
					sync(account, users[0], 'user');
					sync(secret, users[0], 'pass', value => value);
				}
			} else {
				sync(secret, target, 'password', value => value);
				sync(cipher, target, 'method');
			}
			const stream = config.streamSettings ?? (config.streamSettings = {});
			sync(transport, stream, 'network');
			sync(security, stream, 'security');
			const network = transport.value;
			if (changed.has(path) || changed.has(host)) {
				const opts = stream[network + 'Settings'] ?? (stream[network + 'Settings'] = {});
				sync(path, opts, network === 'grpc' ? 'serviceName' : 'path');
				if (changed.has(host)) {
					if (network === 'ws') sync(host, opts.headers ?? (opts.headers = {}), 'Host');
					else sync(host, opts, 'host');
				}
			}
			const mode = security.value;
			if (mode !== 'none' && [serverName, fingerprint, publicKey, shortId].some(input => changed.has(input))) {
				const opts = stream[mode + 'Settings'] ?? (stream[mode + 'Settings'] = {});
				sync(serverName, opts, 'serverName');
				sync(fingerprint, opts, 'fingerprint');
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
			const password = secret.value.trim();
			if (!address || !Number.isInteger(p) || p < 1 || p > 65535)
				throw new Error(_('请输入服务器地址和有效端口'));
			let settings;
			if (name === 'vless' || name === 'vmess') {
				if (!password) throw new Error(_('请输入节点 ID'));
				const user = {id:password};
				if (name === 'vless') {
					user.encryption = 'none';
					if (flow.value.trim()) user.flow = flow.value.trim();
				}
				else user.security = 'auto';
				settings = {vnext:[{address, port:p, users:[user]}]};
			} else {
				const target = {address, port:p};
				if (name === 'trojan' || name === 'shadowsocks') {
					if (!password) throw new Error(_('请输入节点密码'));
					target.password = password;
					if (name === 'shadowsocks') target.method = cipher.value.trim();
				} else if (account.value) {
					target.users = [{user:account.value, pass:secret.value}];
				}
				settings = {servers:[target]};
			}
			const result = {protocol:name, settings};
			const network = transport.value;
			const stream = {network, security:security.value};
			if (network === 'grpc') stream.grpcSettings = {serviceName:path.value.trim()};
			else if (network !== 'tcp') {
				const opts = {path:path.value.trim() || '/'};
				if (host.value.trim()) {
					if (network === 'ws') opts.headers = {Host:host.value.trim()};
					else opts.host = host.value.trim();
				}
				stream[network + 'Settings'] = opts;
			}
			if (security.value === 'tls') {
				stream.tlsSettings = {serverName:serverName.value.trim() || address};
				if (fingerprint.value.trim()) stream.tlsSettings.fingerprint = fingerprint.value.trim();
			} else if (security.value === 'reality') {
				if (!serverName.value.trim() || !publicKey.value.trim()) throw new Error(_('请填写 REALITY SNI 和公钥'));
				stream.realitySettings = {serverName:serverName.value.trim(), publicKey:publicKey.value.trim(),
					shortId:shortId.value.trim(), fingerprint:fingerprint.value.trim() || 'chrome'};
			}
			result.streamSettings = stream;
			return result;
		};

		const display = (element, visible) => {
			if (visible) element.style.removeProperty('display');
			else element.style.setProperty('display', 'none', 'important');
		};
		const updateFields = () => {
			const name = protocol.value;
			const isGroup = kind.value === 'group';
			const target = original?.settings?.vnext?.[0] || original?.settings?.servers?.[0];
			const showBasic = original === null || (common.includes(name) && !!target);
			display(groupFields, isGroup);
			display(nodeFields, !isGroup);
			display(basic, showBasic);
			if (!showBasic) jsonDetails.open = true;
			secretTitle.textContent = ['vless','vmess'].includes(name) ? _('节点 ID') : _('密码');
			display(accountField, ['socks','http'].includes(name));
			display(cipherField, name === 'shadowsocks');
			display(flowField, name === 'vless');
			display(pathField, ['ws','grpc','xhttp','httpupgrade'].includes(transport.value));
			display(hostField, ['ws','xhttp','httpupgrade'].includes(transport.value));
			display(sniField, ['tls','reality'].includes(security.value));
			display(fingerprintField, ['tls','reality'].includes(security.value));
			display(publicKeyField, security.value === 'reality');
			display(shortIdField, security.value === 'reality');
		};
		for (const input of [kind, protocol, transport, security])
			input.addEventListener('change', updateFields);
		let jsonEdited = false;
		const preview = event => {
			if (event.target === protocol && original) {
				original = null;
				changed.clear();
			}
			changed.add(event.target);
			updateFields();
			jsonEdited = false;
			try {
				json.value = JSON.stringify(original ? editOutbound() : outbound(), null, 2);
				jsonStatus.textContent = '';
			} catch (error) {
				jsonStatus.textContent = error.message;
			}
		};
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

		ui.showModal(entry ? _('Edit') : _('添加'), [field(_('类型'), kind), field(_('名称'), label),
			nodeFields, groupFields, E('div', {class:'right'}, [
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
					} else {
						const config = jsonEdited ? JSON.parse(json.value) : original ? editOutbound() : outbound();
						if (!config || !protocols.includes(config.protocol) || !config.settings
							|| typeof config.settings !== 'object' || Array.isArray(config.settings) || config.proxySettings)
							throw new Error(_('请输入有效的 Xray 出站配置'));
						let id = entry?.id;
						if (id?.startsWith('@')) {
							id = id.slice(1).replace(':', '_');
							if (!uci.get('xray-router', id)) uci.add('xray-router', 'node_override', id);
						} else if (!id) {
							id = uci.add('xray-router', 'node');
						}
						uci.set('xray-router', id, 'label', name);
						uci.set('xray-router', id, 'outbound', JSON.stringify(config));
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
			let config;
			try { config = JSON.parse(section.outbound); } catch (_) {}
			entries.push({id:section['.name'], type:'node', label:section.label || section['.name'],
				server:config?.settings?.vnext?.[0]?.address || config?.settings?.servers?.[0]?.address,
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
		const selection = new Map();
		const runs = new Map();
		const selected = () => Array.from(selection).filter(([, input]) => input.checked).map(([node]) => node);
		const runSelected = async mode => {
			const nodes = selected().filter(node => runs.has(node));
			if (!nodes.length) throw new Error(_('请先勾选要测试的节点'));
			for (const node of nodes) await runs.get(node)[mode]();
		};
		const selectAll = E('input', {type:'checkbox', 'aria-label':_('全选可删除节点')});
		selectAll.addEventListener('change', () => {
			for (const input of selection.values()) input.checked = selectAll.checked;
		});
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
			body.push(E('tr', {class:'tr'}, E('th', {class:'th', colspan:5, scope:'rowgroup'}, name)));
			for (const node of nodes) {
				const isGroup = node.type === 'group';
				const active = isGroup ? node.id === data[2].active_group : node.id === data[2].active_node;
				const actions = [];
				const edit = this.button(_('Edit'), async () => {
					if (!isGroup && !node.outbound) {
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
				if (active) actions.push(this.button(_('取消默认'), () => {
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
				const referenced = entries.some(item => item.members?.includes(node.id)) ||
					uci.sections('xray-router', 'rule').some(rule => rule.action === 'node:' + node.id) ||
					uci.sections('xray-router', 'dns_rule').some(rule => rule.path === 'node:' + node.id);
				actions.push(edit);
				const savedDefault = isGroup ? node.id === activeGroup : !activeGroup && node.id === activeNode;
				node.removable = !active && !savedDefault && !scheduled && !referenced;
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
					if (referenced) reasons.push(_('被规则或分组引用'));
					actions.push(E('button', {type:'button', class:'cbi-button', disabled:true, title:reasons.join(' · ')}, _('Delete')));
				}
				if (active)
					actions.push(E('span', {class:'cbi-value-description'}, ' · ' + _('使用中')));
				const checkbox = selection.get(node);

				const address = isGroup ? node.members.map(id => entries.find(item => item.id === id)?.label || id).join('、') : node.server;
				body.push(E('tr', {class:'tr'}, [E('td',{class:'td'},checkbox), E('td',{class:'td'},[
					E('span', {title:node.label, style:'display:inline-block;max-width:min(24ch,35vw);overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:middle'}, node.label),
					active ? ' · ' + _('Default') : ''
				]),
					E('td',{class:'td',style:'overflow-wrap:anywhere'},address || '—'),
					E('td',{class:'td'},isGroup ? _('Xray 负载均衡') : node.protocol || '—'),
					E('td',{class:'td'},actions)]));
			}
		}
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
			this.button(_('Ping'), () => runSelected('ping')),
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
