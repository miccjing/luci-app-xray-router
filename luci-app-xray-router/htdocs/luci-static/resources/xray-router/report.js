'use strict';
'require baseclass';
'require rpc';
'require poll';
const labels = {
 architecture:_('Architecture'),kernel:_('Kernel'),btf:'BTF',tun:_('TUN device'),
 xray:_('Xray executable'),ebpf_object:_('eBPF object'),interfaces:_('Interfaces'),
 flow_offloading:_('Software flow offloading'),hardware_flow_offloading:_('Hardware flow offloading'),
 memory:_('Memory'),tcx_state:_('TCX attachment'),pid:_('Process ID'),interface:_('LAN interface'),priority:_('Priority'),handle:_('Handle'),
 available:_('Available'),connections:_('Connections'),source:_('Source'),destination:_('Destination'),
 source_port:_('Source port'),destination_port:_('Destination port'),sport:_('Source port'),dport:_('Destination port'),
 src:_('Source'),dst:_('Destination'),protocol:_('Protocol'),family:_('Address family'),state:_('State'),
 action:_('Action'),packets:_('Packets'),bytes:_('Bytes'),limit:_('Limit'),
 time:_('Time'),event:_('Event'),pid:_('Process ID'),ready:_('Ready'),
 path:_('Path'),categories:_('Categories'),installed:_('Installed database')
};
const values = {
 direct:_('Direct'),proxy:_('Proxy node'),block:_('Block'),ebpf:'eBPF',
 syn:_('SYN'),established:_('Established'),closing:_('Closing'),closed:_('Closed'),
 service_started:_('Service started'),service_stopped:_('Service stopped'),xray_exited:_('Xray exited'),
 dns_exited:_('DNS exited'),subscription_updated:_('Subscription updated'),
 subscription_update_failed:_('Subscription update failed'),configuration_rolled_back:_('Configuration rolled back')
};
function localize(value, key) {
 if (value === null) return _('Data unavailable');
 if (typeof value === 'boolean') return value ? _('Yes') : _('No');
 if (key === 'time' && typeof value === 'number') return new Date(value * 1000).toLocaleString();
 if (Array.isArray(value)) return value.map(item => localize(item, key));
 if (typeof value === 'object') {
  const result = {};
  for (const [name, item] of Object.entries(value)) result[labels[name] || name] = localize(item, name);
  return result;
 }
 if (typeof value === 'string') {
  if (key === 'memory') return value.replace('MemTotal:', _('Total memory') + ':').replace('MemFree:', _('Free memory') + ':').replace('MemAvailable:', _('Available memory') + ':');
  return values[value] || value;
 }
 return value;
}
return baseclass.extend({
	render(title, method) {
		const body = E('pre', {style:'white-space:pre-wrap;overflow-wrap:anywhere;max-height:65vh;overflow:auto'}, _('Loading…'));
		const call = rpc.declare({object:'luci.xray-router', method, expect:{'':{}}});
		const update = async () => {
			try { const data=await call(); body.textContent=JSON.stringify(localize(data),null,2); }
			catch (_) { body.textContent = _('Data unavailable'); }
		};
		poll.add(update, method === 'connections' ? 5 : 30);
		update();
		return E('div', {class:'cbi-map'}, [E('h2',{},title),body]);
	}
});
