'use strict';
'require view';
'require exray.config as exconfig';
return view.extend({render() { return exconfig.render(_("eBPF settings"), [["ebpf_enabled","Enable eBPF interception","flag","0"],["lan_interface","LAN interface","value","br-lan"],["fail_open","Allow direct fallback after proxy failure","flag","0"],["direct_cidrs","Direct CIDRs / GeoIP categories","value",""],["block_cidrs","Blocked CIDRs / GeoIP categories","value",""]]); }});
