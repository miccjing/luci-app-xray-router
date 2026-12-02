'use strict';
'require view';
'require xray-router.report as report';
return view.extend({render() { return report.render(_("Connections"), "connections"); }, handleSave:null, handleSaveApply:null, handleReset:null});
