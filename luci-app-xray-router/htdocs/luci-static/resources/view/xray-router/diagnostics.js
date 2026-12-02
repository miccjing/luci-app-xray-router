'use strict';
'require view';
'require xray-router.report as report';
return view.extend({render() { return report.render(_("Diagnostics"), "diagnostics"); }, handleSave:null, handleSaveApply:null, handleReset:null});
