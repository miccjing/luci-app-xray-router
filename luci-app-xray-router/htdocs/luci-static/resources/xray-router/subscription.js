'use strict';
'require baseclass';
'require rpc';

const start = rpc.declare({
	object: 'luci.xray-router',
	method: 'subscription_update',
	params: ['section'],
	reject: true
});

const status = rpc.declare({
	object: 'luci.xray-router',
	method: 'subscription_status',
	reject: true
});

return baseclass.extend({
	async update(section = '', onWaiting = () => {}) {
		const wait = async result => {
			const deadline = performance.now() + 310_000;
			while (result.running) {
				if (performance.now() >= deadline)
					throw new Error(_('Timed out waiting for the subscription update.'));
				await new Promise(resolve => window.setTimeout(resolve, 1000));
				result = await status();
			}
			return result;
		};
		let result = await start(section);
		if (result.busy) {
			onWaiting(true);
			await wait({running:true});
			onWaiting(false);
			result = await start(section);
			if (result.busy) {
				onWaiting(true);
				return {...await wait({running:true}), joined:true};
			}
		}
		return wait(result);
	}
});
