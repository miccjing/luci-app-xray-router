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
	async update(section = '', onWaiting = () => {}, onProgress = () => {}) {
		const wait = async result => {
			let deadline = performance.now() + 310_000;
			let previous = '', errors = 0;
			while (result.running) {
				if (performance.now() >= deadline)
					throw new Error(_('Timed out waiting for the subscription update.'));
				await new Promise(resolve => window.setTimeout(resolve, 1000));
				try {
					result = await status();
					errors = 0;
				} catch (error) {
					if (++errors >= 4) throw error;
					continue;
				}
				if (result.running && result.current) {
					const key = [result.completed, result.current, result.attempt].join('/');
					if (previous !== key) deadline = performance.now() + 310_000;
					previous = key;
					onProgress(result);
				}
			}
			return result;
		};
		for (let i = 0; i < 3; i++) {
			const result = await start(section);
			if (!result.busy) return wait(result);
			onWaiting(true);
			await wait({running:true});
			onWaiting(false);
		}
		return {success:false, error:'busy'};
	}
});
