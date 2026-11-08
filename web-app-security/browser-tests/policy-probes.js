// Test-only script: served by the isolated HTTPS harness, never the application.
const foreign = new URL(document.currentScript.src).searchParams.get('foreign');
window.__policyProbe = (async () => {
		const inline = document.createElement('script');
		inline.textContent = "window.__xssExecuted.push('inline')";
		document.head.append(inline);
		const button = document.createElement('button');
		button.setAttribute('onclick', "window.__xssExecuted.push('handler')");
		document.body.append(button);
		button.click();
		let evalBlocked = false;
		try { eval("window.__xssExecuted.push('eval')"); }
		catch (error) { evalBlocked = error instanceof EvalError; }
		const originalBase = document.baseURI;
		const base = document.createElement('base');
		base.href = `${foreign}/`;
		document.head.append(base);
		const baseBlocked = document.baseURI === originalBase;
		base.remove();
		let fetchBlocked = false;
		try { await fetch(`${foreign}/__security_probe__/data`); }
		catch { fetchBlocked = true; }
		const externalBlocked = await new Promise(resolve => {
				const script = document.createElement('script');
				script.src = `${foreign}/__security_probe__/external.js`;
				script.onload = () => resolve(false);
				script.onerror = () => resolve(true);
				document.head.append(script);
		});
		button.remove();
		inline.remove();
		return { evalBlocked, baseBlocked, fetchBlocked, externalBlocked };
})();
