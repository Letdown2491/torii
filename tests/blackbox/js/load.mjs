// Load the dashboard's signer script from a running torii, as a page would,
// into this Node process: a `window` and an in-memory `localStorage`.
export async function loadSigner(base) {
  const r = await fetch(base + '/assets/signer.js');
  if (!r.ok) throw new Error('GET /assets/signer.js: ' + r.status);
  const store = new Map();
  globalThis.window = globalThis;
  globalThis.localStorage = {
    getItem: (k) => (store.has(k) ? store.get(k) : null),
    setItem: (k, v) => store.set(k, String(v)),
    removeItem: (k) => store.delete(k),
  };
  new Function(await r.text())();
  if (!globalThis.toriiNip46) throw new Error('the script did not set window.toriiNip46');
  return { api: globalThis.toriiNip46, store };
}
