// Load the dashboard's signer script from a running torii, as a page would,
// into this Node process: a `window` and in-memory `localStorage` and
// `sessionStorage`.
export async function loadSigner(base) {
  const r = await fetch(base + '/assets/signer.js');
  if (!r.ok) throw new Error('GET /assets/signer.js: ' + r.status);
  const storage = (m) => ({
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => m.set(k, String(v)),
    removeItem: (k) => m.delete(k),
  });
  const store = new Map(), session = new Map();
  globalThis.window = globalThis;
  globalThis.localStorage = storage(store);
  globalThis.sessionStorage = storage(session);
  new Function(await r.text())();
  if (!globalThis.toriiNip46) throw new Error('the script did not set window.toriiNip46');
  return { api: globalThis.toriiNip46, store, session };
}
