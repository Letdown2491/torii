// Sign in to a running torii's dashboard through a NIP-46 remote signer, the
// way the page does, using the signer script torii serves.
//
//   node signer_login.mjs <torii base URL> bunker <bunker:// URI> <ciphertext>
//   node signer_login.mjs <torii base URL> connect <relay URL> <ciphertext>
//
// With `connect` it prints `URI <nostrconnect://…>` and waits for a signer to
// answer it. <ciphertext> is a NIP-44 message the account sent itself, to
// check decrypting through the signer. Prints `RESULT <json>` at the end.
import { loadSigner } from './load.mjs';

const [base, mode, arg, ciphertext] = process.argv.slice(2);
const { api, store, session } = await loadSigner(base);
const out = {};

// What the page sends a signer about itself (NIP-46 client metadata).
const meta = { name: 'torii', url: base, image: base + '/assets/icon.svg' };
let signer;
if (mode === 'bunker') {
  signer = await api.fromBunker(arg, { meta });
} else {
  const c = api.nostrConnect({ relays: [arg], ...meta });
  console.log('URI ' + c.uri);
  signer = await c.ready;
}
out.pubkey = await signer.getPublicKey();
// The relays the session uses once the signer has answered switch_relays.
await signer.session.switched;
out.relays = signer.session.relayUrls;

async function signIn(s) {
  const c = await fetch(base + '/api/login/challenge');
  const login = (c.headers.get('set-cookie') || '').split(';')[0];
  const { challenge } = await c.json();
  const evt = { kind: 27235, created_at: Math.floor(Date.now() / 1000), tags: [['u', base + '/api/login'], ['method', 'POST'], ['challenge', challenge]], content: '' };
  const signed = await s.signEvent(evt);
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json', cookie: login }, body: JSON.stringify(signed) });
  const cookie = (r.headers.get('set-cookie') || '').split(';')[0];
  const session = cookie ? await (await fetch(base + '/api/session', { headers: { cookie } })).json() : null;
  return { status: r.status, role: session && session.role, sessionPubkey: session && session.pubkey };
}
out.login = await signIn(signer);
out.decrypted = await signer.nip44.decrypt(out.pubkey, ciphertext);

// Not asked to remember: the session is this tab's, never in localStorage.
out.keptForTabOnly = store.size === 0 && session.size === 1;

// A reload: the saved session signs without connecting again. (A second
// later, or the same request signed in the same second would be refused as
// a replay.)
await new Promise((r) => setTimeout(r, 1100));
const restored = api.restore();
out.restoredPubkey = restored && (await restored.getPublicKey());
out.restoredLogin = restored ? await signIn(restored) : null;
if (restored) { await restored.session.switched; restored.close(); }

// Remembered: kept in localStorage until it expires, then deleted.
const [key, rec] = [...session.entries()][0];
session.clear();
store.set(key, JSON.stringify({ ...JSON.parse(rec), expires: Date.now() + 60000 }));
const remembered = api.restore();
out.rememberedRestores = !!remembered;
if (remembered) { await remembered.session.switched; remembered.close(); }
store.set(key, JSON.stringify({ ...JSON.parse(rec), expires: Date.now() - 1 }));
out.expiredRefused = api.restore() === null && store.size === 0;
store.set(key, JSON.stringify({ ...JSON.parse(rec), expires: Date.now() + 60000 }));
session.set(key, rec);
api.forget();
out.afterForget = api.restore() === null && store.size === 0 && session.size === 0;
// Signing out tells the signer to end the session.
await signer.logout();

console.log('RESULT ' + JSON.stringify(out));
process.exit(0);
