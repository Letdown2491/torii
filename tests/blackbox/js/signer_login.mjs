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
const { api } = await loadSigner(base);
const out = {};

let signer;
if (mode === 'bunker') {
  signer = await api.fromBunker(arg);
} else {
  const c = api.nostrConnect({ relays: [arg] });
  console.log('URI ' + c.uri);
  signer = await c.ready;
}
out.pubkey = await signer.getPublicKey();

async function signIn(s) {
  const evt = { kind: 27235, created_at: Math.floor(Date.now() / 1000), tags: [['u', base + '/api/login'], ['method', 'POST']], content: '' };
  const signed = await s.signEvent(evt);
  const r = await fetch(base + '/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(signed) });
  const cookie = (r.headers.get('set-cookie') || '').split(';')[0];
  const session = cookie ? await (await fetch(base + '/api/session', { headers: { cookie } })).json() : null;
  return { status: r.status, role: session && session.role, sessionPubkey: session && session.pubkey };
}
out.login = await signIn(signer);
out.decrypted = await signer.nip44.decrypt(out.pubkey, ciphertext);

// A reload: the saved session signs without connecting again. (A second
// later, or the same request signed in the same second would be refused as
// a replay.)
await new Promise((r) => setTimeout(r, 1100));
const restored = api.restore();
out.restoredPubkey = restored && (await restored.getPublicKey());
out.restoredLogin = restored ? await signIn(restored) : null;
api.forget();
out.afterForget = api.restore() === null;

console.log('RESULT ' + JSON.stringify(out));
signer.close(); if (restored) restored.close();
process.exit(0);
