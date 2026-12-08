// The dashboard signer's NIP-44 v2 against the spec's test vectors
// (nip44.vectors.json, from https://github.com/paulmillr/nip44).
// Usage: node nip44_vectors.mjs <torii base URL>
import { readFileSync } from 'node:fs';
import { loadSigner } from './load.mjs';

const { api } = await loadSigner(process.argv[2]);
const { _nip44: nip44, _hex: { hex, unhex } } = api;
const v = JSON.parse(readFileSync(new URL('./nip44.vectors.json', import.meta.url))).v2;
let n = 0;
const fail = (what) => { console.error('FAIL: ' + what); process.exit(1); };

for (const t of v.valid.get_conversation_key) {
  // Vectors give pub2 as x-only hex.
  const ck = hex(await nip44.conversationKey(unhex(t.sec1), t.pub2));
  if (ck !== t.conversation_key) fail('conversation key for ' + t.sec1);
  n++;
}
for (const t of v.invalid.get_conversation_key) {
  let threw = false;
  try { await nip44.conversationKey(unhex(t.sec1), t.pub2); } catch (e) { threw = true; }
  if (!threw) fail('a conversation key from invalid keys: ' + t.note);
  n++;
}
for (const [len, want] of v.valid.calc_padded_len) {
  if (nip44.paddedLen(len) !== want) fail('padded length of ' + len);
  n++;
}
for (const t of v.valid.encrypt_decrypt) {
  const ck = await nip44.conversationKey(unhex(t.sec1), pubOf(t.sec2));
  if (hex(ck) !== t.conversation_key) fail('conversation key in encrypt_decrypt');
  const payload = await nip44.encrypt(ck, t.plaintext, unhex(t.nonce));
  if (payload !== t.payload) fail('encrypt ' + JSON.stringify(t.plaintext).slice(0, 40));
  if ((await nip44.decrypt(ck, t.payload)) !== t.plaintext) fail('decrypt ' + JSON.stringify(t.plaintext).slice(0, 40));
  n++;
}
for (const t of v.invalid.decrypt) {
  let threw = false;
  try { await nip44.decrypt(unhex(t.conversation_key), t.payload); } catch (e) { threw = true; }
  if (!threw) fail('accepted an invalid payload: ' + t.note);
  n++;
}
for (const len of v.invalid.encrypt_msg_lengths) {
  let threw = false;
  try { await nip44.encrypt(new Uint8Array(32), 'a'.repeat(len)); } catch (e) { threw = true; }
  if (!threw) fail('encrypted a message of length ' + len);
  n++;
}
console.log('ok: ' + n + ' NIP-44 vectors');

function pubOf(secHex) {
  return api._pub(unhex(secHex));
}
