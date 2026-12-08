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
// The vectors predate NIP-44's extended length prefix (2026, nips#1907): they
// still list 65,536 and 100,000 bytes as invalid. The spec now allows up to
// 2^32 - 1 bytes, with each implementation setting its own cap (torii's is
// 4 MiB), so lengths in that range must round-trip and the rest must fail.
const MAX_PLAIN = 4 << 20;
for (const len of v.invalid.encrypt_msg_lengths) {
  if (len >= 65536 && len <= MAX_PLAIN) continue; // covered below
  let threw = false;
  try { await nip44.encrypt(new Uint8Array(32), 'a'.repeat(len)); } catch (e) { threw = true; }
  if (!threw) fail('encrypted a message of length ' + len);
  n++;
}

// The extended prefix: either side of the 65,536-byte threshold, and torii's cap.
const ck = await nip44.conversationKey(unhex('0000000000000000000000000000000000000000000000000000000000000001'), pubOf('0000000000000000000000000000000000000000000000000000000000000002'));
for (const len of [65535, 65536, 65537, 100000, 1 << 20, MAX_PLAIN]) {
  const text = 'é'.repeat(len >> 1) + (len & 1 ? 'a' : '');  // two bytes per é
  const payload = await nip44.encrypt(ck, text);
  const raw = Buffer.from(payload, 'base64');
  const want = 65 + (len < 65536 ? 2 : 6) + nip44.paddedLen(len);
  if (raw.length !== want) fail('payload size for ' + len + ' bytes: ' + raw.length + ' != ' + want);
  if ((await nip44.decrypt(ck, payload)) !== text) fail('round trip of ' + len + ' bytes');
  n++;
}
for (const len of [MAX_PLAIN + 1, 10000000]) {
  let threw = false;
  try { await nip44.encrypt(ck, 'a'.repeat(len)); } catch (e) { threw = true; }
  if (!threw) fail('encrypted ' + len + ' bytes, over the cap');
  n++;
}
// An extended prefix claiming a length under the threshold is invalid padding.
{
  const nonce = new Uint8Array(32);
  const small = await nip44.encrypt(ck, 'a'.repeat(70000), nonce);
  const raw = Buffer.from(small, 'base64');
  // Rebuild the ciphertext with a forged 6-byte prefix saying 1000 bytes.
  const keys = await nip44.messageKeys(ck, nonce);
  const padded = api._chacha20(keys.key, keys.nonce, raw.subarray(33, raw.length - 32));
  new DataView(padded.buffer, padded.byteOffset).setUint32(2, 1000);
  const ct = api._chacha20(keys.key, keys.nonce, padded);
  const mac = await api._hmac(keys.mac, Buffer.concat([nonce, ct]));
  const forged = Buffer.concat([Buffer.of(2), nonce, ct, mac]).toString('base64');
  let threw = false;
  try { await nip44.decrypt(ck, forged); } catch (e) { threw = /padding/.test(e.message); }
  if (!threw) fail('accepted an extended prefix under the threshold');
  n++;
}
console.log('ok: ' + n + ' NIP-44 vectors');

function pubOf(secHex) {
  return api._pub(unhex(secHex));
}
