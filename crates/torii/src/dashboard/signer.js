// torii's NIP-46 remote signer client, for the dashboard.
//
// The dashboard signs and decrypts through `window.nostr` (NIP-07). For people
// whose key lives in a remote signer instead (a bunker, or Amber on a
// phone), this offers the same interface backed by NIP-46: the page makes a
// throwaway key for the session and talks to the signer through its relays,
// NIP-44 encrypted. torii's server never sees anything that can sign.
//
// torii serves this file after noble-secp256k1 (vendor/), inside one function,
// so `schnorr` and `getSharedSecret` are in scope. It sets `window.toriiNip46`.

const NIP46_KIND = 24133;
// What the dashboard asks a signer for: NIP-98 sign-in, relay lists, DM relays,
// deletions, follows, signing in to a Haven to import from it (22242), and
// decrypting private lists.
const PERMS = 'sign_event:27235,sign_event:10002,sign_event:10050,sign_event:5,sign_event:3,sign_event:22242,nip44_decrypt,nip04_decrypt';
const STORE_KEY = 'torii.nip46';
// A remembered session (localStorage) ends after this long; otherwise the
// session lives in sessionStorage and ends with the tab.
const REMEMBER_MS = 30 * 24 * 3600 * 1000;
const CONNECT_TIMEOUT = 5 * 60 * 1000; // time to approve on a phone
const REQUEST_TIMEOUT = 2 * 60 * 1000;
const SWITCH_TIMEOUT = 15 * 1000; // a signer that predates switch_relays may never answer
const LOGOUT_TIMEOUT = 3 * 1000; // sign-out shouldn't wait on the signer

const te = new TextEncoder();
const td = new TextDecoder('utf-8', { fatal: true });
const webcrypto = globalThis.crypto.subtle;

// ---- bytes ----
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, '0')).join('');
function unhex(h) {
  if (typeof h !== 'string' || h.length % 2 || /[^0-9a-f]/i.test(h)) throw new Error('bad hex');
  const o = new Uint8Array(h.length / 2);
  for (let i = 0; i < o.length; i++) o[i] = parseInt(h.substr(i * 2, 2), 16);
  return o;
}
function concat(...parts) {
  const o = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let i = 0;
  for (const p of parts) { o.set(p, i); i += p.length; }
  return o;
}
const rand = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));
function b64(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  return btoa(s);
}
function unb64(s) {
  const bin = atob(s);
  const o = new Uint8Array(bin.length);
  for (let i = 0; i < o.length; i++) o[i] = bin.charCodeAt(i);
  return o;
}
const isHex64 = (s) => typeof s === 'string' && /^[0-9a-f]{64}$/.test(s);
async function hmac(key, msg) {
  const k = await webcrypto.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await webcrypto.sign('HMAC', k, msg));
}
const sha256 = async (m) => new Uint8Array(await webcrypto.digest('SHA-256', m));
// The x coordinate of the ECDH point, as NIP-04 and NIP-44 use it.
const sharedX = (sk, pubHex) => getSharedSecret(sk, unhex('02' + pubHex)).subarray(1, 33);

// ---- ChaCha20 (RFC 8439), which WebCrypto lacks ----
function chacha20(key, nonce, data) {
  const kv = new DataView(key.buffer, key.byteOffset, 32);
  const nv = new DataView(nonce.buffer, nonce.byteOffset, 12);
  const s = new Uint32Array(16), x = new Uint32Array(16);
  s.set([0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
  for (let i = 0; i < 8; i++) s[4 + i] = kv.getUint32(i * 4, true);
  for (let i = 0; i < 3; i++) s[13 + i] = nv.getUint32(i * 4, true);
  const block = new Uint8Array(64), bv = new DataView(block.buffer);
  const out = new Uint8Array(data.length);
  const rotl = (v, n) => (v << n) | (v >>> (32 - n));
  const qr = (a, b, c, d) => {
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] += x[b]; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] += x[d]; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let off = 0, counter = 0; off < data.length; off += 64, counter++) {
    s[12] = counter;
    x.set(s);
    for (let i = 0; i < 10; i++) {
      qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
      qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
    }
    for (let i = 0; i < 16; i++) bv.setUint32(i * 4, (x[i] + s[i]) >>> 0, true);
    for (let i = 0; i < 64 && off + i < data.length; i++) out[off + i] = data[off + i] ^ block[i];
  }
  return out;
}

// ---- NIP-44 v2 ----
// Plaintexts of 65,536 bytes and over carry a 6-byte length prefix (two zero
// bytes, then a u32). torii caps them at 4 MiB, far beyond any event a relay
// would carry, and checks the payload's size before decoding it.
const NIP44_EXTENDED = 65536;
const NIP44_MAX_PLAIN = 4 << 20;
const nip44 = {
  conversationKey: (sk, pubHex) => hmac(te.encode('nip44-v2'), sharedX(sk, pubHex)),
  paddedLen(len) {
    if (len <= 32) return 32;
    const next = 2 ** (32 - Math.clz32(len - 1)); // the power of two above len - 1
    const chunk = next <= 256 ? 32 : next / 8;
    return chunk * (Math.floor((len - 1) / chunk) + 1);
  },
  // HKDF-expand(conversation key, nonce, 76): ChaCha key, ChaCha nonce, HMAC key.
  async messageKeys(ck, nonce) {
    let t = new Uint8Array(0), okm = new Uint8Array(0);
    for (let i = 1; okm.length < 76; i++) {
      t = await hmac(ck, concat(t, nonce, Uint8Array.of(i)));
      okm = concat(okm, t);
    }
    return { key: okm.slice(0, 32), nonce: okm.slice(32, 44), mac: okm.slice(44, 76) };
  },
  async encrypt(ck, text, nonce = rand(32)) {
    const p = te.encode(text);
    if (p.length < 1 || p.length > NIP44_MAX_PLAIN) throw new Error('invalid plaintext length');
    const pre = p.length < NIP44_EXTENDED ? 2 : 6;
    const padded = new Uint8Array(pre + nip44.paddedLen(p.length));
    const view = new DataView(padded.buffer);
    if (pre === 2) view.setUint16(0, p.length); else view.setUint32(2, p.length);
    padded.set(p, pre);
    const k = await nip44.messageKeys(ck, nonce);
    const ct = chacha20(k.key, k.nonce, padded);
    const mac = await hmac(k.mac, concat(nonce, ct));
    return b64(concat(Uint8Array.of(2), nonce, ct, mac));
  },
  async decrypt(ck, payload) {
    if (typeof payload !== 'string' || payload[0] === '#') throw new Error('unknown version');
    const maxData = 65 + 6 + nip44.paddedLen(NIP44_MAX_PLAIN);
    if (payload.length < 132 || payload.length > Math.ceil(maxData / 3) * 4) throw new Error('invalid payload size');
    const d = unb64(payload);
    if (d.length < 99 || d.length > maxData) throw new Error('invalid data size');
    if (d[0] !== 2) throw new Error('unknown version');
    const nonce = d.slice(1, 33), ct = d.slice(33, d.length - 32), mac = d.slice(d.length - 32);
    const k = await nip44.messageKeys(ck, nonce);
    const want = await hmac(k.mac, concat(nonce, ct));
    let diff = 0;
    for (let i = 0; i < 32; i++) diff |= want[i] ^ mac[i];
    if (diff) throw new Error('invalid MAC');
    const padded = chacha20(k.key, k.nonce, ct);
    const view = new DataView(padded.buffer, padded.byteOffset, padded.byteLength);
    let len = view.getUint16(0), pre = 2;
    if (len === 0) {
      if (padded.length < 6) throw new Error('invalid padding');
      len = view.getUint32(2); pre = 6;
      if (len < NIP44_EXTENDED) throw new Error('invalid padding');
    }
    if (len < 1 || padded.length !== pre + nip44.paddedLen(len)) throw new Error('invalid padding');
    return td.decode(padded.subarray(pre, pre + len));
  },
};

// ---- NIP-04, only to read replies from signers that still use it ----
async function nip04Decrypt(sk, pubHex, content) {
  const [ct, iv] = content.split('?iv=');
  const key = await webcrypto.importKey('raw', sharedX(sk, pubHex), { name: 'AES-CBC' }, false, ['decrypt']);
  return td.decode(new Uint8Array(await webcrypto.decrypt({ name: 'AES-CBC', iv: unb64(iv) }, key, unb64(ct))));
}

// ---- events ----
async function eventId(ev) {
  return hex(await sha256(te.encode(JSON.stringify([0, ev.pubkey, ev.created_at, ev.kind, ev.tags, ev.content]))));
}
async function finalize(sk, ev) {
  const out = { ...ev, pubkey: hex(schnorr.getPublicKey(sk)) };
  out.id = await eventId(out);
  out.sig = hex(await schnorr.signAsync(unhex(out.id), sk));
  return out;
}
async function verified(ev) {
  try {
    return isHex64(ev.pubkey) && ev.id === (await eventId(ev)) && (await schnorr.verifyAsync(unhex(ev.sig), unhex(ev.id), unhex(ev.pubkey)));
  } catch (e) { return false; }
}
const now = () => Math.floor(Date.now() / 1000);

// ---- relays ----
// Keeps a subscription open on each relay, reconnecting with back-off, and
// publishes to every relay that is up.
class Relays {
  constructor(urls, filter, onEvent) {
    this.urls = urls; this.filter = filter; this.onEvent = onEvent;
    this.socks = new Map(); this.closed = false;
    for (const u of urls) this.open(u, 1000);
  }
  open(url, backoff) {
    if (this.closed) return;
    let ws;
    try { ws = new WebSocket(url); } catch (e) { return; }
    this.socks.set(url, ws);
    ws.onopen = () => { backoff = 1000; ws.send(JSON.stringify(['REQ', 'torii-nip46', { ...this.filter, since: now() - 10 }])); };
    ws.onmessage = (m) => {
      let v; try { v = JSON.parse(m.data); } catch (e) { return; }
      if (Array.isArray(v) && v[0] === 'EVENT' && v[2]) this.onEvent(v[2]);
    };
    ws.onclose = () => {
      if (this.socks.get(url) === ws) this.socks.delete(url);
      if (!this.closed) setTimeout(() => this.open(url, Math.min(backoff * 2, 30000)), backoff);
    };
  }
  // Resolves once some relay took it (or none could, after 10 s).
  publish(ev) {
    const msg = JSON.stringify(['EVENT', ev]);
    return new Promise((resolve) => {
      const deadline = Date.now() + 10000;
      const tryNow = () => {
        let sent = false;
        for (const ws of this.socks.values()) if (ws.readyState === 1) { ws.send(msg); sent = true; }
        if (sent || Date.now() > deadline) resolve(sent); else setTimeout(tryNow, 200);
      };
      tryNow();
    });
  }
  close() {
    this.closed = true;
    for (const ws of this.socks.values()) try { ws.close(); } catch (e) {}
    this.socks.clear();
  }
}

// ---- the session with one remote signer ----
class Session {
  // remote: the signer's pubkey, or null until a nostrconnect:// reply names it.
  /** @param {{sk: Uint8Array, relays: string[], remote?: string|null, user?: string, secret?: string, onAuthUrl?: (url: string) => void, remember?: boolean, expires?: number}} o */
  constructor({ sk, relays, remote, user, secret, onAuthUrl, remember, expires }) {
    this.sk = sk; this.pub = hex(schnorr.getPublicKey(sk));
    this.remember = !!remember; this.expires = expires || null;
    this.relayUrls = relays; this.remote = remote || null; this.user = user || null;
    this.secret = secret || null; this.onAuthUrl = onAuthUrl || (() => {});
    this.pending = new Map(); this.keys = new Map();
    this.waiting = null; // a nostrconnect:// handshake in progress
    this.switched = Promise.resolve(); // settles once switch_relays has been asked
    this.relays = new Relays(relays, { kinds: [NIP46_KIND], '#p': [this.pub] }, (ev) => this.receive(ev));
  }
  async convKey(pub) {
    if (!this.keys.has(pub)) this.keys.set(pub, await nip44.conversationKey(this.sk, pub));
    return this.keys.get(pub);
  }
  async receive(ev) {
    if (!ev || ev.kind !== NIP46_KIND || !(await verified(ev))) return;
    if (this.remote && ev.pubkey !== this.remote) return;
    // Before the signer is known, only a handshake in progress listens, and
    // a stranger's key isn't cached: a flood of events can't grow memory.
    if (!this.remote && !this.waiting) return;
    const key = this.remote ? await this.convKey(ev.pubkey) : null;
    let msg;
    try {
      const text = ev.content.includes('?iv=') ? await nip04Decrypt(this.sk, ev.pubkey, ev.content) : await nip44.decrypt(key || await nip44.conversationKey(this.sk, ev.pubkey), ev.content);
      msg = JSON.parse(text);
    } catch (e) { return; }
    if (!msg || typeof msg.id !== 'string') return;
    // nostrconnect://: the signer answers the URI with its secret, which proves
    // it read the URI, and so which pubkey is the signer.
    if (!this.remote) {
      if (this.waiting && this.secret && msg.result === this.secret) {
        this.remote = ev.pubkey;
        this.waiting.resolve();
      }
      return;
    }
    const p = this.pending.get(msg.id);
    if (!p) return;
    if (msg.result === 'auth_url' && msg.error) { this.onAuthUrl(msg.error); return; } // the real answer follows
    this.pending.delete(msg.id); clearTimeout(p.timer);
    if (msg.error) p.reject(new Error(msg.error)); else p.resolve(msg.result);
  }
  async request(method, params, timeout = REQUEST_TIMEOUT) {
    if (!this.remote) throw new Error('not connected to a signer');
    const id = hex(rand(16));
    const content = await nip44.encrypt(await this.convKey(this.remote), JSON.stringify({ id, method, params }));
    const ev = await finalize(this.sk, { kind: NIP46_KIND, created_at: now(), tags: [['p', this.remote]], content });
    const answer = new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error('the signer did not answer')); }, timeout);
      this.pending.set(id, { resolve, reject, timer });
    });
    if (!(await this.relays.publish(ev))) {
      const p = this.pending.get(id);
      if (!p) throw new Error('the signer was disconnected');
      this.pending.delete(id); clearTimeout(p.timer);
      throw new Error("couldn't reach the signer's relays");
    }
    return answer;
  }
  // NIP-46: ask the signer which relays to use, and move there. Signers
  // answer with a list, or null to stay; one that predates switch_relays may
  // not answer at all, so this never holds anything up.
  async switchRelays() {
    let r;
    try { r = await this.request('switch_relays', [], SWITCH_TIMEOUT); } catch (e) { return; }
    if (typeof r === 'string') { try { r = JSON.parse(r); } catch (e) { return; } }
    if (!Array.isArray(r)) return;
    let urls;
    try { urls = relayList(r); } catch (e) { return; }
    if (urls.join(' ') === this.relayUrls.join(' ')) return;
    const old = this.relays;
    this.relayUrls = urls;
    this.relays = new Relays(urls, old.filter, old.onEvent);
    old.close();
    if (this.user) save(this);
  }
  // NIP-46: tell the signer this session is over. A courtesy: deleting the
  // session key is what actually ends it.
  async logout() {
    try { await this.request('logout', [], LOGOUT_TIMEOUT); } catch (e) {}
  }
  // Requests still waiting fail, so nothing that awaits them hangs.
  close() {
    this.relays.close();
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error('the signer was disconnected')); }
    this.pending.clear();
  }
}

// The NIP-07 interface over a connected session.
function signerFor(s) {
  return {
    kind: 'nip46',
    session: s,
    async getPublicKey() { return s.user; },
    async signEvent(t) {
      const want = { kind: t.kind, created_at: t.created_at, tags: t.tags || [], content: t.content || '' };
      const ev = JSON.parse(await s.request('sign_event', [JSON.stringify(want)]));
      // Only what was asked for, signed by the account that signed in.
      const same = ev && ev.pubkey === s.user && ev.kind === want.kind && ev.created_at === want.created_at && ev.content === want.content && JSON.stringify(ev.tags) === JSON.stringify(want.tags);
      if (!same || !(await verified(ev))) throw new Error('the signer returned a different event');
      return ev;
    },
    nip44: {
      encrypt: (pub, text) => s.request('nip44_encrypt', [pub, text]),
      decrypt: (pub, ct) => s.request('nip44_decrypt', [pub, ct]),
    },
    nip04: {
      encrypt: (pub, text) => s.request('nip04_encrypt', [pub, text]),
      decrypt: (pub, ct) => s.request('nip04_decrypt', [pub, ct]),
    },
    async logout() { await s.logout(); s.close(); },
    close() { s.close(); },
  };
}

function relayList(list) {
  const out = [];
  for (const r of list) {
    const u = String(r || '').trim();
    if (/^wss?:\/\/[^\s]+$/i.test(u) && !out.includes(u)) out.push(u);
  }
  if (!out.length) throw new Error('no usable relay given');
  return out;
}

// The session key can ask the signer to decrypt the member's DMs, so it is
// kept only as long as asked: for this tab, or (remembered) 30 days.
function save(s) {
  const rec = { sk: hex(s.sk), relays: s.relayUrls, remote: s.remote, user: s.user };
  try {
    if (s.remember) {
      if (!s.expires) s.expires = Date.now() + REMEMBER_MS;
      localStorage.setItem(STORE_KEY, JSON.stringify({ ...rec, expires: s.expires }));
      sessionStorage.removeItem(STORE_KEY);
    } else {
      sessionStorage.setItem(STORE_KEY, JSON.stringify(rec));
      localStorage.removeItem(STORE_KEY);
    }
  } catch (e) {}
}

// The saved session, if any and not expired; an expired one is deleted.
function saved() {
  let rec = null, remember = false;
  try {
    rec = JSON.parse(sessionStorage.getItem(STORE_KEY) || 'null');
    if (!rec) { rec = JSON.parse(localStorage.getItem(STORE_KEY) || 'null'); remember = !!rec; }
  } catch (e) { return null; }
  if (!rec) return null;
  if (remember && !(rec.expires > Date.now())) { forget(); return null; }
  return { ...rec, remember };
}

function forget() {
  try { localStorage.removeItem(STORE_KEY); } catch (e) {}
  try { sessionStorage.removeItem(STORE_KEY); } catch (e) {}
}

// After the signer is known: learn which account it signs for.
async function finish(s) {
  const user = await s.request('get_public_key', []);
  if (!isHex64(user)) throw new Error('the signer gave no public key');
  s.user = user;
  save(s);
  s.switched = s.switchRelays();
  return signerFor(s);
}

// What a signer shows for this session (NIP-46 client metadata).
function clientMeta({ name = 'torii', url = '', image = '' } = {}) {
  const m = { name };
  if (url) m.url = url;
  if (image) m.image = image;
  return m;
}

window.toriiNip46 = {
  PERMS,
  // A bunker:// URI from the signer: bunker://<signer pubkey>?relay=…&secret=…
  // `meta` ({name, url, image}) tells the signer who is connecting: a
  // bunker URI carries nothing about the client, unlike nostrconnect://.
  // `remember` keeps the session in this browser for 30 days; otherwise it
  // ends with the tab.
  /** @param {string} uri @param {{onAuthUrl?: (url: string) => void, meta?: {name?: string, url?: string, image?: string}, remember?: boolean}} [opts] */
  async fromBunker(uri, { onAuthUrl, meta, remember } = {}) {
    let u;
    try { u = new URL(String(uri).trim()); } catch (e) { throw new Error('not a bunker:// URI'); }
    const remote = (u.host || u.pathname.replace(/^\/+/, '')).toLowerCase();
    if (u.protocol !== 'bunker:' || !isHex64(remote)) throw new Error('not a bunker:// URI');
    const s = new Session({ sk: utils.randomSecretKey(), relays: relayList(u.searchParams.getAll('relay')), remote, onAuthUrl, remember });
    try {
      const params = [remote, u.searchParams.get('secret') || '', PERMS, JSON.stringify(clientMeta(meta))];
      const ack = await s.request('connect', params, CONNECT_TIMEOUT);
      if (ack !== 'ack' && ack !== u.searchParams.get('secret')) throw new Error('the signer refused the connection');
      return await finish(s);
    } catch (e) { s.close(); throw e; }
  },
  // Make a nostrconnect:// URI for a signer to scan or open. `ready` settles
  // once the signer answers it and says which account it signs for.
  /** @param {{relays?: string[], name?: string, url?: string, image?: string, onAuthUrl?: (url: string) => void, remember?: boolean}} [opts] */
  nostrConnect({ relays, name = 'torii', url = '', image = '', onAuthUrl, remember } = {}) {
    const secret = hex(rand(16));
    const s = new Session({ sk: utils.randomSecretKey(), relays: relayList(relays), secret, onAuthUrl, remember });
    const q = new URLSearchParams();
    for (const r of s.relayUrls) q.append('relay', r);
    q.set('secret', secret); q.set('perms', PERMS); q.set('name', name);
    if (url) q.set('url', url);
    if (image) q.set('image', image);
    const uri = 'nostrconnect://' + s.pub + '?' + q.toString();
    let cancel;
    const ready = new Promise(/** @param {(v?: void) => void} resolve */ (resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('no signer answered in time')), CONNECT_TIMEOUT);
      s.waiting = { resolve: () => { clearTimeout(timer); resolve(); } };
      cancel = () => { clearTimeout(timer); reject(new Error('cancelled')); };
    }).then(() => finish(s)).catch((e) => { s.close(); throw e; });
    return { uri, ready, cancel };
  },
  // The signer this browser connected earlier, if any.
  restore() {
    const rec = saved();
    if (!rec || !isHex64(rec.sk) || !isHex64(rec.remote) || !isHex64(rec.user)) return null;
    let s;
    try {
      s = new Session({ sk: unhex(rec.sk), relays: relayList(rec.relays || []), remote: rec.remote, user: rec.user, remember: rec.remember, expires: rec.expires });
    } catch (e) { return null; }
    s.switched = s.switchRelays();
    return signerFor(s);
  },
  savedUser() {
    const rec = saved();
    return rec && rec.user;
  },
  forget,
  // For tests.
  _nip44: nip44,
  _chacha20: chacha20,
  _hmac: hmac,
  _finalize: finalize,
  _pub: (sk) => hex(schnorr.getPublicKey(sk)),
  _hex: { hex, unhex },
};
