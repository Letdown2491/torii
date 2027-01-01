// Import from a running Haven, the way the page does, using the haven.js
// torii serves: it pulls from the Haven and uploads to torii's file import.
//
//   node haven_pull.mjs <torii base URL> <haven URL> <session cookie> <pubkey>
//
// Signing goes through the test: the script prints `SIGN <event json>` and
// reads the signed event back as one line on stdin. Prints `RESULT <json>`.
import { createInterface } from 'node:readline';

const [base, haven, cookie, me] = process.argv.slice(2);
const r = await fetch(base + '/assets/haven.js');
if (!r.ok) throw new Error('GET /assets/haven.js: ' + r.status);
new Function(await r.text())();

const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
const signer = {
  async signEvent(ev) {
    console.log('SIGN ' + JSON.stringify(ev));
    const { value } = await lines.next();
    return JSON.parse(value);
  },
};
const totals = { imported: 0, duplicate: 0, invalid: 0, uploads: 0 };
async function upload(body) {
  const r = await fetch(base + '/api/import/file', {
    method: 'POST',
    headers: { 'content-type': 'application/x-ndjson', cookie, origin: base },
    body,
  });
  if (!r.ok) throw new Error('upload: ' + r.status + ' ' + (await r.text()));
  const j = await r.json();
  totals.imported += j.imported; totals.duplicate += j.duplicate; totals.invalid += j.invalid; totals.uploads++;
}
const res = await globalThis.toriiHaven.pull(haven, me, signer, upload, () => {});
console.log('RESULT ' + JSON.stringify({ ...res, totals }));
process.exit(0);
