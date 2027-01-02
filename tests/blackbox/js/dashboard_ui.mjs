// Drive the dashboard in a real browser (Chromium, through Playwright) as
// one account: sign in with a NIP-07 extension, open every tab, and report
// what the page logged as errors.
//
//   node dashboard_ui.mjs <torii base URL> <role> <pubkey hex> [screenshot dir]
//
// The extension asks the test to sign: it prints `SIGN <event json>` and
// reads the signed event back on stdin. Prints `RESULT <json>` at the end:
// {role, tabs, settings, errors}. With a screenshot dir, it saves each view
// at desktop and phone widths, for reviewing the design.
import { createInterface } from 'node:readline';
import { chromium } from 'playwright-core';

const [base, expectRole, pubkey, shots] = process.argv.slice(2);
const lines = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
async function sign(ev) {
  console.log('SIGN ' + JSON.stringify(ev));
  const { value } = await lines.next();
  return JSON.parse(value);
}

const errors = [];
const out = { role: null, signer: '', tabs: [], settings: [], actions: {}, errors };
const browser = await chromium.launch();
try {
  for (const [label, viewport] of [['desktop', { width: 1280, height: 860 }], ['phone', { width: 390, height: 844 }]]) {
    if (label === 'phone' && !shots) break;
    const ctx = await browser.newContext({ viewport, deviceScaleFactor: label === 'phone' ? 2 : 1 });
    await ctx.exposeBinding('__toriiTestSign', (_src, ev) => sign(ev));
    await ctx.addInitScript((pk) => {
      window.nostr = {
        getPublicKey: async () => pk,
        signEvent: (ev) => window.__toriiTestSign(ev),
      };
    }, pubkey);
    const page = await ctx.newPage();
    page.on('console', (m) => { if (m.type() === 'error') errors.push(`${label} console: ${m.text()}`); });
    page.on('pageerror', (e) => errors.push(`${label} page error: ${e.message}`));
    page.on('response', (r) => {
      // 401 before sign-in is how the page learns it must sign in.
      if (r.status() >= 400 && !(r.status() === 401 && out.role === null)) errors.push(`${label} ${r.status()} ${r.request().method()} ${r.url().replace(base, '')}`);
    });
    const shot = async (name) => {
      if (shots) await page.screenshot({ path: `${shots}/${expectRole}-${label}-${name}.png`, fullPage: true });
    };

    await page.goto(base + '/');
    await page.locator('#signin').waitFor({ state: 'visible', timeout: 10000 });
    await shot('00-signin');
    await page.click('#signin');
    await page.locator('#toptabs').waitFor({ state: 'visible', timeout: 10000 });
    out.role = await page.evaluate(async () => (await (await fetch('/api/session')).json()).role);
    await page.waitForTimeout(1500);
    if (label === 'desktop') out.signer = await page.textContent('#idsigner');

    const tabs = await page.$$eval('#toptabs [data-top]', (bs) => bs.filter((b) => !b.hidden && b.offsetParent !== null).map((b) => b.dataset.top));
    for (const t of tabs) {
      await page.click(`#toptabs [data-top="${t}"]`);
      await page.waitForTimeout(900);
      if (label === 'desktop') out.tabs.push(t);
      await shot(`10-${t}`);
    }
    // Settings and Import / Export sit in the account menu.
    const menu = async (id) => {
      await page.click('#avatar');
      const opt = page.locator('#' + id);
      if (!(await opt.isVisible())) { await page.keyboard.press('Escape'); return false; }
      await opt.click();
      await page.waitForTimeout(900);
      return true;
    };
    if (await menu('opt_settings')) {
      const sets = await page.$$eval('#settabs [data-tab]', (bs) => bs.filter((b) => !b.hidden).map((b) => b.dataset.tab));
      for (const s of sets) {
        await page.click(`#settabs [data-tab="${s}"]`);
        await page.waitForTimeout(500);
        if (label === 'desktop') out.settings.push(s);
        await shot(`20-settings-${s}`);
      }
    }
    if (await menu('opt_data')) await shot('30-data');
    if (label === 'desktop') await act(page, out.actions);
    // On the last pass, so every screenshot before it shows the bans.
    if (label === 'phone' || !shots) await unban(page, out.actions);
    await ctx.close();
  }
} catch (e) {
  errors.push('driver: ' + (e && e.stack || e));
} finally {
  await browser.close();
}
console.log('RESULT ' + JSON.stringify(out));
process.exit(0);

// What an account does with the page, each reporting what the page said.
async function act(page, acts) {
  const note = (sel) => page.locator(sel).textContent();
  // The Overview counts follows torii can't read, and links to the list.
  await page.click('#toptabs [data-top="overview"]');
  await page.locator('#covnote').waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
  if (await page.locator('#covnote').isVisible()) {
    acts.coverageNote = await note('#covlink');
    await page.click('#covlink');
    await page.locator('#covlist .covrow').first().waitFor({ timeout: 10000 }).catch(() => {});
    acts.coverageShown = await page.locator('#coverage').isVisible();
    acts.coverageRows = await page.locator('#covlist .covrow').count();
    if (shots) await page.screenshot({ path: `${shots}/${expectRole}-desktop-35-coverage.png`, fullPage: true });
  }
  // A relay list, signed through the extension.
  await page.click('#toptabs [data-top="relays"]');
  await page.fill('#addrelay', 'wss://relay.example.com');
  await page.click('#addrelaybtn');
  await page.click('#relaysave');
  await page.waitForFunction(() => /published|Error/.test(document.querySelector('#relaynote').textContent), null, { timeout: 30000 });
  acts.relays = await note('#relaynote');
  // The owner's relay controls: "set up" opens the public card, and pausing
  // fetching turns its tile on, then off again.
  await page.click('#toptabs [data-top="overview"]');
  if (await page.locator('#qtoggles .qt').count()) {
    await page.click('#qtoggles [data-pubcard]');
    acts.publicSetup = await page.locator('#pub_domain').isVisible();
    const pause = page.locator('#qtoggles [data-quick="pause"]');
    await pause.click();
    await page.waitForFunction(() => document.querySelector('#qtoggles [data-quick="pause"]').closest('.qt').classList.contains('on'), null, { timeout: 15000 }).catch(() => {});
    acts.paused = await page.locator('#qtoggles .qt.on', { has: page.locator('[data-quick="pause"]') }).count() === 1;
    await page.locator('#qtoggles [data-quick="pause"]').click();
    await page.waitForFunction(() => !document.querySelector('#qtoggles [data-quick="pause"]').closest('.qt').classList.contains('on'), null, { timeout: 15000 }).catch(() => {});
    acts.resumed = await page.locator('#qtoggles .qt.on', { has: page.locator('[data-quick="pause"]') }).count() === 0;
    // Public mode on from its tile, then the card collapses from the tile's
    // link, and public mode goes off again.
    if (!(await page.locator('#pub_domain').isVisible())) await page.click('#qtoggles [data-pubcard]');
    await page.fill('#pub_domain', 'public.example.com');
    await page.click('#qtoggles [data-quick="public"]');
    await page.waitForFunction(() => document.querySelector('#qtoggles [data-quick="public"]').closest('.qt').classList.contains('on'), null, { timeout: 15000 }).catch(() => {});
    acts.publicOn = await page.locator('#qtoggles .qt.on', { has: page.locator('[data-quick="public"]') }).count() === 1;
    await page.waitForTimeout(1500);
    await page.click('#qtoggles [data-pubcard]');
    await page.waitForTimeout(300);
    acts.publicCollapsed = await page.locator('#pubcard').isHidden();
    await page.click('#qtoggles [data-quick="public"]');
    await page.waitForFunction(() => !document.querySelector('#qtoggles [data-quick="public"]').closest('.qt').classList.contains('on'), null, { timeout: 15000 }).catch(() => {});
    acts.publicOff = await page.locator('#qtoggles .qt.on', { has: page.locator('[data-quick="public"]') }).count() === 0;
  }
  // The owner saves settings as they are, plus a relay monitor, which
  // brings the monitors' column to Sources.
  if (await menuOpen(page, 'opt_settings')) {
    await page.fill('#monitors', pubkey);
    await page.click('#save');
    await page.waitForFunction(() => document.querySelector('#savenote').textContent !== '', null, { timeout: 10000 });
    acts.settings = await note('#savenote');
    await page.click('#toptabs [data-top="sources"]');
    await page.locator('#monhead').waitFor({ state: 'visible', timeout: 15000 }).catch(() => {});
    acts.monitorsColumn = await page.locator('#monhead').isVisible();
    if (shots) await page.screenshot({ path: `${shots}/${expectRole}-desktop-35-monitors.png`, fullPage: true });
  }
  // An export downloads.
  if (await menuOpen(page, 'opt_data')) {
    const [dl] = await Promise.all([page.waitForEvent('download', { timeout: 10000 }), page.click('#exp_btn')]);
    acts.export = dl.suggestedFilename();
  }
  // Deleting a note from the Archive signs a deletion and drops the card.
  await page.click('#toptabs [data-top="outbox"]');
  const card = page.locator('#outbox-list .inboxrow', { hasText: 'hello from the owner' });
  if (await card.count().catch(() => 0) === 0) await card.first().waitFor({ timeout: 10000 }).catch(() => {});
  // A relay that refused the note says why, and the note can be sent to it
  // again by hand.
  if (await card.locator('[data-blast]').count()) {
    await card.first().locator('[data-blast]').click();
    acts.why = await card.first().locator('.bwhy').first().textContent();
    if (shots) await page.screenshot({ path: `${shots}/${expectRole}-desktop-35-delivery.png`, fullPage: true });
    const answer = page.waitForResponse((r) => r.url().endsWith('/api/events/retry'), { timeout: 60000 });
    await card.first().locator('[data-retry]').click();
    const r = await answer;
    acts.retry = r.ok() ? (await r.json()).delivered : 'HTTP ' + r.status();
    await page.waitForTimeout(300);
    acts.retryNote = await note('#outbox-count');
    if (shots) {
      await page.setViewportSize({ width: 390, height: 844 });
      await page.screenshot({ path: `${shots}/${expectRole}-phone-35-delivery.png`, fullPage: true });
      await page.setViewportSize({ width: 1280, height: 860 });
    }
  }
  if (await card.count()) {
    page.once('dialog', (d) => d.accept());
    // The card goes at once; what the server did comes back later.
    const answer = page.waitForResponse((r) => r.url().endsWith('/api/delete'), { timeout: 60000 });
    await card.first().locator('[data-del]').click();
    await card.first().waitFor({ state: 'detached', timeout: 10000 }).catch(() => {});
    acts.cardGone = await card.count() === 0;
    const r = await answer;
    acts.deleted = r.ok() ? (await r.json()).deleted : 'HTTP ' + r.status();
  }
  acts.deleteNote = await note('#outbox-count');
  if (shots) await page.screenshot({ path: `${shots}/${expectRole}-desktop-40-deleted.png`, fullPage: true });
}

// The owner's Banned list in Settings: each row's Unban lifts its ban, and
// the section goes once both lists are empty.
async function unban(page, acts) {
  if (!(await menuOpen(page, 'opt_settings'))) return;
  await page.click('#settabs [data-tab="aggregator"]');
  await page.locator('#bansect').waitFor({ state: 'visible', timeout: 5000 }).catch(() => {});
  acts.bans = await page.locator('#bans .ban').count();
  acts.banNames = await page.locator('#bans .ban .mname').allTextContents();
  for (let i = 0; i < acts.bans; i++) {
    const n = await page.locator('#bans .ban').count();
    await page.locator('#bans .unban').first().click();
    await page.waitForFunction((n) => document.querySelectorAll('#bans .ban').length < n, n, { timeout: 10000 }).catch(() => {});
  }
  acts.bansHidden = await page.locator('#bansect').isHidden();
}

async function menuOpen(page, id) {
  await page.click('#avatar');
  const opt = page.locator('#' + id);
  if (!(await opt.isVisible())) { await page.keyboard.press('Escape'); return false; }
  await opt.click();
  await page.waitForTimeout(600);
  return true;
}
