package dashboard

const indexHTML = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>torii · dashboard</title>
<style>
  :root { color-scheme: light dark; --fg:#e8e8ea; --bg:#0e0f13; --dim:#8a8d98;
          --line:#23252d; --card:#161821; --accent:#e0b341; --bad:#e0554a; --good:#4ab86a; }
  @media (prefers-color-scheme: light) {
    :root { --fg:#1a1b20; --bg:#f6f6f8; --dim:#6a6d78; --line:#e2e3e8; --card:#fff; }
  }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg);
         font:14px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; }
  header { display:flex; align-items:baseline; gap:.6rem; padding:1.1rem 1.4rem; border-bottom:1px solid var(--line); }
  header h1 { font-size:1.05rem; margin:0; }
  header .tag { font-size:.7rem; opacity:.6; border:1px solid currentColor; border-radius:999px; padding:.05rem .5rem; }
  header .torii { color:var(--accent); }
  main { padding:1.4rem; max-width:70rem; margin:0 auto; }
  .tiles { display:grid; grid-template-columns:repeat(auto-fit,minmax(9rem,1fr)); gap:.8rem; margin-bottom:1.6rem; }
  .tile { background:var(--card); border:1px solid var(--line); border-radius:10px; padding:.9rem 1rem; }
  .tile .n { font-size:1.5rem; font-weight:600; }
  .tile .l { color:var(--dim); font-size:.72rem; text-transform:uppercase; letter-spacing:.04em; margin-top:.15rem; }
  h2 { font-size:.8rem; text-transform:uppercase; letter-spacing:.05em; color:var(--dim); margin:1.6rem 0 .6rem; }
  .wrap { overflow-x:auto; border:1px solid var(--line); border-radius:10px; }
  table { border-collapse:collapse; width:100%; font-size:.82rem; }
  th,td { text-align:left; padding:.45rem .7rem; white-space:nowrap; }
  th { color:var(--dim); font-weight:500; border-bottom:1px solid var(--line); position:sticky; top:0; background:var(--card); }
  tbody tr { border-bottom:1px solid var(--line); }
  tbody tr:last-child { border-bottom:none; }
  td.num { text-align:right; font-variant-numeric:tabular-nums; }
  tr.dead td { opacity:.5; }
  .pill { font-size:.68rem; padding:.05rem .45rem; border-radius:999px; }
  .pill.dead { background:color-mix(in srgb, var(--bad) 22%, transparent); color:var(--bad); }
  .pill.live { background:color-mix(in srgb, var(--good) 22%, transparent); color:var(--good); }
  .kinds { display:flex; flex-wrap:wrap; gap:.4rem; }
  .kchip { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:.3rem .6rem; font-size:.78rem; }
  .kchip b { color:var(--accent); }
  footer { color:var(--dim); font-size:.72rem; padding:1rem 1.4rem; }
</style>
</head>
<body>
<header>
  <h1><span class="torii">⛩ torii</span> <span id="name"></span></h1>
  <span class="tag">private aggregator</span>
  <span class="tag" id="clock"></span>
</header>
<main>
  <div class="tiles" id="tiles"></div>
  <h2>source relays — profiler</h2>
  <div class="wrap">
    <table>
      <thead><tr>
        <th>relay</th><th class="num">authors</th><th class="num">events</th>
        <th class="num">EOSE</th><th class="num">last event</th><th>status</th><th>NIP-77</th>
      </tr></thead>
      <tbody id="relays"></tbody>
    </table>
  </div>
  <h2>stored by kind</h2>
  <div class="kinds" id="kinds"></div>
</main>
<footer>auto-refreshing every 3s · torii aggregates your follow graph so one query is complete + fresh</footer>
<script>
const fmt = n => n.toLocaleString();
const bytes = b => b < 1<<20 ? (b/1024).toFixed(0)+' KiB' : b < 1<<30 ? (b/(1<<20)).toFixed(1)+' MiB' : (b/(1<<30)).toFixed(2)+' GiB';
async function tick() {
  let d;
  try { d = await (await fetch('/api/stats'+location.search)).json(); }
  catch (e) { return; }
  document.getElementById('name').textContent = d.name || '';
  document.getElementById('clock').textContent = new Date().toLocaleTimeString();
  const deadPct = d.relays ? Math.round(100*d.dead/d.relays) : 0;
  document.getElementById('tiles').innerHTML = [
    ['events stored', fmt(d.stored)],
    ['authors', fmt(d.authors)],
    ['source relays', fmt(d.relays)],
    ['productive', fmt(d.productive)],
    ['dead weight', d.dead+' ('+deadPct+'%)'],
    ['ingested (session)', fmt(d.ingested)],
    ['db size', bytes(d.dbBytes)],
  ].map(([l,n]) => '<div class="tile"><div class="n">'+n+'</div><div class="l">'+l+'</div></div>').join('');
  document.getElementById('relays').innerHTML = (d.relayRows||[]).map(r =>
    '<tr class="'+(r.dead?'dead':'')+'"><td>'+r.url.replace(/^wss?:\/\//,'')+'</td>'+
    '<td class="num">'+r.authors+'</td><td class="num">'+fmt(r.events)+'</td>'+
    '<td class="num">'+(r.eoseMs?r.eoseMs+'ms':'—')+'</td><td class="num">'+r.lastEventAgo+'</td>'+
    '<td>'+(r.dead?'<span class="pill dead">dead</span>':(r.events>0?'<span class="pill live">live</span>':'—'))+'</td>'+
    '<td>'+(r.neg==='yes'?'<span class="pill live">✓'+(r.negGained?' +'+fmt(r.negGained):'')+'</span>':(r.neg==='no'?'<span style="opacity:.4">✗</span>':'—'))+'</td></tr>'
  ).join('') || '<tr><td colspan="7" style="opacity:.5">resolving outbox relays…</td></tr>';
  document.getElementById('kinds').innerHTML = (d.kinds||[]).map(k =>
    '<div class="kchip">kind '+k.kind+' · <b>'+fmt(k.count)+'</b></div>').join('') ||
    '<span style="opacity:.5">no events yet</span>';
}
tick(); setInterval(tick, 3000);
</script>
</body>
</html>`
