// The dashboard page's script. Served as /assets/app.js, after
// /assets/signer.js (the NIP-46 client).
const $=id=>document.getElementById(id);
const fmt=n=>Number(n||0).toLocaleString();
// A zap amount in its own unit: sats, XSL (from grains), or a mint's unit.
function fmtAmount(a){
  if(a.unit==='sat') return fmt(a.value)+(a.value===1?' sat':' sats');
  if(a.unit==='xsl'){ const w=Math.floor(a.value/1e8), f=String(a.value%1e8).padStart(8,'0').replace(/0+$/,''); return fmt(w)+(f?'.'+f:'')+' XSL'; }
  return fmt(a.value)+' '+a.unit;
}
const fmtAmounts=as=>as.map(fmtAmount).join(' · ');
// Writes go as JSON: torii refuses any other body (see same_origin_writes).
const JSONH={'content-type':'application/json'};
// The server's reason for a failed request: errors are plain text (or JSON
// with an error field), never to be parsed as the success shape.
async function errText(r){ const t=await r.text().catch(()=>''); try{ const j=JSON.parse(t); if(j&&j.error) return j.error; }catch(e){} return t.trim()||('HTTP '+r.status); }
const bytes=b=>b<1048576?(b/1024).toFixed(0)+' KiB':b<1073741824?(b/1048576).toFixed(1)+' MiB':(b/1073741824).toFixed(2)+' GiB';
const host=u=>(u||'').replace(/^wss?:\/\//,'');
// center-truncate long strings (e.g. onion URLs): keep the head and the tail
const midTrunc=(s,max)=>{ s=String(s||''); if(s.length<=max)return s; const keep=max-1,h=Math.ceil(keep/2); return s.slice(0,h)+'…'+s.slice(s.length-(keep-h)); };
// Escape server-supplied strings (relay URLs, pubkeys) before they go into
// innerHTML, relay URLs come from followed authors' kind:10002 and are untrusted.
const esc=s=>String(s==null?'':s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

let lastD=null,lastSync=0,sortKey='events',sortDir=-1,role='none',pollTimer=null;
async function tick(){
  let d; try{
    const r=await fetch('/api/stats');
    if(r.status===401){ showLogin(); return; }
    if(!r.ok) return;
    d=await r.json();
  }catch(e){ return; }
  lastD=d; lastSync=Date.now(); $('avatar').classList.remove('stale');
  $('empty').hidden = d.members>0 || d.authors>0 || d.notes>0 || d.following>0;
  $('tor-sep').hidden = !d.tor; $('tor-foot').hidden = !d.tor; // footer reflects real Tor state
  renderOverview(d);
  renderUpgrade(d.upgrade);
  renderWarmup(d.warmup);
  const cw=d.configWarnings||[]; $('cfgwarn').hidden=!cw.length;
  $('cfgwarn-text').innerHTML=cw.map(esc).join('<br>');
  // Operational widgets (fleet, kinds, sparkline) are the owner's Sources tab;
  // a scoped member payload carries none of that data, so skip them.
  // Members' stats carry no relay-wide numbers, so the chart is the owner's.
  document.querySelector('.ing.ov').hidden=!!d.scoped;
  if(!d.scoped){ renderSpark(d); renderTable(d); renderKinds(d); }
}
// The first pass after setup: what torii is doing while the dashboard is
// still empty. Members get the steps without the relay's numbers.
function renderWarmup(w){
  $('warmup').hidden=!w; if(!w) return;
  const order=['follows','relayLists','history'], at=order.indexOf(w.stage);
  const counted=w.follows>0;
  const steps=[
    ['Find who the members follow', counted&&at>0 ? fmt(w.follows)+' accounts' : ''],
    ['Look up where they post', counted ? fmt(Math.min(w.checked,w.follows))+' of '+fmt(w.follows)+' checked, '+fmt(w.relayLists)+' relay lists found' : ''],
    ['Fetch the last '+(w.lookbackHours||'few')+' hours', counted&&at===2 ? fmt(w.answered)+' of '+fmt(w.relays)+' relays done, '+fmt(w.events)+' events stored' : ''],
  ];
  $('warmup-steps').innerHTML=steps.map(([label,detail],i)=>{
    const st=i<at?'done':i===at?'now':'next';
    return '<li class="'+st+'"><span>'+esc(label)+'</span>'+(detail&&i<=at?' <span class="dim">'+esc(detail)+'</span>':'')+'</li>';
  }).join('');
  // Finding follows is quick; looking up relays and fetching history split the rest.
  // Without the numbers (a member's view) there's no progress to show.
  $('warmup-fill').parentElement.hidden=!counted;
  const p=at<=0?0.05:at===1?0.1+0.3*Math.min(1,w.checked/w.follows):0.4+0.6*(w.relays?Math.min(1,w.answered/w.relays):0);
  $('warmup-fill').style.width=Math.round(p*100)+'%';
}
// The owner's note about the move from 0.38's event store.
function renderUpgrade(u){
  $('upgraded').hidden=!u; if(!u) return;
  const mb=Math.max(1,Math.round(u.oldBytes/1048576));
  if(u.done){
    const skipped=u.expired+u.unreadable+(u.failed||0);
    $('upgraded-text').innerHTML='<b>Your events moved over from torii 0.38.</b> '+fmt(u.moved)+' events are in the new store'+(skipped?' ('+fmt(skipped)+' expired or unreadable ones were left behind)':'')+'. The old store ('+mb+' MB, in <code>'+esc(u.oldPath)+'</code>) is no longer used.';
    $('upgraded-delete').hidden=false;
  }else{
    $('upgraded-text').innerHTML=u.shortOfDisk
      ? '<b>Your events from torii 0.38 haven\'t moved over yet.</b> The new store '+esc(u.shortOfDisk)+'. Free some space and restart torii to try again.'
      : '<b>Moving your events from torii 0.38 stopped partway</b> ('+fmt(u.moved)+' moved so far): '+esc(u.lastError||'unknown error')+'. torii carries on without the rest and tries again at the next start.';
    $('upgraded-delete').hidden=true;
  }
}
$('upgraded-delete').onclick=async()=>{
  if(!confirm('Delete the old 0.38 event store? Everything in it is already in the new store.')) return;
  const b=$('upgraded-delete'); b.disabled=true;
  try{ const r=await fetch('/api/control?action=delete-old-store',{method:'POST',headers:JSONH}); if(!r.ok){ alert(await r.text()); b.disabled=false; return; } }catch(e){ b.disabled=false; return; }
  $('upgraded').hidden=true;
};
function copyAddr(btn,text){ if(!text)return; if(navigator.clipboard)navigator.clipboard.writeText(text); const old=btn.textContent; btn.textContent='copied ✓'; setTimeout(()=>{btn.textContent=old;},1100); }
$('addresses').addEventListener('click',e=>{ const b=e.target.closest('.cp'); if(b) copyAddr(b,b.dataset.copy); });
// A header dropdown: toggle on button click, close on any outside click.
// A menu button: opening moves focus to the first item, arrow keys move
// between items, and Escape closes it and returns focus to the button.
function makeDropdown(btnId,menuId){
  const menu=$(menuId),btn=$(btnId);
  const items=()=>[...menu.querySelectorAll('[role=menuitem]')].filter(b=>!b.hidden);
  const toggle=(force,focusBtn)=>{
    const open=force===undefined?menu.hidden:force;
    menu.hidden=!open; btn.setAttribute('aria-expanded',open);
    if(open){ const f=items()[0]; if(f) f.focus(); }
    else if(focusBtn) btn.focus();
  };
  btn.onclick=e=>{ e.stopPropagation(); toggle(); };
  document.addEventListener('click',()=>{ if(!menu.hidden) toggle(false); });
  menu.addEventListener('keydown',e=>{
    const its=items(), i=its.indexOf(document.activeElement);
    if(e.key==='Escape'){ e.preventDefault(); toggle(false,true); }
    else if(e.key==='ArrowDown'||e.key==='ArrowUp'){ e.preventDefault(); const n=its.length; if(n) its[(i+(e.key==='ArrowDown'?1:n-1))%n].focus(); }
    else if(e.key==='Tab') toggle(false);
  });
  return toggle;
}
// top-level tabs (Overview / Notifications / Archive / Sources / WoT), plus
// the Settings and Data panes the account menu opens
function showTop(name){
  document.querySelectorAll('.toppane').forEach(p=>p.hidden=p.id!=='pane-'+name);
  document.querySelectorAll('.toptab').forEach(t=>{ const on=t.dataset.top===name; t.classList.toggle('active',on); t.setAttribute('aria-selected',String(on)); });
  if(name==='settings') showTab('aggregator');
  if(name==='relays') TABLOADERS.relays();
  if(name==='inbox') loadInbox();
  if(name==='outbox') loadOutbox();
  if(name==='trust') TABLOADERS.trust();
  if(name===covPane()) loadCoverage();
}
document.querySelectorAll('.toptab').forEach(t=>t.onclick=()=>showTop(t.dataset.top));
document.addEventListener('click',e=>{ const g=e.target.closest('[data-goto]'); if(g) showTop(g.dataset.goto); });
$('emptycta').onclick=()=>showTop('settings');
// liveness dot only: goes amber if we haven't had a successful sync in >2 intervals
setInterval(()=>{ $('avatar').classList.toggle('stale', !lastSync || Date.now()-lastSync>11000); },2000);
document.querySelectorAll('th[data-sort] .sortbtn').forEach(b=>b.onclick=()=>{ const th=b.closest('th'); const k=th.dataset.sort; if(sortKey===k)sortDir=-sortDir; else{sortKey=k;sortDir=k==='url'?1:-1;} if(lastD)renderTable(lastD); });
function renderSpark(d){
  // Ingestion is bursty (quiet, then a spike when a generation resolves), so bars
  // read more honestly than a line, and one tall bar looks intentional, not broken.
  const s=d.series&&d.series.length?d.series:[0];
  const mx=Math.max(1,...s),now=s[s.length-1]||0,peak=Math.max(0,...s);
  // Nothing in the last half hour: the numbers say so, without an empty chart.
  document.querySelectorAll('.ing.ov').forEach(el=>el.classList.toggle('quiet',peak===0));
  document.querySelectorAll('.ingnow-v').forEach(el=>el.textContent=fmt(now));
  document.querySelectorAll('.ingnow-peak').forEach(el=>el.textContent=fmt(peak));
  const w=1000,h=100,pad=6,n=s.length,slot=(w-2*pad)/n,bw=Math.max(1,slot-3);
  let bars='';
  s.forEach((v,i)=>{
    const bh=v>0?Math.max(2,(v/mx)*(h-2*pad)):0;
    const x=pad+i*slot+(slot-bw)/2,y=h-pad-bh,cur=i===n-1;
    if(bh>0)bars+=`<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${bw.toFixed(1)}" height="${bh.toFixed(1)}" fill="var(--shu)" opacity="${cur?1:.5}"/>`;
  });
  const svg=`<svg viewBox="0 0 ${w} ${h}" preserveAspectRatio="none"><line x1="${pad}" y1="${h-pad}" x2="${w-pad}" y2="${h-pad}" stroke="var(--hair)" stroke-width="1" vector-effect="non-scaling-stroke"/>${bars}</svg>`;
  document.querySelectorAll('.spark').forEach(el=>el.innerHTML=svg);
}
// ---- overview pane ----
// The store's size against its cap. Over 80% of the map it turns red: at the
// map every save fails, so the owner should raise map_size_gb or the cap.
function dbCell(d){
  const tip='Disk space the event store uses. Retention prunes fetched events once the live data passes the size cap ('+bytes(d.capBytes)+'); members\' own events are never pruned. The store can never grow past map_size_gb ('+bytes(d.mapBytes)+').';
  if(!d.mapBytes) return ['db size',bytes(d.dbBytes),false,tip];
  const pct=Math.round(100*d.usedBytes/d.mapBytes);
  const full=pct>=80;
  const v=bytes(d.dbBytes)+` <small style="color:${full?'var(--shu-ink)':'var(--dim)'};font-weight:${full?600:400}">${pct}%</small>`;
  return ['db size · of map',v,false,tip+(full?' It is nearly full: raise map_size_gb, or lower the cap so retention prunes sooner.':'')];
}
function renderOverview(d){
  // Members get their own scoped numbers; the owner gets the relay aggregate.
  const neg=d.negChecked?`${d.negCapable}<small>/${d.negChecked}</small>`:'-';
  const filtered=(d.inboxTotal||0)-(d.inbox||0);
  const inboxVal=fmt(d.inbox)+(filtered>0?` <small style="color:var(--dim);font-weight:400">· ${fmt(filtered)} held back</small>`:'');
  const cells = d.scoped
    ? [['following',fmt(d.following),true,'The accounts you follow. torii keeps their posts coming in for you.'],['your notes',fmt(d.notes),false,'Events you wrote that torii keeps. Your own events are never pruned.'],['your inbox',inboxVal,false,'Replies, mentions, reactions and zaps addressed to you.'+(filtered>0?' The web-of-trust filter is holding back '+filtered+' more from outside your circle.':'')]]
    : [['events stored',fmt(d.stored),true,"Every event torii holds: members' feeds and inboxes, their own archives, and DMs."],['authors',fmt(d.authors),false,'How many different people have events stored here, mostly the accounts members follow.'],
       ['active relays',d.relays?`${fmt(d.productive)}<small>/${fmt(d.relays)}</small>`:'-',false,"Relays torii reads members' follows from that have sent anything since torii connected, out of all it reads from. Quiet relays often just carry people who rarely post."],
       ['negentropy',neg,false,'Relays that support NIP-77 sync, out of those checked so far. With them, torii can fetch exactly the events it is missing instead of downloading everything again.'],
       dbCell(d)];
  renderQuick(d);
  const miss=d.unreachable||0;
  $('covnote').hidden=!miss;
  $('covlink').textContent=miss===1?'1 person you follow may be missing notes':fmt(miss)+' people you follow may be missing notes';
  $('orail').innerHTML=cells.map(([l,v,k,t])=>`<div class="stat${k?' key':''}"><div class="v">${v}</div><div class="l lbl"${t?` data-tip="${esc(t)}" tabindex="0"`:''}>${l}</div></div>`).join('');
  const rows=[];
  if(d.serviceUrl) rows.push(['public',d.serviceUrl]);
  rows.push([d.serviceUrl?'local':'address',(location.protocol==='https:'?'wss://':'ws://')+location.host]);
  if(d.onion) rows.push(['onion','ws://'+d.onion]);
  renderClients(d.clients||[]);
  // With a public address, that one may be listed; the rest stay private.
  if(d.serviceUrl) $('connect-relays').firstChild.textContent='Only add the public address to the relay lists you publish on the ';
  $('addresses').innerHTML=rows.map(([k,v])=>`<div class="addrline"><span class="k">${k}</span><span class="v" title="${esc(v)}">${esc(midTrunc(v,40))}</span><button class="btn cp" data-copy="${esc(v)}">copy</button></div>`).join('');
  const pk=document.getElementById('n11pubkey'); if(pk&&d.owner) pk.textContent=d.owner;
}
// What a relay list's save did. One naming torii's private address is kept
// here only: sending it on would publish that address.
function pubNote(j){
  if(j.private) return '✓ saved on torii only: it names torii\'s private address, so it isn\'t published';
  return `✓ published to ${j.published} relay${j.published===1?'':'s'}${j.failed?` · ${j.failed} failed`:''}`;
}
// The clients that signed in as you lately (#7). None is the usual reason
// for "I added torii and see nothing".
function renderClients(cs){
  const el=$('clients'); if(!el) return;
  el.innerHTML=cs.length
    ?'<span class="k">signed in lately</span>'+cs.map(c=>`<div class="cli"><span class="v" title="${esc(c.agent)}">${esc(c.agent?midTrunc(c.agent,48):'a client that sent no name')}</span><span class="dim">${agoShort(c.at)} ago</span></div>`).join('')
    :'<p class="hint">No client has signed in as you yet. If torii shows nothing in your client, check that the client signs in to relays (NIP-42).</p>';
}
// Relay controls: the owner's switches for what torii is doing right now,
// each with a tooltip saying what its state means. A change applies live, as a
// settings save does. Members don't see them: they're the relay's.
/** @type {[string,string,string,(d:any)=>boolean,string,string][]} */
const QUICK=[
  ['public','Public mode','',()=>!!(pub&&pub.enabled),'Anyone can read opted-in members\' public notes','Only members can use this relay'],
  ['tor','Tor','aggregator',d=>d.tor,'Fetching from other relays through Tor','Connecting to other relays directly'],
  ['wot','Web-of-trust inbox','advanced',d=>d.wotInbox,'Only people members trust reach their inboxes','Anyone can reach members\' inboxes'],
  ['pause','Pause fetching','advanced',d=>!!d.paused,'Not fetching from other relays. Clients and the outbox carry on','Fetching from other relays'],
];
let quickNote='',quickBusy=false,lastStats=null;
function renderQuick(d){
  if(d) lastStats=d; d=lastStats; if(!d) return;
  const owner=!d.scoped;
  $('qtoggles').hidden=!owner; if(!owner) return;
  $('qtoggles').innerHTML=QUICK.map(([k,label,tab,on,yes,no])=>{ const v=!!on(d);
    const stateText=k==='public'&&v&&pub&&pub.domain?'Serving at wss://'+pub.domain:(v?yes:no);
    const link=tab?`<button class="qlink" type="button" data-settab="${tab}">settings</button>`:`<button class="qlink${!pubOpen&&pubListsNeedWork()?' qwarn':''}" type="button" data-pubcard aria-expanded="${pubOpen}">${pubOpen?'hide details':pubListsNeedWork()?'fix relay lists':pub&&pub.domain?'details':'set up'}</button>`;
    return `<div class="qt${v?' on':''}${k==='pause'?' warn':''}"><div class="qth"><span class="ql" id="ql_${k}">${esc(label)}</span><span class="tgl${v?' on':''}" role="switch" tabindex="0" aria-checked="${v}" aria-labelledby="ql_${k}" data-quick="${k}" title="${esc(stateText)}"></span></div>${link}</div>`; }).join('')
    +(quickNote?`<span class="qnote" role="status">${esc(quickNote)}</span>`:'');
}
async function flipQuick(t){
  if(quickBusy) return;
  const key=t.dataset.quick, on=!t.classList.contains('on');
  if(key==='public'){ togglePublic(); return; }
  quickBusy=true; flip(t);
  try{
    const r=await fetch('/api/quick',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({key,on})});
    quickNote=r.ok?((await r.json()).note||''):'Error: '+await errText(r);
    if(r.ok&&key==='wot') applyWotVisibility(on);
  }catch(e){ quickNote='Error saving'; }
  quickNote=quickNote==='applied live'?'':quickNote;
  quickBusy=false; await tick();
}
// The owner's public card opens and closes from the Public mode tile, and
// remembers which it was.
// Whether the member's relay lists disagree with what torii serves: missing
// it while their notes are public, or still naming it once they aren't.
function pubListsNeedWork(){ return !!(pub&&pub.url)&&(pub.enabled&&pub.me?(!pub.inRelays||!pub.inDms):(pub.inRelays||pub.inDms)); }
function setPubOpen(open){ pubOpen=open; try{ localStorage.setItem('torii.pubOpen',open?'1':''); }catch(e){} if(pub) renderPublic(); renderQuick(null); }
function showPubcard(){ setPubOpen(true); const c=$('pubcard'); c.scrollIntoView({behavior:'smooth',block:'center'}); const f=$('pub_domain'); if(f) f.focus(); }
$('qtoggles').addEventListener('click',e=>{
  const t=e.target.closest('.tgl[data-quick]');
  if(t){ flipQuick(t); return; }
  if(e.target.closest('[data-pubcard]')){ if(pubOpen) setPubOpen(false); else showPubcard(); return; }
  const b=e.target.closest('[data-settab]'); if(!b) return; showTop('settings'); showTab(b.dataset.settab);
});
// ---- Public relay: the owner's public mode switch, each member's opt-in,
// and torii in the member's relay lists (NIP-65 and NIP-17). Lists are
// signed here with the member's signer; torii never holds a key.
let pub=null,pubChecks=null,pubBusy=false,pubOpen=(()=>{ try{ return !!localStorage.getItem('torii.pubOpen'); }catch(e){ return false; } })();
async function loadPublic(){
  try{ const r=await fetch('/api/public'); if(!r.ok){ $('pubcard').hidden=true; return; } pub=await r.json(); }catch(e){ return; }
  renderPublic(); renderQuick(null);
}
function pubSay(msg,bad){ const n=$('pubnote'); n.textContent=msg||''; n.style.color=bad?'var(--shu-ink)':'var(--dim)'; }
function renderPublic(){
  const owner=role==='owner';
  let h='';
  // The owner's card waits behind the Public mode tile's link.
  if(owner&&!pubOpen){ $('pubbody').innerHTML=''; $('pubcard').hidden=true; return; }
  if(owner){
    h+=`<div class="pubrow"><label class="lab" for="pub_domain" style="margin:0">Domain</label>`
      +`<input class="field" id="pub_domain" placeholder="relay.example.com" value="${esc(pub.domain||'')}">`
      +(pub.enabled?`<button class="btn" id="pub_save">Save</button>`:'')
      +`<button class="btn" id="pub_check"${pub.domain?'':' disabled'}>Check</button></div>`
      +`<p class="hint">${pub.enabled?'Public mode is on. Turn it off in the controls above.':'Set the domain, then turn on public mode in the controls above.'}${pub.enabled?'':pub.docker?' To set up, forward ports 80 and 443 and run <code>docker compose --profile public up -d</code>.':' Needs a TLS proxy in front (see PUBLIC-DEPLOYMENT.md).'}</p>`;
    if(pubChecks) h+=`<ul class="pubchecks">${pubChecks.map(s=>`<li class="${s.ok===true?'ok':s.ok===false?'bad':'skip'}"><b>${esc(s.step)}</b> ${esc(s.detail||(s.ok===null?'not checked':''))}</li>`).join('')}</ul>`;
  }
  if(pub.enabled&&pub.url){
    h+=`<div class="pubrow"><span class="tgl${pub.me?' on':''}" id="pub_me" role="switch" tabindex="0" aria-checked="${pub.me}" aria-label="Serve my public notes"></span><span>Serve my public notes at <code>${esc(pub.url)}</code></span></div>`;
    if(pub.me&&(!pub.inRelays||!pub.inDms)) h+=`<p class="hint">Add it to your relay lists so people can find your notes and reach you here.`
      +(!pub.inDms&&pub.dmCount>=3?` It replaces the last of your ${pub.dmCount} DM relays, since clients expect three at most.`:'')
      +`<button class="btn" id="pub_add">Add to my lists</button></p>`;
  } else if(!owner&&!pub.enabled){
    h+=`<p class="hint">This relay is private. If the owner turns on public mode, you can choose to serve your public notes here.</p>`;
  }
  if(pub.url&&(pub.inRelays||pub.inDms)&&!(pub.enabled&&pub.me)) h+=`<p class="hint">Your relay lists still include ${esc(pub.url)}, which no longer serves your notes.<button class="btn" id="pub_remove">Remove it</button></p>`;
  $('pubbody').innerHTML=h;
  $('pubcard').hidden=!h;
}
async function pubPost(body){
  const r=await fetch('/api/public',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
  if(!r.ok) throw new Error(await errText(r));
  const j=await r.json();
  // Written but not applied: the relay still runs the old setting.
  if(j.status==='saved') throw new Error(j.note);
  return j.note||'';
}
// Sign and publish the member's kind 10002 and 10050 with `url` added (as
// read and write) or removed. A DM list of three loses its last relay to
// make room, as NIP-17 asks for short lists.
async function editLists(url,add){
  const S=signer(); if(!S) throw new Error('Sign in with an extension or remote signer to sign your relay lists.');
  const same=u=>normRelay(u)===normRelay(url);
  const now=()=>Math.floor(Date.now()/1000);
  const post=async(kind,tags)=>{
    const ev=await S.signEvent({kind,created_at:now(),tags,content:''});
    const r=await fetch(kind===10002?'/api/relays':'/api/dmrelays',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(ev)});
    if(!r.ok) throw new Error(await errText(r));
  };
  const rl=await (await fetch('/api/relays')).json();
  if(add!==rl.some(r=>same(r.url))){
    const keep=rl.filter(r=>!same(r.url));
    if(add) keep.push({url,read:true,write:true});
    await post(10002,keep.map(r=>r.read&&r.write?['r',r.url]:r.read?['r',r.url,'read']:['r',r.url,'write']));
  }
  let dm=await (await fetch('/api/dmrelays')).json();
  const hasDm=dm.some(same);
  if(add!==hasDm){
    dm=dm.filter(u=>!same(u));
    if(add){ if(dm.length>=3) dm.pop(); dm.push(url); }
    await post(10050,dm.map(u=>['relay',u]));
  }
}
async function pubAct(fn){
  if(pubBusy) return; pubBusy=true;
  try{ await fn(); }catch(e){ pubSay(e.message||'Signing cancelled or failed.',true); }
  pubBusy=false; await loadPublic();
}
async function runPubCheck(){
  pubSay('Checking '+pub.domain+'…');
  try{ const r=await fetch('/api/public/check'); if(!r.ok) throw new Error(await errText(r)); pubChecks=(await r.json()).steps; pubSay(pubChecks.every(s=>s.ok)?'wss://'+pub.domain+' reaches this relay.':''); }
  catch(e){ pubSay(e.message,true); }
  renderPublic();
}
// The public mode switch lives in the relay controls; the domain is typed
// in the public card below them.
function togglePublic(){
  if(!pub) return;
  pubAct(async()=>{
    const on=!pub.enabled, field=$('pub_domain'), domain=field?field.value.trim():'';
    if(!pubOpen) setPubOpen(true);
    if(on&&!domain&&!pub.domain){ showPubcard(); throw new Error('Type your domain first, such as relay.example.com.'); }
    pubSay(await pubPost({on,domain})||'');
    if(on){ pub.domain=domain||pub.domain; setTimeout(runPubCheck,0); } else { pubChecks=null; pubSay('Public mode is off. Members are reminded to take it out of their relay lists.'); }
  });
}
$('pubcard').addEventListener('click',e=>{
  const id=(e.target.closest('[id]')||{}).id;
  if(id==='pub_save') pubAct(async()=>{
    const domain=$('pub_domain').value.trim(); if(!domain) throw new Error('Type your domain, such as relay.example.com.');
    pubSay(await pubPost({on:true,domain})||'Saved.'); pub.domain=domain; setTimeout(runPubCheck,0);
  });
  if(id==='pub_check') pubAct(runPubCheck);
  else if(id==='pub_me') pubAct(async()=>{
    const on=!pub.me; await pubPost({me:on});
    if(on&&signer()){ pubSay('Signing your relay lists…'); await editLists(pub.url,true); pubSay('Your public notes are served here, and your relay lists name it.'); }
    else if(!on&&(pub.inRelays||pub.inDms)&&signer()){ pubSay('Signing your relay lists…'); await editLists(pub.url,false); pubSay('Your notes are private again, and your relay lists no longer name it.'); }
    else pubSay(on?'Your public notes are served here.':'Your notes are private again.');
  });
  else if(id==='pub_add') pubAct(async()=>{ pubSay('Signing your relay lists…'); await editLists(pub.url,true); pubSay('Your relay lists name it now.'); });
  else if(id==='pub_remove') pubAct(async()=>{ pubSay('Signing your relay lists…'); await editLists(pub.url,false); pubSay('Removed from your relay lists.'); });
});
$('pubcard').addEventListener('keydown',e=>{ if((e.key===' '||e.key==='Enter')&&e.target.classList.contains('tgl')){ e.preventDefault(); e.target.click(); } });
// Import from a running Haven (haven.js does the pulling).
$('haven_btn').onclick=async function(){
  const note=$('haven_note'), S=signer();
  if(!S||!myPub){ note.textContent='Sign in with an extension or remote signer first.'; return; }
  // The page's CSP allows only wss:, so say so rather than fail like a network error.
  if(/^\s*ws:\/\//i.test($('haven_url').value)){ note.textContent='The dashboard can only reach a Haven over wss://.'; return; }
  this.disabled=true;
  const totals={imported:0,duplicate:0,invalid:0,failed:0,skipped:0}; let trouble='';
  const upload=async(lines)=>{
    const r=await fetch('/api/import/file',{method:'POST',headers:{'content-type':'application/x-ndjson'},body:lines});
    if(!r.ok) throw new Error('import failed: '+await errText(r));
    const j=await r.json(); for(const k in totals) totals[k]+=j[k]||0;
    if(!trouble&&j.error) trouble=j.error;
    if(!trouble&&j.truncated) trouble='a batch was cut short at the import limit';
  };
  try{
    const {error}=await window.toriiHaven.pull($('haven_url').value,myPub,S,upload,t=>{ note.textContent=t; });
    let t='imported '+fmt(totals.imported)+' · '+fmt(totals.duplicate)+' already present';
    if(totals.invalid) t+=' · '+fmt(totals.invalid)+' with bad signatures skipped';
    if(totals.skipped) t+=' · '+fmt(totals.skipped)+' not yours skipped';
    if(totals.failed) t+=' · '+fmt(totals.failed)+' refused by the store';
    if(trouble) t+=' · '+trouble;
    await loadPublic();
    if(pub&&pub.enabled&&pub.url&&!pub.me) t+=' · to move your relay lists too, turn on "Serve my public notes" on the Overview';
    note.textContent=t+(error?' · stopped early: '+error:'');
    evFetch('outbox',false);
  }catch(e){ note.textContent=e.message; }
  this.disabled=false;
};
async function fetchNip11(){
  let n; try{ n=await (await fetch('/',{headers:{accept:'application/nostr+json'}})).json(); }catch(e){ return; }
  const lim=n.limitation||{};
  const rows=[
    {k:'name',v:n.name||'torii'},
    {k:'about',v:n.description||''},
    {k:'pubkey',v:'-',id:'n11pubkey',mono:true,keep:true},
    {k:'software',v:n.software||'torii',mono:true,keep:true},
    {k:'version',v:n.version||'',mono:true,keep:true},
    {k:'nips',v:(n.supported_nips||[]).join(', '),mono:true},
    {k:'access',v:(lim.auth_required?'auth required':'open')+(lim.restricted_writes?' · restricted writes':'')},
    {k:'contact',v:n.contact||''}
  ].filter(r=>r.keep||(r.v&&(''+r.v).trim()));
  $('nip11').innerHTML=rows.map(r=>`<div class="row"><span class="k">${r.k}</span><span class="v${r.mono?' mono':''}"${r.id?` id="${r.id}"`:''} title="${esc(r.v)}">${esc(r.v)}</span></div>`).join('');
  if(lastD&&lastD.owner) $('n11pubkey').textContent=lastD.owner;
}
function renderTable(d){
  const live=(d.relayRows||[]).filter(r=>!r.dead);
  live.sort((a,b)=>{ if(sortKey==='url')return sortDir*host(a.url).localeCompare(host(b.url)); return sortDir*((a[sortKey]||0)-(b[sortKey]||0)); });
  document.querySelectorAll('th[data-sort]').forEach(th=>{ const b=th.querySelector('.sortbtn'), ar=b.querySelector('.ar'); if(ar)ar.remove(); const on=th.dataset.sort===sortKey; th.setAttribute('aria-sort',on?(sortDir<0?'descending':'ascending'):'none'); if(on)b.insertAdjacentHTML('beforeend',`<span class="ar" aria-hidden="true">${sortDir<0?'▼':'▲'}</span>`); });
  const mon=d.monitors, skip=mon?mon.skippedCount:0;
  $('relaycount').textContent=[d.dead?`${fmt(d.dead)} dead relays hidden`:'',skip?`${fmt(skip)} skipped: monitors say offline`:''].filter(Boolean).join(' · ');
  $('relaycount').title=skip?'Not dialled, because every trusted relay monitor that reports on them says they are offline:\n'+mon.skipped.map(host).join('\n')+(skip>mon.skipped.length?'\n…':''):'';
  $('monhead').hidden=!mon;
  const monCell=m=>!mon?'':`<td class="r">${!m?'-':m.up?`<span class="efast" title="${m.up} monitor(s) say up${m.down?`, ${m.down} down`:''}${m.rtt!=null?`; fastest round trip ${m.rtt} ms`:''}">up${m.rtt!=null?` ${m.rtt}ms`:''}</span>`:`<span class="eslow" title="${m.down} monitor(s) say down">down</span>`}</td>`;
  const eose=ms=>ms?`<span class="${ms<600?'efast':ms<1500?'':'eslow'}">${ms}ms</span>`:'-';
  $('rows').innerHTML=live.map(r=>`<tr><td title="${esc(host(r.url))}">${esc(host(r.url))}</td><td class="r">${r.authors}</td><td class="r">${fmt(r.events)}</td><td class="r">${eose(r.eoseMs)}</td><td class="r">${r.lastEventAgo}</td><td class="r">${r.neg==='yes'?'<span class="neg-y" title="NIP-77 negentropy supported">✓</span>':(r.neg==='no'?'<span class="neg-n" title="no NIP-77">✗</span>':'-')}</td>${monCell(r.mon)}</tr>`).join('')||`<tr><td colspan="${mon?7:6}" style="color:var(--faint)">resolving…</td></tr>`;
}
const KCOL=['var(--shu)','#d98b4a','#c9a23e','#7fae5a','#5fb98a','#4fb0a6','#5a9fd9','#8f7fd9','#b76fc0','#c96f96','#a0968b','#7c756b'];
// Kind names and the kinds toggled together (git, calendar and the like),
// from torii's own lists (kinds.rs), embedded in the page.
const KINFO=JSON.parse($('kinds').textContent);
const KNAME=KINFO.names;
const KGROUPS=KINFO.groups;
function renderKinds(d){
  const ks=d.kinds||[];const tot=ks.reduce((a,k)=>a+k.count,0)||1;
  $('kindtotal').textContent=`${fmt(tot)} events · ${ks.length} kinds`;
  $('kbar').innerHTML=ks.map((k,i)=>`<span style="width:${100*k.count/tot}%;background:${KCOL[i%KCOL.length]}" title="kind ${k.kind}${KNAME[k.kind]?' · '+KNAME[k.kind]:''}: ${fmt(k.count)}"></span>`).join('');
  $('kchips').innerHTML=ks.map((k,i)=>`<span class="kchip" title="${KNAME[k.kind]||'kind '+k.kind}"><i style="background:${KCOL[i%KCOL.length]}"></i>${KNAME[k.kind]||'kind '+k.kind} <b>${fmt(k.count)}</b></span>`).join('');
}
// ---- feed coverage (#2): which of your own follows torii can read ----
// The owner's is on Sources; members don't get Sources, so theirs is at
// the foot of their Relays tab. Either way it lists the viewer's follows.
const COVWHY={
  no_relay_list:['no relay list','torii has found no relay list for them, so it only looks on the discovery relays.'],
  no_usable_relays:['no usable relays','Their relay list names no relay torii can connect to.'],
  offline:['relays offline',"torii can't connect to their relays."],
  refusing:['relays refuse torii','Their relays turn torii away, maybe for payment or sign-in.'],
  silent:['relays send nothing','Their relays have sent torii nothing for a while.'],
  dead:['relays down','Their relays are offline, refusing, or send nothing.'],
  monitors_offline:['monitors say offline','Every relay monitor you trust that reports on their relays says they are offline, so torii skips them and only looks on the discovery relays.'],
};
function covPane(){ return role==='owner'?'sources':'relays'; }
function placeCoverage(){
  const owner=role==='owner';
  (owner?$('pane-sources'):document.querySelector('#pane-relays .narrow')).insertBefore($('coverage'),owner?$('kindhead'):null);
  $('covhead').classList.toggle('gap',!owner);
}
$('covlink').onclick=()=>{ showTop(covPane()); $('coverage').scrollIntoView({block:'start'}); };
async function loadCoverage(){
  let c; try{ const r=await fetch('/api/coverage'); if(!r.ok) return; c=await r.json(); }catch(e){ return; }
  const cell=(n,l,tip,key)=>`<div class="stat${key&&n?' key':''}"><div class="v">${fmt(n)}</div><div class="l lbl" data-tip="${esc(tip)}" tabindex="0">${l}</div></div>`;
  const some=c.ingesting&&c.follows>0;
  $('covcounts').innerHTML=some?cell(c.covered,'covered','At least one relay torii reads them from works.')
    +cell(c.partly,'partly','Some of the relays torii reads them from are down or refuse it.')
    +cell(c.unreachable,'unreachable','No relay of theirs works for torii, so their notes may be missing.',true):'';
  $('covlist').innerHTML=some?(c.named||[]).map(u=>{
    const [why,tip]=COVWHY[u.reason]||[u.reason,''];
    const nm=u.name&&u.name.trim()?esc(u.name):`<span class="covnpub">${esc(midTrunc(u.npub,20))}</span>`;
    return `<div class="mem covrow">${idAv(u.pubkey,u.name)}<span class="mname" title="${esc(u.npub)}">${nm}</span><span class="covwhy" title="${esc(tip)}">${esc(why)}</span>${u.lastNote?`<span class="covseen" title="the newest note torii has from them">${agoShort(u.lastNote)} ago</span>`:''}</div>`;
  }).join(''):'';
  const more=some&&c.unreachable>(c.named||[]).length?`Showing the first ${fmt(c.named.length)} of ${fmt(c.unreachable)}.`:'';
  $('covcap').textContent=!c.ingesting?"torii doesn't fetch your follows."
    :!c.follows?'No follow list found yet.'
    :c.paused?'Fetching is paused. '+more
    :!c.unreachable?'torii can read everyone you follow.':more;
}
// ---- nostr sign-in (NIP-07 / NIP-98) ----
let myPub=null;
function showLogin(setup){
  if(pollTimer){clearInterval(pollTimer);pollTimer=null;}
  $('login').hidden=false;
  const s=!!setup;
  $('signinfine').hidden=s; $('setupmsg').hidden=!s; $('n46').hidden=s;
  $('n46again').hidden=s||!(window.toriiNip46&&toriiNip46.savedUser());
  $('loginsub').textContent=s?'No members are configured yet.':'This relay is private. Sign in with your nostr key to continue.';
  if(s){ $('signin').hidden=true; return; }
  // Extensions can add window.nostr a moment after the page loads, so look
  // again for a few seconds before settling on "no extension".
  showSignInChoices();
  for(const ms of [300,1000,2500]) setTimeout(()=>{ if(!$('login').hidden) showSignInChoices(); },ms);
}
// A NIP-07 extension puts window.nostr on the page. Offer it only when there
// is one; otherwise a remote signer is the way in.
function hasExtension(){ return !!(window.nostr&&typeof window.nostr.signEvent==='function'); }
function showSignInChoices(){
  const ext=hasExtension();
  $('signin').hidden=!ext;
  $('n46or').textContent=ext?'or use a remote signer (NIP-46)':'Sign in with a remote signer (NIP-46)';
  $('n46scan').classList.toggle('p',!ext);
}
function startDashboard(){ $('login').hidden=true; if(!pollTimer){ tick(); pollTimer=setInterval(tick,5000); } fetchNip11(); pollImport(); loadPublic(); }
function applyIdentity(r,pubkey){
  role=r; myPub=pubkey||null;
  $('ownerctl').hidden = r!=='owner';
  placeCoverage();
  const id=$('ident');
  if((r==='owner'||r==='member') && pubkey){
    id.hidden=false;
    $('toptabs').hidden=false;
    $('opt_settings').hidden = r!=='owner';      // settings live in the account menu
    $('toptab-sources').hidden = r!=='owner';   // operational internals: owner only
    const hue=parseInt(pubkey.slice(0,6),16)%360;      // deterministic fallback avatar
    $('avfb').style.background='hsl('+hue+' 50% 42%)';
    $('avfb').textContent=pubkey.slice(0,2).toUpperCase();
    $('avfb').hidden=false; $('avimg').hidden=true;
    $('idname').textContent=(r==='owner'?'Owner':'Member');
    showSigner();
    $('idnpub').textContent=pubkey.slice(0,8)+'…'+pubkey.slice(-4);
  } else { id.hidden=true; $('toptabs').hidden=true; }
}
// Which signer this session signs with (#9): a remote signer connected
// here, or the browser's NIP-07 extension.
function showSigner(){
  const S=window.toriiSigner, el=$('idsigner');
  if(!el) return;
  const relays=S&&S.session&&S.session.relayUrls||[];
  el.textContent=S?'signed in with a remote signer (NIP-46)'+(relays.length?', through '+relays.map(u=>u.replace(/^wss?:\/\//,'')).join(', '):''):hasExtension()?'signed in with a browser extension (NIP-07)':'no signer connected: signing needs one';
  el.classList.toggle('warn',!S&&!hasExtension());
  $('opt_disconnect').hidden=!S;
}
async function loadProfile(){
  if(!myPub) return;
  let p; try{ p=await (await fetch('/api/profile')).json(); }catch(e){ return; }
  if(p.name) $('idname').textContent=p.name;
  if(p.npub) $('idnpub').textContent=p.npub;
  if(p.picture){ const img=$('avimg'); img.onload=()=>{img.hidden=false;$('avfb').hidden=true;}; img.onerror=()=>{img.hidden=true;$('avfb').hidden=false;}; img.src='/api/avatar'; }
}
// syncPrivateLists decrypts the member's private (NIP-51 encrypted) list entries
// with their signer and submits the referenced e/a tags, and the keys in their
// private mute list, to torii, which is keyless and can't read them itself. torii then hydrates those items and protects them
// from retention. Replace-on-sync: torii overwrites the member's set each time, so
// removing a private bookmark drops it on the next login.
async function syncPrivateLists(){
  const S=signer();
  if(!S||!myPub) return;
  const n44=S.nip44, n04=S.nip04;
  if(!(n44&&n44.decrypt)&&!(n04&&n04.decrypt)) return; // signer can't decrypt; leave the set untouched
  let lists; try{ lists=await (await fetch('/api/lists')).json(); }catch(e){ return; }
  if(!Array.isArray(lists)) return;
  const dec=async ct=>{
    const api=ct.includes('?iv=')?n04:n44; // NIP-04 ciphertext carries ?iv=, else NIP-44
    if(!api||!api.decrypt) return null;
    try{ return await api.decrypt(myPub, ct); }catch(e){ return null; }
  };
  const tags=[], seen=new Set(), mutes=[], muteSeen=new Set(); let hadContent=0, failed=0;
  for(const ev of lists){
    if(!ev||!ev.content) continue;
    hadContent++;
    const plain=await dec(ev.content);
    if(!plain){ failed++; continue; }
    let arr; try{ arr=JSON.parse(plain); }catch(e){ continue; }
    if(!Array.isArray(arr)) continue;
    // The mute list's private keys hide accounts; its e tags are muted
    // threads, not notes to keep.
    if(ev.kind===10000){
      for(const t of arr){
        if(Array.isArray(t)&&t[0]==='p'&&/^[0-9a-f]{64}$/.test(t[1]||'')&&!muteSeen.has(t[1])){ muteSeen.add(t[1]); mutes.push(t[1]); }
      }
      continue;
    }
    for(const t of arr){
      if(!Array.isArray(t)||t.length<2||(t[0]!=='e'&&t[0]!=='a')) continue;
      const k=t[0]+'|'+t[1]; if(seen.has(k)) continue; seen.add(k);
      tags.push(t);
    }
  }
  // Skip on ANY decrypt failure: a replace-on-sync POST of a partial set would
  // silently drop the failed lists' refs from protection. Better to keep the prior
  // set intact and retry next login (when the signer can decrypt everything).
  if(failed>0){ console.warn('torii: '+failed+' private list(s) could not be decrypted; skipping private-list sync'); return; }
  try{ await fetch('/api/privatelists',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({tags,mutes})}); }catch(e){}
}
// Show/hide the WoT surfaces (WoT tab + the Notifications filter toggle) to match
// whether the filter is on, so enabling it in Settings reveals them without a reload.
function applyWotVisibility(on){
  $('toptab-trust').hidden=!on;
  const wsel=$('inbox-wot');
  if(wsel){ wsel.hidden=!on; if(on) wsel.onchange=()=>evFetch('inbox',false); }
}
async function boot(){
  let s; try{ s=await (await fetch('/api/session')).json(); }catch(e){ s={role:'none',gated:true}; }
  // A remote signer this browser connected for this account comes back on
  // reload; one saved for another account is dropped.
  if(window.toriiNip46 && s.role!=='none'){
    const saved=toriiNip46.savedUser();
    if(saved&&saved===s.pubkey) window.toriiSigner=toriiNip46.restore();
    else if(saved) toriiNip46.forget();
  }
  applyIdentity(s.role, s.pubkey);
  if(s.role==='none'){ showLogin(s.setup); return; }
  applyWotVisibility(s.wot);
  if(s.wot) $('trust-status').textContent='Your web of trust: '+(s.wotSize?fmt(s.wotSize)+' accounts.':'loading…');
  startDashboard(); loadProfile(); syncPrivateLists();
}
// The signer the dashboard signs and decrypts with: the remote signer if one
// is connected, else the NIP-07 extension.
function signer(){
  const S=window.toriiSigner;
  if(!S) return window.nostr||null;
  // A remote signer may wait for approval on a phone: say so while it does.
  return {...S, signEvent:(ev)=>signWait(S.signEvent(ev))};
}
let signPending=0;
async function signWait(p){
  signPending++; $('signwait').hidden=false;
  try{ return await p; } finally{ if(--signPending===0) $('signwait').hidden=true; }
}
// Sign the NIP-98 login request with S and start the dashboard. Throws with
// the server's reason when it refuses. The event carries a one-time
// challenge torii issues to this browser, so it can't be signed ahead of
// time or used anywhere else.
async function loginWith(S){
  const url=location.origin+'/api/login';
  const c=await fetch('/api/login/challenge',{cache:'no-store'});
  if(!c.ok){ const e=new Error((await c.text())||'sign-in unavailable'); e.server=true; throw e; }
  const {challenge}=await c.json();
  const evt={kind:27235,created_at:Math.floor(Date.now()/1000),tags:[['u',url],['method','POST'],['challenge',challenge]],content:''};
  const signed=await S.signEvent(evt);
  const r=await fetch('/api/login',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(signed)});
  if(!r.ok){ const e=new Error((await r.text())||'sign-in rejected'); e.server=true; throw e; }
  const j=await r.json();
  applyIdentity(j.role, j.pubkey); applyWotVisibility(j.wot); startDashboard(); loadProfile(); syncPrivateLists();
}
async function signIn(){
  const msg=$('loginmsg'); msg.textContent='';
  if(!window.nostr){ msg.textContent='No NIP-07 extension found. Install nos2x or Alby, or use a remote signer below.'; return; }
  $('signin').disabled=true;
  n46Stop(); n46Drop();
  try{ await loginWith(window.nostr); }
  catch(e){ msg.textContent=e.server?e.message:'Sign-in cancelled or failed.'; }
  $('signin').disabled=false;
}
// ---- NIP-46 remote signers ----
let n46conn=null; // a nostrconnect:// handshake waiting for a signer
function n46Msg(t){ $('loginmsg').textContent=t; }
function n46Stop(){ if(n46conn){ const c=n46conn; n46conn=null; c.cancel(); } }
// How a remote signer labels this session.
function n46Meta(){ return {name:'torii', url:location.origin, image:location.origin+'/assets/icon.svg'}; }
function n46Drop(){
  if(window.toriiSigner){ window.toriiSigner.close(); window.toriiSigner=null; }
  if(window.toriiNip46) toriiNip46.forget();
}
// A signer that wants approval on its own web page sends a URL for it.
function n46Auth(url){
  const msg=$('loginmsg'); msg.textContent='';
  if(!/^https:\/\//i.test(url)){ msg.textContent='Approve the sign-in in your signer.'; return; }
  const a=document.createElement('a'); a.href=url; a.target='_blank'; a.rel='noopener noreferrer';
  a.textContent='Approve this sign-in with your signer';
  msg.appendChild(a);
  try{ window.open(url,'_blank','noopener,noreferrer'); }catch(e){}
}
async function n46Done(S){
  n46Msg('Signer connected. Signing in…');
  window.toriiSigner=S;
  try{ await loginWith(S); n46Msg(''); }
  catch(e){ n46Drop(); n46Msg(e.message||'Sign-in failed.'); }
}
async function n46Scan(){
  n46Stop(); n46Msg('');
  $('n46pastepane').hidden=true; $('n46scanpane').hidden=false;
  let c; try{ c=toriiNip46.nostrConnect({relays:[$('n46relay').value], ...n46Meta(), onAuthUrl:n46Auth, remember:$('n46remember').checked}); }catch(e){ n46Msg(e.message); return; }
  n46conn=c;
  $('n46link').href=c.uri; $('n46qrlink').href=c.uri; $('n46qr').removeAttribute('src');
  try{ const svg=await (await fetch('/api/qr',{method:'POST',body:c.uri})).text(); $('n46qr').src='data:image/svg+xml;base64,'+btoa(svg); }catch(e){}
  n46Msg('Scan the code with your signer and approve. Waiting…');
  let S; try{ S=await c.ready; }catch(e){ if(n46conn===c){ n46conn=null; n46Msg(e.message); } return; }
  if(n46conn!==c){ S.close(); return; }
  n46conn=null; $('n46scanpane').hidden=true;
  await n46Done(S);
}
async function n46Connect(){
  n46Stop();
  const uri=$('n46uri').value.trim(); if(!uri) return;
  $('n46go').disabled=true; n46Msg('Connecting to your signer. Approve it there if it asks…');
  try{ await n46Done(await toriiNip46.fromBunker(uri,{onAuthUrl:n46Auth,meta:n46Meta(),remember:$('n46remember').checked})); }
  catch(e){ n46Msg(e.message||'Could not connect to the signer.'); }
  $('n46go').disabled=false;
}
async function n46Again(){
  const S=toriiNip46.restore(); if(!S){ $('n46again').hidden=true; return; }
  $('n46again').disabled=true;
  await n46Done(S);
  $('n46again').disabled=false;
}
if(window.toriiNip46){
  $('n46scan').onclick=n46Scan;
  $('n46paste').onclick=()=>{ n46Stop(); n46Msg(''); $('n46scanpane').hidden=true; $('n46pastepane').hidden=false; $('n46uri').focus(); };
  $('n46go').onclick=n46Connect;
  $('n46uri').onkeydown=e=>{ if(e.key==='Enter') n46Connect(); };
  $('n46relay').onchange=n46Scan;
  $('n46copy').onclick=async()=>{ if(!n46conn) return; try{ await navigator.clipboard.writeText(n46conn.uri); n46Msg('Link copied. Paste it into your signer.'); }catch(e){ n46Msg('Copy failed; use the button to open it instead.'); } };
  $('n46again').onclick=n46Again;
} else { $('n46').hidden=true; }
async function signOut(){
  n46Stop();
  // Let a remote signer end its side of the session too (it waits at most a few seconds).
  const S=window.toriiSigner; if(S&&S.logout){ try{ await S.logout(); }catch(e){} }
  n46Drop(); try{ await fetch('/api/logout',{method:'POST',headers:JSONH}); }catch(e){} location.reload(); }
// account dropdown
const toggleMenu=makeDropdown('avatar','idmenu');
$('opt_settings').onclick=()=>{ toggleMenu(false); showTop('settings'); };
$('opt_data').onclick=()=>{ toggleMenu(false); showTop('data'); };
$('opt_logout').onclick=signOut;
// Forget the remote signer, staying signed in to the dashboard.
// It's gone from the page at once; the signer is told (NIP-46 logout) in
// the background, then the session closes, failing any request still waiting.
$('opt_disconnect').onclick=()=>{
  toggleMenu(false);
  const S=window.toriiSigner; window.toriiSigner=null;
  if(window.toriiNip46) toriiNip46.forget();
  showSigner();
  if(S) (S.logout?S.logout():Promise.resolve()).catch(()=>{}).finally(()=>S.close());
};
// ---- import / export ----
$('exp_btn').onclick=()=>{
  const scope=document.querySelector('input[name=expscope]:checked').value;
  location.href='/api/export?scope='+scope+'&dms='+($('exp_dms').checked?'1':'0');
};
$('imp_btn').onclick=async function(){
  const f=$('imp_file').files[0];
  if(!f){ $('imp_note').textContent='choose a file first'; return; }
  this.disabled=true; $('imp_note').textContent='importing…';
  try{
    const zip=/\.zip$/i.test(f.name);
    const r=await fetch('/api/import/file',{method:'POST',headers:{'content-type':zip?'application/zip':'application/x-ndjson'},body:f});
    if(r.ok){
      const j=await r.json();
      let t='imported '+fmt(j.imported)+' · '+fmt(j.duplicate)+' already present · '+fmt(j.invalid)+' skipped';
      if(j.skipped) t+=' · '+fmt(j.skipped)+" from the backup weren't yours";
      if(j.failed) t+=' · '+fmt(j.failed)+' failed ('+j.error+')';
      else if(j.error) t+=' · '+j.error;
      if(j.truncated) t+=' · stopped at the import limit; import the rest separately';
      $('imp_note').textContent=t; evFetch('outbox',false);
    }
    else $('imp_note').textContent='import failed: '+await errText(r);
  }catch(e){ $('imp_note').textContent='import failed'; }
  this.disabled=false;
};
$('signin').onclick=signIn;
boot();

// controls
document.querySelectorAll('button.act').forEach(b=>b.addEventListener('click',async()=>{
  const act=b.dataset.act,old=b.innerHTML;b.disabled=true;
  try{ const r=await fetch('/api/control?action='+act,{method:'POST',headers:JSONH}); if(r.ok) b.innerHTML='<span class="g">✓</span> started'; else { b.innerHTML='failed'; b.title=await errText(r); } }
  catch(e){ b.innerHTML='error'; }
  setTimeout(()=>{b.innerHTML=old;b.disabled=false;},1600);
}));

// settings sub-tabs (Relays / Aggregator / Retention / Network / Advanced)
const TABLOADERS={};
function showTab(name){
  document.querySelectorAll('.settab').forEach(t=>{ const on=t.dataset.tab===name; t.classList.toggle('active',on); t.setAttribute('aria-selected',String(on)); });
  document.querySelectorAll('.setpane').forEach(p=>p.hidden=p.dataset.pane!==name);
  (TABLOADERS[name]||(()=>{}))();
}
document.querySelectorAll('.settab').forEach(t=>t.onclick=()=>showTab(t.dataset.tab));

// ---- aggregator tab ----
function memRow(m,name){const pk=esc(m.pubkey);return `<div class="mem" data-pk="${pk}"><span class="tgl${m.ingest?' on':''}" data-t role="switch" tabindex="0" aria-checked="${m.ingest?'true':'false'}" title="fetch the accounts this member follows"></span>${name?`<span class="mname">${esc(name)}</span>`:''}<span class="id" title="${pk}">${pk}</span><button class="rm" title="remove member">✕</button></div>`;}
function banRow(k,b){const v=k==='pubkey'?b.pubkey:b.id;const label=k==='pubkey'?esc(b.name||trustShort(v)):'event '+esc(v.slice(0,8));return `<div class="mem ban" data-k="${k}" data-v="${esc(v)}"><span class="mname" title="${esc(v)}">${label}</span>${b.reason?`<span class="id" title="${esc(b.reason)}">${esc(b.reason)}</span>`:''}<span class="when">${b.at?dateShort(b.at):''}</span><button class="btn unban">Unban</button></div>`;}
async function loadBans(){
  let j; try{ const r=await fetch('/api/bans'); if(!r.ok)return; j=await r.json(); }catch(e){ return; }
  const rows=[...(j.pubkeys||[]).map(b=>banRow('pubkey',b)),...(j.events||[]).map(b=>banRow('id',b))];
  $('bans').innerHTML=rows.join(''); $('bansect').hidden=!rows.length;
}
TABLOADERS.aggregator=async function(){
  loadBans();
  let c; try{ const r=await fetch('/api/config'); if(!r.ok){ if(r.status===401)showLogin(); return; } c=await r.json(); }catch(e){ return; }
  $('members').innerHTML=(c.members||[]).map(m=>memRow(m,(c.names||{})[m.pubkey])).join('');
  const on=new Set(c.kinds||[]);
  const grouped=new Set(KGROUPS.flatMap(g=>g.kinds)); // shown as one group toggle, never individually
  // Every default kind keeps its toggle when switched off.
  const all=[...(c.defaultKinds||[]),...(c.kinds||[]),7,9735].filter((v,i,a)=>a.indexOf(v)===i).filter(k=>!grouped.has(k));
  $('kindtoggles').innerHTML=all.map(k=>`<span class="kt${on.has(k)?' on':''}" data-k="${k}" role="checkbox" tabindex="0" aria-checked="${on.has(k)?'true':'false'}" title="kind ${k}">${KNAME[k]||('kind '+k)}</span>`).join('')
    +KGROUPS.map(g=>{const en=g.kinds.every(k=>on.has(k));return `<span class="kt${en?' on':''}" data-kinds="${g.kinds.join(',')}" role="checkbox" tabindex="0" aria-checked="${en}" title="${g.label}: kinds ${g.kinds.join(', ')}">${g.label}</span>`;}).join('');
  const rt=c.retention||{};
  $('r_notes').value=rt.notes;$('r_media').value=rt.media;$('r_long').value=rt.longform;$('r_default').value=rt.defaultDays;$('r_gb').value=rt.globalGB;$('r_gc').value=rt.gcMinutes;
  $('r_notes_f').checked=!!rt.notesForever;$('r_media_f').checked=!!rt.mediaForever;$('r_long_f').checked=!!rt.longForever;
  syncKeepForever();
  $('tor_en').classList.toggle('on',c.tor.enabled);$('tor_en').setAttribute('aria-checked',String(!!c.tor.enabled));$('tor_socks').value=c.tor.socks5||'';
  $('disc').value=(c.discovery||[]).join('\n');$('monitors').value=(c.monitors||[]).join('\n');$('ownerid').textContent=c.owner||'(none yet)';
  const a=c.advanced||{};
  $('adv_refresh').value=a.refreshMinutes;$('adv_lookback').value=a.initialLookbackHours;$('adv_pagesize').value=a.backfillPageSize;$('adv_maxpages').value=a.backfillMaxPages;
  $('adv_reconcile').value=a.reconcileHours;$('adv_authors').value=a.maxAuthorsPerReq;
  $('adv_neg').classList.toggle('on',a.negentropySync);$('adv_neg').setAttribute('aria-checked',String(!!a.negentropySync));
  $('adv_dead').classList.toggle('on',a.avoidDeadRelays);$('adv_dead').setAttribute('aria-checked',String(!!a.avoidDeadRelays));
  $('adv_wot').classList.toggle('on',a.wotInbox);$('adv_wot').setAttribute('aria-checked',String(!!a.wotInbox));
  $('adv_thread').classList.toggle('on',a.threadCompletion);$('adv_thread').setAttribute('aria-checked',String(!!a.threadCompletion));
  $('adv_comments').classList.toggle('on',a.commentBackfill);$('adv_comments').setAttribute('aria-checked',String(!!a.commentBackfill));
  $('adv_pause').classList.toggle('on',a.paused);$('adv_pause').setAttribute('aria-checked',String(!!a.paused));
  $('wotsize').textContent=a.wotInbox?(c.wotSize?('· '+fmt(c.wotSize)+' accounts'):'· loading…'):'';
  $('savenote').textContent='';
  $('savenote2').textContent='';
  $('retnote').textContent='';
};
TABLOADERS.advanced=TABLOADERS.aggregator;  // same /api/config fetch populates the advanced fields
TABLOADERS.retention=TABLOADERS.aggregator; // and the retention fields
// A "keep forever" tick makes its day window moot, so grey it out.
function syncKeepForever(){
  [['r_notes','r_notes_f'],['r_media','r_media_f'],['r_long','r_long_f']].forEach(([inp,chk])=>{ $(inp).disabled=$(chk).checked; });
}
$('adv_neg').onclick=()=>flip($('adv_neg'));
$('adv_dead').onclick=()=>flip($('adv_dead'));
$('adv_wot').onclick=()=>flip($('adv_wot'));
$('adv_thread').onclick=()=>flip($('adv_thread'));
$('adv_comments').onclick=()=>flip($('adv_comments'));
$('adv_pause').onclick=()=>flip($('adv_pause'));

// ---- relays tab (NIP-65 editor) ----
function relayRow(url,read,write){return `<div class="relayrow" data-url="${esc(url)}"><span class="rurl" title="${esc(url)}">${esc(url)}</span><label class="rtog" title="outbox: torii publishes your notes here"><input type="checkbox" class="rwrite"${write?' checked':''}></label><label class="rtog" title="inbox: people reach you here"><input type="checkbox" class="rread"${read?' checked':''}></label><button class="rrm" title="remove">✕</button></div>`;}
function dmRelayRow(url){return `<div class="relayrow" data-url="${esc(url)}"><span class="rurl" title="${esc(url)}">${esc(url)}</span><button class="rrm" title="remove">✕</button></div>`;}
TABLOADERS.relays=async function(){
  let list; try{ const r=await fetch('/api/relays'); if(!r.ok){ if(r.status===401)showLogin(); return; } list=await r.json(); }catch(e){ return; }
  $('relaylist').innerHTML=(list&&list.length)?list.map(r=>relayRow(r.url,r.read,r.write)).join(''):'<p class="hint">No relays yet, add your first below.</p>';
  $('relaynote').textContent='';
  let dm; try{ dm=await (await fetch('/api/dmrelays')).json(); }catch(e){ dm=[]; }
  $('dmrelaylist').innerHTML=(dm&&dm.length)?dm.map(u=>dmRelayRow(u)).join(''):'<p class="hint">No DM relays yet, add one to receive NIP-17 DMs.</p>';
  $('dmrelaynote').textContent='';
};
// As net::normalize does: wss:// when no scheme is given, ws or wss only,
// lowercase host, no trailing slash. '' for anything else.
function normRelay(u){ u=(u||'').trim(); if(!u)return''; if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(u))u='wss://'+u; try{ const x=new URL(u); if(x.protocol!=='ws:'&&x.protocol!=='wss:'||!x.hostname)return''; return x.href.replace(/\/+$/,''); }catch(e){ return ''; } }
$('addrelaybtn').onclick=()=>{
  const u=normRelay($('addrelay').value); if(!u)return;
  if([...document.querySelectorAll('#relaylist .relayrow')].some(r=>r.dataset.url===u)){ $('addrelay').value=''; return; }
  const ph=$('relaylist').querySelector('.hint'); if(ph)ph.remove();
  $('relaylist').insertAdjacentHTML('beforeend',relayRow(u,true,true)); $('addrelay').value='';
};
$('relaylist').addEventListener('click',e=>{ const rm=e.target.closest('.rrm'); if(rm)rm.closest('.relayrow').remove(); });
$('relaysave').onclick=async()=>{
  const note=$('relaynote');
  if(!signer()){ note.textContent='Sign in with an extension or remote signer to sign this.'; note.style.color='var(--shu-ink)'; return; }
  const tags=[...document.querySelectorAll('#relaylist .relayrow')].map(row=>{
    const url=row.dataset.url, read=row.querySelector('.rread').checked, write=row.querySelector('.rwrite').checked;
    if(read&&write)return['r',url]; if(read)return['r',url,'read']; if(write)return['r',url,'write']; return null;
  }).filter(Boolean);
  note.textContent='Signing…'; note.style.color='var(--dim)';
  try{
    const signed=await signer().signEvent({kind:10002,created_at:Math.floor(Date.now()/1000),tags,content:''});
    const r=await fetch('/api/relays',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(signed)});
    if(r.ok){ const j=await r.json(); note.textContent=pubNote(j); note.style.color='var(--jade)'; }
    else { note.textContent='Error: '+((await r.text())||r.status); note.style.color='var(--shu-ink)'; }
  }catch(e){ note.textContent='Signing cancelled or failed.'; note.style.color='var(--shu-ink)'; }
};
$('adddmrelaybtn').onclick=()=>{
  const u=normRelay($('adddmrelay').value); if(!u)return;
  if([...document.querySelectorAll('#dmrelaylist .relayrow')].some(r=>r.dataset.url===u)){ $('adddmrelay').value=''; return; }
  const ph=$('dmrelaylist').querySelector('.hint'); if(ph)ph.remove();
  $('dmrelaylist').insertAdjacentHTML('beforeend',dmRelayRow(u)); $('adddmrelay').value='';
};
$('dmrelaylist').addEventListener('click',e=>{ const rm=e.target.closest('.rrm'); if(rm)rm.closest('.relayrow').remove(); });
$('dmrelaysave').onclick=async()=>{
  const note=$('dmrelaynote');
  if(!signer()){ note.textContent='Sign in with an extension or remote signer to sign this.'; note.style.color='var(--shu-ink)'; return; }
  const tags=[...document.querySelectorAll('#dmrelaylist .relayrow')].map(row=>['relay',row.dataset.url]);
  note.textContent='Signing…'; note.style.color='var(--dim)';
  try{
    const signed=await signer().signEvent({kind:10050,created_at:Math.floor(Date.now()/1000),tags,content:''});
    const r=await fetch('/api/dmrelays',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(signed)});
    if(r.ok){ const j=await r.json(); note.textContent=pubNote(j)+' · applied now'; note.style.color='var(--jade)'; }
    else { note.textContent='Error: '+((await r.text())||r.status); note.style.color='var(--shu-ink)'; }
  }catch(e){ note.textContent='Signing cancelled or failed.'; note.style.color='var(--shu-ink)'; }
};

// ---- Notifications and Archive (the inbox and outbox lists) ----
const kindName=k=>KNAME[k]||('kind '+k); // single source of truth (see KNAME)
const agoShort=sec=>{ const d=Math.floor(Date.now()/1000)-sec; return d<60?d+'s':d<3600?Math.floor(d/60)+'m':d<86400?Math.floor(d/3600)+'h':Math.floor(d/86400)+'d'; };
const EVLIST={inbox:{items:[],next:0,done:false,loadingAll:false},outbox:{items:[],next:0,done:false,loadingAll:false}};
async function evFetch(view,more,limit,quiet){
  const st=EVLIST[view];
  if(more&&st.done) return;
  const before=more?st.next:0;
  if(!more){ st.items=[]; st.next=0; st.done=false; }
  const wsel=$('inbox-wot'), showAll=(view==='inbox'&&wsel&&wsel.value==='all')?'&all=1':'';
  const tsel=$('inbox-type'), only=(view==='inbox'&&tsel&&tsel.value)?'&kinds='+tsel.value:'';
  let d; try{ d=await (await fetch(`/api/events?view=${view}&before=${before}&limit=${limit||25}${showAll}${only}`)).json(); }catch(e){ return; }
  st.items=st.items.concat(d.items||[]); st.next=d.nextBefore||0; st.done=!st.next;
  if(quiet) $(view+'-count').textContent=`loading full archive… ${st.items.length} so far`; // skip the full re-render mid-bulk-load
  else evRender(view);
}
// "oldest" / "by kind" order the whole archive, not just the loaded page, so
// page everything in (larger batches) before sorting. The store only serves
// newest-first, so there's no server-side oldest query; this is bounded by your
// own event count, with a guard that also stops if a fetch stalls.
async function evLoadAll(view){
  const st=EVLIST[view];
  if(st.done||st.loadingAll) return;
  st.loadingAll=true; $(view+'-more').hidden=true; $(view+'-count').textContent='loading full archive…';
  let guard=0, capped=false;
  while(!st.done){
    if(guard++>=2000){ capped=true; break; } // ~400k-event ceiling; render newest-first below it
    const n=st.items.length;
    await evFetch(view,true,200,true); // quiet: accumulate without re-rendering each page (avoids O(n^2))
    if(!st.done && st.items.length===n) break; // stalled (fetch error): stop
  }
  st.loadingAll=false;
  evRender(view); // single render of the full set
  if(capped) $(view+'-count').textContent+=' · showing newest 400k only';
}
function evCard(m,view){
  const who=view==='outbox'?'you':(m.name&&m.name.trim()?m.name:(m.pubkey.slice(0,8)+'…'+m.pubkey.slice(-4)));
  const hasDetail=m.delivery&&m.delivery.length;
  const deliv=m.delivered
    ?(hasDetail
      ?`<button class="idel" data-blast="${esc(m.id)}" title="delivery: click for per-relay detail">↑ ${esc(m.delivered)}</button>`
      :`<span class="idel" title="relays that accepted">↑ ${esc(m.delivered)}</span>`)
    :'';
  const act=view==='outbox'
    ?`<button class="evx" data-del="${esc(m.id)}" title="delete: signs a NIP-09 deletion to your relays">✕</button>`
    :`<button class="evx" data-dismiss="${esc(m.id)}" title="remove from your inbox">✕</button>`;
  const failed=hasDetail&&m.delivery.some(r=>!r.ok);
  const detail=hasDetail
    ?`<div class="bdetail" id="bd-${esc(m.id)}" hidden>${m.delivery.map(bRow).join('')}${failed?`<div class="bfoot"><button class="bretry" data-retry="${esc(m.id)}" title="send it again now to the relays that didn't take it">retry failed</button></div>`:''}</div>`
    :'';
  // eCash amounts are the sender's word: torii can't redeem the tokens.
  const ecash=m.kind===9321||m.kind===9322;
  const amt=m.amount?`<span class="iamt"${ecash?' title="as sent: only your wallet can check eCash"':''}>⚡ ${esc(fmtAmount(m.amount))}</span>`
    :(m.zapped&&m.zapped.length?`<span class="iamt" title="zapped on this note">⚡ ${esc(fmtAmounts(m.zapped))}</span>`:'');
  return `<div class="inboxrow"><div class="ih"><span class="ipk">${esc(who)}</span><span class="ik">${kindName(m.kind)}</span>${amt}${deliv}<span class="iat">${agoShort(m.at)} ago</span>${act}</div>${m.content?`<div class="ic">${esc(evText(m))}</div>`:''}${detail}</div>`;
}
// One relay's line in a delivery's detail: whether it took the event, and
// if not, why, and whether torii will try again on its own.
function bRow(r){
  let st='';
  if(!r.ok){
    const left=r.retry_at?r.retry_at-Math.floor(Date.now()/1000):0;
    const next=r.retry_at?(left>0?'retrying in '+agoShort(Math.floor(Date.now()/1000)-left):'retrying now'):(r.tries?'gave up':'');
    st=[r.why,next].filter(Boolean).join(' · ');
  }
  return `<div class="brow"><span class="bok ${r.ok?'y':'n'}">${r.ok?'✓':'✗'}</span><span class="burl" title="${esc(r.url)}">${esc(r.url)}</span>${st?`<span class="bwhy" title="${esc(st)}">${esc(st)}</span>`:''}</div>`;
}
// Send an event again to the relays that didn't take it, and show the
// delivery as it then stands, with its detail still open.
async function retryDelivery(id,btn){
  btn.disabled=true; btn.textContent='retrying…';
  try{
    const r=await fetch('/api/events/retry',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id})});
    if(!r.ok){ evNote('outbox','couldn\'t retry: '+await errText(r)); btn.disabled=false; btn.textContent='retry failed'; return; }
    const j=await r.json();
    const m=EVLIST.outbox.items.find(x=>x.id===id);
    if(m){ m.delivered=j.delivered; m.delivery=j.delivery; }
    evRender('outbox');
    const d=$('bd-'+id); if(d) d.hidden=false;
    evNote('outbox','retried · now on '+j.delivered+' relays',true);
  }catch(e){ evNote('outbox','couldn\'t retry'); btn.disabled=false; btn.textContent='retry failed'; }
}
// What a card shows of an event: a profile's name and about, not its JSON.
function evText(m){
  if(m.kind!==0) return m.content;
  try{ const p=JSON.parse(m.content); const n=p.display_name||p.name||''; return [n&&('Profile: '+n),p.about].filter(Boolean).join(' · ')||'Profile update'; }catch(e){ return m.content; }
}
// A note under a list: red for a failure, jade for a success (`ok`).
function evNote(view,msg,ok){ const el=$(view+'-count'); if(el){ el.textContent=msg; el.style.color=ok?'var(--jade)':'var(--shu-ink)'; setTimeout(()=>{el.style.color='';},3500); } }
async function deleteEvent(id){
  if(!signer()){ evNote('outbox','a signer is required to delete'); return; }
  if(!confirm('Delete this event? A signed NIP-09 deletion will be published to your write relays.')) return;
  let signed; try{ signed=await signer().signEvent({kind:5,created_at:Math.floor(Date.now()/1000),tags:[['e',id]],content:''}); }catch(e){ return; }
  // torii deletes its copy at once; telling the relays can take a while, so
  // the card goes now and the relays' answer follows.
  const st=EVLIST.outbox; st.items=st.items.filter(m=>m.id!==id); evRender('outbox');
  let j; try{ const r=await fetch('/api/delete',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(signed)}); if(!r.ok){ evNote('outbox','delete failed: '+await errText(r)); evFetch('outbox',false); return; } j=await r.json(); }catch(e){ evNote('outbox','delete failed'); evFetch('outbox',false); return; }
  if(!j.deleted){ evNote('outbox','torii held no copy to delete · told '+j.published+' of '+(j.published+j.failed)+' relays'); evFetch('outbox',false); return; }
  evNote('outbox','deleted · told '+j.published+' of '+(j.published+j.failed)+' relays',true);
}
async function dismissInbox(id){
  try{ const r=await fetch('/api/inbox/dismiss',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({id})}); if(!r.ok){ evNote('inbox','remove failed'); return; } }catch(e){ evNote('inbox','remove failed'); return; }
  evFetch('inbox',false);
}
function evRender(view){
  const st=EVLIST[view];
  const q=($(view+'-q').value||'').toLowerCase().trim(), sort=$(view+'-sort').value;
  let items=st.items.slice();
  if(q) items=items.filter(m=>((m.content||'').toLowerCase().includes(q)||m.pubkey.includes(q)||m.id.includes(q)||kindName(m.kind).toLowerCase().includes(q)||('kind '+m.kind).includes(q)));
  if(sort==='old') items.sort((a,b)=>a.at-b.at);
  else if(sort==='kind') items.sort((a,b)=>(a.kind-b.kind)||(b.at-a.at));
  else items.sort((a,b)=>b.at-a.at);
  $(view+'-list').innerHTML=items.length?items.map(m=>evCard(m,view)).join(''):`<p style="color:var(--faint)">${st.items.length?'no matches':'nothing yet'}</p>`;
  $(view+'-count').textContent=st.loadingAll?`loading full archive… ${st.items.length} so far`:(st.items.length?`${items.length}${q?' of '+st.items.length:''} loaded`:'');
  $(view+'-more').hidden=st.done||!!q||st.loadingAll;
}
function loadInbox(){ evFetch('inbox',false); loadZapTotal(); }
$('inbox-type').onchange=()=>evFetch('inbox',false);
// What the member was zapped this week, above their notifications.
async function loadZapTotal(){
  const el=$('inbox-zaps'); if(!el) return;
  try{
    const r=await fetch('/api/zaps?days=7'); if(!r.ok) throw 0;
    const j=await r.json();
    el.hidden=!j.count;
    el.textContent=j.count?`⚡ ${fmtAmounts(j.totals)} from ${fmt(j.count)} zap${j.count===1?'':'s'} in the last 7 days${j.capped?' (the newest '+fmt(j.count)+' only)':''}`:'';
  }catch(e){ el.hidden=true; }
}
function loadOutbox(){ evFetch('outbox',false); }
// ---- WoT tab: web-of-trust filter review + allow/block overrides ----
function trustShort(pk){ return pk.slice(0,10)+'…'+pk.slice(-6); }
// A deterministic identity chip (color + initials) — no avatar fetch, so a list of
// many accounts stays cheap. Name from the store when we have it, else a short key.
function idAv(pk,name){
  const hue=parseInt(pk.slice(0,6),16)%360;
  const init=(name&&name.trim()?name.trim():pk).slice(0,2).toUpperCase();
  return `<span class="iav" style="background:hsl(${hue} 46% 40%)">${esc(init)}</span>`;
}
function idNm(pk,name){ return name&&name.trim()?esc(name):`<span style="font-family:var(--mono);font-size:11px">${esc(trustShort(pk))}</span>`; }
function senderCard(s){
  const sample=s.sample&&s.sample.trim()?s.sample:kindName(s.kind);
  return `<div class="srow">${idAv(s.pubkey,s.name)}<div class="sinfo"><div class="sname"><b>${idNm(s.pubkey,s.name)}</b><span class="scount">${s.count} held back · ${agoShort(s.last)}</span></div><div class="ssample">${esc(sample)}</div></div><div class="sact"><button class="rbtn" data-trust="allow" data-pk="${esc(s.pubkey)}" title="always show this account">allow</button><button class="rbtn danger" data-trust="block" data-pk="${esc(s.pubkey)}" title="never show this account">block</button></div></div>`;
}
function trustRow(o){
  return `<div class="mem">${idAv(o.pubkey,o.name)}<span class="mname">${idNm(o.pubkey,o.name)}</span><button class="rm" data-trust="clear" data-pk="${esc(o.pubkey)}" title="remove">✕</button></div>`;
}
async function refreshTrustLists(){
  let ov; try{ ov=await (await fetch('/api/trust')).json(); }catch(e){ ov={}; }
  const senders=ov.senders||[];
  $('trust-senders').innerHTML=senders.length?senders.map(senderCard).join(''):'<p class="hint">Nothing held back right now.</p>';
  $('trust-allow').innerHTML=(ov.allow&&ov.allow.length)?ov.allow.map(trustRow).join(''):'<p class="hint">none yet</p>';
  $('trust-block').innerHTML=(ov.block&&ov.block.length)?ov.block.map(trustRow).join(''):'<p class="hint">none yet</p>';
  const flt=(ov.inboxTotal||0)-(ov.inbox||0), parts=[];
  if(ov.wotSize) parts.push(fmt(ov.wotSize)+' accounts');
  if(flt>0) parts.push(fmt(flt)+' held back');
  parts.push((ov.allow||[]).length+' allowed');
  parts.push((ov.block||[]).length+' blocked');
  $('trust-status').textContent='Web of trust: '+parts.join(' · ')+'.';
}
let circleLoaded=false, mapLoaded=false;
function showWtab(name){
  document.querySelectorAll('#pane-trust .wtab').forEach(t=>t.classList.toggle('active',t.dataset.wtab===name));
  $('wtab-map').hidden=name!=='map';
  $('wtab-filtered').hidden=name!=='filtered';
  $('wtab-circle').hidden=name!=='circle';
  if(name==='circle'&&!circleLoaded){ circleLoaded=true; loadSuggestions(); } // lazy: the tally + name fetch only run if you look
  if(name==='map'&&!mapLoaded&&window.toriiCircle){ mapLoaded=true; toriiCircle.load(); }
}
// A follow from the map changes the Extended Circle list, and the reverse.
window.toriiCircleChanged=()=>{ circleLoaded=false; };
document.querySelectorAll('#pane-trust .wtab').forEach(t=>t.onclick=()=>showWtab(t.dataset.wtab));
TABLOADERS.trust=async function(){ circleLoaded=false; mapLoaded=false; showWtab('map'); await refreshTrustLists(); };
async function setTrust(pk,mode){
  $('trust-note').textContent='';
  try{ const r=await fetch('/api/trust',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({pubkey:pk,mode})}); if(!r.ok){ $('trust-note').textContent=(await r.text())||'failed'; return; } }catch(e){ return; }
  refreshTrustLists();
}
// ---- "Your circle also follows": accounts your follows trust that you don't ----
function suggestCard(s){
  return `<div class="srow" data-pk="${esc(s.pubkey)}">${idAv(s.pubkey,s.name)}<div class="sinfo"><div class="sname"><b>${idNm(s.pubkey,s.name)}</b><span class="scount">${fmt(s.vouchers)} of your follows</span></div></div><div class="sact"><button class="rbtn primary" data-follow="${esc(s.pubkey)}" title="follow this account">Follow</button><button class="rbtn danger" data-sug="${esc(s.pubkey)}" title="block from your inbox">block</button></div></div>`;
}
async function loadSuggestions(){
  let list; try{ list=await (await fetch('/api/wot/suggest')).json(); }catch(e){ $('trust-suggest').innerHTML='<p class="hint">Could not load suggestions. Try again in a moment.</p>'; return; }
  $('trust-suggest').innerHTML=(list&&list.length)?list.map(suggestCard).join(''):'<p class="hint">No suggestions yet. They build as your follows resolve.</p>';
}
// Keyless follow: append the account to your kind:3, sign with your NIP-07 signer,
// and let torii publish it to your write relays. torii never holds your key.
// Returns whether it worked; `note` names the element for a failure message.
async function followAccount(pk,btn,note='trust-note'){
  if(!signer()||!signer().signEvent){ $(note).textContent='a signer is needed to follow'; return false; }
  btn.disabled=true;
  let cur; try{ cur=await (await fetch('/api/follows')).json(); }catch(e){ cur={tags:[],content:''}; }
  const tags=Array.isArray(cur.tags)?cur.tags.slice():[];
  if(!tags.some(t=>t[0]==='p'&&t[1]===pk)) tags.push(['p',pk]);
  const ev={kind:3,created_at:Math.floor(Date.now()/1000),tags,content:cur.content||'',pubkey:myPub};
  let signed; try{ signed=await signer().signEvent(ev); }catch(e){ btn.disabled=false; return false; }
  try{ const r=await fetch('/api/follows',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(signed)}); if(!r.ok){ $(note).textContent='follow failed'; btn.disabled=false; return false; } }catch(e){ btn.disabled=false; return false; }
  return true;
}
$('trust-suggest').onclick=async(e)=>{
  const f=e.target.closest('[data-follow]');
  if(f){ if(await followAccount(f.dataset.follow,f)){ const row=f.closest('.srow'); if(row) row.remove(); mapLoaded=false; } return; }
  const b=e.target.closest('[data-sug]'); if(b){ setTrust(b.dataset.sug,'block'); const row=b.closest('.srow'); if(row) row.remove(); }
};
$('pane-trust').onclick=(e)=>{ const b=e.target.closest('[data-trust]'); if(b) setTrust(b.dataset.pk,b.dataset.trust); };
$('trust-allow-btn').onclick=()=>{ const v=$('trust-add').value.trim(); if(v){ setTrust(v,'allow'); $('trust-add').value=''; } };
$('trust-block-btn').onclick=()=>{ const v=$('trust-add').value.trim(); if(v){ setTrust(v,'block'); $('trust-add').value=''; } };
// ---- history import (async job + live progress) ----
let IMP={active:false,hideT:null};
function dateShort(sec){ try{ return new Date(sec*1000).toLocaleDateString(); }catch(e){ return ''; } }
function renderImport(p){
  const show = p.running || (IMP.active && p.relays>0);
  document.querySelectorAll('.impstrip').forEach(s=>{
    s.hidden=!show; if(!show) return;
    const indet = p.running && p.percent<0;
    s.classList.toggle('indet', indet);
    const fill=s.querySelector('.impfill'), text=s.querySelector('.imptext');
    if(!indet) fill.style.width = p.running ? (p.percent>=0?p.percent+'%':'0') : '100%';
    text.textContent = p.running
      ? `importing… ${fmt(p.pulled)} events`+(p.percent>=0?`, ${p.percent}%`:'')+` · ${p.done}/${p.relays} relays`+(p.oldest?` · reached ${dateShort(p.oldest)}`:'')
      : (p.error||`imported ${fmt(p.pulled)} events`);
  });
}
async function pollImport(){
  let p; try{ p=await (await fetch('/api/import')).json(); }catch(e){ return; }
  if(p.running) IMP.active=true;
  renderImport(p);
  if(p.running){ setTimeout(pollImport,1500); }
  else if(IMP.active){
    evFetch('outbox',false); // fold what we pulled into the archive view
    clearTimeout(IMP.hideT);
    IMP.hideT=setTimeout(()=>{ IMP.active=false; document.querySelectorAll('.impstrip').forEach(s=>s.hidden=true); },8000);
  }
}
async function startRelayImport(sinceId,relaysId,btn){
  const d=$(sinceId).value;
  const t=d?Math.floor(new Date(d+'T00:00:00').getTime()/1000):0;
  const since=Number.isFinite(t)&&t>0?t:0;
  const relays=($(relaysId).value||'').split(/[\s,]+/).map(s=>s.trim()).filter(Boolean);
  IMP.active=true; btn.disabled=true;
  btn.title='';
  try{ const r=await fetch('/api/import',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({since,relays})}); if(!r.ok) btn.title='import failed: '+await errText(r); }catch(e){ btn.title='import failed: '+e.message; }
  btn.disabled=false; pollImport();
}
{ const b=$('import-btn'); if(b) b.onclick=()=>startRelayImport('import-since','import-relays',b); }
{ const b=$('d-import-btn'); if(b) b.onclick=()=>startRelayImport('d-import-since','d-import-relays',b); }
['inbox','outbox'].forEach(v=>{
  const q=$(v+'-q'),s=$(v+'-sort'),more=$(v+'-more'),list=$(v+'-list');
  let qt;
  if(q) q.oninput=()=>{ clearTimeout(qt); qt=setTimeout(()=>evRender(v),150); }; // debounce: matters once load-all fills the list
  if(s) s.onchange=()=>{ const st=EVLIST[v]; if((s.value==='old'||s.value==='kind')&&!st.done) evLoadAll(v); else evRender(v); };
  if(more) more.onclick=()=>evFetch(v,true);
  if(list) list.onclick=(e)=>{
    const bl=e.target.closest('[data-blast]'); if(bl){ const d=$('bd-'+bl.dataset.blast); if(d) d.hidden=!d.hidden; return; }
    const rt=e.target.closest('[data-retry]'); if(rt){ retryDelivery(rt.dataset.retry,rt); return; }
    const del=e.target.closest('[data-del]'); if(del){ deleteEvent(del.dataset.del); return; }
    const dis=e.target.closest('[data-dismiss]'); if(dis){ dismissInbox(dis.dataset.dismiss); return; }
  };
});
TABLOADERS.network=()=>loadNetwork();

// ---- network access ----
async function loadNetwork(){
  let n; try{ n=await (await fetch('/api/network')).json(); }catch(e){ return; }
  const val = n.mode==='custom' ? 'custom' : n.bind;
  document.querySelectorAll('input[name=bind]').forEach(r=>r.checked = r.value===val);
  $('bind_custom').hidden = n.mode!=='custom';
  $('bind_custom').value = n.mode==='custom' ? n.bind : '';
  $('netnote').textContent = n.canApply
    ? 'Changing this rewrites .env; run `docker compose up -d` on the host to apply.'
    : 'Set listen_addr in config.toml to change this. torii applies it within a few seconds, with no restart, and clients already connected stay connected.';
  $('netsave').hidden = !n.canApply;
  document.querySelectorAll('input[name=bind]').forEach(r=>r.disabled=!n.canApply);
}
document.querySelectorAll('input[name=bind]').forEach(r=>r.addEventListener('change',()=>{
  $('bind_custom').hidden = document.querySelector('input[name=bind]:checked')?.value!=='custom';
}));
$('netsave').onclick=async()=>{
  const sel=document.querySelector('input[name=bind]:checked')?.value;
  const bind = sel==='custom' ? $('bind_custom').value.trim() : sel;
  if(!bind){ $('netnote').textContent='Enter an IP address.'; return; }
  try{
    const r=await fetch('/api/network',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({bind})});
    if(r.ok){ const j=await r.json(); $('netnote').textContent='✓ '+(j.note||'saved'); $('netnote').style.color='var(--jade)'; }
    else { $('netnote').textContent='Error: '+((await r.text())||r.status); $('netnote').style.color='var(--shu-ink)'; }
  }catch(e){ $('netnote').textContent='Error saving'; $('netnote').style.color='var(--shu-ink)'; }
};
$('addbtn').onclick=()=>{const v=$('addnpub').value.trim();if(!v)return;$('members').insertAdjacentHTML('beforeend',memRow({pubkey:v,ingest:true}));$('addnpub').value='';};
function flip(el){el.classList.toggle('on');el.setAttribute('aria-checked',String(el.classList.contains('on')));}
$('members').addEventListener('click',e=>{if(e.target.closest('.rm'))e.target.closest('.mem').remove();const t=e.target.closest('.tgl');if(t)flip(t);});
$('bans').addEventListener('click',async e=>{const b=e.target.closest('.unban');if(!b)return;const row=b.closest('.ban');b.disabled=true;
  try{ const r=await fetch('/api/bans',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({[row.dataset.k]:row.dataset.v})}); if(!r.ok)b.disabled=false; }catch(err){ b.disabled=false; }
  loadBans();});
$('kindtoggles').addEventListener('click',e=>{const k=e.target.closest('.kt');if(k)flip(k);});
// keyboard operability for the custom switch/checkbox spans
document.addEventListener('keydown',e=>{if((e.key===' '||e.key==='Enter')&&(e.target.classList.contains('tgl')||e.target.classList.contains('kt'))){e.preventDefault();e.target.click();}});
$('tor_en').onclick=()=>flip($('tor_en'));
async function saveSettings(){
  const body={
    members:[...document.querySelectorAll('#members .mem')].map(el=>({pubkey:el.dataset.pk,ingest:el.querySelector('.tgl').classList.contains('on')})),
    kinds:(()=>{const s=new Set();document.querySelectorAll('#kindtoggles .kt.on').forEach(el=>{if(el.dataset.kinds)el.dataset.kinds.split(',').forEach(k=>s.add(+k));else s.add(+el.dataset.k);});return [...s];})(),
    retention:{notes:+$('r_notes').value,media:+$('r_media').value,longform:+$('r_long').value,defaultDays:+$('r_default').value,gcMinutes:+$('r_gc').value,globalGB:+$('r_gb').value,notesForever:$('r_notes_f').checked,mediaForever:$('r_media_f').checked,longForever:$('r_long_f').checked},
    tor:{enabled:$('tor_en').classList.contains('on'),socks5:$('tor_socks').value.trim()},
    discovery:$('disc').value.split('\n').map(s=>s.trim()).filter(Boolean),
    monitors:$('monitors').value.split('\n').map(s=>s.trim()).filter(Boolean),
    advanced:{
      refreshMinutes:+$('adv_refresh').value,initialLookbackHours:+$('adv_lookback').value,
      backfillPageSize:+$('adv_pagesize').value,backfillMaxPages:+$('adv_maxpages').value,
      reconcileHours:+$('adv_reconcile').value,maxAuthorsPerReq:+$('adv_authors').value,
      negentropySync:$('adv_neg').classList.contains('on'),avoidDeadRelays:$('adv_dead').classList.contains('on'),wotInbox:$('adv_wot').classList.contains('on'),
      threadCompletion:$('adv_thread').classList.contains('on'),commentBackfill:$('adv_comments').classList.contains('on'),
      paused:$('adv_pause').classList.contains('on')
    }
  };
  const notes=[$('savenote'),$('savenote2'),$('retnote')];
  const say=(txt,ok)=>notes.forEach(n=>{ if(n){ n.textContent=txt; n.style.color=ok?'var(--jade)':'var(--shu-ink)'; } });
  try{ const r=await fetch('/api/config',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
    if(!r.ok){ say('Error: '+await errText(r), false); return; }
    const j=await r.json(); say('✓ '+(j.note||'saved'), true);
    if(r.ok) applyWotVisibility($('adv_wot').classList.contains('on')); // reveal/hide the WoT tab live
  }catch(e){ say('Error saving', false); }
}
$('save').onclick=saveSettings;
$('advsave').onclick=saveSettings;
$('retsave').onclick=saveSettings;
['r_notes_f','r_media_f','r_long_f'].forEach(id=>$(id).addEventListener('change',syncKeepForever));
