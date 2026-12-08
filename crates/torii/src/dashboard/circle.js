// The "Your Circle" map on the WoT tab. Served as /assets/circle.js, after
// app.js, whose helpers ($, esc, fmt, idAv, idNm, copyAddr, followAccount) it uses.
//
// After Satori for Android's social graph: you in the middle, your 15
// best-connected follows on an inner ring, and the 64 accounts most of your
// follows follow on an outer one, each placed near a follow who links to them.
// A small force simulation then lets the picture settle. Placement is seeded
// from each key, so the map comes out the same each time you open it.
(function(){
'use strict';
const RING_R=[0,200,400], MAX_SPEED=25;
const reduced=()=>window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches;
let G=null;            // {nodes, links, follows, extended}
let sel=-1, hover=-1;  // node indexes
let view={x:0,y:0,k:1}, fitted=false;
let ticks=0, raf=0, heat=1; // heat scales the forces and cools each frame, so the map comes to rest
let listMode=false;

const cv=$('gcanvas'), ctx=cv.getContext('2d');

// ---- data ----
function seed(pk){ return parseInt(pk.slice(0,8),16)/0xffffffff; }
function radius(n){
  const base=[24,12,7][n.ring], max=[24,22,16][n.ring], scale=n.ring===1?2.5:2;
  return Math.min(base+Math.log2(n.score+1)*scale,max);
}
function place(g){
  const byPk=new Map(g.nodes.map((n,i)=>[n.pubkey,i]));
  const inner=g.nodes.filter(n=>n.ring===1);
  inner.forEach((n,i)=>{ const a=2*Math.PI*i/inner.length-Math.PI/2; n.x=RING_R[1]*Math.cos(a); n.y=RING_R[1]*Math.sin(a); });
  for(const n of g.nodes){
    n.vx=n.vy=0; n.r=radius(n);
    if(n.ring===0){ n.x=n.y=0; continue; }
    if(n.ring!==2) continue;
    // Next to the best-connected follow on the map who follows them.
    const p=n.via.map(v=>g.nodes[byPk.get(v.pubkey)]).find(m=>m&&m.ring===1);
    const a=(p?Math.atan2(p.y,p.x):seed(n.pubkey)*2*Math.PI)+(seed(n.pubkey.slice(8))-.5)*.8;
    n.x=RING_R[2]*Math.cos(a); n.y=RING_R[2]*Math.sin(a);
  }
  g.byPk=byPk;
}
// One step of Satori's simulation, plus a gentle pull toward each ring's
// radius so the rings stay readable and a new follow glides inwards.
function step(){
  const ns=G.nodes, n=ns.length;
  const fx=new Float32Array(n), fy=new Float32Array(n);
  for(let i=0;i<n;i++) for(let j=i+1;j<n;j++){
    let dx=ns[i].x-ns[j].x, dy=ns[i].y-ns[j].y, d2=dx*dx+dy*dy;
    if(d2<1){ dx=seed(ns[i].pubkey)-.5; dy=seed(ns[j].pubkey)-.5; d2=dx*dx+dy*dy||1; }
    // A floor under the distance, so two nodes that start almost on top of
    // each other part instead of flinging each other off the map.
    const d=Math.sqrt(d2), f=8000*((ns[i].r+ns[j].r)/20)/Math.max(d2,400);
    fx[i]+=f*dx/d; fy[i]+=f*dy/d; fx[j]-=f*dx/d; fy[j]-=f*dy/d;
  }
  for(const [a,b] of G.links){
    const A=ns[a], B=ns[b], dx=B.x-A.x, dy=B.y-A.y, d=Math.sqrt(dx*dx+dy*dy);
    if(d<.01) continue;
    const f=.005*(d-120);
    fx[a]+=f*dx/d; fy[a]+=f*dy/d; fx[b]-=f*dx/d; fy[b]-=f*dy/d;
  }
  let vmax=0;
  heat=Math.max(heat*.985,.002);
  for(let i=0;i<n;i++){
    const m=ns[i];
    fx[i]*=heat; fy[i]*=heat;
    if(m.ring===0){ m.x=m.y=m.vx=m.vy=0; continue; }
    const d=Math.hypot(m.x,m.y)||1, pull=heat*.02*(RING_R[m.ring]-d);
    fx[i]+=pull*m.x/d-heat*.01*m.x; fy[i]+=pull*m.y/d-heat*.01*m.y;
    m.vx=(m.vx+fx[i])*.88; m.vy=(m.vy+fy[i])*.88;
    const sp=Math.hypot(m.vx,m.vy); if(sp>MAX_SPEED){ m.vx*=MAX_SPEED/sp; m.vy*=MAX_SPEED/sp; }
    m.x+=m.vx; m.y+=m.vy;
    vmax=Math.max(vmax,Math.hypot(m.vx,m.vy));
  }
  return vmax;
}
function run(n,h){
  ticks=Math.max(ticks,n); heat=Math.max(heat,h);
  if(reduced()){ while(ticks-->0) if(step()<.05) break; ticks=0; draw(); return; }
  if(!raf) raf=requestAnimationFrame(frame);
}
function frame(){
  raf=0;
  if(!G||$('wtab-map').hidden) { ticks=0; return; }
  const v=step(); ticks--;
  draw();
  if(ticks>0&&v>=.05) raf=requestAnimationFrame(frame); else ticks=0;
}

// ---- drawing ----
function css(name){ return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }
function size(){
  const r=cv.getBoundingClientRect(), dpr=window.devicePixelRatio||1;
  if(cv.width!==Math.round(r.width*dpr)||cv.height!==Math.round(r.height*dpr)){ cv.width=Math.round(r.width*dpr); cv.height=Math.round(r.height*dpr); }
  return {w:r.width,h:r.height,dpr};
}
function fit(){
  const {w,h}=size(); if(!w||!h) return;
  view={x:0,y:0,k:Math.min(w,h)/2/(RING_R[2]+40)};
  fitted=true;
}
function toScreen(n,s){ return [s.w/2+view.x+n.x*view.k, s.h/2+view.y+n.y*view.k]; }
function linked(i){ const out=new Set([i]); for(const [a,b] of G.links){ if(a===i) out.add(b); if(b===i) out.add(a); } return out; }
function draw(){
  if(!G) return;
  const s=size(); if(!s.w) return;
  if(!fitted) fit();
  ctx.setTransform(s.dpr,0,0,s.dpr,0,0);
  ctx.clearRect(0,0,s.w,s.h);
  const line=css('--line'), shu=css('--shu'), ink=css('--ink'), bg=css('--panel');
  const focus=sel>=0?linked(sel):null;
  ctx.lineWidth=1;
  for(const [a,b] of G.links){
    const on=focus&&(a===sel||b===sel);
    ctx.globalAlpha=focus?(on?.9:.12):.55;
    ctx.strokeStyle=on?shu:line;
    const [x1,y1]=toScreen(G.nodes[a],s), [x2,y2]=toScreen(G.nodes[b],s);
    ctx.beginPath(); ctx.moveTo(x1,y1); ctx.lineTo(x2,y2); ctx.stroke();
  }
  G.nodes.forEach((n,i)=>{
    const [x,y]=toScreen(n,s), r=Math.max(n.r*view.k,3);
    ctx.globalAlpha=focus&&!focus.has(i)?.25:1;
    ctx.fillStyle=`hsl(${parseInt(n.pubkey.slice(0,6),16)%360} 46% 40%)`;
    ctx.beginPath(); ctx.arc(x,y,r,0,2*Math.PI); ctx.fill();
    if(n.ring===0||i===sel||i===hover){
      ctx.lineWidth=i===sel?3:2; ctx.strokeStyle=i===sel||n.ring===0?shu:ink;
      ctx.beginPath(); ctx.arc(x,y,r+(i===sel?3:1.5),0,2*Math.PI); ctx.stroke(); ctx.lineWidth=1;
    }
    if(r>=9){
      ctx.fillStyle='#fff'; ctx.font=`600 ${Math.round(Math.min(r*.8,16))}px system-ui,sans-serif`;
      ctx.textAlign='center'; ctx.textBaseline='middle';
      ctx.fillText(initials(n),x,y+.5);
    }
  });
  // The selected and hovered names, on a plate so they read over links.
  ctx.globalAlpha=1;
  for(const i of new Set([sel,hover])){
    if(i<0) continue;
    const n=G.nodes[i], [x,y]=toScreen(n,s), r=Math.max(n.r*view.k,3), t=label(n);
    ctx.font='12px system-ui,sans-serif'; ctx.textAlign='center'; ctx.textBaseline='top';
    const w=ctx.measureText(t).width+12, ty=y+r+7;
    ctx.fillStyle=bg; ctx.globalAlpha=.92; ctx.fillRect(x-w/2,ty-3,w,19); ctx.globalAlpha=1;
    ctx.fillStyle=ink; ctx.fillText(t,x,ty);
  }
}
function initials(n){ return (n.name&&n.name.trim()?n.name.trim():n.pubkey).slice(0,2).toUpperCase(); }
function label(n){ return n.ring===0?'you':(n.name&&n.name.trim()?n.name.trim():n.npub.slice(0,12)+'…'); }

// ---- the panel below the map ----
function panel(){
  const p=$('gpanel');
  if(!G){ p.innerHTML=''; return; }
  const ring1=G.nodes.filter(n=>n.ring===1).length, ring2=G.nodes.filter(n=>n.ring===2).length;
  if(sel<0){
    p.innerHTML=`<p class="hint">Select anyone on the map to see how they connect to you.</p>
      <p class="gstats">You follow <b>${fmt(G.follows)}</b> accounts, and <b>${fmt(G.extended)}</b> more are followed by at least two of them. The map shows your ${ring1} best-connected follows and the ${ring2} accounts most of your follows follow.</p>`;
    return;
  }
  const n=G.nodes[sel];
  const where=n.ring===0?`This is you. You follow ${fmt(G.follows)} accounts.`
    :n.ring===1?`You follow them.${n.score?` So do ${fmt(n.score)} of your other follows:`:''}`
    :`Extended circle: followed by ${fmt(n.score)} of your follows:`;
  const chips=n.via.map(v=>{
    const i=G.byPk.get(v.pubkey);
    return i!==undefined?`<button class="gchip" data-gsel="${i}">${idAv(v.pubkey,v.name)}${idNm(v.pubkey,v.name)}</button>`
      :`<span class="gchip off">${idAv(v.pubkey,v.name)}${idNm(v.pubkey,v.name)}</span>`;
  }).join('')+(n.score>n.via.length?`<span class="gmore">and ${fmt(n.score-n.via.length)} more</span>`:'');
  p.innerHTML=`<div class="gsel">
      <div class="ghead">${idAv(n.pubkey,n.name).replace('class="iav"','class="iav big"')}
        <div class="gwho"><b>${n.ring===0?'You':idNm(n.pubkey,n.name)}</b>
          <span class="gnpub" title="${esc(n.npub)}">${esc(n.npub.slice(0,14)+'…'+n.npub.slice(-6))} <button class="btn cp" data-copy="${esc(n.npub)}">copy</button></span></div>
        <div class="gacts">${n.ring===2?`<button class="rbtn primary" id="gfollow">Follow</button>`:''}<a class="rbtn" href="nostr:${esc(n.npub)}" title="open this profile in your nostr app">Open in a client</a></div>
      </div>
      <p class="gwhere">${where}</p>
      ${n.via.length?`<div class="gchips">${chips}</div>`:''}
      <span class="evcount" id="gnote"></span>
    </div>`;
}
function select(i){
  sel=i; panel(); draw();
  if(listMode) list();
}
$('gpanel').addEventListener('click',async e=>{
  const c=e.target.closest('.cp'); if(c){ copyAddr(c,c.dataset.copy); return; }
  const g=e.target.closest('[data-gsel]'); if(g){ select(+g.dataset.gsel); return; }
  const f=e.target.closest('#gfollow');
  if(f&&sel>=0){
    const i=sel;
    if(!await followAccount(G.nodes[i].pubkey,f,'gnote')) return;
    // Move them in: a link from you, the inner ring's size, and a reheat.
    const n=G.nodes[i]; n.ring=1; n.r=radius(n);
    G.links.push([0,i]); G.follows++; G.extended=Math.max(0,G.extended-1);
    window.toriiCircleChanged&&toriiCircleChanged();
    panel(); run(240,.6);
  }
});

// ---- list view: the same people as rows, for keyboards and screen readers ----
function list(){
  const rows=G.nodes.map((n,i)=>[n,i]).filter(([n])=>n.ring>0)
    .sort((a,b)=>a[0].ring-b[0].ring||b[0].score-a[0].score);
  $('glistview').innerHTML=rows.map(([n,i])=>`<button class="srow glrow${i===sel?' on':''}" data-gsel="${i}">${idAv(n.pubkey,n.name)}<span class="sinfo"><span class="sname"><b>${idNm(n.pubkey,n.name)}</b><span class="scount">${n.ring===1?'you follow':'extended circle'} · ${fmt(n.score)} of your follows</span></span></span></button>`).join('');
}
$('glistview').addEventListener('click',e=>{ const g=e.target.closest('[data-gsel]'); if(g) select(+g.dataset.gsel); });
$('glist').onclick=()=>{
  listMode=!listMode;
  $('glist').textContent=listMode?'Map view':'List view';
  $('gwrap').hidden=listMode; $('glistview').hidden=!listMode;
  if(listMode) list(); else { fitted=false; draw(); }
};

// ---- pointer: hover, select, drag to pan, wheel and pinch to zoom ----
function hit(px,py){
  const s=size(); let best=-1, bd=Infinity;
  G.nodes.forEach((n,i)=>{ const [x,y]=toScreen(n,s), d=Math.hypot(px-x,py-y), r=Math.max(n.r*view.k,3)+6; if(d<r&&d<bd){ best=i; bd=d; } });
  return best;
}
function local(e){ const r=cv.getBoundingClientRect(); return [e.clientX-r.left,e.clientY-r.top]; }
function zoomAt(px,py,f){
  const s=size(), k=Math.min(Math.max(view.k*f,.15),5), cx=px-s.w/2, cy=py-s.h/2;
  view.x=cx-(cx-view.x)*k/view.k; view.y=cy-(cy-view.y)*k/view.k; view.k=k; draw();
}
const ptrs=new Map(); let drag=null, moved=false, pinch=0;
cv.addEventListener('pointerdown',e=>{
  if(!G) return;
  cv.setPointerCapture(e.pointerId); ptrs.set(e.pointerId,local(e));
  moved=false; drag={x:e.clientX,y:e.clientY,vx:view.x,vy:view.y};
  if(ptrs.size===2){ const [a,b]=[...ptrs.values()]; pinch=Math.hypot(a[0]-b[0],a[1]-b[1]); }
});
cv.addEventListener('pointermove',e=>{
  if(!G) return;
  const [px,py]=local(e);
  if(ptrs.has(e.pointerId)){
    ptrs.set(e.pointerId,[px,py]);
    if(ptrs.size===2&&pinch){
      const [a,b]=[...ptrs.values()], d=Math.hypot(a[0]-b[0],a[1]-b[1]);
      zoomAt((a[0]+b[0])/2,(a[1]+b[1])/2,d/pinch); pinch=d; moved=true; return;
    }
    if(drag&&Math.hypot(e.clientX-drag.x,e.clientY-drag.y)>4) moved=true;
    if(drag&&moved){ view.x=drag.vx+e.clientX-drag.x; view.y=drag.vy+e.clientY-drag.y; draw(); }
    return;
  }
  const h=hit(px,py);
  if(h!==hover){ hover=h; cv.style.cursor=h>=0?'pointer':'grab'; draw(); }
});
function release(e){
  if(!ptrs.has(e.pointerId)) return;
  const tap=!moved&&ptrs.size===1;
  ptrs.delete(e.pointerId); if(ptrs.size<2) pinch=0;
  if(ptrs.size===0) drag=null;
  if(tap&&e.type==='pointerup'){ const [px,py]=local(e); select(hit(px,py)); }
}
cv.addEventListener('pointerup',release);
cv.addEventListener('pointercancel',release);
cv.addEventListener('pointerleave',()=>{ if(hover>=0&&!ptrs.size){ hover=-1; draw(); } });
cv.addEventListener('wheel',e=>{ if(!G) return; e.preventDefault(); const [px,py]=local(e); zoomAt(px,py,Math.exp(-e.deltaY*.0015)); },{passive:false});
$('gzoomin').onclick=()=>{ const s=size(); zoomAt(s.w/2,s.h/2,1.3); };
$('gzoomout').onclick=()=>{ const s=size(); zoomAt(s.w/2,s.h/2,1/1.3); };
$('gzoomfit').onclick=()=>{ fit(); draw(); };
if(window.ResizeObserver) new ResizeObserver(()=>{ fitted=false; draw(); }).observe(cv);
new MutationObserver(()=>draw()).observe(document.documentElement,{attributes:true,attributeFilter:['data-theme']});

// ---- loading ----
async function load(){
  G=null; sel=-1; hover=-1; fitted=false; panel();
  $('gstate').hidden=false; $('gstate').textContent='Drawing your circle…';
  $('gwrap').classList.add('gidle');
  let g; try{ const r=await fetch('/api/wot/graph'); if(!r.ok) throw 0; g=await r.json(); }
  catch(e){ $('gstate').textContent='Could not load your circle. Try again in a moment.'; return; }
  if(!g||!g.nodes||g.nodes.length<2){ $('gstate').textContent="Your circle appears here once torii knows who you follow."; return; }
  $('gstate').hidden=true; $('gwrap').classList.remove('gidle');
  place(g); G=g; panel();
  if(listMode) list();
  heat=1; draw(); run(300,1);
}
window.toriiCircle={load};
})();
