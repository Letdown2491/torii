// The "Your Circle" map on the WoT tab. Served as /assets/circle.js, after
// app.js, whose helpers ($, esc, fmt, idAv, idNm, copyAddr, followAccount) it uses.
//
// After Satori for Android's social graph: you in the middle, your 15
// best-connected follows on an inner ring, and the 64 accounts most of your
// follows follow on an outer one. The rings are ellipses shaped to the box,
// so the map uses its width. Follows who share many accounts sit side by
// side, and each outer account sits near the follows who link to it. The
// layout is computed, not simulated, so it is the same each time, and nodes
// glide between layouts: out from you on load, and inwards when you follow.
(function(){
'use strict';
const R1=200, R2=400, PAD=30;
const reduced=()=>window.matchMedia&&matchMedia('(prefers-reduced-motion: reduce)').matches;
let G=null;            // {nodes, links, follows, extended, byPk}
let sel=-1, hover=-1;  // node indexes
let view={x:0,y:0,k:1}, fitted=false, ex=1.6;
let tween=null, raf=0;
let listMode=false;

const cv=$('gcanvas'), ctx=cv.getContext('2d');

// ---- layout ----
function seed(pk){ return parseInt(pk.slice(0,8),16)/0xffffffff; }
function radius(n){
  const base=[24,12,7][n.ring], max=[24,22,16][n.ring], scale=n.ring===1?2.5:2;
  return Math.min(base+Math.log2(n.score+1)*scale,max);
}
function aspect(){
  const r=cv.getBoundingClientRect();
  // Wide boxes stretch the rings sideways, tall ones (phones) upwards.
  return r.width&&r.height?Math.min(Math.max(r.width/r.height,.62),2.6):1.6;
}
// Each node's target position (tx, ty) on its ring.
// The rings' stretch: sideways when ex > 1, upwards when it is below.
const sx=()=>Math.max(ex,1), sy=()=>Math.max(1/ex,1);
function layout(){
  const ns=G.nodes, inner=[], outer=[];
  ns.forEach((n,i)=>{ n.r=radius(n); if(n.ring===1) inner.push(i); else if(n.ring===2) outer.push(i); });
  ns[0].tx=ns[0].ty=0;
  // Who on the inner ring links to each outer node.
  const kids=new Map(inner.map(i=>[i,new Set()]));
  for(const [a,b] of G.links) if(kids.has(a)&&ns[b].ring===2) kids.get(a).add(b);
  // Order the inner ring so follows who share accounts sit side by side:
  // start from the best connected and keep taking the most similar left.
  const sim=(a,b)=>{ const A=kids.get(a),B=kids.get(b); let s=0; for(const x of A) if(B.has(x)) s++; return s/((A.size+B.size-s)||1); };
  const order=[], left=new Set(inner);
  let cur=inner.slice().sort((a,b)=>ns[b].score-ns[a].score)[0];
  while(cur!==undefined){
    order.push(cur); left.delete(cur);
    let best, bs=-1;
    for(const c of left){ const s=sim(cur,c)+ns[c].score*1e-4; if(s>bs){ bs=s; best=c; } }
    cur=best;
  }
  const ang=new Map();
  order.forEach((i,k)=>{
    const a=-Math.PI/2+2*Math.PI*k/order.length; ang.set(i,a);
    ns[i].tx=R1*sx()*Math.cos(a); ns[i].ty=R1*sy()*Math.sin(a);
  });
  // Outer nodes: the mean direction of their inner links, then spaced evenly
  // around the ring in that order.
  const pref=outer.map(i=>{
    let x=0,y=0;
    for(const [a,b] of G.links) if(b===i&&ang.has(a)){ x+=Math.cos(ang.get(a)); y+=Math.sin(ang.get(a)); }
    const a=(x||y)?Math.atan2(y,x):seed(ns[i].pubkey)*2*Math.PI;
    return [i,a];
  }).sort((p,q)=>p[1]-q[1]);
  const m=pref.length;
  if(m){
    // Rotate the even slots to sit as close as they can to the preferences.
    let px=0,py=0;
    pref.forEach(([,a],k)=>{ const d=a-2*Math.PI*k/m; px+=Math.cos(d); py+=Math.sin(d); });
    const base=Math.atan2(py,px);
    pref.forEach(([i],k)=>{
      const a=base+2*Math.PI*k/m, r=R2+(m>40?(k%2?16:-16):0);
      ns[i].tx=r*sx()*Math.cos(a); ns[i].ty=r*sy()*Math.sin(a);
    });
  }
}
// Glide every node from where it is to its target.
function animate(ms){
  for(const n of G.nodes){ n.fx=n.x; n.fy=n.y; }
  if(reduced()||!ms){ for(const n of G.nodes){ n.x=n.tx; n.y=n.ty; } tween=null; draw(); return; }
  tween={t0:performance.now(),ms};
  if(!raf) raf=requestAnimationFrame(frame);
}
const ease=t=>1-Math.pow(1-t,3);
function frame(now){
  raf=0;
  if(!G||!tween) return;
  const t=Math.min((now-tween.t0)/tween.ms,1);
  for(const n of G.nodes){
    // A small stagger by ring, so the map opens outwards.
    const lag=n.ring*.12, u=ease(Math.min(Math.max((t-lag)/(1-lag),0),1));
    n.x=n.fx+(n.tx-n.fx)*u; n.y=n.fy+(n.ty-n.fy)*u;
  }
  draw();
  if(t<1) raf=requestAnimationFrame(frame); else tween=null;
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
  // Room for the controls above and the legend below.
  const top=44, bottom=40;
  view={x:0,y:(top-bottom)/2,k:Math.min((w/2-PAD)/(R2*sx()+16),(h-top-bottom)/2/(R2*sy()+16))};
  fitted=true;
}
function scr(x,y,s){ return [s.w/2+view.x+x*view.k, s.h/2+view.y+y*view.k]; }
function neighbours(i){ const out=new Set([i]); for(const [a,b] of G.links){ if(a===i) out.add(b); if(b===i) out.add(a); } return out; }
function hue(pk){ return parseInt(pk.slice(0,6),16)%360; }
function isDark(){ const c=css('--bg'); const v=parseInt(c.slice(1,3),16); return !(v>128); }
function draw(){
  if(!G) return;
  const s=size(); if(!s.w) return;
  if(!fitted) fit();
  const dark=isDark();
  const line=css('--line'), dim=css('--dim'), shu=css('--shu'), ink=css('--ink'), ink2=css('--ink-2'), panel=css('--panel');
  ctx.setTransform(s.dpr,0,0,s.dpr,0,0);
  ctx.clearRect(0,0,s.w,s.h);
  const [cx,cy]=scr(0,0,s), k=view.k;
  // The ring guides.
  ctx.save(); ctx.setLineDash([3,6]); ctx.strokeStyle=dim; ctx.globalAlpha=.35; ctx.lineWidth=1;
  for(const r of [R1,R2]){ ctx.beginPath(); ctx.ellipse(cx,cy,r*sx()*k,r*sy()*k,0,0,2*Math.PI); ctx.stroke(); }
  ctx.restore();
  const fi=sel>=0?sel:hover, focus=fi>=0?neighbours(fi):null;
  // Links: quiet curves that bow towards the middle; the focused ones lit.
  const drawLink=(a,b,on)=>{
    const A=G.nodes[a], B=G.nodes[b], [x1,y1]=scr(A.x,A.y,s), [x2,y2]=scr(B.x,B.y,s);
    ctx.beginPath(); ctx.moveTo(x1,y1);
    if(A.ring===0) ctx.lineTo(x2,y2);
    else { const mx=(x1+x2)/2, my=(y1+y2)/2; ctx.quadraticCurveTo(mx+(cx-mx)*.22,my+(cy-my)*.22,x2,y2); }
    ctx.strokeStyle=on?shu:(A.ring===0?shu:dim); ctx.lineWidth=on?1.6:1;
    ctx.globalAlpha=on?.85:(focus?.04:(A.ring===0?.3:.13));
    ctx.stroke();
  };
  for(const [a,b] of G.links) if(!(focus&&(a===fi||b===fi))) drawLink(a,b,false);
  if(focus) for(const [a,b] of G.links) if(a===fi||b===fi) drawLink(a,b,true);
  ctx.globalAlpha=1;
  // Nodes, outer ring first so the inner ones sit on top.
  const idx=G.nodes.map((_,i)=>i).sort((a,b)=>G.nodes[b].ring-G.nodes[a].ring);
  for(const i of idx){
    const n=G.nodes[i], [x,y]=scr(n.x,n.y,s), r=Math.max(n.r*k,3);
    ctx.globalAlpha=focus&&!focus.has(i)?.22:1;
    if(n.ring===0){ ctx.save(); ctx.shadowColor=shu; ctx.shadowBlur=24; ctx.fillStyle=shu; ctx.beginPath(); ctx.arc(x,y,r+3,0,2*Math.PI); ctx.fill(); ctx.restore(); }
    ctx.fillStyle=`hsl(${hue(n.pubkey)} ${n.ring===2?36:48}% ${dark?(n.ring===2?34:42):(n.ring===2?56:44)}%)`;
    ctx.beginPath(); ctx.arc(x,y,r,0,2*Math.PI); ctx.fill();
    ctx.lineWidth=i===fi?2.5:1.5; ctx.strokeStyle=i===fi?shu:panel; ctx.stroke();
    if(r>=9){
      ctx.fillStyle='#fff'; ctx.font=`600 ${Math.round(Math.min(r*.78,16))}px system-ui,sans-serif`;
      ctx.textAlign='center'; ctx.textBaseline='middle';
      ctx.fillText(initials(n),x,y+.5);
    }
  }
  // Names: you and your follows when there's room for them; when someone is
  // in focus, only they and the people they link to.
  ctx.font='11.5px system-ui,sans-serif'; ctx.textAlign='center'; ctx.textBaseline='top';
  // The space each follow gets along the inner ring.
  const n1=G.nodes.filter(n=>n.ring===1).length, ra=R1*sx()*k, rb=R1*sy()*k;
  const gap=2*Math.PI*Math.sqrt((ra*ra+rb*rb)/2)/Math.max(n1,1);
  for(const i of idx.slice().reverse()){
    const n=G.nodes[i];
    if(focus?!focus.has(i):(n.ring===2||(n.ring===1&&gap<52))) continue;
    const [x,y]=scr(n.x,n.y,s), r=Math.max(n.r*k,3), t=label(n), ty=y+r+5;
    const w=ctx.measureText(t).width+10;
    ctx.globalAlpha=i===fi?.95:.8; ctx.fillStyle=panel; ctx.fillRect(x-w/2,ty-2,w,17);
    ctx.globalAlpha=1; ctx.fillStyle=i===fi?ink:ink2;
    ctx.fillText(t,x,ty);
  }
  ctx.globalAlpha=1;
}
function initials(n){ return (n.name&&n.name.trim()?n.name.trim():n.pubkey).slice(0,2).toUpperCase(); }
function label(n){
  if(n.ring===0) return 'you';
  const t=n.name&&n.name.trim()?n.name.trim():n.npub.slice(0,12)+'…';
  return t.length>18?t.slice(0,17)+'…':t;
}

// ---- the panel below the map ----
function panel(){
  const p=$('gpanel');
  if(!G){ p.innerHTML=''; return; }
  if(sel<0){
    p.innerHTML=`<p class="gstats">You follow <b>${fmt(G.follows)}</b> accounts, and <b>${fmt(G.extended)}</b> more are followed by at least two of them. Select anyone on the map to see how they connect to you.</p>`;
    return;
  }
  const n=G.nodes[sel];
  const where=n.ring===0?`This is you. You follow ${fmt(G.follows)} accounts.`
    :n.ring===1?`You follow them.${n.score?` So do ${fmt(n.score)} of your other follows:`:''}`
    :`In your extended circle: followed by ${fmt(n.score)} of your follows:`;
  const chips=n.via.map(v=>{
    const i=G.byPk.get(v.pubkey);
    return i!==undefined?`<button class="gchip" data-gsel="${i}">${idAv(v.pubkey,v.name)}${idNm(v.pubkey,v.name)}</button>`
      :`<span class="gchip off">${idAv(v.pubkey,v.name)}${idNm(v.pubkey,v.name)}</span>`;
  }).join('')+(n.score>n.via.length?`<span class="gmore">and ${fmt(n.score-n.via.length)} more</span>`:'');
  p.innerHTML=`<div class="gsel">
      <div class="ghead">${idAv(n.pubkey,n.name).replace('class="iav"','class="iav big"')}
        <div class="gwho"><b>${n.ring===0?'You':idNm(n.pubkey,n.name)}</b>
          <span class="gnpub" title="${esc(n.npub)}"><span class="gnpubt">${esc(n.npub.slice(0,14)+'…'+n.npub.slice(-6))}</span><button class="btn cp" data-copy="${esc(n.npub)}">copy</button></span></div>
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
    // Move them in: a link from you, then the inner ring makes room.
    const n=G.nodes[i]; n.ring=1;
    G.links.push([0,i]); G.follows++; G.extended=Math.max(0,G.extended-1);
    window.toriiCircleChanged&&toriiCircleChanged();
    panel(); layout(); animate(1100);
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
  $('gwrap').classList.toggle('glisting',listMode); $('glistview').hidden=!listMode;
  if(listMode&&G) list(); else { fitted=false; draw(); }
};

// ---- pointer: hover, select, drag to pan, wheel and pinch to zoom ----
function hit(px,py){
  const s=size(); let best=-1, bd=Infinity;
  G.nodes.forEach((n,i)=>{ const [x,y]=scr(n.x,n.y,s), d=Math.hypot(px-x,py-y), r=Math.max(n.r*view.k,3)+5; if(d<r&&d<bd){ best=i; bd=d; } });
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
// A new box shape reshapes the rings to match.
if(window.ResizeObserver) new ResizeObserver(()=>{
  if(!G||listMode) return;
  const a=aspect(); fitted=false;
  if(Math.abs(a-ex)>.05){ ex=a; layout(); animate(tween?0:250); } else draw();
}).observe(cv);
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
  g.byPk=new Map(g.nodes.map((n,i)=>[n.pubkey,i]));
  for(const n of g.nodes){ n.x=n.y=0; }
  G=g; ex=aspect(); layout(); panel();
  if(listMode) list();
  animate(1100);
}
window.toriiCircle={load,select};
})();
