// Import from a running Haven (#103). Served as /assets/haven.js.
//
// Haven keeps four relays at one address: the outbox at the root, and
// /private, /chat and /inbox. The private and chat relays need a NIP-42
// sign-in, which torii can't do for a member since it never holds a key, so
// the page does the pulling: it connects to each relay from the browser,
// signs the sign-in with the member's own signer, pages back through what
// the relay has for them, and hands the events to torii's file import. torii
// then checks every signature and keeps each event as it would any other.
//
// Sets globalThis.toriiHaven = {pull}, so it runs in the page and under Node.
(function(){
'use strict';
// [name, path, filter for `me`, needs sign-in]
/** @type {[string,string,(me:string)=>object,boolean][]} */
const RELAYS=[
  ['outbox','',me=>({authors:[me]}),false],
  ['private','/private',me=>({authors:[me]}),true],
  ['chat','/chat',me=>({kinds:[1059],'#p':[me]}),true],
  ['inbox','/inbox',me=>({'#p':[me]}),false],
];
const PAGE=500, MAX=100000, WAIT=30000, BATCH=5000;

// The Haven's address without any relay path: wss:// when no scheme is given.
function base(u){
  u=(u||'').trim(); if(!u) return '';
  if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(u)) u='wss://'+u;
  let x; try{ x=new URL(u); }catch(e){ return ''; }
  if(x.protocol!=='ws:'&&x.protocol!=='wss:') return '';
  const path=x.pathname.replace(/\/+$/,'').replace(/\/(private|chat|inbox)$/,'');
  return x.protocol+'//'+x.host+path;
}

// Every event one relay has for `filter`, newest first, paging back with
// `until` until a page brings nothing new. `onEvent` gets each once.
function pullRelay(url,filter,signer,auth,onEvent){
  return new Promise((resolve,reject)=>{
    let ws; try{ ws=new WebSocket(url); }catch(e){ reject(new Error("can't connect to "+url)); return; }
    const sub='haven'+Math.random().toString(36).slice(2,8);
    const seen=new Set();
    let timer=0, authed=!auth, signing=false, until=null, fresh=0, oldest=null, done=false;
    const end=(err)=>{ if(done) return; done=true; clearTimeout(timer); try{ ws.close(); }catch(e){} err?reject(err):resolve(seen.size); };
    const arm=()=>{ clearTimeout(timer); timer=setTimeout(()=>end(new Error(url+(authed?' stopped answering':' never asked to sign in'))),WAIT); };
    const req=()=>{
      fresh=0; oldest=null;
      const f=Object.assign({},filter,{limit:PAGE}); if(until!==null) f.until=until;
      ws.send(JSON.stringify(['REQ',sub,f])); arm();
    };
    ws.onopen=()=>{ arm(); if(authed) req(); };
    ws.onerror=()=>end(new Error("can't connect to "+url));
    ws.onclose=()=>end(new Error(url+' closed the connection'));
    ws.onmessage=async(m)=>{
      let v; try{ v=JSON.parse(m.data); }catch(e){ return; }
      if(!Array.isArray(v)) return;
      if(v[0]==='AUTH'&&!authed&&!signing){
        signing=true; clearTimeout(timer);
        let ev;
        try{ ev=await signer.signEvent({kind:22242,created_at:Math.floor(Date.now()/1000),tags:[['relay',url],['challenge',String(v[1])]],content:''}); }
        catch(e){ end(new Error('signing in to '+url+' was cancelled')); return; }
        ws.send(JSON.stringify(['AUTH',ev])); arm(); return;
      }
      if(v[0]==='OK'&&!authed&&signing){
        if(v[2]){ authed=true; req(); } else end(new Error(url+' refused the sign-in: '+(v[3]||'no reason given')));
        return;
      }
      if(v[1]!==sub) return;
      if(v[0]==='EVENT'&&v[2]&&typeof v[2].id==='string'){
        arm();
        const e=v[2];
        if(!seen.has(e.id)){ seen.add(e.id); fresh++; onEvent(e); }
        if(oldest===null||e.created_at<oldest) oldest=e.created_at;
      } else if(v[0]==='EOSE'){
        ws.send(JSON.stringify(['CLOSE',sub]));
        // Same-second events straddle pages, so `until` is inclusive and
        // repeats are dropped; a page with nothing new is the end.
        if(seen.size>=MAX) end(new Error(url+' holds more than '+MAX+' events: the older ones were left behind'));
        else if(!fresh||oldest===null) end(); else { until=oldest; req(); }
      } else if(v[0]==='CLOSED'){
        end(new Error(url+' refused: '+(v[2]||'no reason given')));
      }
    };
  });
}

// Pull what a Haven at `address` holds for `me` and hand it to `upload` in
// batches of JSON lines. `progress(text)` hears what's happening. Returns
// {name: count} per relay, and the first error of any relay that failed.
async function pull(address,me,signer,upload,progress){
  const b=base(address); if(!b) throw new Error('type the Haven address, such as wss://haven.example.com');
  const say=progress||(()=>{});
  const got={}; let firstError=null;
  for(const [name,path,filter,auth] of RELAYS){
    const url=b+path; let batch=[], n=0;
    say(`${name}: connecting${auth?' (your signer will ask to sign in)':''}…`);
    // One upload at a time: torii runs one file import per member.
    let chain=Promise.resolve(), upErr=null;
    const flush=()=>{
      if(!batch.length) return;
      const lines=batch.map(e=>JSON.stringify(e)).join('\n')+'\n'; batch=[];
      chain=chain.then(()=>upload(lines,name)).catch(e=>{ upErr=upErr||e; });
    };
    try{
      await pullRelay(url,filter(me),signer,auth,e=>{ batch.push(e); n++; if(n%500===0) say(`${name}: ${n} events…`); if(batch.length>=BATCH) flush(); });
    }catch(e){ firstError=firstError||e.message; }
    flush(); await chain;
    if(upErr) firstError=firstError||upErr.message;
    got[name]=n;
  }
  return {got,error:firstError};
}

globalThis.toriiHaven={pull,base};
})();
