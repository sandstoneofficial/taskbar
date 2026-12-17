const ROLES={glitch:'Glitch',justin:'Justin',admin:'Admin',visitor:'Visitor'};
// Starting passwords (first run only). Change them in the site right after your first login.
const DEF={glitch:'do not enter',justin:'user001',admin:'adminsandstone',visitor:'visitor'};
const MAXFILE=95*1048576;
const J=(o,s=200,h={})=>new Response(JSON.stringify(o),{status:s,headers:{'content-type':'application/json','cache-control':'no-store',...h}});
const hex=b=>[...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('');
const enc=s=>new TextEncoder().encode(s);
const sha=async s=>hex(await crypto.subtle.digest('SHA-256',enc(s)));
const rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
async function pbk(pw,salt){const k=await crypto.subtle.importKey('raw',enc(pw),'PBKDF2',false,['deriveBits']);return hex(await crypto.subtle.deriveBits({name:'PBKDF2',hash:'SHA-256',salt:enc(salt),iterations:100000},k,256))}
async function setPw(env,role,pw){const salt=rnd(16);await env.DB.prepare('INSERT INTO users(role,salt,hash) VALUES(?,?,?) ON CONFLICT(role) DO UPDATE SET salt=excluded.salt,hash=excluded.hash').bind(role,salt,await pbk(pw,salt)).run()}
async function seed(env){const n=await env.DB.prepare('SELECT COUNT(*) c FROM users').first();if(!n.c)for(const r in DEF)await setPw(env,r,DEF[r])}
async function log(env,by,a){const id=Date.now()+rnd(3);await env.DB.prepare('INSERT INTO docs(col,id,data,t) VALUES(?,?,?,?)').bind('log',id,JSON.stringify({id,t:Date.now(),by,a}),Date.now()).run()}
async function who(req,env){const m=(req.headers.get('cookie')||'').match(/(?:^|;\s*)ss=([a-f0-9]{48})/);if(!m)return null;const h=await sha(m[1]);const s=await env.DB.prepare('SELECT role FROM sessions WHERE h=? AND exp>?').bind(h,Date.now()).first();return s?{role:s.role,h}:null}
const CK=(v,age)=>`ss=${v}; Path=/; Max-Age=${age}; HttpOnly; Secure; SameSite=Strict`;
export async function onRequest({request:req,env}){
 const p=new URL(req.url).pathname.replace(/^\/api\/?/,'').split('/').filter(Boolean);
 try{return await route(req,env,p,req.method)}catch(e){console.error(String(e&&e.stack||e));return J({error:'Server error'},500)}
}
async function login(req,env){
 const b=await req.json().catch(()=>({})),role=String(b.role||'');
 if(!ROLES[role])return J({error:'Unknown role'},400);
 await seed(env);
 const now=Date.now(),k=role+'|'+(req.headers.get('cf-connecting-ip')||'?');
 const a=await env.DB.prepare('SELECT n,until FROM attempts WHERE k=?').bind(k).first();
 if(a&&a.until>now)return J({error:'Too many wrong attempts. Try again in '+Math.ceil((a.until-now)/60000)+' min.'},429);
 const u=await env.DB.prepare('SELECT salt,hash FROM users WHERE role=?').bind(role).first();
 const ok=u&&await pbk(String(b.password||''),u.salt)===u.hash;
 if(!ok){const n=(a?a.n:0)+1,lock=n>=5;
  await env.DB.prepare('INSERT OR REPLACE INTO attempts(k,n,until) VALUES(?,?,?)').bind(k,lock?0:n,lock?now+15*60000:0).run();
  await log(env,ROLES[role]+' (not logged in)',lock?'failed login again: locked for 15 minutes':'failed login attempt');
  return J({error:lock?'Too many wrong attempts. Locked for 15 minutes.':'Wrong password. Try again.'},401)}
 await env.DB.prepare('DELETE FROM attempts WHERE k=?').bind(k).run();
 await env.DB.prepare('DELETE FROM sessions WHERE exp<?').bind(now).run();
 const tok=rnd(24);
 await env.DB.prepare('INSERT INTO sessions(h,role,exp) VALUES(?,?,?)').bind(await sha(tok),role,now+30*864e5).run();
 await env.DB.prepare('UPDATE users SET last_seen=? WHERE role=?').bind(now,role).run();
 await log(env,ROLES[role],'logged in');
 return J({role},200,{'set-cookie':CK(tok,2592000)});
}
async function route(req,env,p,m){
 const DB=env.DB;
 if(p[0]==='login'&&m==='POST')return login(req,env);
 const s=await who(req,env);
 if(!s)return J({error:'Not logged in'},401);
 if(p[0]==='me')return J({role:s.role});
 const nm=ROLES[s.role],adm=s.role==='admin',mem=s.role!=='visitor',now=Date.now();
 const rows=async(q,...b)=>(await DB.prepare(q).bind(...b).all()).results.map(r=>JSON.parse(r.data));
 if(p[0]==='logout'&&m==='POST'){
  await DB.prepare('DELETE FROM sessions WHERE h=?').bind(s.h).run();await DB.prepare('DELETE FROM presence WHERE h=?').bind(s.h).run();
  await log(env,nm,'logged out');return J({ok:1},200,{'set-cookie':CK('',0)})}
 if(p[0]==='sync'){
  await DB.prepare('INSERT INTO presence(h,role,ts) VALUES(?,?,?) ON CONFLICT(h) DO UPDATE SET role=excluded.role,ts=excluded.ts').bind(s.h,s.role,now).run();
  const cols={},docs={};
  cols.tasks=adm?await rows("SELECT data FROM docs WHERE col='tasks'"):mem?await rows("SELECT data FROM docs WHERE col='tasks' AND json_extract(data,'$.who')=?",nm):await rows("SELECT data FROM docs WHERE col='tasks' AND json_extract(data,'$.done')=1");
  if(mem)cols.chat=await rows("SELECT data FROM docs WHERE col='chat' ORDER BY t DESC LIMIT 100");
  if(adm)cols.log=await rows("SELECT data FROM docs WHERE col='log' ORDER BY t DESC LIMIT 100");
  for(const id of['contact','announce']){const r=await rows("SELECT data FROM docs WHERE col='settings' AND id=?",id);docs['settings/'+id]=r[0]||null}
  if(adm){const o={};(await DB.prepare('SELECT role,last_seen FROM users').all()).results.forEach(r=>{if(r.last_seen)o[r.role]=r.last_seen});docs['settings/seen']=o}
  const peers=(await DB.prepare('SELECT role FROM presence WHERE ts>? AND h!=?').bind(now-45000,s.h).all()).results.map(r=>r.role);
  if(Math.random()<0.02)await DB.prepare('DELETE FROM presence WHERE ts<?').bind(now-36e5).run();
  return J({cols,docs,peers})}
 if(p[0]==='doc'&&p.length===3){
  const[,col,id]=p;
  if(!/^[\w.-]{1,64}$/.test(id)||!['tasks','chat','log','settings'].includes(col))return J({error:'bad'},400);
  const row=await DB.prepare('SELECT data FROM docs WHERE col=? AND id=?').bind(col,id).first(),old=row?JSON.parse(row.data):null;
  if(m==='PUT'){
   const raw=await req.text();if(raw.length>40000)return J({error:'too big'},413);
   let b;try{b=JSON.parse(raw)}catch(e){}if(!b||typeof b!=='object')return J({error:'bad'},400);
   let d;
   if(col==='tasks'){
    if(!mem||!['Glitch','Justin'].includes(b.who)||(!adm&&(b.who!==nm||(old&&old.who!==nm))))return J({error:'Not allowed'},403);
    if(String(b.id)!==id)return J({error:'bad'},400);
    d={id:b.id,title:String(b.title||'').slice(0,200),who:b.who,pri:['high','medium','low'].includes(b.pri)?b.pri:'medium',due:/^\d{4}-\d\d-\d\d$/.test(b.due||'')?b.due:'',notes:String(b.notes||'').slice(0,500),rep:['daily','weekly','monthly'].includes(b.rep)?b.rep:'',done:!!b.done,doneAt:b.doneAt?+b.doneAt:null,spawned:!!b.spawned,created:+b.created||now,comments:(Array.isArray(b.comments)?b.comments:[]).slice(-100).map(c=>({by:String(c.by||'').slice(0,20),t:+c.t||0,text:String(c.text||'').slice(0,400)}))};
    if(!d.title)return J({error:'bad'},400)}
   else if(col==='chat'){
    if(!mem||(old&&old.by!==nm&&!adm))return J({error:'Not allowed'},403);
    const f=b.file&&typeof b.file.url==='string'&&/^\/api\/file\/[a-f0-9]{32}$/.test(b.file.url)?{url:b.file.url,name:String(b.file.name||'file').slice(0,150),type:String(b.file.type||'').slice(0,100),size:+b.file.size||0}:null;
    d={id,t:old?old.t:now,by:old?old.by:nm,text:String(b.text||'').slice(0,500)};if(f)d.file=f;if(!d.text&&!f)return J({error:'empty'},400)}
   else if(col==='log'){if(!mem||old)return J({error:'Not allowed'},403);d={id,t:now,by:nm,a:String(b.a||'').slice(0,300)}}
   else{if(!adm||!['contact','announce'].includes(id))return J({error:'Not allowed'},403);
    d=id==='contact'?{insta:String(b.insta||'').slice(0,60),email:String(b.email||'').slice(0,100)}:{text:String(b.text||'').slice(0,300),t:now}}
   await DB.prepare('INSERT INTO docs(col,id,data,t) VALUES(?,?,?,?) ON CONFLICT(col,id) DO UPDATE SET data=excluded.data').bind(col,id,JSON.stringify(d),d.t||now).run();
   return J({ok:1})}
  if(m==='DELETE'){
   if(!old)return J({ok:1});
   const okd=col==='tasks'?(adm||old.who===nm):col==='chat'?(adm||old.by===nm):col==='log'?adm:false;
   if(!okd)return J({error:'Not allowed'},403);
   if(col==='chat'&&old.file)await env.FILES.delete(old.file.url.replace('/api/file/',''));
   await DB.prepare('DELETE FROM docs WHERE col=? AND id=?').bind(col,id).run();return J({ok:1})}
 }
 if(p[0]==='col'&&m==='DELETE'&&adm&&['chat','log'].includes(p[1])){
  if(p[1]==='chat')for(const d of await rows("SELECT data FROM docs WHERE col='chat'"))if(d.file)await env.FILES.delete(d.file.url.replace('/api/file/',''));
  await DB.prepare('DELETE FROM docs WHERE col=?').bind(p[1]).run();return J({ok:1})}
 if(p[0]==='password'&&m==='POST'&&adm){
  const b=await req.json().catch(()=>({}));
  if(!ROLES[b.role]||typeof b.password!=='string'||b.password.length<6||b.password.length>100)return J({error:'Use 6 to 100 characters'},400);
  await setPw(env,b.role,b.password);await DB.prepare('DELETE FROM sessions WHERE role=? AND h!=?').bind(b.role,s.h).run();
  await log(env,nm,'changed password for '+b.role);return J({ok:1})}
 if(p[0]==='reset-passwords'&&m==='POST'&&adm){
  for(const r in DEF)await setPw(env,r,DEF[r]);await DB.prepare('DELETE FROM sessions WHERE h!=?').bind(s.h).run();
  await log(env,nm,'reset all passwords');return J({ok:1})}
 if(p[0]==='upload'&&m==='POST'&&mem){
  const len=+req.headers.get('content-length')||0;
  if(!len||len>MAXFILE)return J({error:'File too large (max 95 MB) or empty'},413);
  const id=rnd(16);let name='file';try{name=decodeURIComponent(req.headers.get('x-filename')||'file').slice(0,150)}catch(e){}
  const type=(req.headers.get('content-type')||'application/octet-stream').slice(0,100);
  await env.FILES.put(id,req.body,{httpMetadata:{contentType:type},customMetadata:{name,by:nm}});
  return J({id,url:'/api/file/'+id,sizeBytes:len,contentType:type})}
 if(p[0]==='file'&&/^[a-f0-9]{32}$/.test(p[1]||'')&&mem){
  if(m==='DELETE'){const h=await env.FILES.head(p[1]);if(!h)return J({ok:1});if(!adm&&h.customMetadata.by!==nm)return J({error:'Not allowed'},403);await env.FILES.delete(p[1]);return J({ok:1})}
  const rg=req.headers.get('range'),o=await env.FILES.get(p[1],rg?{range:req.headers}:{});
  if(!o)return J({error:'Not found'},404);
  const h=new Headers();o.writeHttpMetadata(h);
  const ty=(h.get('content-type')||'').toLowerCase();
  if(!/^(image\/(png|jpe?g|gif|webp|avif)|video\/(mp4|webm|quicktime)|application\/pdf)(;|$)/.test(ty))h.set('content-disposition',"attachment; filename*=UTF-8''"+encodeURIComponent(o.customMetadata.name||'file'));
  h.set('x-content-type-options','nosniff');h.set('content-security-policy','sandbox');h.set('cache-control','private, max-age=3600');h.set('accept-ranges','bytes');
  let st=200;if(rg&&o.range){const off=o.range.offset??0,l=o.range.length??(o.size-off);h.set('content-range',`bytes ${off}-${off+l-1}/${o.size}`);st=206}
  return new Response(o.body,{status:st,headers:h})}
 return J({error:'Not found'},404);
}
