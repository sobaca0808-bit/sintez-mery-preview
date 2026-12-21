const MAX=256*1024;
const blank=()=>({plan:[],notes:"",legacy:{}});
const headers={
  "Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"no-referrer", "X-Frame-Options":"DENY",
  "Permissions-Policy":"camera=(), microphone=(), geolocation=()",
  "Content-Security-Policy":"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
};
const json=(data,status=200,extra={})=>new Response(JSON.stringify(data),{status,headers:{...headers,"Content-Type":"application/json; charset=utf-8",...extra}});
const fail=(msg,status)=>json({error:msg},status);
const html=(s,type)=>new Response(s,{headers:{...headers,"Content-Type":type}});
const obj=x=>x!==null&&typeof x==="object"&&!Array.isArray(x);
const text=(x,n)=>typeof x==="string"&&x.length<=n;
function valid(x){
  if(!obj(x)||Object.keys(x).sort().join(",")!=="legacy,notes,plan"||!Array.isArray(x.plan)||x.plan.length>200||!text(x.notes,50000)||!obj(x.legacy))return false;
  const ids=new Set();
  for(const p of x.plan){
    if(!obj(p)||Object.keys(p).sort().join(",")!=="approved,done,id,title"||!text(p.id,80)||!p.id||ids.has(p.id)||!text(p.title,400)||!p.title.trim()||typeof p.approved!=="boolean"||typeof p.done!=="boolean")return false;
    ids.add(p.id);
  }
  return new TextEncoder().encode(JSON.stringify(x)).length<=MAX;
}
async function readBody(req){
  if((req.headers.get("content-type")||"").split(";")[0]!=="application/json")throw new Error("format");
  if(Number(req.headers.get("content-length")||0)>MAX+2048)throw new Error("size");
  const reader=req.body?.getReader();if(!reader)throw new Error("body");
  const chunks=[];let total=0;
  try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>MAX+2048){await reader.cancel();throw new Error("size");}chunks.push(value);}}finally{reader.releaseLock();}
  const all=new Uint8Array(total);let off=0;for(const c of chunks){all.set(c,off);off+=c.length;}
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(all));
}
async function latest(db,u){
  const row=await db.prepare("SELECT rev,saved_at,body FROM revisions WHERE user_id=? ORDER BY rev DESC LIMIT 1").bind(u).first();
  return row?{rev:row.rev,savedAt:row.saved_at,document:JSON.parse(row.body)}:{rev:0,savedAt:null,document:blank()};
}
async function write(db,u,expected,document,action){
  const now=new Date().toISOString();
  const r=await db.prepare("INSERT INTO revisions (user_id,rev,saved_at,action,body) SELECT ?,?,?,?,? WHERE (SELECT COALESCE(MAX(rev),0) FROM revisions WHERE user_id=?)=?").bind(u,expected+1,now,action,JSON.stringify(document),u,expected).run();
  return r.meta.changes===1?{rev:expected+1,savedAt:now,document}:null;
}
export default {async fetch(req,env){
  const url=new URL(req.url);
  // Only the hosted platform's trusted identity headers, behind its owner-private access gate.
  // Never deploy this Worker directly without an authenticating proxy that strips inbound identity headers.
  const user=req.headers.get("oai-authenticated-user-id");
  if(!user||user.length>256)return fail("Требуется вход в закрытый центр.",401);
  const path=url.pathname;
  if(req.method!=="GET"&&req.method!=="POST")return fail("Метод не поддерживается.",405);
  if(req.method==="POST"&&(req.headers.get("origin")!==url.origin||req.headers.get("sec-fetch-site")==="cross-site"||req.headers.get("x-sm-request")!=="1"))return fail("Запрос отклонён.",403);
  try{
    if(req.method==="GET"){
      if(path==="/")return html(PAGE,"text/html; charset=utf-8");
      if(path==="/app.js")return html(JS,"text/javascript; charset=utf-8");
      if(path==="/style.css")return html(CSS,"text/css; charset=utf-8");
      if(path==="/api/state")return json(await latest(env.DB,user));
      if(path==="/api/history"){
        const rows=await env.DB.prepare("SELECT rev,saved_at,action FROM revisions WHERE user_id=? ORDER BY rev DESC LIMIT 50").bind(user).all();return json({revisions:rows.results});
      }
      if(path==="/api/export"){
        const state=await latest(env.DB,user);
        return json({format:"sm-secure-v1",exportedAt:new Date().toISOString(),document:state.document},200,{"Content-Disposition":'attachment; filename="sm-secure-backup.json"'});
      }
    }else if(path==="/api/save"||path==="/api/restore"||path==="/api/import"){
      let body;try{body=await readBody(req)}catch{return fail("Некорректный или слишком большой запрос.",400)}
      if(!obj(body)||!Number.isSafeInteger(body.expected)||body.expected<0||body.expected>=Number.MAX_SAFE_INTEGER)return fail("Некорректная версия.",400);
      let document=body.document,action=path.slice(5);
      if(action==="restore"){
        if(!Number.isSafeInteger(body.rev)||body.rev<1)return fail("Некорректная версия.",400);
        const row=await env.DB.prepare("SELECT body FROM revisions WHERE user_id=? AND rev=?").bind(user,body.rev).first();
        if(!row)return fail("Версия не найдена.",404);
        document=JSON.parse(row.body);
      }
      if(!valid(document))return fail("Данные не прошли проверку.",400);
      const result=await write(env.DB,user,body.expected,document,action);
      return result?json(result):fail("Конфликт версий. Обновите данные перед сохранением.",409);
    }
    return fail("Не найдено.",404);
  }catch{return fail("Сервер временно недоступен. Изменения не подтверждены.",503);}
}};
const PAGE=`<!doctype html><html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>СМ — Защищённый центр управления</title><link rel="stylesheet" href="/style.css"><script src="/app.js" defer></script></head><body><main><header><div><div class="brand">СИНТЕЗ МЕРЫ</div><h1>Защищённый центр управления</h1></div><a href="/signout-with-chatgpt?returnTo=%2F" target="_top">Выйти</a></header><nav><a href="https://sobaca0808-bit.github.io/sintez-mery-preview/">Публичная витрина</a><a href="https://sobaca0808-bit.github.io/sintez-mery-preview/workspace/">Старое рабочее место</a></nav><section class="summary"><div><small>Серверное хранилище</small><strong id="sync">Подключение…</strong></div><div><small>Версия</small><strong id="rev">—</strong></div></section><section><h2>Генеральный план</h2><p>Утверждение направления и выполнение — отдельные отметки.</p><div id="rows"></div><form id="add"><label for="title">Новое направление</label><div class="actions"><input id="title" maxlength="400" required placeholder="Название направления"><button>Добавить</button></div></form><label for="notes">Рабочие заметки</label><textarea id="notes" maxlength="50000" rows="5"></textarea><div class="actions"><button id="save" class="primary" disabled>Сохранить</button><button id="reload" disabled>Обновить</button></div><p id="status" role="status" aria-live="polite"></p></section><section><h2>Резервирование и перенос</h2><p>История хранится на сервере. Скачивайте независимые копии на свой диск. Старые данные не удаляются.</p><div class="actions"><a class="button" href="/api/export">Скачать JSON</a><button id="refreshHistory">Обновить историю</button></div><label for="import">Импорт копии нового центра или JSON старого рабочего места</label><input id="import" type="file" accept=".json,application/json"><div id="legacy"></div><div id="history"></div></section></main></body></html>`;
const CSS=`*{box-sizing:border-box}body{margin:0;color:#e8f4ef;background:radial-gradient(ellipse at 82% 0,#205b52,#0b1924 70%);font:16px/1.5 system-ui;min-height:100vh}main{max-width:900px;margin:auto;padding:20px}header{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}.brand{color:#8edbc4;letter-spacing:.14em;font-weight:700;font-size:13px}h1{font-size:clamp(23px,5vw,36px);line-height:1.15;margin:7px 0}h2{font-size:23px;margin:0 0 8px}p,small{color:#b6d3ce}section{margin:16px 0;padding:20px;border:1px solid #6ccfc044;background:#173c48b8;border-radius:20px}nav,.actions{display:flex;gap:10px;flex-wrap:wrap;align-items:center}nav{margin:16px 0}a{color:#baf1df}button,.button{border:1px solid #6ccfc066;border-radius:12px;background:#215b60;color:#fff;text-decoration:none;padding:11px 15px;min-height:44px;font:inherit;cursor:pointer}button:disabled{opacity:.45;cursor:default}.primary{background:#a6e9d8;color:#153b2c;font-weight:700}input,textarea{font:inherit;background:#0d252e;color:#fff;border:1px solid #54868c;border-radius:10px;padding:12px;width:100%;margin:5px 0 12px}input[type=checkbox]{width:20px;height:20px;accent-color:#83dcc1;margin:0}.actions input{flex:1;min-width:170px;margin:0}.summary{display:grid;grid-template-columns:1fr 1fr;gap:10px}.summary strong{display:block;color:#a6e9d8;font-size:22px}.row{display:grid;grid-template-columns:minmax(0,1fr) auto auto;gap:10px;align-items:center;padding:12px 0;border-bottom:1px solid #6ccfc044}.row label{display:flex;align-items:center;gap:7px;font-size:14px}.row input[type=text]{margin:0}.history{display:flex;justify-content:space-between;gap:10px;align-items:center;border-bottom:1px solid #6ccfc044;padding:8px 0}#status{min-height:24px;color:#a6e9d8}button:focus-visible,a:focus-visible,input:focus-visible,textarea:focus-visible{outline:2px solid #80f5d6;outline-offset:3px}@media(max-width:600px){main{padding:12px}section{padding:14px}.row{grid-template-columns:1fr 1fr}.row input[type=text]{grid-column:1/-1}.summary strong{font-size:17px}}`;
const JS=`"use strict";const g=id=>document.getElementById(id);let state=null,doc=null,dirty=false,busy=false;
const say=x=>g("status").textContent=x;const el=(tag,txt)=>{const a=document.createElement(tag);if(txt)a.textContent=txt;return a;};
function controls(){g("save").disabled=!state||!dirty||busy;g("reload").disabled=busy;g("title").disabled=!state||busy;g("notes").disabled=!state||busy;}
function changed(){dirty=true;controls();say("Есть несохранённые изменения.");}
async function api(path,body){const opts=body?{method:"POST",headers:{"Content-Type":"application/json","X-SM-Request":"1"},body:JSON.stringify(body)}:{};const r=await fetch(path,{...opts,cache:"no-store"});const data=await r.json();if(!r.ok)throw Error(data.error||"Ошибка сервера.");return data;}
function draw(){g("rev").textContent=String(state.rev);g("sync").textContent="Подключено";g("notes").value=doc.notes;g("rows").replaceChildren();g("legacy").textContent=Object.keys(doc.legacy).length?"Локальные архивы в серверной копии: "+Object.keys(doc.legacy).length:"Локальные архивы ещё не импортированы.";doc.plan.forEach(p=>{const row=el("div");row.className="row";const input=el("input");input.type="text";input.maxLength=400;input.value=p.title;input.setAttribute("aria-label","Название направления");input.oninput=()=>{p.title=input.value;changed();};row.append(input);for(const [k,label] of [["approved","Утверждено"],["done","Выполнено"]]){const l=el("label");const c=el("input");c.type="checkbox";c.checked=p[k];c.onchange=()=>{p[k]=c.checked;changed();};l.append(c,document.createTextNode(label));row.append(l);}g("rows").append(row);});controls();}
async function history(){try{const h=await api("/api/history");g("history").replaceChildren();for(const r of h.revisions){const line=el("div");line.className="history";line.append(el("span","Версия "+r.rev+" · "+new Date(r.saved_at).toLocaleString("ru-RU")));const b=el("button","Восстановить");b.onclick=async()=>{if(!state||busy||!confirm("Восстановить эту версию? Текущая останется в истории."))return;if(dirty&&!confirm("Несохранённые изменения будут потеряны. Продолжить?"))return;await commit("/api/restore",{expected:state.rev,rev:r.rev});};line.append(b);g("history").append(line);}}catch(e){say(e.message);}}
async function load(){if(busy)return;if(dirty&&!confirm("Отказаться от несохранённых изменений?"))return;busy=true;controls();try{state=await api("/api/state");doc=structuredClone(state.document);dirty=false;draw();say("Данные загружены с сервера.");await history();}catch(e){g("sync").textContent="Нет подключения";say(e.message);}finally{busy=false;controls();}}
async function commit(path,body){if(busy)return;busy=true;controls();try{state=await api(path,body);doc=structuredClone(state.document);dirty=false;draw();say("Изменения сохранены на сервере.");await history();}catch(e){say(e.message);}finally{busy=false;controls();}}
g("add").onsubmit=e=>{e.preventDefault();if(!state||busy||doc.plan.length>=200)return;const title=g("title").value.trim();if(!title)return;doc.plan.push({id:crypto.randomUUID(),title,approved:false,done:false});g("title").value="";draw();changed();};
g("notes").oninput=()=>{if(doc){doc.notes=g("notes").value;changed();}};g("save").onclick=()=>commit("/api/save",{expected:state.rev,document:doc});g("reload").onclick=load;g("refreshHistory").onclick=history;
g("import").onchange=async e=>{const f=e.target.files[0];e.target.value="";if(!f||!state||busy)return;try{if(f.size>262144)throw Error("Файл слишком большой.");const x=JSON.parse(await f.text());if(!x||typeof x!=="object"||Array.isArray(x))throw Error("Некорректный JSON.");if(!confirm("Импортировать архив? Предыдущая серверная версия сохранится."))return;if(dirty&&!confirm("Несохранённые изменения будут потеряны. Продолжить?"))return;let next=structuredClone(state.document);if(x.format==="sm-secure-v1"){next=x.document;}else{next.legacy[crypto.randomUUID()]= {name:f.name,data:x};}await commit("/api/import",{expected:state.rev,document:next});}catch(err){say(err.message);}};
window.addEventListener("beforeunload",e=>{if(dirty){e.preventDefault();e.returnValue="";}});load();`;
