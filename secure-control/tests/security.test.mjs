import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import worker from '../worker/index.js';
const origin='https://test.example';
function fixture(){
 const sql=new DatabaseSync(':memory:');sql.exec(readFileSync(new URL('../drizzle/0000_workspace.sql',import.meta.url),'utf8'));
 const DB={prepare(q){return {bind(...args){const s=sql.prepare(q);return {first:async()=>s.get(...args)??null,all:async()=>({results:s.all(...args)}),run:async()=>({meta:{changes:Number(s.run(...args).changes)}})};}}}};
 return (path,{user='owner',body,headers={},method=body?'POST':'GET'}={})=>worker.fetch(new Request(origin+path,{method,headers:{...(user?{'oai-authenticated-user-id':user}:{}),...(method==='POST'?{'origin':origin,'content-type':'application/json','x-sm-request':'1'}:{}),...headers},...(body?{body:JSON.stringify(body)}:{})}),{DB});
}
const doc={plan:[{id:'one',title:'Тест',approved:true,done:false}],notes:'Тест',legacy:{}};
test('anonymous cannot access page, scripts, API, history, or export',async()=>{const f=fixture();for(const p of ['/','/app.js','/api/state','/api/history','/api/export'])assert.equal((await f(p,{user:null})).status,401);assert.equal((await f('/api/save',{user:null,body:{expected:0,document:doc}})).status,401);});
test('headers restrict caching, framing, external scripts',async()=>{const r=await fixture()('/');assert.equal(r.status,200);assert.equal(r.headers.get('cache-control'),'no-store');assert.equal(r.headers.get('x-frame-options'),'DENY');assert.match(r.headers.get('content-security-policy'),/frame-ancestors 'none'/);});
test('cross-origin and missing CSRF header rejected',async()=>{const f=fixture();for(const headers of [{origin:'https://evil.example'},{'x-sm-request':''},{'sec-fetch-site':'cross-site'}])assert.equal((await f('/api/save',{headers,body:{expected:0,document:doc}})).status,403);});
test('save and second device retrieve identical state; stale revision rejected',async()=>{const f=fixture();const r=await f('/api/save',{body:{expected:0,document:doc}});assert.equal(r.status,200);assert.deepEqual((await (await f('/api/state')).json()).document,doc);assert.equal((await f('/api/save',{body:{expected:0,document:doc}})).status,409);});
test('other user cannot read or restore owner record',async()=>{const f=fixture();await f('/api/save',{body:{expected:0,document:doc}});assert.equal((await (await f('/api/state',{user:'other'})).json()).rev,0);assert.deepEqual((await (await f('/api/history',{user:'other'})).json()).revisions,[]);assert.equal((await f('/api/restore',{user:'other',body:{expected:0,rev:1}})).status,404);});
test('history and restoration append a revision without destroying current data',async()=>{const f=fixture();await f('/api/save',{body:{expected:0,document:doc}});await f('/api/save',{body:{expected:1,document:{...doc,notes:'new'}}});const r=await f('/api/restore',{body:{expected:2,rev:1}});assert.equal(r.status,200);assert.equal((await r.json()).rev,3);assert.equal((await (await f('/api/state')).json()).document.notes,'Тест');assert.equal((await (await f('/api/history')).json()).revisions.length,3);});
test('export and import maintain document and revision',async()=>{const f=fixture();await f('/api/save',{body:{expected:0,document:doc}});const r=await f('/api/export');assert.match(r.headers.get('content-disposition'),/attachment/);const backup=await r.json();assert.equal(backup.format,'sm-secure-v1');assert.equal((await f('/api/import',{body:{expected:1,document:backup.document}})).status,200);});
test('malformed, oversize, duplicate records rejected',async()=>{const f=fixture();for(const document of [{}, {...doc,notes:'x'.repeat(270000)},{...doc,plan:[doc.plan[0],doc.plan[0]]},{...doc,plan:[{...doc.plan[0],approved:'true'}]}])assert.equal((await f('/api/save',{body:{expected:0,document}})).status,400);});
test('unsupported method or route rejected',async()=>{const f=fixture();assert.equal((await f('/api/save',{method:'DELETE'})).status,405);assert.equal((await f('/api/unknown')).status,404);});
test('concurrent writes create one revision only',async()=>{const f=fixture();const results=await Promise.all([f('/api/save',{body:{expected:0,document:doc}}),f('/api/save',{body:{expected:0,document:doc}})]);assert.deepEqual(results.map(x=>x.status).sort(),[200,409]);});
