import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioStopInitiationV323} from '../rio-stop-initiation-v323.mjs';
const id=Buffer.alloc(32,9).toString('base64url');
const event=(source='STARTUP_FAILURE',phase='BINDING_LISTENER',observedAtMonotonicMs=100)=>({source,phase,observedAtMonotonicMs});
test('exact canonical scope rejects accessors and unexpected fields without evaluating getters',()=>{
 let getters=0;const bad={};Object.defineProperty(bad,'runtimeId',{enumerable:true,get(){getters++;return id;}});
 for(const c of [bad,{runtimeId:id,extra:1},{runtimeId:'A'.repeat(42)+'B'},null])assert.throws(()=>createRioStopInitiationV323(c),TypeError);
 assert.equal(getters,0);
});
test('an idle notice exposes one pending observation promise without pretending cleanup has completed',async()=>{
 const b=createRioStopInitiationV323({runtimeId:id});let settled=false;b.initiated.then(()=>{settled=true;});
 await Promise.resolve();assert.equal(settled,false);assert.equal(b.getStatus().report,null);
 assert.ok(Object.isFrozen(b));assert.equal(Object.hasOwn(b,'close'),false);
});
test('invalid event fields and getters never publish a stop notice',async()=>{
 const b=createRioStopInitiationV323({runtimeId:id});let getters=0,settled=false;b.initiated.then(()=>{settled=true;});
 const bad=event();Object.defineProperty(bad,'source',{enumerable:true,get(){getters++;return 'STARTUP_FAILURE';}});
 for(const e of [bad,{...event(),extra:1},event('PRIVATE_ERROR'),event('OWNER_CLOSE','UNKNOWN'),
 event('OWNER_CLOSE','SETTLED',NaN),event('OWNER_CLOSE','SETTLED',-1),event('OWNER_CLOSE','SETTLED',Infinity)])
 assert.equal(b.observe(e),null);
 await Promise.resolve();assert.equal(settled,false);assert.equal(getters,0);assert.equal(b.getStatus().report,null);
});
test('first valid notice is visible synchronously and resolves the original observation promise to the same frozen report',async()=>{
 const b=createRioStopInitiationV323({runtimeId:id}),p=b.initiated,report=b.observe(event());
 assert.strictEqual(b.getStatus().report,report);assert.strictEqual(await p,report);assert.ok(Object.isFrozen(report));
 assert.equal(report.runtimeId,id);assert.equal(report.source,'STARTUP_FAILURE');assert.equal(report.phase,'BINDING_LISTENER');
});
test('a later owner close or listener fault cannot overwrite the original failure and timestamp',async()=>{
 const b=createRioStopInitiationV323({runtimeId:id}),first=b.observe(event());
 assert.strictEqual(b.observe(event('OWNER_CLOSE','SETTLED',400)),first);
 assert.strictEqual(b.observe(event('LISTENER_FAILURE','SETTLING',500)),first);
 assert.equal((await b.initiated).observedAtMonotonicMs,100);
});
test('old frozen status snapshots remain unchanged and later observation inputs are not evaluated',()=>{
 const b=createRioStopInitiationV323({runtimeId:id}),before=b.getStatus();b.observe(event());let getters=0;
 const poison=new Proxy({},{ownKeys(){getters++;throw Error('PRIVATE');}});
 assert.strictEqual(b.observe(poison),b.getStatus().report);assert.equal(getters,0);
 assert.equal(before.report,null);assert.ok(Object.isFrozen(before));
});
test('all fixed stop sources are scoped observations without cleanup or authorization authority',async()=>{
 for(const source of ['OWNER_CLOSE','STARTUP_FAILURE','LISTENER_FAILURE']){
  const b=createRioStopInitiationV323({runtimeId:id});b.observe(event(source,'SETTLED',0));const r=await b.initiated;
  assert.equal(r.source,source);assert.equal(r.observedAtMonotonicMs,0);assert.equal(r.acceptance,'HOLD');assert.equal(r.authorization,'NONE');
  for(const key of ['providerComplete','cleanupState','signal','error','reason','callback'])assert.equal(Object.hasOwn(r,key),false);
 }
});
test('captured configuration and independent lifetimes cannot redirect or share their first stop notice',async()=>{
 const c={runtimeId:id},a=createRioStopInitiationV323(c),other=Buffer.alloc(32,10).toString('base64url');
 c.runtimeId=other;const b=createRioStopInitiationV323(c);a.observe(event());b.observe(event('OWNER_CLOSE','SETTLED',200));
 assert.equal((await a.initiated).runtimeId,id);assert.equal((await b.initiated).runtimeId,other);
 assert.notStrictEqual(a.initiated,b.initiated);
});
