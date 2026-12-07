import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioAbortableIssuerReadPortV319} from '../rio-abortable-issuer-read-port-v319.mjs';
const id=Buffer.alloc(32,7).toString('base64url'),other=Buffer.alloc(32,8).toString('base64url');
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const flush=()=>new Promise(r=>setImmediate(r));
test('exact canonical scoped configuration is captured without invoking getters or providers',()=>{
 let called=0,getters=0;const config={runtimeId:id,readIssuerKeyState:()=>{called++;return null;}},bad={...config};
 Object.defineProperty(bad,'runtimeId',{enumerable:true,get(){getters++;return id;}});
 for(const c of [bad,{...config,extra:1},{...config,runtimeId:'A'.repeat(42)+'B'},{...config,readIssuerKeyState:null}])
  assert.throws(()=>createRioAbortableIssuerReadPortV319(c),TypeError);
 const p=createRioAbortableIssuerReadPortV319(config);assert.ok(Object.isFrozen(p));assert.ok(Object.isFrozen(p.getStatus()));
 assert.equal(called,0);assert.equal(getters,0);assert.equal(p.getStatus().stopRequested,false);
});
test('initial and runtime callbacks get exact frozen contexts with one private lifetime signal',async()=>{
 const seen=[],facts={state:'SYNTHETIC_FACTS'};const p=createRioAbortableIssuerReadPortV319({runtimeId:id,
 readIssuerKeyState:async context=>{seen.push(context);return facts;}});
 assert.strictEqual(await p.readInitialIssuerKeyState(),facts);assert.strictEqual(await p.readRuntimeIssuerKeyState(),facts);
 assert.deepEqual(seen.map(c=>c.purpose),['INITIAL_HOST_ASSESSMENT','RUNTIME_ISSUER_CHECK']);
 for(const c of seen){assert.ok(Object.isFrozen(c));assert.deepEqual(Object.keys(c),['format','runtimeId','purpose','signal']);
  assert.equal(c.format,'rio-issuer-key-read-context-v319');assert.equal(c.runtimeId,id);assert.ok(c.signal instanceof AbortSignal);}
 assert.strictEqual(seen[0].signal,seen[1].signal);assert.equal(p.getStatus().readsInFlight,0);
});
test('abort delivery and acknowledgement retain the read until actual callback cleanup settles',async()=>{
 const entered=deferred(),finish=deferred();let context,events=0;
 const p=createRioAbortableIssuerReadPortV319({runtimeId:id,readIssuerKeyState:async c=>{
  context=c;c.signal.addEventListener('abort',()=>{events++;},{once:true});entered.resolve();await finish.promise;c.signal.throwIfAborted();
 }});
 const call=p.readInitialIssuerKeyState();await entered.promise;p.requestStop();p.requestStop();await flush();
 assert.equal(events,1);assert.equal(context.signal.aborted,true);assert.equal(p.getStatus().initialReadsInFlight,1);
 assert.equal(p.getStatus().initialCancellationSettled,false);finish.resolve();assert.equal(await call,null);
 assert.equal(p.getStatus().readsInFlight,0);assert.equal(p.getStatus().initialCancellationDisposition,'ABORT_ACKNOWLEDGED');
 assert.equal(p.getStatus().initialCallbackFailed,false);
});
test('ignored stop does not finish a callback early and successful late facts are withheld',async()=>{
 const entered=deferred(),finish=deferred();const p=createRioAbortableIssuerReadPortV319({runtimeId:id,
 readIssuerKeyState:async()=>{entered.resolve();await finish.promise;return {state:'ACTIVE'};}});
 const call=p.readInitialIssuerKeyState();await entered.promise;p.requestStop();await flush();
 assert.equal(p.getStatus().readsInFlight,1);assert.equal(p.getStatus().initialCancellationSettled,false);
 finish.resolve();assert.equal(await call,null);assert.equal(p.getStatus().initialCancellationDisposition,'RESULT_WITHHELD_AFTER_STOP');
});
test('an unrelated exception after stop stays a callback failure instead of acknowledged cancellation',async()=>{
 const entered=deferred(),finish=deferred();const p=createRioAbortableIssuerReadPortV319({runtimeId:id,
 readIssuerKeyState:async()=>{entered.resolve();await finish.promise;throw Error('PRIVATE_UNEXPECTED_FAILURE');}});
 const call=p.readInitialIssuerKeyState();await entered.promise;p.requestStop();finish.resolve();assert.equal(await call,null);
 const s=p.getStatus();assert.equal(s.initialCallbackFailed,true);assert.equal(s.initialCancellationSettled,false);
 assert.equal(JSON.stringify(s).includes('PRIVATE_'),false);assert.equal(s.readsInFlight,0);
});
test('already stopped ports suppress new provider work and distinguish initial not-started cancellation',async()=>{
 let calls=0;const p=createRioAbortableIssuerReadPortV319({runtimeId:id,readIssuerKeyState:()=>{calls++;return null;}});
 p.requestStop();assert.equal(await p.readInitialIssuerKeyState(),null);assert.equal(await p.readRuntimeIssuerKeyState(),null);
 assert.equal(calls,0);assert.equal(p.getStatus().initialCancellationDisposition,'NOT_STARTED_AFTER_STOP');
 assert.equal(p.getStatus().readsInFlight,0);
});
test('configuration mutation and a stopped foreign lifetime cannot redirect or abort a live port',async()=>{
 let context;const config={runtimeId:id,readIssuerKeyState:async c=>{context=c;return 'ORIGINAL';}};
 const p=createRioAbortableIssuerReadPortV319(config),foreign=createRioAbortableIssuerReadPortV319({runtimeId:other,readIssuerKeyState:()=>null});
 config.runtimeId=other;config.readIssuerKeyState=()=>{throw Error('REDIRECTED');};foreign.requestStop();
 assert.equal(await p.readInitialIssuerKeyState(),'ORIGINAL');assert.equal(context.runtimeId,id);assert.equal(context.signal.aborted,false);
 assert.equal(p.getStatus().stopRequested,false);
});
test('runtime acknowledgement is separately tracked and status omits provider facts signal and reason',async()=>{
 const entered=deferred(),finish=deferred();const p=createRioAbortableIssuerReadPortV319({runtimeId:id,
 readIssuerKeyState:async c=>{entered.resolve();await finish.promise;c.signal.throwIfAborted();}});
 const call=p.readRuntimeIssuerKeyState();await entered.promise;p.requestStop();assert.equal(p.getStatus().runtimeReadsInFlight,1);
 finish.resolve();assert.equal(await call,null);const s=p.getStatus();assert.equal(s.runtimeAbortAcknowledged,true);
 assert.equal(s.initialCancellationSettled,false);assert.equal(s.runtimeCallbackFailed,false);
 for(const key of ['signal','reason','readIssuerKeyState','providerFacts','context'])assert.equal(Object.hasOwn(s,key),false);
});
