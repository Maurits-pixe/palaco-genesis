import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioStartupBudgetV321} from '../rio-startup-budget-v321.mjs';
const id=Buffer.alloc(32,7).toString('base64url');
function setup(){
 const s={elapsed:0,reads:0,stops:0};
 const config={runtimeId:id,timeoutMs:100,readElapsedMs:()=>{s.reads++;return s.elapsed;},requestStop:()=>{s.stops++;}};
 return {s,config,build:()=>createRioStartupBudgetV321(config)};
}
test('exact canonical scoped budget is validated without invoking clock or stop callbacks',()=>{
 const x=setup();let getters=0;const bad={...x.config};
 Object.defineProperty(bad,'timeoutMs',{enumerable:true,get(){getters++;return 100;}});
 for(const c of [bad,{...x.config,timeoutMs:9},{...x.config,timeoutMs:30001},{...x.config,timeoutMs:1.5},
 {...x.config,runtimeId:'A'.repeat(42)+'B'},{...x.config,readElapsedMs:null},{...x.config,extra:1}])
 assert.throws(()=>createRioStartupBudgetV321(c),TypeError);
 const b=x.build();assert.ok(Object.isFrozen(b));assert.ok(Object.isFrozen(b.getStatus()));
 assert.equal(x.s.reads,0);assert.equal(x.s.stops,0);assert.equal(getters,0);
});
test('exact threshold requests stop once while leaving provider completion outside the budget record',()=>{
 const x=setup(),b=x.build();x.s.elapsed=99.9;assert.equal(b.check().state,'ARMED');assert.equal(x.s.stops,0);
 x.s.elapsed=100;const first=b.check();assert.equal(first.state,'EXCEEDED');assert.equal(first.observedElapsedMs,100);
 for(let n=0;n<100;n++)b.check();assert.equal(x.s.stops,1);assert.equal(Object.hasOwn(first,'providerComplete'),false);
 assert.equal(first.issue,'HTTPS_STARTUP_BUDGET_EXCEEDED');assert.equal(first.authorization,'NONE');
});
test('owner stop disarms a pending budget and never calls the clock or automatic stop afterward',()=>{
 const x=setup(),b=x.build();b.ownerStop();x.s.elapsed=10000;
 assert.equal(b.check().state,'OWNER_STOPPED');assert.equal(b.observeReady().state,'OWNER_STOPPED');
 assert.equal(x.s.stops,0);assert.equal(x.s.reads,0);assert.equal(b.getStatus().exceeded,false);
});
test('settlement samples elapsed time so a delayed timer cannot accept an over-budget result',()=>{
 const x=setup(),b=x.build();x.s.elapsed=101;assert.equal(b.observeReady().state,'EXCEEDED');assert.equal(x.s.stops,1);
 b.ownerStop();assert.equal(b.getStatus().state,'EXCEEDED');assert.equal(b.getStatus().exceeded,true);
});
test('timely settlement disarms the startup-only budget without treating later elapsed time as startup failure',()=>{
 const x=setup(),b=x.build();x.s.elapsed=80;assert.equal(b.observeReady().state,'SETTLED_WITHIN_BUDGET');
 const reads=x.s.reads;x.s.elapsed=10000;b.check();b.ownerStop();assert.equal(x.s.reads,reads);assert.equal(x.s.stops,0);
 assert.equal(b.getStatus().state,'SETTLED_WITHIN_BUDGET');
});
test('clock failures and synchronous close-request errors are minimized without fabricating cleanup',()=>{
 for(const value of [NaN,Infinity,-1,'PRIVATE_CLOCK']){
  const x=setup();x.config.readElapsedMs=()=>value;x.config.requestStop=()=>{throw Error('PRIVATE_CLOSE');};
  const b=x.build(),s=b.check();assert.equal(s.state,'CLOCK_FAILED');assert.equal(s.issue,'HTTPS_STARTUP_CLOCK_NOT_CONFIRMED');
  assert.equal(s.closeRequestThrew,true);assert.equal(JSON.stringify(s).includes('PRIVATE_'),false);
  assert.equal(Object.hasOwn(s,'cleanupState'),false);
 }
});
test('configuration is captured and budget metadata never exposes callbacks',()=>{
 const x=setup(),b=x.build();x.config.timeoutMs=1;x.config.readElapsedMs=()=>{throw Error('REDIRECTED');};
 x.config.requestStop=()=>{throw Error('REDIRECTED');};x.s.elapsed=100;const s=b.check();
 assert.equal(s.timeoutMs,100);assert.equal(s.state,'EXCEEDED');assert.equal(x.s.stops,1);
 for(const key of ['readElapsedMs','requestStop','signal','error'])assert.equal(Object.hasOwn(s,key),false);
});
test('reentrant stop observation sees the exceeded state and cannot request another stop',()=>{
 const x=setup();let b,inside;
 x.config.requestStop=()=>{x.s.stops++;inside=b.check();};b=x.build();x.s.elapsed=200;
 const s=b.check();assert.equal(inside.state,'EXCEEDED');assert.equal(s.state,'EXCEEDED');assert.equal(x.s.stops,1);
});
