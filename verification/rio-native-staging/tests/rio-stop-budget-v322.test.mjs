import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioStopBudgetV322} from '../rio-stop-budget-v322.mjs';
const id=Buffer.alloc(32,8).toString('base64url');
function setup(){
 const s={elapsed:0,reads:0};
 const config={runtimeId:id,timeoutMs:100,readElapsedMs:()=>{s.reads++;return s.elapsed;}};
 return {s,config,build:()=>createRioStopBudgetV322(config)};
}
test('exact canonical scoped stop budget rejects getters and unknown configuration without clock work',()=>{
 const x=setup();let getters=0;const bad={...x.config};
 Object.defineProperty(bad,'timeoutMs',{enumerable:true,get(){getters++;return 100;}});
 for(const c of [bad,{...x.config,timeoutMs:9},{...x.config,timeoutMs:30001},{...x.config,timeoutMs:1.5},
 {...x.config,runtimeId:'A'.repeat(42)+'B'},{...x.config,readElapsedMs:null},{...x.config,extra:1}])
 assert.throws(()=>createRioStopBudgetV322(c),TypeError);
 const b=x.build();assert.ok(Object.isFrozen(b));assert.ok(Object.isFrozen(b.getStatus()));
 assert.equal(x.s.reads,0);assert.equal(getters,0);
});
test('idle budget cannot infer a stop or provider completion merely from elapsed time',()=>{
 const x=setup(),b=x.build();x.s.elapsed=10000;
 assert.equal(b.check().state,'IDLE');assert.equal(b.settle(),null);assert.equal(x.s.reads,0);
 assert.equal(b.getStatus().settlementObserved,false);
});
test('one stop start and exact threshold retain the first overdue observation without completing anything',()=>{
 const x=setup(),b=x.build();assert.equal(b.start().state,'WAITING');const old=b.getStatus();
 x.s.elapsed=99.9;assert.equal(b.check().state,'WAITING');x.s.elapsed=100;
 const first=b.check();assert.equal(first.state,'OVERDUE');assert.equal(first.overdueAtElapsedMs,100);
 assert.equal(first.settlementObserved,false);assert.equal(first.issue,'HTTPS_STOP_BUDGET_EXCEEDED');
 x.s.elapsed=1000;assert.equal(b.start(),null);b.check();
 assert.equal(b.getStatus().overdueAtElapsedMs,100);assert.equal(old.state,'WAITING');
});
test('timely actual settlement disarms observation and remains immutable through later checks',()=>{
 const x=setup(),b=x.build();b.start();x.s.elapsed=80;const settled=b.settle(),reads=x.s.reads;
 assert.equal(settled.state,'SETTLED_WITHIN_BUDGET');assert.equal(settled.settlementObserved,true);
 assert.equal(settled.settledAtElapsedMs,80);x.s.elapsed=10000;b.check();b.settle();
 assert.equal(x.s.reads,reads);assert.equal(b.getStatus().exceeded,false);
});
test('settlement itself checks elapsed time once when timer observation was delayed',()=>{
 const x=setup(),b=x.build();b.start();x.s.elapsed=101;const before=x.s.reads,s=b.settle();
 assert.equal(x.s.reads,before+1);assert.equal(s.state,'SETTLED_OVERDUE');
 assert.equal(s.exceeded,true);assert.equal(s.overdueAtElapsedMs,101);assert.equal(s.settledAtElapsedMs,101);
});
test('overdue completion preserves the first overdue observation and records actual later settlement separately',()=>{
 const x=setup(),b=x.build();b.start();x.s.elapsed=110;b.check();x.s.elapsed=400;const s=b.settle();
 assert.equal(s.state,'SETTLED_OVERDUE');assert.equal(s.overdueAtElapsedMs,110);
 assert.equal(s.settledAtElapsedMs,400);assert.equal(s.settlementObserved,true);
 assert.equal(s.authorization,'NONE');assert.equal(s.acceptance,'HOLD');
});
test('clock failures have fixed diagnostics and still need explicit actual settlement observation',()=>{
 for(const value of [NaN,Infinity,-1,'PRIVATE_CLOCK']){
  const x=setup();x.config.readElapsedMs=()=>value;const b=x.build(),s=b.start();
  assert.equal(s.state,'CLOCK_FAILED');assert.equal(s.settlementObserved,false);assert.equal(s.exceeded,false);
  assert.equal(s.issue,'HTTPS_STOP_CLOCK_NOT_CONFIRMED');assert.equal(JSON.stringify(s).includes('PRIVATE_'),false);
  assert.equal(b.settle().settlementObserved,true);assert.equal(b.getStatus().state,'CLOCK_FAILED');
 }
});
test('captured configuration and bounded status expose no callbacks or controls capable of forcing completion',()=>{
 const x=setup(),b=x.build();x.config.timeoutMs=1;x.config.readElapsedMs=()=>{throw Error('REDIRECTED');};
 b.start();x.s.elapsed=100;const s=b.check();assert.equal(s.timeoutMs,100);assert.equal(s.state,'OVERDUE');
 for(const key of ['readElapsedMs','requestStop','signal','error','providerComplete','forceClose'])
 assert.equal(Object.hasOwn(s,key),false);
});
