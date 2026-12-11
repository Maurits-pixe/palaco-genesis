import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioListenerBindOutcomeV320} from '../rio-listener-bind-outcome-v320.mjs';
const id=Buffer.alloc(32,7).toString('base64url');
const build=()=>createRioListenerBindOutcomeV320({runtimeId:id,port:41443});
test('exact canonical runtime and fixed port scope rejects accessors without evaluation',()=>{
 let getters=0;const bad={port:41443};Object.defineProperty(bad,'runtimeId',{enumerable:true,get(){getters++;return id;}});
 for(const c of [bad,{runtimeId:id,port:0},{runtimeId:id,port:65536},{runtimeId:'A'.repeat(42)+'B',port:41443},
 {runtimeId:id,port:41443,server:{}},null])assert.throws(()=>createRioListenerBindOutcomeV320(c),TypeError);
 assert.equal(getters,0);const b=build();assert.ok(Object.isFrozen(b));assert.ok(Object.isFrozen(b.getStatus()));
 assert.equal(b.getStatus().state,'NOT_ATTEMPTED');assert.equal(b.getStatus().issue,null);
});
test('one attempted bind produces an immutable pending snapshot without changing the prior snapshot',()=>{
 const b=build(),before=b.getStatus();assert.equal(b.begin(),true);const pending=b.getStatus();
 assert.equal(before.state,'NOT_ATTEMPTED');assert.equal(pending.state,'PENDING');assert.equal(b.begin(),false);
 assert.strictEqual(b.getStatus(),pending);assert.equal(pending.runtimeId,id);assert.equal(pending.address,'127.0.0.1');
});
test('observed bound result is historical and cannot be overwritten by later failure or another attempt',()=>{
 const b=build();b.begin();assert.equal(b.recordBound(false),true);const s=b.getStatus();
 assert.equal(s.state,'BOUND');assert.equal(s.closeRequestedAtOutcome,false);assert.equal(s.issue,null);
 assert.equal(b.recordFailure('EADDRINUSE',true),false);assert.equal(b.begin(),false);assert.strictEqual(b.getStatus(),s);
});
test('real bind failure categories map to fixed bounded issues without retaining raw codes or diagnostics',()=>{
 for(const [code,issue] of [['EADDRINUSE','HTTPS_ADDRESS_IN_USE'],['EACCES','HTTPS_BIND_PERMISSION_DENIED'],['OTHER_PRIVATE','HTTPS_BIND_NOT_CONFIRMED'],[undefined,'HTTPS_BIND_NOT_CONFIRMED']]){
  const b=build();b.begin();assert.equal(b.recordFailure(code,false),true);const s=b.getStatus();
  assert.equal(s.state,'FAILED');assert.equal(s.issue,issue);assert.equal(JSON.stringify(s).includes('PRIVATE'),false);
  assert.equal(Object.hasOwn(s,'code'),false);assert.equal(Object.hasOwn(s,'error'),false);
 }
});
test('failed result remains the first terminal fact even when stop intent changes or success arrives late',()=>{
 const b=build();b.begin();b.recordFailure('EADDRINUSE',false);const first=b.getStatus();
 for(let n=0;n<10000;n++){assert.equal(b.recordBound(true),false);assert.equal(b.recordFailure('EACCES',true),false);}
 assert.strictEqual(b.getStatus(),first);assert.equal(first.closeRequestedAtOutcome,false);assert.equal(first.issue,'HTTPS_ADDRESS_IN_USE');
});
test('terminal callbacks before begin and malformed close intent cannot fabricate a bind outcome',()=>{
 const b=build();assert.equal(b.recordBound(false),false);assert.equal(b.recordFailure('EADDRINUSE',false),false);
 assert.equal(b.getStatus().state,'NOT_ATTEMPTED');b.begin();assert.equal(b.recordBound(1),false);
 assert.equal(b.recordFailure('EACCES',{}),false);assert.equal(b.getStatus().state,'PENDING');
});
test('close intent at a completed bind is recorded explicitly without granting runtime readiness or authority',()=>{
 const b=build();b.begin();assert.equal(b.recordBound(true),true);const s=b.getStatus();
 assert.equal(s.state,'BOUND');assert.equal(s.closeRequestedAtOutcome,true);
 assert.equal(s.acceptance,'HOLD');assert.equal(s.authorization,'NONE');assert.equal(Object.hasOwn(s,'ready'),false);
});
test('scope is captured and unknown code objects do not evaluate diagnostic getters',()=>{
 const c={runtimeId:id,port:41443},b=createRioListenerBindOutcomeV320(c);c.runtimeId='OTHER';c.port=443;
 let getters=0;const code={get code(){getters++;throw Error('PRIVATE');},toString(){getters++;throw Error('PRIVATE');}};
 b.begin();b.recordFailure(code,true);const s=b.getStatus();assert.equal(getters,0);
 assert.equal(s.runtimeId,id);assert.equal(s.port,41443);assert.equal(s.issue,'HTTPS_BIND_NOT_CONFIRMED');
});
