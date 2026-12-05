import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioListenerFailureLatchV317} from '../rio-listener-failure-latch-v317.mjs';
const id=Buffer.alloc(32,7).toString('base64url'),other=Buffer.alloc(32,8).toString('base64url');
function setup(){
 const calls={phase:0,close:0};
 const config={runtimeId:id,readPhase:()=>{calls.phase++;return 'LISTENING';},requestClose:()=>{calls.close++;}};
 return {config,calls,build:()=>createRioListenerFailureLatchV317(config)};
}
const command=()=>({runtimeId:id,reason:'HOST_LISTENER_FAILURE'});
test('failure latch validates exact canonical runtime scope and callbacks without invoking providers',()=>{
 const x=setup();let getters=0;const bad={...x.config};
 Object.defineProperty(bad,'runtimeId',{enumerable:true,get(){getters++;throw Error('NO');}});
 for(const c of [bad,{...x.config,extra:1},{...x.config,runtimeId:'A'.repeat(42)+'B'},
 {...x.config,runtimeId:7},{...x.config,readPhase:null},{...x.config,requestClose:null}])
  assert.throws(()=>createRioListenerFailureLatchV317(c),TypeError);
 const s=x.build();assert.ok(Object.isFrozen(s));assert.ok(Object.isFrozen(s.getStatus()));
 assert.equal(s.getStatus().report,null);assert.deepEqual(x.calls,{phase:0,close:0});assert.equal(getters,0);
});
test('accepted trusted host signal records one immutable fixed report before requesting close',()=>{
 const x=setup(),s=x.build();let observedDuringClose;
 x.config.requestClose=()=>{}; // Already captured by construction.
 const report=s.reportHostFailure(command());assert.ok(Object.isFrozen(report));
 assert.equal(report.source,'TRUSTED_HOST_REPORT');assert.equal(report.phase,'LISTENING');assert.equal(report.runtimeId,id);
 assert.equal(report.issue,'HTTPS_LISTENER_ERROR_OBSERVED');assert.strictEqual(s.getStatus().report,report);
 assert.deepEqual(x.calls,{phase:1,close:1});assert.equal(s.getStatus().closeRequestThrew,false);
});
test('foreign malformed and accessor commands cannot read phase request close or execute getters',()=>{
 const x=setup(),s=x.build();let getters=0;const bad={reason:'HOST_LISTENER_FAILURE'};
 Object.defineProperty(bad,'runtimeId',{enumerable:true,get(){getters++;return id;}});
 for(const c of [bad,{runtimeId:other,reason:'HOST_LISTENER_FAILURE'},{...command(),error:'PRIVATE'},
 {runtimeId:id,reason:'arbitrary diagnostic'},null,[]])
  assert.equal(s.reportHostFailure(c),null);
 assert.deepEqual(x.calls,{phase:0,close:0});assert.equal(getters,0);assert.equal(s.getStatus().report,null);
});
test('native notification and duplicate host signals keep the first report with bounded memory and one close',()=>{
 const x=setup(),s=x.build(),first=s.observeNativeFailure({get message(){throw Error('NO');}});
 assert.equal(first.source,'NATIVE_LISTENER_EVENT');
 for(let n=0;n<10000;n++){assert.strictEqual(s.reportHostFailure(command()),first);assert.strictEqual(s.observeNativeFailure(),first);}
 assert.deepEqual(x.calls,{phase:1,close:1});assert.strictEqual(s.getStatus().report,first);
});
test('a report while listener stop is pending remains sticky through terminal sealing',()=>{
 const x=setup();x.config.readPhase=()=>{x.calls.phase++;return 'STOPPED';};
 const s=x.build(),first=s.reportHostFailure(command()),sealed=s.seal();
 assert.equal(first.phase,'STOPPED');assert.strictEqual(sealed.report,first);assert.equal(sealed.sealed,true);
 assert.equal(s.reportHostFailure(command()),null);assert.strictEqual(s.getStatus().report,first);assert.equal(x.calls.close,1);
});
test('sealed lifetimes refuse both channels before command getters including an idle lifetime',()=>{
 for(const observed of [false,true]){
  const x=setup(),s=x.build();if(observed)s.observeNativeFailure();s.seal();const before={...x.calls};let getters=0;
  assert.equal(s.reportHostFailure({get runtimeId(){getters++;throw Error('NO');}}),null);
  assert.equal(s.observeNativeFailure(),null);assert.deepEqual(x.calls,before);assert.equal(getters,0);
  assert.equal(s.getStatus().sealed,true);
 }
});
test('phase and close callback exceptions are minimized without losing the first failure',()=>{
 const x=setup();x.config.readPhase=()=>{throw Error('PRIVATE_PHASE');};x.config.requestClose=()=>{throw Error('PRIVATE_CLOSE');};
 const s=x.build(),first=s.reportHostFailure(command());assert.equal(first.phase,'UNKNOWN');
 assert.equal(s.getStatus().closeRequestThrew,true);assert.equal(JSON.stringify(s.getStatus()).includes('PRIVATE_'),false);
 assert.strictEqual(s.observeNativeFailure(),first);assert.equal(first.acceptance,'HOLD');assert.equal(first.authorization,'NONE');
});
test('configuration capture and reentrant notification preserve one scope and exactly one close request',()=>{
 const x=setup();let s,inside;
 x.config.requestClose=()=>{x.calls.close++;inside=s.observeNativeFailure();};
 s=x.build();x.config.runtimeId=other;x.config.readPhase=()=>{throw Error('REDIRECTED');};
 const first=s.reportHostFailure(command());assert.strictEqual(inside,first);assert.equal(first.runtimeId,id);
 assert.equal(first.source,'TRUSTED_HOST_REPORT');assert.deepEqual(x.calls,{phase:1,close:1});
});
