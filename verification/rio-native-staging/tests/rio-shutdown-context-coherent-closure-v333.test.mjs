import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioShutdownContextCoherentClosureV333 as assess} from '../rio-shutdown-context-coherent-closure-v333.mjs';
const id=Buffer.alloc(32,11).toString('base64url'),B={acceptance:'HOLD',authorization:'NONE',productionReady:false};
function fixture(){
 const life={format:'rio-inspection-host-lifecycle-status-v310',state:'CLOSED',httpAdmissionStop:'COMPLETED',
  serviceDrain:'COMPLETED',hostResourceRelease:'COMPLETED',...B};
 const source={format:'rio-drainable-postgres-source-status-v314',state:'CLOSED',
  inFlightAuthentications:0,inFlightLookups:0,activeDatabaseReads:0,...B};
 const signer={format:'rio-one-history-bound-handover-v307',state:'CLOSED',backendState:'STOPPED',
  inFlight:0,candidateChecksInFlight:0,acceptingWork:false,...B};
 const service={format:'rio-managed-inspection-service-status-v309',state:'CLOSED',
  inFlightInspections:0,readerCancellationsInFlight:0,signer,...B};
 const transport={format:'rio-direct-https-bridge-status-v311',state:'CLOSED',inFlightTransport:0,...B};
 const host={format:'rio-postgres-inspection-host-status-v315',state:'CLOSED',host:life,source,service,transport,...B};
 const runtime={format:'rio-loopback-startup-controller-status-v323',runtimeId:id,state:'CLOSED',
  startup:{format:'rio-loopback-startup-status-v323',phase:'SETTLED',inFlight:0,cleanupState:'CLOSED'},
  issuerReads:{format:'rio-abortable-issuer-read-status-v319',runtimeId:id,readsInFlight:0,
   initialReadsInFlight:0,runtimeReadsInFlight:0,...B},listener:{state:'STOPPED',activeNetworkConnections:0},host,...B};
 const result={format:'rio-shutdown-context-coherent-startup-controller-status-v333',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
  readyResultAvailable:true,closeCompletionConfirmed:true,stopInitiation:{format:'rio-stop-initiation-report-v323',
   runtimeId:id,source:'OWNER_CLOSE',...B},stopBudget:{format:'rio-stop-budget-status-v322',runtimeId:id,
   state:'SETTLED_WITHIN_BUDGET',settlementObserved:true,...B},runtime,...B};
 result.stopInitiation.phase='SETTLED';result.stopInitiation.observedAtMonotonicMs=100;
 delete result.stopInitiation.productionReady;
 result.runtime.stopInitiation={...result.stopInitiation};result.stopBudget={format:'rio-stop-budget-status-v322',runtimeId:id,timeoutMs:100,state:'SETTLED_WITHIN_BUDGET',
  exceeded:false,settlementObserved:true,overdueAtElapsedMs:null,settledAtElapsedMs:80,issue:null,acceptance:'HOLD',authorization:'NONE'};
 Object.assign(result.runtime.startup,{outcome:'STARTED',closeRequestedBeforeReady:false,failureObserved:false});
 result.runtime.listener.errorObserved=false;
 result.runtime.listenerFailure={format:'rio-listener-failure-latch-status-v317',runtimeId:id,sealed:true,
  report:null,closeRequestThrew:false,acceptance:'HOLD',authorization:'NONE'};
 result.origin=result.runtime.origin='https://127.0.0.1:3333';
 result.runtime.binding={format:'rio-listener-bind-outcome-v320',runtimeId:id,address:'127.0.0.1',port:3333,
  state:'BOUND',issue:null,closeRequestedAtOutcome:false,acceptance:'HOLD',authorization:'NONE'};
 Object.assign(result.runtime.listener,{everListened:true,binding:'LOOPBACK_ONLY',address:'127.0.0.1',port:3333});
 delete result.runtime.issuerReads.productionReady;
 Object.assign(result.runtime.issuerReads,{stopRequested:true,initialCancellationSettled:false,initialCancellationDisposition:null,
  initialCallbackFailed:false,runtimeCallbackFailed:false,runtimeAbortAcknowledged:false});
 result.deadline={format:'rio-startup-budget-status-v321',runtimeId:id,timeoutMs:100,state:'SETTLED_WITHIN_BUDGET',
  exceeded:false,observedElapsedMs:null,issue:null,closeRequestThrew:false,acceptance:'HOLD',authorization:'NONE'};
 result.ownerStopRequested=true;result.deadlineObservedPhase=null;result.deadlineIssues=[];
 return result;
}




function unassembled(outcome){
 const f=fixture();f.readyOutcome=f.runtime.startup.outcome=outcome;
 f.runtime.startup.closeRequestedBeforeReady=outcome==='CANCELLED';f.runtime.startup.failureObserved=outcome==='FAILED';
 f.runtime.startup.cleanupState='NOT_ASSEMBLED';f.runtime.host=null;f.runtime.listener.everListened=false;
 Object.assign(f.runtime.binding,{state:'NOT_ATTEMPTED',closeRequestedAtOutcome:null});
 if(outcome==='FAILED'){
  f.state=f.runtime.state='HELD';f.stopInitiation.source='STARTUP_FAILURE';f.runtime.stopInitiation={...f.stopInitiation};
 }
 f.stopInitiation.phase='ASSESSING_HOST';f.runtime.stopInitiation={...f.stopInitiation};
 f.ownerStopRequested=outcome==='CANCELLED';if(outcome==='CANCELLED')f.deadline.state='OWNER_STOPPED';
 return f;
}
function overdue(f){
 f.state='HELD';f.readyOutcome=f.runtime.startup.outcome==='FAILED'?'FAILED':'TIMED_OUT';
 Object.assign(f.deadline,{state:'EXCEEDED',exceeded:true,observedElapsedMs:120,issue:'HTTPS_STARTUP_BUDGET_EXCEEDED'});
 f.ownerStopRequested=false;f.deadlineObservedPhase='ASSESSING_HOST';f.deadlineIssues=['HTTPS_STARTUP_BUDGET_EXCEEDED'];
 return f;
}
function earlierBindFailure(){
 const f=fixture();f.state=f.runtime.state='HELD';f.readyOutcome=f.runtime.startup.outcome='FAILED';f.runtime.startup.failureObserved=true;
 f.runtime.listener.everListened=false;Object.assign(f.runtime.binding,{state:'FAILED',issue:'HTTPS_ADDRESS_IN_USE'});
 f.stopInitiation.source='STARTUP_FAILURE';f.stopInitiation.phase='BINDING_LISTENER';f.runtime.stopInitiation={...f.stopInitiation};
 Object.assign(f.deadline,{state:'EXCEEDED',exceeded:true,observedElapsedMs:120,issue:'HTTPS_STARTUP_BUDGET_EXCEEDED'});
 f.ownerStopRequested=false;f.deadlineObservedPhase='SETTLING';f.deadlineIssues=['HTTPS_STARTUP_BUDGET_EXCEEDED'];return f;
}
test('owner closure captures frozen first-stop context and empty exact diagnostics without adding authority',()=>{
 const f=fixture(),a=assess(f),c=a.shutdownContext;assert.equal(a.shutdownContextFacts,'COHERENT');
 assert.ok(Object.isFrozen(c));assert.ok(Object.isFrozen(c.deadlineIssues));assert.equal(c.ownerStopRequested,true);
 assert.equal(c.firstStopSource,'OWNER_CLOSE');assert.equal(c.firstStopPhase,'SETTLED');assert.deepEqual(c.deadlineIssues,[]);
 assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');assert.equal(a.authorization,'NONE');
});
test('automatic startup deadline closure does not claim an explicit owner stop',()=>{
 const f=overdue(unassembled('CANCELLED')),a=assess(f);
 assert.equal(a.shutdownContext.ownerStopRequested,false);assert.equal(a.shutdownContext.firstStopSource,'OWNER_CLOSE');
 assert.equal(a.shutdownContext.deadlineObservedPhase,'ASSESSING_HOST');assert.equal(a.startupOutcome,'TIMED_OUT');
 const x=fixture();x.ownerStopRequested=false;assert.equal(assess(x),null);
 const y=unassembled('CANCELLED');y.ownerStopRequested=false;assert.equal(assess(y),null);
});
test('deadline during existing bind-failure cleanup preserves the earlier source and distinct observed phase',()=>{
 const f=earlierBindFailure(),a=assess(f);assert.equal(a.startupOutcome,'FAILED');
 assert.equal(a.shutdownContext.firstStopSource,'STARTUP_FAILURE');assert.equal(a.shutdownContext.firstStopPhase,'BINDING_LISTENER');
 assert.equal(a.shutdownContext.deadlineObservedPhase,'SETTLING');assert.equal(a.startupBudget.state,'EXCEEDED');
 assert.equal(a.binding.issue,'HTTPS_ADDRESS_IN_USE');assert.equal(a.drain,'CONFIRMED');
});
test('later explicit owner observation cannot rewrite a captured context or replace the earlier startup failure',()=>{
 const f=earlierBindFailure(),a=assess(f);f.ownerStopRequested=true;const b=assess(f);
 assert.equal(a.shutdownContext.ownerStopRequested,false);assert.equal(b.shutdownContext.ownerStopRequested,true);
 assert.equal(a.shutdownContext.firstStopSource,'STARTUP_FAILURE');assert.equal(b.shutdownContext.firstStopSource,'STARTUP_FAILURE');
 assert.deepEqual(a.stopInitiation,f.stopInitiation);assert.deepEqual(b.stopInitiation,f.stopInitiation);
});
test('first-stop source phase binding and underlying startup disposition must agree',()=>{
 for(const patch of [{source:'STARTUP_FAILURE'},{source:'LISTENER_FAILURE',phase:'ASSESSING_HOST'},{phase:'SETTLING'},{phase:'ASSESSING_HOST'}]){
  const f=fixture();Object.assign(f.stopInitiation,patch);f.runtime.stopInitiation={...f.stopInitiation};assert.equal(assess(f),null);
 }
 const f=unassembled('FAILED');f.stopInitiation.phase='SETTLED';f.runtime.stopInitiation={...f.stopInitiation};assert.equal(assess(f),null);
 const g=earlierBindFailure();g.stopInitiation.phase='ASSESSING_HOST';g.runtime.stopInitiation={...g.stopInitiation};assert.equal(assess(g),null);
});
test('owner flags deadline observation and diagnostic contents shape order and exact length are required',()=>{
 for(const change of [
  f=>{f.ownerStopRequested='true';},f=>{f.deadlineObservedPhase='SETTLING';},f=>{f.deadlineIssues=['PRIVATE'];},
  f=>{f.deadlineIssues={length:0};},f=>{f.deadlineIssues=[];f.deadlineIssues.extra=1;},
  f=>{f.deadlineIssues=new Array(1);},f=>{f.deadlineIssues=[];f.deadlineIssues[Symbol('extra')]=1;}]){
  const f=fixture();change(f);assert.equal(assess(f),null);
 }
 const f=earlierBindFailure();f.deadlineObservedPhase=null;assert.equal(assess(f),null);
 const g=earlierBindFailure();g.deadlineIssues=['HTTPS_STARTUP_BUDGET_EXCEEDED','PRIVATE'];assert.equal(assess(g),null);
});
test('pending barriers and accessor-controlled context or array entries are refused without getter effects',()=>{
 const f=fixture();f.closeCompletionConfirmed=false;assert.equal(assess(f),null);
 for(const target of ['ownerStopRequested','deadlineObservedPhase','deadlineIssues','entry']){
  const x=earlierBindFailure();let calls=0;const get=()=>{calls++;return 'PRIVATE';};
  Object.defineProperty(target==='entry'?x.deadlineIssues:x,target==='entry'?'0':target,{enumerable:true,get});
  assert.equal(assess(x),null);assert.equal(calls,0);
 }
});
test('retained clock/stop exception diagnostics are minimized frozen and survive later source mutation',()=>{
 const f=unassembled('CANCELLED');f.state='HELD';f.readyOutcome='FAILED';f.ownerStopRequested=false;
 Object.assign(f.deadline,{state:'CLOCK_FAILED',issue:'HTTPS_STARTUP_CLOCK_NOT_CONFIRMED',closeRequestThrew:true});
 f.deadlineObservedPhase=null;f.deadlineIssues=['HTTPS_STARTUP_CLOCK_NOT_CONFIRMED','STARTUP_BUDGET_CLOSE_REQUEST_THREW'];
 const a=assess(f),c=a.shutdownContext;assert.equal(c.deadlineObservedPhase,null);assert.equal(c.deadlineIssues.length,2);
 f.deadlineIssues[0]='PRIVATE';f.ownerStopRequested=true;assert.equal(c.deadlineIssues[0],'HTTPS_STARTUP_CLOCK_NOT_CONFIRMED');
 assert.equal(c.ownerStopRequested,false);assert.ok(Object.isFrozen(c.deadlineIssues));assert.equal(a.operationalState,'HELD');
});
