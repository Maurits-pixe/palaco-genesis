import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioBudgetConsistentClosureV327 as assess} from '../rio-budget-consistent-closure-v327.mjs';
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
 const result={format:'rio-budget-consistent-startup-controller-status-v327',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
  readyResultAvailable:true,closeCompletionConfirmed:true,stopInitiation:{format:'rio-stop-initiation-report-v323',
   runtimeId:id,source:'OWNER_CLOSE',...B},stopBudget:{format:'rio-stop-budget-status-v322',runtimeId:id,
   state:'SETTLED_WITHIN_BUDGET',settlementObserved:true,...B},runtime,...B};
 result.stopInitiation.phase='SETTLED';result.stopInitiation.observedAtMonotonicMs=100;
 delete result.stopInitiation.productionReady;
 result.runtime.stopInitiation={...result.stopInitiation};result.stopBudget={format:'rio-stop-budget-status-v322',runtimeId:id,timeoutMs:100,state:'SETTLED_WITHIN_BUDGET',
  exceeded:false,settlementObserved:true,overdueAtElapsedMs:null,settledAtElapsedMs:80,issue:null,acceptance:'HOLD',authorization:'NONE'};
 return result;
}


function late(f){f.state='HELD';Object.assign(f.stopBudget,{state:'SETTLED_OVERDUE',exceeded:true,
 overdueAtElapsedMs:110,settledAtElapsedMs:200,issue:'HTTPS_STOP_BUDGET_EXCEEDED'});return f;}
test('timely settled facts are captured as a frozen budget without promoting physical resource verification',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.stopBudgetFacts,'COHERENT');assert.equal(a.drain,'CONFIRMED');
 assert.deepEqual(a.stopBudget,f.stopBudget);assert.notStrictEqual(a.stopBudget,f.stopBudget);assert.ok(Object.isFrozen(a.stopBudget));
 assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');assert.equal(a.authorization,'NONE');
});
test('within-budget state cannot hide exceeded flags issues or elapsed time at or beyond its threshold',()=>{
 for(const patch of [{exceeded:true},{overdueAtElapsedMs:100},{issue:'HTTPS_STOP_BUDGET_EXCEEDED'},
 {settledAtElapsedMs:100},{settledAtElapsedMs:101},{settlementObserved:false}]){
  const f=fixture();Object.assign(f.stopBudget,patch);assert.equal(assess(f),null);
 }
});
test('late successful drain retains the operational hold and cannot be relabeled closed',()=>{
 const f=late(fixture()),a=assess(f);assert.equal(a.drain,'CONFIRMED');assert.equal(a.operationalState,'HELD');
 assert.equal(a.stopBudgetState,'SETTLED_OVERDUE');assert.equal(a.stopBudget.overdueAtElapsedMs,110);
 f.state='CLOSED';assert.equal(assess(f),null);
});
test('late state requires an actual threshold crossing ordered settlement and the fixed overdue issue',()=>{
 for(const patch of [{exceeded:false},{overdueAtElapsedMs:99},{settledAtElapsedMs:109},{issue:null},
 {overdueAtElapsedMs:null},{settledAtElapsedMs:null}]){
  const f=late(fixture());Object.assign(f.stopBudget,patch);assert.equal(assess(f),null);
 }
});
test('clock failure before or after overdue remains an explicit held uncertainty without an invented settlement time',()=>{
 for(const exceeded of [false,true]){
  const f=fixture();f.state='HELD';Object.assign(f.stopBudget,{state:'CLOCK_FAILED',exceeded,
   overdueAtElapsedMs:exceeded?110:null,settledAtElapsedMs:null,issue:'HTTPS_STOP_CLOCK_NOT_CONFIRMED'});
  const a=assess(f);assert.equal(a.stopBudgetFacts,'COHERENT');assert.equal(a.stopBudget.state,'CLOCK_FAILED');
  assert.equal(a.stopBudget.settledAtElapsedMs,null);f.state='CLOSED';assert.equal(assess(f),null);
 }
});
test('malformed clocks thresholds scope and unknown facts are refused rather than coerced',()=>{
 for(const patch of [{timeoutMs:9},{timeoutMs:30001},{timeoutMs:100.5},{settledAtElapsedMs:NaN},
 {settledAtElapsedMs:Infinity},{settledAtElapsedMs:-1},{settledAtElapsedMs:-0},{settledAtElapsedMs:'80'},
 {runtimeId:Buffer.alloc(32,12).toString('base64url')},{extra:true},{authorization:'ADMIN'}]){
  const f=fixture();Object.assign(f.stopBudget,patch);assert.equal(assess(f),null);
 }
 const f=fixture();Object.assign(f.stopBudget,{state:'CLOCK_FAILED',issue:'HTTPS_STOP_CLOCK_NOT_CONFIRMED'});
 f.state='HELD';assert.equal(assess(f),null);
});
test('pending barriers accessor-controlled facts and contradictory closed labels produce no assessment',()=>{
 const p=fixture();p.closeCompletionConfirmed=false;assert.equal(assess(p),null);
 let calls=0;const f=fixture();Object.defineProperty(f.stopBudget,'exceeded',{enumerable:true,get(){calls++;return false;}});
 assert.equal(assess(f),null);assert.equal(calls,0);
 const x=fixture();x.runtime.state='HELD';assert.equal(assess(x),null);
 const y=fixture();y.readyOutcome='FAILED';assert.equal(assess(y),null);
});
test('captured budget stays immutable and coherent timing never overrides failed resource release',()=>{
 const f=fixture(),a=assess(f);f.stopBudget.settledAtElapsedMs=999;assert.equal(a.stopBudget.settledAtElapsedMs,80);
 const x=late(fixture());x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';const r=assess(x);
 assert.equal(r.drain,'NOT_CONFIRMED');assert.equal(r.registeredResourceRelease,'NOT_CONFIRMED');
 assert.equal(r.stopBudgetFacts,'COHERENT');assert.ok(r.issues.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED'));
});
