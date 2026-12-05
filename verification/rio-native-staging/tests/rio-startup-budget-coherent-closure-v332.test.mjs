import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioStartupBudgetCoherentClosureV332 as assess} from '../rio-startup-budget-coherent-closure-v332.mjs';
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
 const result={format:'rio-startup-budget-coherent-startup-controller-status-v332',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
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
 return f;
}
function overdue(f){
 f.state='HELD';f.readyOutcome=f.runtime.startup.outcome==='FAILED'?'FAILED':'TIMED_OUT';
 Object.assign(f.deadline,{state:'EXCEEDED',exceeded:true,observedElapsedMs:120,issue:'HTTPS_STARTUP_BUDGET_EXCEEDED'});
 return f;
}
test('complete timely startup budget is captured frozen and does not claim physical closure or authority',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.startupBudgetFacts,'COHERENT');assert.deepEqual(a.startupBudget,f.deadline);
 assert.notStrictEqual(a.startupBudget,f.deadline);assert.ok(Object.isFrozen(a.startupBudget));
 assert.equal(a.startupOutcome,'STARTED');assert.equal(a.drain,'CONFIRMED');assert.equal(a.authorization,'NONE');
 assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');
});
test('cooperative startup timeout stays held with TIMED_OUT history after actual unassembled cleanup',()=>{
 const f=overdue(unassembled('CANCELLED'));f.runtime.issuerReads.initialCancellationSettled=true;
 f.runtime.issuerReads.initialCancellationDisposition='ABORT_ACKNOWLEDGED';const a=assess(f);
 assert.equal(a.startupBudget.state,'EXCEEDED');assert.equal(a.startupOutcome,'TIMED_OUT');
 assert.equal(a.runtimeStartup.outcome,'CANCELLED');assert.equal(a.operationalState,'HELD');assert.equal(a.drain,'NOT_ASSEMBLED');
 for(const outcome of ['STARTED','CANCELLED','FAILED']){const x=structuredClone(f);x.readyOutcome=outcome;assert.equal(assess(x),null);}
 const x=structuredClone(f);x.state='CLOSED';assert.equal(assess(x),null);
});
test('underlying failure or unconfirmed cleanup takes priority over a simultaneously exceeded startup budget',()=>{
 const f=overdue(unassembled('FAILED'));f.runtime.issuerReads.initialCallbackFailed=true;
 assert.equal(assess(f).startupOutcome,'FAILED');f.readyOutcome='TIMED_OUT';assert.equal(assess(f),null);
 const x=overdue(fixture());x.state=x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';x.runtime.startup.cleanupState='HELD';x.readyOutcome='FAILED';
 assert.equal(assess(x).drain,'NOT_CONFIRMED');x.readyOutcome='TIMED_OUT';assert.equal(assess(x),null);
});
test('owner-stopped startup cannot claim successful or timed-out readiness and retains failed cancellation cleanup',()=>{
 const f=unassembled('CANCELLED');f.deadline.state='OWNER_STOPPED';assert.equal(assess(f).startupOutcome,'CANCELLED');
 for(const outcome of ['STARTED','TIMED_OUT','FAILED']){const x=structuredClone(f);x.readyOutcome=outcome;assert.equal(assess(x),null);}
 const x=unassembled('FAILED');x.deadline.state='OWNER_STOPPED';assert.equal(assess(x).startupOutcome,'FAILED');
});
test('clock failure and recorded startup-stop exceptions require FAILED and operational HELD',()=>{
 const f=unassembled('CANCELLED');f.state='HELD';f.readyOutcome='FAILED';
 Object.assign(f.deadline,{state:'CLOCK_FAILED',issue:'HTTPS_STARTUP_CLOCK_NOT_CONFIRMED'});
 assert.equal(assess(f).startupBudget.state,'CLOCK_FAILED');f.readyOutcome='TIMED_OUT';assert.equal(assess(f),null);
 const x=overdue(unassembled('CANCELLED'));x.deadline.closeRequestThrew=true;x.readyOutcome='FAILED';
 assert.equal(assess(x).startupBudget.closeRequestThrew,true);x.readyOutcome='TIMED_OUT';assert.equal(assess(x),null);
});
test('pending extended misbound malformed threshold and contradictory budget facts cannot produce a final assessment',()=>{
 for(const patch of [{state:'ARMED'},{state:'UNKNOWN'},{exceeded:true},{observedElapsedMs:0},{closeRequestThrew:true},
  {issue:'PRIVATE'},{timeoutMs:9},{timeoutMs:30001},{timeoutMs:10.5},{extra:true},{authorization:'ADMIN'},
  {format:'PRIVATE'},{runtimeId:Buffer.alloc(32,12).toString('base64url')}]){
  const f=fixture();Object.assign(f.deadline,patch);assert.equal(assess(f),null);
 }
 for(const observed of [99,-0,NaN,Infinity,'120']){const f=overdue(unassembled('CANCELLED'));f.deadline.observedElapsedMs=observed;assert.equal(assess(f),null);}
 const x=fixture();x.readyOutcome='TIMED_OUT';x.state='HELD';assert.equal(assess(x),null);
});
test('pending barriers and accessor-controlled budget facts are refused without invoking getters',()=>{
 const f=fixture();f.closeCompletionConfirmed=false;assert.equal(assess(f),null);
 for(const target of ['budget','state']){
  const x=fixture();let calls=0;const get=()=>{calls++;return 'EXCEEDED';};
  Object.defineProperty(target==='budget'?x:x.deadline,target==='budget'?'deadline':'state',{enumerable:true,get});
  assert.equal(assess(x),null);assert.equal(calls,0);
 }
});
test('later source mutation cannot erase timeout history and timely historical STARTED survives later cleanup failure',()=>{
 const f=overdue(unassembled('CANCELLED')),a=assess(f);f.deadline.state='SETTLED_WITHIN_BUDGET';
 assert.equal(a.startupBudget.state,'EXCEEDED');assert.equal(a.startupOutcome,'TIMED_OUT');
 const x=fixture();x.state=x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';x.runtime.startup.cleanupState='HELD';const b=assess(x);
 assert.equal(b.startupBudget.state,'SETTLED_WITHIN_BUDGET');assert.equal(b.startupOutcome,'STARTED');
 assert.equal(b.drain,'NOT_CONFIRMED');assert.equal(b.operationalState,'HELD');
});
