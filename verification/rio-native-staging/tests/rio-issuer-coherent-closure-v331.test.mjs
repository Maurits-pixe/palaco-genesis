import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioIssuerCoherentClosureV331 as assess} from '../rio-issuer-coherent-closure-v331.mjs';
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
 const result={format:'rio-issuer-coherent-startup-controller-status-v331',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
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
test('complete settled issuer status is copied frozen with no callback or physical resource authority',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.issuerReadFacts,'COHERENT');assert.deepEqual(a.issuerReads,f.runtime.issuerReads);
 assert.notStrictEqual(a.issuerReads,f.runtime.issuerReads);assert.ok(Object.isFrozen(a.issuerReads));
 assert.equal(a.issuerReads.stopRequested,true);assert.equal(a.issuerReads.initialCancellationDisposition,null);
 assert.equal(a.drain,'CONFIRMED');assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');assert.equal(a.authorization,'NONE');
});
test('all fixed initial cancellation dispositions remain explicit after actual startup settlement',()=>{
 for(const disposition of ['ABORT_ACKNOWLEDGED','RESULT_WITHHELD_AFTER_STOP','NOT_STARTED_AFTER_STOP']){
  const f=unassembled('CANCELLED');f.runtime.issuerReads.initialCancellationSettled=true;
  f.runtime.issuerReads.initialCancellationDisposition=disposition;const a=assess(f);
  assert.equal(a.issuerReads.initialCancellationDisposition,disposition);assert.equal(a.runtimeStartup.outcome,'CANCELLED');
  assert.equal(a.hostAssembly,'NOT_ASSEMBLED');assert.equal(a.drain,'NOT_ASSEMBLED');
 }
});
test('an initial callback failure remains failed and cannot become cancellation or a bound successful host',()=>{
 const f=unassembled('FAILED');f.runtime.issuerReads.initialCallbackFailed=true;
 assert.equal(assess(f).issuerReads.initialCallbackFailed,true);
 const c=unassembled('CANCELLED');c.runtime.issuerReads.initialCallbackFailed=true;assert.equal(assess(c),null);
 const s=fixture();s.runtime.issuerReads.initialCallbackFailed=true;assert.equal(assess(s),null);
 const x=unassembled('FAILED');x.runtime.issuerReads.initialCallbackFailed=true;x.readyOutcome='CANCELLED';assert.equal(assess(x),null);
});
test('settled runtime failures and runtime abort acknowledgement remain historical facts without rewriting STARTED',()=>{
 for(const patch of [{runtimeCallbackFailed:true},{runtimeAbortAcknowledged:true},{runtimeCallbackFailed:true,runtimeAbortAcknowledged:true}]){
  const f=fixture();Object.assign(f.runtime.issuerReads,patch);const a=assess(f);
  for(const [k,v] of Object.entries(patch))assert.equal(a.issuerReads[k],v);
  assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(a.operationalState,'CLOSED');assert.equal(a.drain,'CONFIRMED');
  const c=unassembled('CANCELLED');Object.assign(c.runtime.issuerReads,patch);assert.equal(assess(c),null);
 }
});
test('stop observation every settled counter and all minimized flags and markers are mandatory and exact',()=>{
 for(const patch of [{stopRequested:false},{stopRequested:'true'},{readsInFlight:1},{initialReadsInFlight:1},{runtimeReadsInFlight:1},
  {readsInFlight:-0},{initialReadsInFlight:'0'},{runtimeReadsInFlight:-1},{initialCancellationSettled:null},
  {initialCallbackFailed:0},{runtimeCallbackFailed:'false'},{runtimeAbortAcknowledged:1},{extra:true},{authorization:'ADMIN'},
  {format:'PRIVATE'},{runtimeId:Buffer.alloc(32,12).toString('base64url')}]){
  const f=fixture();Object.assign(f.runtime.issuerReads,patch);assert.equal(assess(f),null);
 }
 const f=fixture();delete f.runtime.issuerReads.stopRequested;assert.equal(assess(f),null);
});
test('cancellation marker disposition stop-before-ready binding and host disposition must agree',()=>{
 for(const patch of [{initialCancellationSettled:true},{initialCancellationDisposition:'ABORT_ACKNOWLEDGED'},
  {initialCancellationSettled:true,initialCancellationDisposition:'PRIVATE'}]){
  const f=unassembled('CANCELLED');Object.assign(f.runtime.issuerReads,patch);assert.equal(assess(f),null);
 }
 const f=fixture();Object.assign(f.runtime.issuerReads,{initialCancellationSettled:true,initialCancellationDisposition:'ABORT_ACKNOWLEDGED'});
 assert.equal(assess(f),null);
 const c=unassembled('CANCELLED');Object.assign(c.runtime.issuerReads,{initialCancellationSettled:true,initialCancellationDisposition:'ABORT_ACKNOWLEDGED'});
 c.runtime.startup.closeRequestedBeforeReady=false;assert.equal(assess(c),null);
});
test('pending completion and accessor-controlled status fields are refused without invoking getters',()=>{
 const f=fixture();f.closeCompletionConfirmed=false;assert.equal(assess(f),null);
 for(const target of ['status','flag','disposition']){
  const x=fixture();let calls=0;const get=()=>{calls++;return false;};
  if(target==='status')Object.defineProperty(x.runtime,'issuerReads',{enumerable:true,get});
  else Object.defineProperty(x.runtime.issuerReads,target==='flag'?'runtimeCallbackFailed':'initialCancellationDisposition',{enumerable:true,get});
  assert.equal(assess(x),null);assert.equal(calls,0);
 }
});
test('later source mutation cannot erase historical flags and confirmed issuer settlement cannot promote failed host cleanup',()=>{
 const f=fixture();f.runtime.issuerReads.runtimeCallbackFailed=true;const a=assess(f);
 f.runtime.issuerReads.runtimeCallbackFailed=false;assert.equal(a.issuerReads.runtimeCallbackFailed,true);
 const x=fixture();x.state=x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';x.runtime.startup.cleanupState='HELD';const b=assess(x);
 assert.equal(b.issuerReadFacts,'COHERENT');assert.equal(b.operationalState,'HELD');assert.equal(b.drain,'NOT_CONFIRMED');
});
