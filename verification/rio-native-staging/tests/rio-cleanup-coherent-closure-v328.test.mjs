import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioCleanupCoherentClosureV328 as assess} from '../rio-cleanup-coherent-closure-v328.mjs';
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
 const result={format:'rio-cleanup-coherent-startup-controller-status-v328',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
  readyResultAvailable:true,closeCompletionConfirmed:true,stopInitiation:{format:'rio-stop-initiation-report-v323',
   runtimeId:id,source:'OWNER_CLOSE',...B},stopBudget:{format:'rio-stop-budget-status-v322',runtimeId:id,
   state:'SETTLED_WITHIN_BUDGET',settlementObserved:true,...B},runtime,...B};
 result.stopInitiation.phase='SETTLED';result.stopInitiation.observedAtMonotonicMs=100;
 delete result.stopInitiation.productionReady;
 result.runtime.stopInitiation={...result.stopInitiation};result.stopBudget={format:'rio-stop-budget-status-v322',runtimeId:id,timeoutMs:100,state:'SETTLED_WITHIN_BUDGET',
  exceeded:false,settlementObserved:true,overdueAtElapsedMs:null,settledAtElapsedMs:80,issue:null,acceptance:'HOLD',authorization:'NONE'};
 Object.assign(result.runtime.startup,{outcome:'STARTED',closeRequestedBeforeReady:false,failureObserved:false});
 return result;
}



function source(f,source,phase){Object.assign(f.stopInitiation,{source,phase});f.runtime.stopInitiation={...f.stopInitiation};}
test('normal host closure captures the current runtime startup disposition without mutating historical readiness',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.cleanupFacts,'COHERENT');assert.equal(a.drain,'CONFIRMED');
 assert.equal(a.hostAssembly,'ASSEMBLED');assert.deepEqual(a.runtimeStartup,f.runtime.startup);assert.ok(Object.isFrozen(a.runtimeStartup));
 assert.equal(a.runtimeStartup.cleanupState,'CLOSED');assert.equal(a.startupOutcome,'STARTED');
});
test('known held resource release remains unconfirmed with coherent held cleanup and preserved context budgets',()=>{
 const f=fixture();f.state='HELD';f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.startup.cleanupState='HELD';const a=assess(f);
 assert.equal(a.drain,'NOT_CONFIRMED');assert.equal(a.cleanupFacts,'COHERENT');assert.equal(a.runtimeStartup.cleanupState,'HELD');
 assert.equal(a.stopBudgetFacts,'COHERENT');assert.equal(a.stopContextBinding,'ROOT_AND_RUNTIME_MATCH');
});
test('unassembled startup failure and owner cancellation retain distinct original outcomes and caller-resource exclusion',()=>{
 for(const failed of [false,true]){
  const f=fixture();f.state=f.runtime.state=failed?'HELD':'CLOSED';f.readyOutcome=failed?'FAILED':'CANCELLED';f.runtime.host=null;
  Object.assign(f.runtime.startup,{outcome:f.readyOutcome,closeRequestedBeforeReady:!failed,failureObserved:failed,cleanupState:'NOT_ASSEMBLED'});
  source(f,failed?'STARTUP_FAILURE':'OWNER_CLOSE','ASSESSING_HOST');const a=assess(f);
  assert.equal(a.hostAssembly,'NOT_ASSEMBLED');assert.equal(a.drain,'NOT_ASSEMBLED');assert.equal(a.runtimeStartup.outcome,f.readyOutcome);
  assert.deepEqual(a.issues,['UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE']);
 }
});
test('a failed underlying startup cannot be masked by cancelled timed-out or successful readiness',()=>{
 for(const readyOutcome of ['CANCELLED','TIMED_OUT','STARTED']){
  const f=fixture();f.state=f.runtime.state='HELD';f.readyOutcome=readyOutcome;
  Object.assign(f.runtime.startup,{outcome:'FAILED',failureObserved:true});assert.equal(assess(f),null);
 }
 const f=fixture();f.state=f.runtime.state='HELD';f.readyOutcome='FAILED';
 Object.assign(f.runtime.startup,{outcome:'FAILED',failureObserved:true});const a=assess(f);
 assert.equal(a.drain,'CONFIRMED');assert.equal(a.runtimeStartup.outcome,'FAILED');assert.equal(a.operationalState,'HELD');
});
test('assembled status and cleanup state must agree and no-host status cannot claim a closed host',()=>{
 for(const change of [f=>{f.runtime.startup.cleanupState='HELD';},
 f=>{f.runtime.host.state='HELD';},f=>{f.runtime.startup.cleanupState='NOT_ASSEMBLED';},
 f=>{f.runtime.host=null;},f=>{f.runtime.startup.cleanupState='NOT_REQUESTED';}]){
  const f=fixture();change(f);assert.equal(assess(f),null);
 }
});
test('unconfirmed host close never becomes confirmed drain even if component facts already look closed or no host was returned',()=>{
 const f=fixture();f.state=f.runtime.state='HELD';f.runtime.startup.cleanupState='NOT_CONFIRMED';const a=assess(f);
 assert.equal(a.drain,'NOT_CONFIRMED');assert.equal(a.registeredResourceRelease,'CALLBACK_CONFIRMED');
 assert.ok(a.issues.includes('HOST_CLOSE_COMPLETION_NOT_CONFIRMED'));assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');
 const x=fixture();x.state=x.runtime.state='HELD';x.readyOutcome='CANCELLED';x.runtime.host=null;
 Object.assign(x.runtime.startup,{outcome:'CANCELLED',closeRequestedBeforeReady:true,cleanupState:'NOT_CONFIRMED'});
 x.runtime.listener.state='STOPPING';source(x,'OWNER_CLOSE','ASSESSING_HOST');const b=assess(x);
 assert.equal(b.hostAssembly,'NOT_ASSEMBLED');assert.equal(b.drain,'NOT_CONFIRMED');
 assert.ok(b.issues.includes('HOST_CLOSE_COMPLETION_NOT_CONFIRMED'));
});
test('invalid outcome flags pending phases extra fields or accessor-controlled startup facts are refused without getter effects',()=>{
 for(const patch of [{failureObserved:true},{failureObserved:'false'},{closeRequestedBeforeReady:null},
 {outcome:'PENDING'},{phase:'SETTLING'},{inFlight:1},{extra:true},{outcome:'CANCELLED',closeRequestedBeforeReady:false}]){
  const f=fixture();Object.assign(f.runtime.startup,patch);assert.equal(assess(f),null);
 }
 let calls=0;const f=fixture();Object.defineProperty(f.runtime.startup,'cleanupState',{enumerable:true,get(){calls++;return 'CLOSED';}});
 assert.equal(assess(f),null);assert.equal(calls,0);
});
test('pre-wrapper owner cancellation can retain underlying STARTED and captured startup facts cannot be rewritten later',()=>{
 const f=fixture();f.readyOutcome='CANCELLED';const a=assess(f);
 assert.equal(a.startupOutcome,'CANCELLED');assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(a.drain,'CONFIRMED');
 f.runtime.startup.cleanupState='NOT_CONFIRMED';assert.equal(a.runtimeStartup.cleanupState,'CLOSED');
 assert.equal(a.authorization,'NONE');assert.equal(a.acceptance,'HOLD');
});
