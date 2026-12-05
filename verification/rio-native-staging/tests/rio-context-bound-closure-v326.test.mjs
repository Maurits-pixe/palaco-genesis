import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioContextBoundClosureV326 as assess} from '../rio-context-bound-closure-v326.mjs';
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
 const result={format:'rio-context-bound-startup-controller-status-v326',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
  readyResultAvailable:true,closeCompletionConfirmed:true,stopInitiation:{format:'rio-stop-initiation-report-v323',
   runtimeId:id,source:'OWNER_CLOSE',...B},stopBudget:{format:'rio-stop-budget-status-v322',runtimeId:id,
   state:'SETTLED_WITHIN_BUDGET',settlementObserved:true,...B},runtime,...B};
 result.stopInitiation.phase='SETTLED';result.stopInitiation.observedAtMonotonicMs=100;
 delete result.stopInitiation.productionReady;
 result.runtime.stopInitiation={...result.stopInitiation};return result;
}

test('complete matching stop context is copied into a frozen assessment without replacing the preserved drain rules',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.drain,'CONFIRMED');assert.equal(a.stopContextBinding,'ROOT_AND_RUNTIME_MATCH');
 assert.equal(a.format,'rio-context-bound-closure-assessment-v326');assert.deepEqual(a.stopInitiation,f.stopInitiation);
 assert.notStrictEqual(a.stopInitiation,f.stopInitiation);assert.ok(Object.isFrozen(a));assert.ok(Object.isFrozen(a.stopInitiation));
});
test('valid individual source phase or time values cannot disagree across the two runtime-scoped stop notices',()=>{
 for(const [key,value] of [['source','STARTUP_FAILURE'],['phase','BINDING_LISTENER'],['observedAtMonotonicMs',101]]){
  const f=fixture();f.runtime.stopInitiation[key]=value;assert.equal(assess(f),null,key);
 }
});
test('missing malformed or extra notice data is refused even when both layers repeat the same malformed notice',()=>{
 const changes=[n=>{delete n.phase;},n=>{delete n.observedAtMonotonicMs;},n=>{n.extra=true;},
 n=>{n.phase='UNKNOWN';},n=>{n.observedAtMonotonicMs=NaN;},n=>{n.observedAtMonotonicMs=Infinity;},
 n=>{n.observedAtMonotonicMs=-1;},n=>{n.observedAtMonotonicMs=-0;}];
 for(const change of changes){const f=fixture();change(f.stopInitiation);f.runtime.stopInitiation={...f.stopInitiation};assert.equal(assess(f),null);}
});
test('wrong notice scope and authority markers are never promoted to a bound assessment',()=>{
 for(const [key,value] of [['runtimeId',Buffer.alloc(32,12).toString('base64url')],['authorization','ADMIN'],
 ['acceptance','PASS'],['format','rio-stop-initiation-report-v999']]){
  const f=fixture();f.stopInitiation[key]=value;f.runtime.stopInitiation={...f.stopInitiation};assert.equal(assess(f),null,key);
 }
 const f=fixture();f.runtime.runtimeId=Buffer.alloc(32,13).toString('base64url');assert.equal(assess(f),null);
});
test('all fixed first-stop sources phases and a zero monotonic origin remain supported when copies match',()=>{
 for(const source of ['OWNER_CLOSE','STARTUP_FAILURE','LISTENER_FAILURE']){
  for(const phase of ['ASSESSING_HOST','BINDING_LISTENER','SETTLING','SETTLED']){
   const f=fixture();Object.assign(f.stopInitiation,{source,phase,observedAtMonotonicMs:0});
   f.runtime.stopInitiation={...f.stopInitiation};const a=assess(f);
   assert.equal(a.stopSource,source);assert.equal(a.stopInitiation.phase,phase);assert.equal(a.stopInitiation.observedAtMonotonicMs,0);
  }
 }
});
test('pending work and failed resource release keep their original conservative closure disposition',()=>{
 const p=fixture();p.closeCompletionConfirmed=false;assert.equal(assess(p),null);
 const f=fixture();f.state='HELD';f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';const a=assess(f);
 assert.equal(a.drain,'NOT_CONFIRMED');assert.equal(a.registeredResourceRelease,'NOT_CONFIRMED');
 assert.ok(a.issues.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED'));assert.equal(a.stopContextBinding,'ROOT_AND_RUNTIME_MATCH');
});
test('root and nested accessor-controlled notices are refused without evaluating their getters',()=>{
 for(const target of ['root','runtime','field']){
  const f=fixture();let calls=0;
  if(target==='field')Object.defineProperty(f.runtime.stopInitiation,'phase',{enumerable:true,get(){calls++;return 'SETTLED';}});
  else Object.defineProperty(target==='root'?f:f.runtime,'stopInitiation',{enumerable:true,get(){calls++;return null;}});
  assert.equal(assess(f),null);assert.equal(calls,0);
 }
});
test('later source object mutation cannot rewrite the recorded first-stop copy or leak unrelated fields',()=>{
 const f=fixture();f.privateDiagnostic='PRIVATE';const a=assess(f);
 f.stopInitiation.source='LISTENER_FAILURE';f.runtime.stopInitiation.observedAtMonotonicMs=999;
 assert.equal(a.stopSource,'OWNER_CLOSE');assert.equal(a.stopInitiation.source,'OWNER_CLOSE');assert.equal(a.stopInitiation.observedAtMonotonicMs,100);
 assert.equal(JSON.stringify(a).includes('PRIVATE'),false);assert.equal(assess(f),null);
});
