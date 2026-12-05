import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioClosureV324 as assess} from '../rio-closure-assessment-v324.mjs';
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
 return {format:'rio-closure-assessed-startup-controller-status-v324',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
  readyResultAvailable:true,closeCompletionConfirmed:true,stopInitiation:{format:'rio-stop-initiation-report-v323',
   runtimeId:id,source:'OWNER_CLOSE',...B},stopBudget:{format:'rio-stop-budget-status-v322',runtimeId:id,
   state:'SETTLED_WITHIN_BUDGET',settlementObserved:true,...B},runtime,...B};
}
test('pending readiness or close yields no closure assessment or invented completion',()=>{
 for(const key of ['readyResultAvailable','closeCompletionConfirmed']){const f=fixture();f[key]=false;assert.equal(assess(f),null);}
 const f=fixture();f.state='STOPPING';assert.equal(assess(f),null);
});
test('fully drained exact runtime facts confirm registered callbacks while explicitly excluding physical pool proof',()=>{
 const r=assess(fixture());assert.equal(r.drain,'CONFIRMED');assert.equal(r.registeredResourceRelease,'CALLBACK_CONFIRMED');
 assert.equal(r.barriersSettled,true);assert.equal(r.physicalResourceVerification,'NOT_PROVIDED');
 assert.equal(r.resourceScope,'REGISTERED_HOST_RESOURCES_ONLY');assert.deepEqual(r.issues,[]);
 assert.equal(r.acceptance,'HOLD');assert.equal(r.authorization,'NONE');assert.equal(r.productionReady,false);
});
test('operational hold after listener failure is separate from completed source service signer and resource drain',()=>{
 const f=fixture();f.state='HELD';f.runtime.state='HELD';f.stopInitiation.source='LISTENER_FAILURE';
 f.stopBudget.state='SETTLED_OVERDUE';const r=assess(f);assert.equal(r.drain,'CONFIRMED');
 assert.equal(r.operationalState,'HELD');assert.equal(r.stopSource,'LISTENER_FAILURE');assert.equal(r.stopBudgetState,'SETTLED_OVERDUE');
});
test('settled failing resource callback never becomes confirmed drain and no private diagnostic is copied',()=>{
 const f=fixture();f.state='HELD';f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.host.host.error='SYNTHETIC_PRIVATE_ERROR';
 const r=assess(f);assert.equal(r.barriersSettled,true);assert.equal(r.drain,'NOT_CONFIRMED');
 assert.equal(r.registeredResourceRelease,'NOT_CONFIRMED');assert.ok(r.issues.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED'));
 assert.equal(JSON.stringify(r).includes('SYNTHETIC_PRIVATE'),false);
});
test('every outstanding tracked counter prevents aggregate drain confirmation even when labels claim closed',()=>{
 const paths=[['startup','inFlight'],['issuerReads','readsInFlight'],['issuerReads','initialReadsInFlight'],
 ['issuerReads','runtimeReadsInFlight'],['listener','activeNetworkConnections'],['host','source','inFlightAuthentications'],
 ['host','source','inFlightLookups'],['host','source','activeDatabaseReads'],['host','service','inFlightInspections'],
 ['host','service','readerCancellationsInFlight'],['host','service','signer','inFlight'],
 ['host','service','signer','candidateChecksInFlight'],['host','transport','inFlightTransport']];
 for(const path of paths){const f=fixture();let target=f.runtime;for(const key of path.slice(0,-1))target=target[key];
 target[path.at(-1)]=1;assert.equal(assess(f).drain,'NOT_CONFIRMED',path.join('.'));}
});
test('no assembled host is explicit and never confirms unassembled caller-owned resources',()=>{
 const f=fixture();f.readyOutcome='CANCELLED';f.runtime.host=null;f.runtime.startup.cleanupState='NOT_ASSEMBLED';
 const r=assess(f);assert.equal(r.drain,'NOT_ASSEMBLED');assert.equal(r.registeredResourceRelease,'NOT_ASSEMBLED');
 assert.deepEqual(r.issues,['UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE']);
 f.runtime.startup.cleanupState='NOT_CONFIRMED';assert.equal(assess(f).drain,'NOT_CONFIRMED');
});
test('malformed misbound and accessor-controlled status is refused without evaluating accessors or promoting authority',()=>{
 let getters=0;const f=fixture();Object.defineProperty(f,'runtime',{enumerable:true,get(){getters++;return null;}});
 assert.equal(assess(f),null);assert.equal(getters,0);
 for(const change of [x=>{x.stopInitiation.runtimeId=Buffer.alloc(32,12).toString('base64url');},
 x=>{x.runtime.runtimeId='bad';},x=>{x.authorization='ADMIN';},x=>{x.stopBudget.settlementObserved=false;},
 x=>{x.productionReady=true;}]){const x=fixture();change(x);assert.equal(assess(x),null);}
 const x=fixture();x.runtime.host.source.productionReady=true;assert.equal(assess(x).drain,'NOT_CONFIRMED');
});
test('frozen assessment snapshots stay unchanged through later status mutation without retaining private objects',()=>{
 const f=fixture(),r=assess(f);assert.ok(Object.isFrozen(r));assert.ok(Object.isFrozen(r.issues));
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.host.service.signer.inFlight=9;
 assert.equal(r.drain,'CONFIRMED');assert.equal(Object.hasOwn(r,'runtime'),false);assert.equal(Object.hasOwn(r,'host'),false);
 assert.equal(assess(f).drain,'NOT_CONFIRMED');
});
