import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioBindingCoherentClosureV330 as assess} from '../rio-binding-coherent-closure-v330.mjs';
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
 const result={format:'rio-binding-coherent-startup-controller-status-v330',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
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
function failedBinding(issue='HTTPS_ADDRESS_IN_USE'){
 const f=fixture();f.state=f.runtime.state='HELD';f.readyOutcome=f.runtime.startup.outcome='FAILED';
 f.runtime.startup.failureObserved=true;f.runtime.listener.everListened=false;
 f.stopInitiation.source='STARTUP_FAILURE';f.stopInitiation.phase='BINDING_LISTENER';f.runtime.stopInitiation={...f.stopInitiation};
 Object.assign(f.runtime.binding,{state:'FAILED',issue});return f;
}
test('frozen historical BOUND record stays explicit after the listener stopped without asserting current health',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.bindingFacts,'COHERENT');assert.deepEqual(a.binding,f.runtime.binding);
 assert.notStrictEqual(a.binding,f.runtime.binding);assert.ok(Object.isFrozen(a.binding));assert.equal(a.binding.state,'BOUND');
 assert.equal(a.bindingOrigin,f.origin);assert.equal(f.runtime.listener.state,'STOPPED');assert.equal(a.drain,'CONFIRMED');
 assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');assert.equal(a.authorization,'NONE');
});
test('NOT_ATTEMPTED distinguishes unassembled cancellation and failure and cannot represent successful startup',()=>{
 for(const outcome of ['CANCELLED','FAILED']){
  const f=unassembled(outcome),a=assess(f);assert.equal(a.binding.state,'NOT_ATTEMPTED');
  assert.equal(a.runtimeStartup.outcome,outcome);assert.equal(a.drain,'NOT_ASSEMBLED');
 }
 const f=fixture();Object.assign(f.runtime.binding,{state:'NOT_ATTEMPTED',closeRequestedAtOutcome:null});
 f.runtime.listener.everListened=false;assert.equal(assess(f),null);
});
test('every fixed failed-bind issue requires failed startup and never masks failure as cancellation or readiness',()=>{
 for(const issue of ['HTTPS_ADDRESS_IN_USE','HTTPS_BIND_PERMISSION_DENIED','HTTPS_BIND_NOT_CONFIRMED']){
  const f=failedBinding(issue),a=assess(f);assert.equal(a.binding.issue,issue);assert.equal(a.operationalState,'HELD');
  assert.equal(a.drain,'CONFIRMED');assert.equal(a.listenerFault,'NOT_RECORDED');
  for(const outcome of ['STARTED','CANCELLED']){const x=failedBinding(issue);x.readyOutcome=outcome;assert.equal(assess(x),null);}
 }
 const f=failedBinding();f.runtime.startup.outcome='CANCELLED';f.runtime.startup.failureObserved=false;
 f.runtime.startup.closeRequestedBeforeReady=true;assert.equal(assess(f),null);
});
test('BOUND history can coexist with cancellation or listener failure during startup and remains historical',()=>{
 const c=fixture();c.readyOutcome=c.runtime.startup.outcome='CANCELLED';c.runtime.startup.closeRequestedBeforeReady=true;
 c.runtime.binding.closeRequestedAtOutcome=true;assert.equal(assess(c).binding.state,'BOUND');
 const f=fixture();f.state=f.runtime.state='HELD';f.readyOutcome=f.runtime.startup.outcome='FAILED';
 f.runtime.startup.failureObserved=true;f.runtime.listener.errorObserved=true;
 f.stopInitiation.source='LISTENER_FAILURE';f.stopInitiation.phase='BINDING_LISTENER';f.runtime.stopInitiation={...f.stopInitiation};
 f.runtime.listenerFailure.report={format:'rio-listener-failure-report-v317',runtimeId:id,source:'TRUSTED_HOST_REPORT',phase:'LISTENING',
  issue:'HTTPS_LISTENER_ERROR_OBSERVED',acceptance:'HOLD',authorization:'NONE'};
 assert.equal(assess(f).binding.state,'BOUND');assert.equal(assess(f).listenerFault,'RECORDED');
 const x=unassembled('CANCELLED');Object.assign(x.runtime.binding,{state:'BOUND',closeRequestedAtOutcome:true});
 x.runtime.listener.everListened=true;assert.equal(assess(x),null);
});
test('pending unknown extended or contradictory binding history and close intent are refused',()=>{
 for(const patch of [{state:'PENDING'},{state:'UNKNOWN'},{issue:'HTTPS_ADDRESS_IN_USE'},{closeRequestedAtOutcome:null},
  {closeRequestedAtOutcome:true},{extra:true},{runtimeId:Buffer.alloc(32,12).toString('base64url')},{authorization:'ADMIN'},
  {format:'PRIVATE'}]){
  const f=fixture();Object.assign(f.runtime.binding,patch);assert.equal(assess(f),null);
 }
 const f=fixture();f.runtime.listener.everListened=false;assert.equal(assess(f),null);
 const x=failedBinding();x.runtime.listener.everListened=true;assert.equal(assess(x),null);
 const y=unassembled('CANCELLED');y.runtime.binding.closeRequestedAtOutcome=false;assert.equal(assess(y),null);
});
test('binding listener scope and both canonical local origins must match including the default HTTPS port',()=>{
 for(const change of [
  f=>{f.origin='https://localhost:3333';},f=>{f.runtime.origin='https://127.0.0.1:3334';},
  f=>{f.runtime.listener.port=3334;},f=>{f.runtime.listener.address='::1';},f=>{f.runtime.listener.binding='PUBLIC';},
  f=>{f.runtime.binding.address='localhost';},f=>{f.runtime.binding.port=0;},f=>{f.runtime.binding.port=65536;},
  f=>{f.runtime.binding.port=3333.5;},f=>{f.runtime.binding.port='3333';}]){
  const f=fixture();change(f);assert.equal(assess(f),null);
 }
 const f=fixture();f.runtime.binding.port=f.runtime.listener.port=443;f.origin=f.runtime.origin='https://127.0.0.1';
 assert.equal(assess(f).bindingOrigin,'https://127.0.0.1');f.origin='https://127.0.0.1:443';assert.equal(assess(f),null);
});
test('pending barriers and accessor-controlled binding origin or listener data are refused without getter effects',()=>{
 const f=fixture();f.closeCompletionConfirmed=false;assert.equal(assess(f),null);
 for(const target of ['binding','rootOrigin','runtimeOrigin','port']){
  const x=fixture();let calls=0;const get=()=>{calls++;return 3333;};
  if(target==='binding')Object.defineProperty(x.runtime,'binding',{enumerable:true,get});
  if(target==='rootOrigin')Object.defineProperty(x,'origin',{enumerable:true,get});
  if(target==='runtimeOrigin')Object.defineProperty(x.runtime,'origin',{enumerable:true,get});
  if(target==='port')Object.defineProperty(x.runtime.listener,'port',{enumerable:true,get});
  assert.equal(assess(x),null);assert.equal(calls,0);
 }
});
test('later source mutation cannot rewrite the capture and coherent BOUND history does not promote failed resource cleanup',()=>{
 const f=fixture(),a=assess(f);f.runtime.binding.state='FAILED';f.origin='PRIVATE';
 assert.equal(a.binding.state,'BOUND');assert.equal(a.bindingOrigin,'https://127.0.0.1:3333');
 const x=fixture();x.state=x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';x.runtime.startup.cleanupState='HELD';const b=assess(x);
 assert.equal(b.bindingFacts,'COHERENT');assert.equal(b.binding.state,'BOUND');assert.equal(b.operationalState,'HELD');
 assert.equal(b.drain,'NOT_CONFIRMED');assert.equal(b.registeredResourceRelease,'NOT_CONFIRMED');
});
