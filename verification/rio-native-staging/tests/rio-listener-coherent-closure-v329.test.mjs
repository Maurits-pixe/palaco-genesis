import test from 'node:test';
import assert from 'node:assert/strict';
import {assessRioListenerCoherentClosureV329 as assess} from '../rio-listener-coherent-closure-v329.mjs';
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
 const result={format:'rio-listener-coherent-startup-controller-status-v329',runtimeId:id,state:'CLOSED',readyOutcome:'STARTED',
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
 return result;
}




function fault(f,source='TRUSTED_HOST_REPORT',phase='LISTENING'){
 f.state=f.runtime.state='HELD';f.runtime.listener.errorObserved=true;
 f.stopInitiation.source='LISTENER_FAILURE';f.runtime.stopInitiation={...f.stopInitiation};
 f.runtime.listenerFailure.report={format:'rio-listener-failure-report-v317',runtimeId:id,source,phase,
  issue:'HTTPS_LISTENER_ERROR_OBSERVED',acceptance:'HOLD',authorization:'NONE'};return f;
}
test('sealed no-report state is captured without claiming absence of every fault or physical pool proof',()=>{
 const f=fixture(),a=assess(f);assert.equal(a.listenerFacts,'COHERENT');assert.equal(a.listenerFault,'NOT_RECORDED');
 assert.deepEqual(a.listenerFailure,f.runtime.listenerFailure);assert.ok(Object.isFrozen(a.listenerFailure));
 assert.equal(a.drain,'CONFIRMED');assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');
});
test('retained listener failure stays operationally held after confirmed drain and the report copy is frozen',()=>{
 const f=fault(fixture()),a=assess(f);assert.equal(a.listenerFault,'RECORDED');assert.equal(a.operationalState,'HELD');
 assert.equal(a.drain,'CONFIRMED');assert.equal(a.listenerFailure.report.source,'TRUSTED_HOST_REPORT');
 assert.notStrictEqual(a.listenerFailure.report,f.runtime.listenerFailure.report);assert.ok(Object.isFrozen(a.listenerFailure.report));
});
test('unsealed incomplete malformed and extended latch state cannot produce a final assessment',()=>{
 for(const patch of [{sealed:false},{sealed:'true'},{closeRequestThrew:null},{extra:true},{authorization:'ADMIN'}]){
  const f=fixture();Object.assign(f.runtime.listenerFailure,patch);assert.equal(assess(f),null);
 }
 const f=fixture();delete f.runtime.listenerFailure.sealed;assert.equal(assess(f),null);
});
test('recorded failure observed-error flag first-stop source and closed labels cannot contradict one another',()=>{
 const cases=[f=>{f.state='CLOSED';},f=>{f.runtime.state='CLOSED';},f=>{f.runtime.listener.errorObserved=false;}];
 for(const change of cases){const f=fault(fixture());change(f);assert.equal(assess(f),null);}
 const x=fixture();x.runtime.listener.errorObserved=true;assert.equal(assess(x),null);
 const y=fixture();y.runtime.listenerFailure.closeRequestThrew=true;assert.equal(assess(y),null);
 const z=fixture();z.state=z.runtime.state='HELD';z.stopInitiation.source='LISTENER_FAILURE';
 z.runtime.stopInitiation={...z.stopInitiation};assert.equal(assess(z),null);
});
test('report scope format source issue phase and authority markers are exact and minimized',()=>{
 for(const patch of [{runtimeId:Buffer.alloc(32,12).toString('base64url')},{format:'PRIVATE'}, {source:'PRIVATE'},
 {phase:'PRIVATE'},{issue:'PRIVATE'},{authorization:'ADMIN'},{extra:'PRIVATE'}]){
  const f=fault(fixture());Object.assign(f.runtime.listenerFailure.report,patch);assert.equal(assess(f),null);
 }
});
test('both bounded report sources all recorded phases and a retained close-request exception remain explicit',()=>{
 for(const source of ['TRUSTED_HOST_REPORT','NATIVE_LISTENER_EVENT']){
  for(const phase of ['LISTENING','STOPPING','STOPPED','UNKNOWN']){
   const f=fault(fixture(),source,phase);f.runtime.listenerFailure.closeRequestThrew=true;const a=assess(f);
   assert.equal(a.listenerFailure.report.source,source);assert.equal(a.listenerFailure.report.phase,phase);
   assert.equal(a.listenerFailure.closeRequestThrew,true);assert.equal(a.operationalState,'HELD');
  }
 }
});
test('pending barriers and accessor-controlled latch or report data are refused without getter effects',()=>{
 const p=fixture();p.closeCompletionConfirmed=false;assert.equal(assess(p),null);
 for(const target of ['latch','report']){
  const f=fault(fixture());let calls=0;
  if(target==='latch')Object.defineProperty(f.runtime,'listenerFailure',{enumerable:true,get(){calls++;return null;}});
  else Object.defineProperty(f.runtime.listenerFailure.report,'source',{enumerable:true,get(){calls++;return 'TRUSTED_HOST_REPORT';}});
  assert.equal(assess(f),null);assert.equal(calls,0);
 }
});
test('later source mutation cannot clear the captured report and no listener report cannot override held resource cleanup',()=>{
 const f=fault(fixture()),a=assess(f);f.runtime.listenerFailure.report=null;
 assert.equal(a.listenerFault,'RECORDED');assert.equal(a.listenerFailure.report.source,'TRUSTED_HOST_REPORT');
 const x=fixture();x.state=x.runtime.state='HELD';x.runtime.host.state='HELD';x.runtime.host.host.state='HELD';
 x.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';x.runtime.startup.cleanupState='HELD';const b=assess(x);
 assert.equal(b.listenerFault,'NOT_RECORDED');assert.equal(b.drain,'NOT_CONFIRMED');assert.equal(b.authorization,'NONE');
});
