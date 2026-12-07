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
import {createHash} from 'node:crypto';
import {createRioClosureEvidenceV334 as create,verifyRioClosureEvidenceV334 as verify} from '../rio-closure-evidence-v334.mjs';
const digest=text=>createHash('sha256').update(text).digest('hex');
const exportOf=f=>create({snapshot:f,assessment:assess(f)});
const replay=x=>verify({recordJson:x.recordJson,expectedSha256:x.sha256});
import {createRioClosureReferenceV335 as createReference,verifyRioClosureReferenceV335 as verifyReference} from '../rio-closure-reference-v335.mjs';
const contextId=Buffer.alloc(32,21).toString('base64url'),otherContext=Buffer.alloc(32,22).toString('base64url');
const referenceOf=(x,context=contextId)=>createReference({recordJson:x.recordJson,expectedSha256:x.sha256,contextId:context});
const checked=(x,r,context=contextId)=>verifyReference({recordJson:x.recordJson,reference:r,expectedContextId:context});
function otherRuntime(){
 const f=fixture(),next=Buffer.alloc(32,12).toString('base64url');
 f.runtimeId=f.runtime.runtimeId=next;
 for(const x of [f.stopInitiation,f.stopBudget,f.deadline,f.runtime.stopInitiation,f.runtime.issuerReads,f.runtime.binding,f.runtime.listenerFailure])x.runtimeId=next;
 return exportOf(f);
}
test('a frozen separately retained reference roundtrips and binds context runtime origin pin and complete disposition',()=>{
 const x=exportOf(fixture()),r=referenceOf(x),v=checked(x,JSON.parse(JSON.stringify(r)));
 assert.ok(Object.isFrozen(r));assert.equal(v.result,'PASS');assert.equal(v.contextMatched,true);assert.equal(v.referenceMatched,true);
 assert.equal(v.runtimeId,x.runtimeId);assert.equal(v.reference.recordSha256,x.sha256);assert.deepEqual(v.evidence.assessment,assess(fixture()));
 assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');assert.equal(v.authorization,'NONE');assert.equal(v.productionReady,false);
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.reference));assert.ok(Object.isFrozen(v.evidence.assessment));
});
test('a valid reference from another caller context cannot satisfy the independently expected context',()=>{
 const x=exportOf(fixture()),r=referenceOf(x,otherContext);assert.equal(checked(x,r).issue,'CONTEXT_MISMATCH');
 assert.equal(checked(x,r,otherContext).result,'PASS');
 for(const bad of ['',null,'A'.repeat(42)+'B'])assert.equal(checked(x,r,bad).issue,'CONFIGURATION_INVALID');
});
test('another fully valid runtime record cannot replace the referenced record',()=>{
 const x=exportOf(fixture()),foreign=otherRuntime(),r=referenceOf(x);
 assert.equal(replay(foreign).result,'PASS');assert.notEqual(foreign.runtimeId,x.runtimeId);
 const v=checked(foreign,r);assert.equal(v.issue,'EVIDENCE_REFUSED');assert.equal(v.evidenceIssue,'PIN_MISMATCH');
});
test('changing only the pin cannot redirect an existing reference to a different runtime',()=>{
 const x=exportOf(fixture()),foreign=otherRuntime(),r={...referenceOf(x),recordSha256:foreign.sha256};
 assert.equal(checked(foreign,r).issue,'SCOPE_MISMATCH');
 const wrong={...referenceOf(x),runtimeId:foreign.runtimeId};assert.equal(checked(x,wrong).issue,'SCOPE_MISMATCH');
});
test('expected origin and operational startup and drain dispositions are enforced after evidence replay',()=>{
 const x=exportOf(fixture()),r=referenceOf(x);
 for(const patch of [{origin:'https://127.0.0.1:3334'},{expectedOperationalState:'HELD'},
  {expectedStartupOutcome:'FAILED'},{expectedDrain:'NOT_CONFIRMED'}])assert.equal(checked(x,{...r,...patch}).issue,'SCOPE_MISMATCH');
 for(const patch of [{origin:'http://127.0.0.1:3333'},{origin:'https://localhost:3333'},
  {assessmentFormat:'OTHER'},{expectedDrain:'APPROVED'},{authorization:'ADMIN'},{sourceAuthenticity:'VERIFIED'}])
  assert.equal(checked(x,{...r,...patch}).issue,'REFERENCE_INVALID');
});
test('missing extra malformed and accessor-controlled reference or configuration data is refused without getter effects',()=>{
 const x=exportOf(fixture()),r=referenceOf(x);let calls=0;
 const a={...r};Object.defineProperty(a,'recordSha256',{enumerable:true,get(){calls++;return x.sha256;}});
 assert.equal(checked(x,a).issue,'REFERENCE_INVALID');assert.equal(calls,0);
 assert.equal(checked(x,{...r,extra:1}).issue,'REFERENCE_INVALID');const missing={...r};delete missing.runtimeId;
 assert.equal(checked(x,missing).issue,'REFERENCE_INVALID');
 const config={recordJson:x.recordJson,reference:r};Object.defineProperty(config,'expectedContextId',{enumerable:true,get(){calls++;return contextId;}});
 assert.equal(verifyReference(config).issue,'CONFIGURATION_INVALID');assert.equal(calls,0);
 assert.equal(createReference({recordJson:x.recordJson,expectedSha256:'0'.repeat(64),contextId}),null);
});
test('later reference mutation cannot rewrite the captured verification result',()=>{
 const x=exportOf(fixture()),input={...referenceOf(x)},v=checked(x,input);
 input.contextId=otherContext;input.recordSha256='0'.repeat(64);input.expectedDrain='NOT_CONFIRMED';
 assert.equal(v.reference.contextId,contextId);assert.equal(v.reference.recordSha256,x.sha256);assert.equal(v.reference.expectedDrain,'CONFIRMED');
 assert.equal(checked(x,input).result,'REFUSED');
});
test('read-only reference replay preserves held cleanup and does not authenticate or consume a context',()=>{
 const f=fixture();f.state=f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.startup.cleanupState='HELD';const x=exportOf(f),r=referenceOf(x);
 for(let i=0;i<2;i++){const v=checked(x,r);assert.equal(v.result,'PASS');assert.equal(v.evidence.assessment.drain,'NOT_CONFIRMED');assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');}
 const another=otherRuntime(),replacement=referenceOf(another);assert.equal(checked(another,replacement).result,'PASS');
 assert.equal(checked(another,r).result,'REFUSED');
});
