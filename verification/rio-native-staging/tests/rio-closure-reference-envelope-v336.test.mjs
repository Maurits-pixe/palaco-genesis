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
import {createRioClosureReferenceEnvelopeV336 as createEnvelope,verifyRioClosureReferenceEnvelopeV336 as verifyEnvelope} from '../rio-closure-reference-envelope-v336.mjs';
const wrapped=(x,r=referenceOf(x))=>createEnvelope({recordJson:x.recordJson,reference:r,expectedContextId:contextId});
const verifyWrapped=(x,e,pin=e.referenceSha256,ctx=contextId)=>verifyEnvelope({recordJson:x.recordJson,referenceJson:e.referenceJson,expectedReferenceSha256:pin,expectedContextId:ctx});
test('canonical reference envelope is frozen deterministic separately pinned and fully reverified',()=>{
 const x=exportOf(fixture()),r=referenceOf(x),e=wrapped(x,r),v=verifyWrapped(x,e);
 assert.ok(Object.isFrozen(e));assert.ok(Object.isFrozen(v));assert.equal(v.result,'PASS');assert.equal(v.referencePinMatched,true);
 assert.equal(e.referenceSha256,digest(e.referenceJson));assert.equal(wrapped(x,r).referenceJson,e.referenceJson);
 assert.deepEqual(v.referenceVerification.evidence.assessment,assess(fixture()));assert.equal(v.authorization,'NONE');
 assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');assert.equal(v.productionReady,false);
});
test('changed reference bytes cannot satisfy the originally retained reference pin',()=>{
 const x=exportOf(fixture()),e=wrapped(x),changed={...e,referenceJson:e.referenceJson.replace('"expectedDrain":"CONFIRMED"','"expectedDrain":"NOT_CONFIRMED"')};
 assert.notEqual(changed.referenceJson,e.referenceJson);assert.equal(verifyWrapped(x,changed).issue,'REFERENCE_PIN_MISMATCH');
 for(const pin of ['',null,'A'.repeat(64)])assert.equal(verifyWrapped(x,e,pin).issue,'CONFIGURATION_INVALID');
});
test('coherent replacement of record and caller reference is blocked by the original envelope pin',()=>{
 const x=exportOf(fixture()),e=wrapped(x),foreign=otherRuntime(),r=referenceOf(foreign),replacement=wrapped(foreign,r);
 assert.equal(checked(foreign,r).result,'PASS');assert.equal(verifyWrapped(foreign,replacement,e.referenceSha256).issue,'REFERENCE_PIN_MISMATCH');
});
test('correct envelope pin still requires the intended record and independently expected context',()=>{
 const x=exportOf(fixture()),e=wrapped(x),foreign=otherRuntime();
 const badRecord=verifyWrapped(foreign,e);assert.equal(badRecord.issue,'REFERENCE_REFUSED');
 assert.equal(badRecord.referenceIssue,'EVIDENCE_REFUSED');assert.equal(badRecord.evidenceIssue,'PIN_MISMATCH');
 const badContext=verifyWrapped(x,e,e.referenceSha256,otherContext);assert.equal(badContext.issue,'REFERENCE_REFUSED');
 assert.equal(badContext.referenceIssue,'CONTEXT_MISMATCH');
});
test('noncanonical duplicate extended wrong-format and oversized envelopes are refused even with matching hashes',()=>{
 const x=exportOf(fixture()),e=wrapped(x);
 for(const text of [' '+e.referenceJson,e.referenceJson.replace('{"format":','{"extra":true,"format":'),
 e.referenceJson.replace('"format":"rio-closure-reference-envelope-v336"','"format":"rio-closure-reference-envelope-v336","format":"rio-closure-reference-envelope-v336"'),
 e.referenceJson.replace('"format":"rio-closure-reference-envelope-v336"','"format":"OTHER"')]){
  assert.notEqual(text,e.referenceJson);assert.equal(verifyWrapped(x,{...e,referenceJson:text},digest(text)).issue,'ENVELOPE_INVALID');
 }
 const text=' '.repeat(8193);assert.equal(verifyWrapped(x,{...e,referenceJson:text},digest(text)).issue,'CONFIGURATION_INVALID');
});
test('configuration and input reference accessors are refused without executing getters',()=>{
 const x=exportOf(fixture()),r=referenceOf(x),e=wrapped(x);let calls=0;
 const ref={...r};Object.defineProperty(ref,'recordSha256',{enumerable:true,get(){calls++;return x.sha256;}});
 assert.equal(wrapped(x,ref),null);assert.equal(calls,0);
 const config={recordJson:x.recordJson,expectedReferenceSha256:e.referenceSha256,expectedContextId:contextId};
 Object.defineProperty(config,'referenceJson',{enumerable:true,get(){calls++;return e.referenceJson;}});
 assert.equal(verifyEnvelope(config).issue,'CONFIGURATION_INVALID');assert.equal(calls,0);
 assert.equal(createEnvelope({recordJson:x.recordJson,reference:r,expectedContextId:otherContext}),null);
});
test('a matching envelope hash cannot authorize malformed or elevated reference trust markers',()=>{
 const x=exportOf(fixture()),e=wrapped(x);
 for(const [from,to] of [['"sourceAuthenticity":"NOT_VERIFIED"','"sourceAuthenticity":"VERIFIED"'],['"authorization":"NONE"','"authorization":"ADMIN"']]){
  const text=e.referenceJson.replace(from,to),v=verifyWrapped(x,{...e,referenceJson:text},digest(text));
  assert.equal(v.issue,'REFERENCE_REFUSED');assert.equal(v.referenceIssue,'REFERENCE_INVALID');
 }
});
test('immutable envelopes replay without consumption while trusted-pin replacement remains outside source authentication',()=>{
 const f=fixture(),x=exportOf(f),r={...referenceOf(x)},e=wrapped(x,r);r.recordSha256='0'.repeat(64);
 for(let i=0;i<2;i++)assert.equal(verifyWrapped(x,e).result,'PASS');
 const foreign=otherRuntime(),replacement=wrapped(foreign);
 assert.equal(verifyWrapped(foreign,replacement).result,'PASS');assert.equal(verifyWrapped(foreign,replacement,e.referenceSha256).result,'REFUSED');
 assert.equal(verifyWrapped(foreign,replacement).sourceAuthenticity,'NOT_VERIFIED');
 assert.equal(verifyWrapped(x,e).referenceVerification.reference.recordSha256,x.sha256);
});
