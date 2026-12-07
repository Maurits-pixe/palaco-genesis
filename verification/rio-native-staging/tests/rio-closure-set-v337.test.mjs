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
import {createRioClosureSetV337 as createSet,verifyRioClosureSetV337 as verifySet} from '../rio-closure-set-v337.mjs';
const setId=Buffer.alloc(32,231).toString('base64url'),otherSetId=Buffer.alloc(32,232).toString('base64url');
function sample(tag,held=false,contextTag=tag+64){
 const f=fixture(),runtime=Buffer.alloc(32,tag).toString('base64url'),context=Buffer.alloc(32,contextTag).toString('base64url');
 f.runtimeId=f.runtime.runtimeId=runtime;
 for(const x of [f.stopInitiation,f.stopBudget,f.deadline,f.runtime.stopInitiation,f.runtime.issuerReads,f.runtime.binding,f.runtime.listenerFailure])x.runtimeId=runtime;
 if(held){f.state=f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.startup.cleanupState='HELD';}
 const x=exportOf(f),ref=referenceOf(x,context),e=createEnvelope({recordJson:x.recordJson,reference:ref,expectedContextId:context});
 return {recordJson:x.recordJson,referenceJson:e.referenceJson,expectedReferenceSha256:e.referenceSha256,expectedContextId:context};
}
const setOf=rows=>createSet({setId,entries:rows});
const replaySet=(rows,m,pin=m.manifestSha256,expected=setId)=>verifySet({entries:rows,manifestJson:m.manifestJson,expectedManifestSha256:pin,expectedSetId:expected});
test('ordered pinned set replays every member and freezes the complete all-member result',()=>{
 const rows=[sample(1),sample(2)],m=setOf(rows),v=replaySet(rows,m);
 assert.equal(v.result,'PASS');assert.equal(v.count,2);assert.equal(v.membershipMatched,true);
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.members));assert.ok(v.members.every(Object.isFrozen));
 assert.equal(m.manifestSha256,digest(m.manifestJson));assert.equal(setOf(rows).manifestJson,m.manifestJson);
 assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');assert.equal(v.authorization,'NONE');
});
test('missing additional reordered and duplicate members cannot satisfy the original set',()=>{
 const a=sample(1),b=sample(2),c=sample(3),m=setOf([a,b]);
 for(const rows of [[a],[a,b,c],[b,a]])assert.equal(replaySet(rows,m).issue,'MEMBERSHIP_MISMATCH');
 assert.equal(replaySet([a,a],m).issue,'DUPLICATE_MEMBER');assert.equal(setOf([a,a]),null);
 const sameContext=sample(2,false,65),sameRuntime=sample(1,false,66);
 for(const other of [sameContext,sameRuntime]){
  assert.equal(setOf([a,other]),null);assert.equal(replaySet([a,other],m).issue,'DUPLICATE_MEMBER');
 }
});
test('one refused member refuses the whole set without exposing partial successful members',()=>{
 const rows=[sample(1),sample(2)],m=setOf(rows),changed=[rows[0],{...rows[1],recordJson:rows[0].recordJson}];
 const v=replaySet(changed,m);assert.equal(v.issue,'MEMBER_REFUSED');assert.equal(v.memberIndex,1);
 assert.equal(v.memberIssue,'REFERENCE_REFUSED');assert.equal(Object.hasOwn(v,'members'),false);assert.equal(setOf(changed),null);
});
test('manifest bytes and independently expected set identity both remain binding',()=>{
 const rows=[sample(1),sample(2)],m=setOf(rows),reordered=setOf([rows[1],rows[0]]);
 assert.equal(replaySet([rows[1],rows[0]],reordered,m.manifestSha256).issue,'MANIFEST_PIN_MISMATCH');
 assert.equal(replaySet(rows,m,m.manifestSha256,otherSetId).issue,'SET_MISMATCH');
 assert.equal(replaySet([rows[1],rows[0]],reordered).result,'PASS');
});
test('noncanonical duplicate extended and inconsistent manifests are refused even with matching hashes',()=>{
 const rows=[sample(1)],m=setOf(rows);
 for(const text of [' '+m.manifestJson,m.manifestJson.replace('{"count":1','{"count":1,"count":1'),
 m.manifestJson.replace('{"count":1','{"extra":true,"count":1'),m.manifestJson.replace('"count":1','"count":2')]){
  assert.notEqual(text,m.manifestJson);assert.equal(replaySet(rows,{...m,manifestJson:text},digest(text)).issue,'MANIFEST_INVALID');
 }
});
test('accessor sparse extended and oversized input is refused without getter effects',()=>{
 const row=sample(1),m=setOf([row]);let calls=0;
 const getter={...row};Object.defineProperty(getter,'recordJson',{enumerable:true,get(){calls++;return row.recordJson;}});
 assert.equal(setOf([getter]),null);assert.equal(calls,0);
 const list=[row];Object.defineProperty(list,'0',{enumerable:true,get(){calls++;return row;}});
 assert.equal(setOf(list),null);assert.equal(calls,0);
 assert.equal(setOf(new Array(1)),null);const extra=[row];extra.private=1;assert.equal(setOf(extra),null);
 assert.equal(setOf(Array(33).fill(row)),null);
 const huge=[{...row,recordJson:'x'.repeat(1048577)}];assert.equal(replaySet(huge,m).issue,'CONFIGURATION_INVALID');
});
test('later input mutation cannot rewrite the pinned manifest or completed verification',()=>{
 const a=sample(1),b=sample(2),rows=[a,b],m=setOf(rows),v=replaySet(rows,m),first=v.members[0].runtimeId;
 a.recordJson=b.recordJson;rows.reverse();assert.equal(v.members[0].runtimeId,first);assert.equal(v.count,2);
 assert.equal(m.manifestSha256,digest(m.manifestJson));assert.equal(replaySet(rows,m).result,'REFUSED');
});
test('one through thirty-two bounded members and held dispositions replay without granting authority or consuming the set',()=>{
 const one=[sample(1,true)],m=setOf(one);for(let i=0;i<2;i++){
  const v=replaySet(one,m);assert.equal(v.result,'PASS');assert.equal(v.members[0].referenceVerification.evidence.assessment.drain,'NOT_CONFIRMED');
  assert.equal(v.authorization,'NONE');assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');
 }
 const max=Array.from({length:32},(_,i)=>sample(i+1)),manifest=setOf(max);
 assert.equal(manifest.count,32);assert.equal(replaySet(max,manifest).result,'PASS');
});
