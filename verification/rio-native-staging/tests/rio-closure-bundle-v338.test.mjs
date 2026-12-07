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
import {createRioClosureBundleV338 as createBundle,verifyRioClosureBundleV338 as verifyBundle} from '../rio-closure-bundle-v338.mjs';
const bundleOf=entries=>createBundle({setId,entries});
const replayBundle=(b,expected=setId,pin=b.bundleSha256)=>verifyBundle({bundleJson:b.bundleJson,expectedBundleSha256:pin,expectedSetId:expected});
const altered=(b,fn)=>{const parsed=JSON.parse(b.bundleJson);fn(parsed);const bundleJson=JSON.stringify(parsed);return {...b,bundleJson,bundleSha256:digest(bundleJson)};};
const rejectBundle=(v,issue,setIssue=null)=>{assert.equal(v.result,'REFUSED');assert.equal(v.issue,issue);assert.equal(v.setIssue,setIssue);assert.equal(Object.hasOwn(v,'setVerification'),false);assert.equal(Object.hasOwn(v,'members'),false);assert.ok(Object.isFrozen(v));};
test('portable bundle carries exact record and reference bytes and replays the complete frozen set',()=>{
 const rows=[sample(1),sample(2)],b=bundleOf(rows),v=replayBundle(b),parsed=JSON.parse(b.bundleJson);
 assert.equal(v.result,'PASS');assert.equal(v.count,2);assert.equal(v.setVerification.membershipMatched,true);
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.setVerification));assert.ok(Object.isFrozen(v.setVerification.members));
 assert.ok(Object.isFrozen(b));assert.equal(b.bundleSha256,digest(b.bundleJson));assert.equal(bundleOf(rows).bundleJson,b.bundleJson);
 assert.deepEqual(parsed.entries,rows.map(({recordJson,referenceJson})=>({recordJson,referenceJson})));
 assert.equal(parsed.manifestJson,setOf(rows).manifestJson);assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');
});
test('truncated mutated and coherently replaced bundles cannot satisfy the original caller pin',()=>{
 const rows=[sample(1),sample(2)],b=bundleOf(rows),replacement=bundleOf(rows.slice().reverse());
 for(const bundleJson of [b.bundleJson.slice(0,-1),b.bundleJson+' ',replacement.bundleJson]){
  rejectBundle(verifyBundle({bundleJson,expectedBundleSha256:b.bundleSha256,expectedSetId:setId}),'BUNDLE_PIN_MISMATCH');
 }
 assert.equal(replayBundle(replacement).result,'PASS');
});
test('independently expected set identity is required even with matching bundle bytes',()=>{
 const b=bundleOf([sample(1)]);rejectBundle(replayBundle(b,otherSetId),'SET_REFUSED','SET_MISMATCH');
});
test('canonical outer format rejects extra duplicate reordered keys and malformed rows even with matching hashes',()=>{
 const b=bundleOf([sample(1)]),parsed=JSON.parse(b.bundleJson);
 const texts=[' '+b.bundleJson,b.bundleJson.replace('{"entries":','{"format":"rio-closure-bundle-v338","entries":'),
 JSON.stringify({format:parsed.format,entries:parsed.entries,manifestJson:parsed.manifestJson}),'{',
 altered(b,x=>x.extra=true).bundleJson,altered(b,x=>x.entries[0].extra=true).bundleJson,
 altered(b,x=>x.entries[0].recordJson={}).bundleJson,altered(b,x=>x.entries=[]).bundleJson,
 altered(b,x=>x.entries=Array(33).fill(x.entries[0])).bundleJson,altered(b,x=>x.format='other').bundleJson];
 for(const bundleJson of texts)rejectBundle(verifyBundle({bundleJson,expectedBundleSha256:digest(bundleJson),expectedSetId:setId}),'BUNDLE_INVALID');
});
test('embedded manifest still requires canonical shape count and version',()=>{
 const b=bundleOf([sample(1)]);
 rejectBundle(replayBundle(altered(b,x=>x.manifestJson=' '+x.manifestJson)),'SET_REFUSED','MANIFEST_INVALID');
 rejectBundle(replayBundle(altered(b,x=>x.manifestJson=x.manifestJson.replace('"count":1','"count":2'))),'SET_REFUSED','MANIFEST_INVALID');
 for(const manifestJson of ['{}','null','{'])rejectBundle(replayBundle(altered(b,x=>x.manifestJson=manifestJson)),'BUNDLE_INVALID');
});
test('missing duplicated reordered or altered member bytes refuse the whole bundle without a successful prefix',()=>{
 const b=bundleOf([sample(1),sample(2)]);
 rejectBundle(replayBundle(altered(b,x=>x.entries.pop())),'BUNDLE_INVALID');
 for(const change of [x=>x.entries[1]=x.entries[0],x=>x.entries.reverse(),x=>x.entries[1].recordJson=x.entries[0].recordJson]){
  const v=replayBundle(altered(b,change));rejectBundle(v,'SET_REFUSED','MEMBER_REFUSED');
 }
 const bad=[sample(1),sample(2)];bad[1].recordJson=bad[0].recordJson;assert.equal(bundleOf(bad),null);
});
test('bounded UTF-8 bytes and entry count apply before full member replay',()=>{
 const b=bundleOf([sample(1)]),c={expectedSetId:setId,expectedBundleSha256:'a'.repeat(64)};
 rejectBundle(verifyBundle({...c,bundleJson:'x'.repeat(2097153)}),'CONFIGURATION_INVALID');
 rejectBundle(verifyBundle({...c,bundleJson:'😀'.repeat(524289)}),'CONFIGURATION_INVALID');
 const exact='x'.repeat(2097152);rejectBundle(verifyBundle({...c,bundleJson:exact,expectedBundleSha256:digest(exact)}),'BUNDLE_INVALID');
 rejectBundle(replayBundle(altered(b,x=>x.entries[0].recordJson='x'.repeat(1048577))),'BUNDLE_INVALID');
 assert.equal(bundleOf([]),null);assert.equal(bundleOf(Array(33).fill(sample(1))),null);
 const rows=Array.from({length:32},(_,i)=>sample(i+1)),max=bundleOf(rows);assert.equal(replayBundle(max).count,32);
});
test('selected accessors symbols and sparse arrays cannot trigger getter effects or change captured creator inputs',()=>{
 const row=sample(1),b=bundleOf([row]);let calls=0;
 const c={setId,entries:[row]};Object.defineProperty(c,'entries',{enumerable:true,get(){calls++;return [row];}});
 assert.equal(createBundle(c),null);const e={...row};Object.defineProperty(e,'recordJson',{enumerable:true,get(){calls++;return row.recordJson;}});
 assert.equal(bundleOf([e]),null);const list=[row];Object.defineProperty(list,'0',{enumerable:true,get(){calls++;return row;}});
 assert.equal(bundleOf(list),null);assert.equal(bundleOf(new Array(1)),null);const extra=[row];extra.surprise=true;assert.equal(bundleOf(extra),null);
 assert.equal(createBundle({setId,entries:[row],[Symbol('extra')]:true}),null);
 const input={bundleJson:b.bundleJson,expectedBundleSha256:b.bundleSha256,expectedSetId:setId};
 Object.defineProperty(input,'bundleJson',{enumerable:true,get(){calls++;return b.bundleJson;}});
 rejectBundle(verifyBundle(input),'CONFIGURATION_INVALID');assert.equal(calls,0);
});
test('later caller mutation cannot rewrite the captured bundle or verified members',()=>{
 const rows=[sample(1),sample(2)],b=bundleOf(rows),v=replayBundle(b),original=v.setVerification.members[0].runtimeId;
 rows[0].recordJson=rows[1].recordJson;rows.reverse();assert.equal(v.setVerification.members[0].runtimeId,original);
 assert.equal(replayBundle(b).result,'PASS');assert.equal(b.bundleSha256,digest(b.bundleJson));
});
test('held member findings survive repeated portable replay without authority or consuming the bundle',()=>{
 const b=bundleOf([sample(1,true)]);
 for(let i=0;i<2;i++){const v=replayBundle(b);assert.equal(v.result,'PASS');
  assert.equal(v.setVerification.members[0].referenceVerification.evidence.assessment.drain,'NOT_CONFIRMED');
  assert.equal(v.acceptance,'HOLD');assert.equal(v.authorization,'NONE');assert.equal(v.productionReady,false);
 }
});
