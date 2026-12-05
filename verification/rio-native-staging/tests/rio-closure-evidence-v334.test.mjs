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
test('canonical bounded evidence roundtrips through recomputation with explicit source-authentication limits',()=>{
 const f=fixture(),x=exportOf(f),v=replay(x);assert.equal(v.result,'PASS');assert.equal(v.recomputed,true);
 assert.equal(v.pinMatch,true);assert.deepEqual(v.assessment,assess(f));assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');
 assert.equal(v.authorization,'NONE');assert.equal(v.productionReady,false);assert.ok(Object.isFrozen(x));assert.ok(Object.isFrozen(v));
 assert.equal(exportOf(f).recordJson,x.recordJson);assert.equal(digest(x.recordJson),x.sha256);
});
test('an original separately retained pin rejects modified bytes and invalid or missing pins are refused',()=>{
 const x=exportOf(fixture()),changed=x.recordJson.replace('"drain":"CONFIRMED"','"drain":"NOT_CONFIRMED"');
 assert.notEqual(changed,x.recordJson);assert.equal(verify({recordJson:changed,expectedSha256:x.sha256}).issue,'PIN_MISMATCH');
 for(const pin of [null,'','A'.repeat(64),'0'.repeat(63)])assert.equal(verify({recordJson:x.recordJson,expectedSha256:pin}).result,'REFUSED');
 assert.equal(verify({recordJson:x.recordJson}).result,'REFUSED');
});
test('a matching hash cannot make a forged assessment or contradictory source reproducible',()=>{
 const x=exportOf(fixture()),claim=x.recordJson.replace('"drain":"CONFIRMED"','"drain":"NOT_CONFIRMED"');
 assert.equal(verify({recordJson:claim,expectedSha256:digest(claim)}).issue,'ASSESSMENT_MISMATCH');
 const at=x.recordJson.lastIndexOf('"ownerStopRequested":true'),source=x.recordJson.slice(0,at)+x.recordJson.slice(at).replace('"ownerStopRequested":true','"ownerStopRequested":false');
 assert.equal(verify({recordJson:source,expectedSha256:digest(source)}).issue,'ASSESSMENT_MISMATCH');
});
test('a later owner observation cannot be paired with the original assessment-time snapshot',()=>{
 const f=earlierBindFailure(),a=assess(f),x=create({snapshot:f,assessment:a});assert.equal(replay(x).result,'PASS');
 f.ownerStopRequested=true;assert.equal(create({snapshot:f,assessment:a}),null);
 assert.equal(replay(x).assessment.shutdownContext.ownerStopRequested,false);
});
test('noncanonical duplicate extended or wrong-runtime records are refused even with matching supplied hashes',()=>{
 const x=exportOf(fixture());
 for(const text of [' '+x.recordJson,x.recordJson.replace('"format":"rio-closure-evidence-record-v334"','"format":"rio-closure-evidence-record-v334","format":"rio-closure-evidence-record-v334"'),
 x.recordJson.replace('{"assessment":','{"extra":true,"assessment":'),
 x.recordJson.replace('"runtimeId":'+JSON.stringify(id)+',"snapshot":','"runtimeId":'+JSON.stringify(Buffer.alloc(32,12).toString('base64url'))+',"snapshot":')]){
  assert.notEqual(text,x.recordJson);assert.equal(verify({recordJson:text,expectedSha256:digest(text)}).result,'REFUSED');
 }
});
test('ignored diagnostics are omitted and selected status claim or configuration getters never execute',()=>{
 const f=fixture();let calls=0;Object.defineProperty(f,'privateDiagnostic',{enumerable:true,get(){calls++;return 'PRIVATE_PAYLOAD';}});
 const x=exportOf(f);assert.equal(calls,0);assert.equal(x.recordJson.includes('privateDiagnostic'),false);
 const a=assess(f);Object.defineProperty(f,'state',{enumerable:true,get(){calls++;return 'CLOSED';}});
 assert.equal(create({snapshot:f,assessment:a}),null);assert.equal(calls,0);
 const config={recordJson:x.recordJson};Object.defineProperty(config,'expectedSha256',{enumerable:true,get(){calls++;return x.sha256;}});
 assert.equal(verify(config).result,'REFUSED');assert.equal(calls,0);
 const claim={...a};Object.defineProperty(claim,'drain',{enumerable:true,get(){calls++;return 'CONFIRMED';}});
 assert.equal(create({snapshot:fixture(),assessment:claim}),null);assert.equal(calls,0);
});
test('cycles unsupported values serializer hooks oversized input and pending source are bounded and refused',()=>{
 const f=fixture(),a=assess(f),cycle={...a};cycle.loop=cycle;assert.equal(create({snapshot:f,assessment:cycle}),null);
 let hooks=0;const hooked={...a,toJSON(){hooks++;return a;}};assert.equal(create({snapshot:f,assessment:hooked}),null);assert.equal(hooks,0);
 for(const value of [NaN,Infinity,BigInt(1),()=>null])assert.equal(create({snapshot:f,assessment:{...a,extra:value}}),null);
 const huge=' '.repeat(65537);assert.equal(verify({recordJson:huge,expectedSha256:digest(huge)}).result,'REFUSED');
 f.closeCompletionConfirmed=false;assert.equal(exportOf(f),null);
});
test('held cleanup remains unconfirmed and pin selection remains an explicit trust boundary',()=>{
 const f=fixture(),original=exportOf(f);f.state=f.runtime.state='HELD';f.runtime.host.state='HELD';f.runtime.host.host.state='HELD';
 f.runtime.host.host.hostResourceRelease='NOT_CONFIRMED';f.runtime.startup.cleanupState='HELD';
 const held=exportOf(f),v=replay(held);assert.equal(v.result,'PASS');assert.equal(v.assessment.drain,'NOT_CONFIRMED');
 assert.equal(v.assessment.operationalState,'HELD');assert.equal(verify({recordJson:held.recordJson,expectedSha256:original.sha256}).issue,'PIN_MISMATCH');
 assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');assert.equal(replay(original).assessment.drain,'CONFIRMED');
});
