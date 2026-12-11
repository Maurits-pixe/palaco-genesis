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
import {generateKeyPairSync,sign} from 'node:crypto';
import {createRioClosureAttestationStatementV339 as statementOf,verifyRioClosureAttestationV339 as verifyAttestation,RIO_CLOSURE_ATTESTATION_DOMAIN_V339 as DOMAIN} from '../rio-closure-attestation-v339.mjs';
const pairOf=()=>generateKeyPairSync('ed25519');
function signedOf(rows=[sample(1),sample(2)],pair=pairOf()){
 const bundle=bundleOf(rows),der=pair.publicKey.export({format:'der',type:'spki'}),fingerprint=digest(der);
 const claim=statementOf({bundleSha256:bundle.bundleSha256,setId,signerSpkiSha256:fingerprint});
 const input={bundleJson:bundle.bundleJson,expectedBundleSha256:bundle.bundleSha256,expectedSetId:setId,
  attestationJson:claim.attestationJson,signatureBase64url:sign(null,Buffer.from(DOMAIN+claim.attestationJson),pair.privateKey).toString('base64url'),
  publicKeySpkiBase64url:der.toString('base64url'),expectedSignerSpkiSha256:fingerprint};
 return {bundle,pair,input};
}
const resign=(input,pair,attestationJson,domain=DOMAIN)=>({...input,attestationJson,
 signatureBase64url:sign(null,Buffer.from(domain+attestationJson),pair.privateKey).toString('base64url')});
const refuse=(v,issue)=>{assert.equal(v.result,'REFUSED');assert.equal(v.issue,issue);
 assert.equal(v.signatureVerification,'NOT_ESTABLISHED');assert.equal(Object.hasOwn(v,'bundleVerification'),false);
 assert.equal(Object.hasOwn(v,'members'),false);assert.ok(Object.isFrozen(v));};
import {createRioClosureSignerPolicyV340 as createPolicy,verifyRioClosureSignerPolicyV340 as verifyPolicy} from '../rio-closure-signer-policy-v340.mjs';
const policyId=Buffer.alloc(32,241).toString('base64url'),otherPolicyId=Buffer.alloc(32,242).toString('base64url');
const policyOf=(input,state='ACTIVE',revision=4,scope=input.expectedSetId,signers=[{signerSpkiSha256:input.expectedSignerSpkiSha256,state}])=>
 createPolicy({policyId,revision,setId:scope,signers});
const gated=(input,p,extra={})=>verifyPolicy({attestation:input,policyJson:p.policyJson,expectedPolicySha256:p.policySha256,expectedPolicyId:policyId,minimumPolicyRevision:4,...extra});
const refusedPolicy=(v,issue)=>{assert.equal(v.result,'REFUSED');assert.equal(v.issue,issue);assert.equal(v.signatureVerification,'NOT_ESTABLISHED');
 assert.equal(Object.hasOwn(v,'attestationVerification'),false);assert.equal(Object.hasOwn(v,'members'),false);assert.ok(Object.isFrozen(v));};
const alterPolicy=(p,fn)=>{const parsed=JSON.parse(p.policyJson);fn(parsed);const policyJson=JSON.stringify(parsed);return {...p,policyJson,policySha256:digest(policyJson)};};
test('active externally pinned policy replays the full signed bundle with frozen non-authorizing results',()=>{
 const {input}=signedOf(),p=policyOf(input),v=gated(input,p);assert.equal(v.result,'PASS');assert.equal(v.count,2);
 assert.equal(v.policyRevision,4);assert.equal(v.policyId,policyId);assert.equal(v.policyDecision,'ALLOWED_BY_CALLER_SNAPSHOT');
 assert.equal(v.signatureVerification,'VALID');assert.equal(v.policyAuthenticity,'NOT_VERIFIED');assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');
 assert.equal(v.authorization,'NONE');assert.equal(v.acceptance,'HOLD');assert.equal(v.productionReady,false);
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.attestationVerification));assert.ok(Object.isFrozen(v.attestationVerification.bundleVerification.setVerification.members));
 assert.ok(Object.isFrozen(p));assert.equal(p.policySha256,digest(p.policyJson));
});
test('a revoked signer is refused even when its detached signature is mathematically valid',()=>{
 const {input}=signedOf();assert.equal(verifyAttestation(input).result,'PASS');refusedPolicy(gated(input,policyOf(input,'REVOKED')),'SIGNER_REVOKED');
});
test('a signer absent from the complete pinned list is refused',()=>{
 const {input}=signedOf(),other='0'.repeat(64);assert.notEqual(other,input.expectedSignerSpkiSha256);
 refusedPolicy(gated(input,policyOf(input,'ACTIVE',4,setId,[{signerSpkiSha256:other,state:'ACTIVE'}])),'SIGNER_NOT_LISTED');
});
test('policy bytes independent identity and caller minimum revision each remain binding',()=>{
 const {input}=signedOf(),p=policyOf(input),changed=policyOf(input,'REVOKED');
 refusedPolicy(gated(input,changed,{expectedPolicySha256:p.policySha256}),'POLICY_PIN_MISMATCH');
 refusedPolicy(gated(input,p,{expectedPolicyId:otherPolicyId}),'POLICY_ID_MISMATCH');
 refusedPolicy(gated(input,policyOf(input,'ACTIVE',3)),'POLICY_ROLLBACK');
 assert.equal(gated(input,p,{minimumPolicyRevision:3}).result,'PASS');
});
test('policy set scope must equal the independently expected attestation set',()=>{
 const {input}=signedOf();refusedPolicy(gated(input,policyOf(input,'ACTIVE',4,otherSetId)),'POLICY_SCOPE_MISMATCH');
});
test('noncanonical duplicate extra wrong-version unordered and malformed policy text is refused with matching hashes',()=>{
 const {input}=signedOf(),p=policyOf(input),x=JSON.parse(p.policyJson);
 const texts=[' '+p.policyJson,p.policyJson.replace('{"format":','{"extra":true,"format":'),
 p.policyJson.replace('{"format":','{"format":"'+x.format+'","format":'),p.policyJson.replace('policy-v340','policy-v339'),
 JSON.stringify({policyId:x.policyId,format:x.format,revision:x.revision,setId:x.setId,signers:x.signers}),
 alterPolicy(p,s=>s.signers[0].extra=true).policyJson,alterPolicy(p,s=>s.signers[0].state='UNKNOWN').policyJson,'null','{'];
 for(const policyJson of texts)refusedPolicy(gated(input,{...p,policyJson,policySha256:digest(policyJson)}),'POLICY_INVALID');
 const two=policyOf(input,'ACTIVE',4,setId,[{signerSpkiSha256:'0'.repeat(64),state:'REVOKED'},{signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'}]);
 refusedPolicy(gated(input,alterPolicy(two,s=>s.signers.reverse())),'POLICY_INVALID');
});
test('duplicate signer pins cannot override or erase revoked state',()=>{
 const {input}=signedOf(),p=policyOf(input),s={signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'};
 assert.equal(policyOf(input,'ACTIVE',4,setId,[s,{...s,state:'REVOKED'}]),null);
 for(const state of ['ACTIVE','REVOKED'])refusedPolicy(gated(input,alterPolicy(p,x=>x.signers.push({...x.signers[0],state}))),'POLICY_INVALID');
});
test('bounded dense one-through-sixty-four signer data safe revision numbers and UTF-8 byte caps are enforced',()=>{
 const {input}=signedOf(),p=policyOf(input),many=Array.from({length:63},(_,i)=>({signerSpkiSha256:i.toString(16).padStart(64,'0'),state:'REVOKED'}));
 many.push({signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'});const max=policyOf(input,'ACTIVE',4,setId,many);assert.equal(max.signerCount,64);assert.equal(gated(input,max).result,'PASS');
 assert.equal(policyOf(input,'ACTIVE',4,setId,[...many,{signerSpkiSha256:'f'.repeat(64),state:'ACTIVE'}]),null);
 assert.equal(policyOf(input,'ACTIVE',4,setId,[]),null);
 for(const minimumPolicyRevision of [0,-1,1.5,Number.MAX_SAFE_INTEGER+1,Infinity,NaN])refusedPolicy(gated(input,p,{minimumPolicyRevision}),'CONFIGURATION_INVALID');
 for(const n of [0,1.5,Number.MAX_SAFE_INTEGER+1])assert.equal(policyOf(input,'ACTIVE',n),null);
 const high=policyOf(input,'ACTIVE',Number.MAX_SAFE_INTEGER);assert.equal(gated(input,high,{minimumPolicyRevision:Number.MAX_SAFE_INTEGER}).result,'PASS');
 const policyJson='x'.repeat(16384);refusedPolicy(gated(input,{...p,policyJson,policySha256:digest(policyJson)}),'POLICY_INVALID');
 for(const text of ['x'.repeat(16385),'😀'.repeat(4097)])refusedPolicy(gated(input,{...p,policyJson:text,policySha256:digest(text)}),'CONFIGURATION_INVALID');
});
test('selected getters sparse arrays and symbol extras are refused without executing getter effects',()=>{
 const {input}=signedOf(),p=policyOf(input);let calls=0;
 const c={policyId,revision:4,setId,signers:[{signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'}]};
 const accessor={...c};Object.defineProperty(accessor,'signers',{enumerable:true,get(){calls++;return c.signers;}});assert.equal(createPolicy(accessor),null);
 const list=c.signers.slice();Object.defineProperty(list,'0',{enumerable:true,get(){calls++;return c.signers[0];}});assert.equal(createPolicy({...c,signers:list}),null);
 assert.equal(createPolicy({...c,signers:new Array(1)}),null);assert.equal(createPolicy({...c,[Symbol('extra')]:true}),null);
 const a={...input};Object.defineProperty(a,'expectedSignerSpkiSha256',{enumerable:true,get(){calls++;return input.expectedSignerSpkiSha256;}});
 refusedPolicy(gated(a,p),'CONFIGURATION_INVALID');refusedPolicy(gated(input,p,{[Symbol('extra')]:true}),'CONFIGURATION_INVALID');assert.equal(calls,0);
});
test('active policy cannot promote a bad signature or validly signed later-member failure to partial success',()=>{
 const {input,pair,bundle}=signedOf(),p=policyOf(input),badSig=Buffer.from(input.signatureBase64url,'base64url');badSig[0]^=1;
 const bad=gated({...input,signatureBase64url:badSig.toString('base64url')},p);refusedPolicy(bad,'ATTESTATION_REFUSED');assert.equal(bad.attestationIssue,'SIGNATURE_INVALID');
 const b=altered(bundle,x=>x.entries[1].recordJson=x.entries[0].recordJson),s=JSON.parse(input.attestationJson);s.bundleSha256=b.bundleSha256;
 const later=gated(resign({...input,bundleJson:b.bundleJson,expectedBundleSha256:b.bundleSha256},pair,JSON.stringify(s)),p);
 refusedPolicy(later,'ATTESTATION_REFUSED');assert.equal(later.attestationIssue,'BUNDLE_REFUSED');assert.equal(later.bundleIssue,'SET_REFUSED');assert.equal(later.setIssue,'MEMBER_REFUSED');assert.equal(later.memberIndex,1);
});
test('completed results survive caller mutation and preserve held findings during repeated read-only replay',()=>{
 const {input}=signedOf([sample(1,true)]),row={signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'},p=policyOf(input,'ACTIVE',4,setId,[row]),v=gated(input,p);
 row.state='REVOKED';assert.equal(v.result,'PASS');assert.equal(v.signerState,'ACTIVE');
 assert.equal(v.attestationVerification.bundleVerification.setVerification.members[0].referenceVerification.evidence.assessment.drain,'NOT_CONFIRMED');
 assert.equal(gated(input,p).result,'PASS');assert.equal(gated(input,p).result,'PASS');
 const a={signerSpkiSha256:'0'.repeat(64),state:'REVOKED'},b={signerSpkiSha256:input.expectedSignerSpkiSha256,state:'ACTIVE'};
 assert.equal(policyOf(input,'ACTIVE',4,setId,[a,b]).policyJson,policyOf(input,'ACTIVE',4,setId,[b,a]).policyJson);
});
test('caller-selected newer active snapshot is not a permanent revocation ledger or authenticated succession',()=>{
 const {input}=signedOf(),revoked=policyOf(input,'REVOKED',4),active=policyOf(input,'ACTIVE',5);
 refusedPolicy(gated(input,revoked),'SIGNER_REVOKED');refusedPolicy(gated(input,active,{expectedPolicySha256:revoked.policySha256}),'POLICY_PIN_MISMATCH');
 const v=gated(input,active,{minimumPolicyRevision:5});assert.equal(v.result,'PASS');assert.equal(v.policyAuthenticity,'NOT_VERIFIED');assert.equal(v.authorization,'NONE');
});
