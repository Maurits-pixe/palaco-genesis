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
test('genuine detached signature and full bundle replay produce a frozen result under the caller-pinned public key',()=>{
 const {input}=signedOf(),v=verifyAttestation(input);assert.equal(v.result,'PASS');assert.equal(v.count,2);
 assert.equal(v.signatureVerification,'VALID');assert.equal(v.signerSpkiSha256,input.expectedSignerSpkiSha256);
 assert.equal(v.keyTrust,'CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED');assert.equal(v.sourceAuthenticity,'NOT_VERIFIED');
 assert.ok(Object.isFrozen(v));assert.ok(Object.isFrozen(v.bundleVerification));assert.ok(Object.isFrozen(v.bundleVerification.setVerification.members));
});
test('wrong expected signer pin and coherently substituted key with its own signature are refused',()=>{
 const a=signedOf(),b=signedOf();refuse(verifyAttestation({...a.input,expectedSignerSpkiSha256:b.input.expectedSignerSpkiSha256}),'SIGNER_PIN_MISMATCH');
 refuse(verifyAttestation({...b.input,expectedSignerSpkiSha256:a.input.expectedSignerSpkiSha256}),'SIGNER_PIN_MISMATCH');
});
test('altered signature missing domain and another cryptographic domain cannot verify',()=>{
 const {input,pair}=signedOf(),sig=Buffer.from(input.signatureBase64url,'base64url');sig[0]^=1;
 refuse(verifyAttestation({...input,signatureBase64url:sig.toString('base64url')}),'SIGNATURE_INVALID');
 for(const domain of ['',DOMAIN.replace('V339','V338')])refuse(verifyAttestation(resign(input,pair,input.attestationJson,domain)),'SIGNATURE_INVALID');
});
test('signature text requires exact canonical unpadded base64url and sixty-four decoded bytes',()=>{
 const {input}=signedOf(),last=input.signatureBase64url.at(-1),alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const alias=input.signatureBase64url.slice(0,-1)+alphabet[alphabet.indexOf(last)+1];
 for(const signatureBase64url of [input.signatureBase64url+'=',input.signatureBase64url.slice(1),'!'.repeat(86),alias])
  refuse(verifyAttestation({...input,signatureBase64url}),'SIGNATURE_ENCODING_INVALID');
});
test('only canonical Ed25519 public SPKI bytes are admitted',()=>{
 const {input}=signedOf();
 const ec=generateKeyPairSync('ec',{namedCurve:'prime256v1'}).publicKey.export({format:'der',type:'spki'});
 const wrong=Buffer.alloc(44,0),der=Buffer.from(input.publicKeySpkiBase64url,'base64url'),extended=Buffer.concat([der,Buffer.from([0])]);
 for(const publicKeySpkiBase64url of [input.publicKeySpkiBase64url+'=',ec.toString('base64url'),wrong.toString('base64url'),extended.toString('base64url')]){
  const b=Buffer.from(publicKeySpkiBase64url,'base64url');refuse(verifyAttestation({...input,publicKeySpkiBase64url,expectedSignerSpkiSha256:digest(b)}),'PUBLIC_KEY_INVALID');
 }
});
test('signed noncanonical duplicate extra reordered or wrong-version statements are still refused',()=>{
 const {input,pair}=signedOf(),s=JSON.parse(input.attestationJson);
 for(const text of [' '+input.attestationJson,input.attestationJson.replace('{"bundleSha256":','{"extra":true,"bundleSha256":'),
 input.attestationJson.replace('{"bundleSha256":','{"bundleSha256":"'+s.bundleSha256+'","bundleSha256":'),
 JSON.stringify({format:s.format,bundleSha256:s.bundleSha256,setId:s.setId,signerSpkiSha256:s.signerSpkiSha256}),
 input.attestationJson.replace('statement-v339','statement-v338')])refuse(verifyAttestation(resign(input,pair,text)),'STATEMENT_INVALID');
});
test('validly signed but mismatched bundle set or signer claims cannot override caller expectations',()=>{
 const {input,pair}=signedOf();
 for(const change of [s=>s.bundleSha256='a'.repeat(64),s=>s.setId=otherSetId,s=>s.signerSpkiSha256='b'.repeat(64)]){
  const s=JSON.parse(input.attestationJson);change(s);refuse(verifyAttestation(resign(input,pair,JSON.stringify(s))),'STATEMENT_MISMATCH');
 }
});
test('even a valid signature cannot expose a successful prefix of a refused bundle',()=>{
 const {input,pair,bundle}=signedOf();const v=verifyAttestation({...input,bundleJson:input.bundleJson+' '});
 refuse(v,'BUNDLE_REFUSED');assert.equal(v.bundleIssue,'BUNDLE_PIN_MISMATCH');
 const bad=altered(bundle,b=>b.entries[1].recordJson=b.entries[0].recordJson),s=JSON.parse(input.attestationJson);s.bundleSha256=bad.bundleSha256;
 const later=verifyAttestation(resign({...input,bundleJson:bad.bundleJson,expectedBundleSha256:bad.bundleSha256},pair,JSON.stringify(s)));
 refuse(later,'BUNDLE_REFUSED');assert.equal(later.bundleIssue,'SET_REFUSED');assert.equal(later.setIssue,'MEMBER_REFUSED');assert.equal(later.memberIndex,1);
});
test('coherent alternative bundle requires its own caller-selected pin and signed statement',()=>{
 const rows=[sample(1),sample(2)],a=signedOf(rows),b=signedOf(rows.slice().reverse(),a.pair);
 const v=verifyAttestation({...a.input,bundleJson:b.input.bundleJson});refuse(v,'BUNDLE_REFUSED');assert.equal(v.bundleIssue,'BUNDLE_PIN_MISMATCH');
 assert.equal(verifyAttestation(b.input).result,'PASS');
});
test('configuration bounds accessors symbols and malformed builder claims are refused without getter effects',()=>{
 const {input}=signedOf();let calls=0;const accessor={...input};Object.defineProperty(accessor,'attestationJson',{enumerable:true,get(){calls++;return input.attestationJson;}});
 refuse(verifyAttestation(accessor),'CONFIGURATION_INVALID');assert.equal(calls,0);
 for(const c of [{...input,[Symbol('extra')]:true},{...input,extra:true},{...input,attestationJson:'x'.repeat(1025)},
 {...input,bundleJson:'x'.repeat(2097153)},{...input,expectedSetId:'invalid'},{...input,signatureBase64url:null}])refuse(verifyAttestation(c),'CONFIGURATION_INVALID');
 assert.equal(statementOf({bundleSha256:'bad',setId,signerSpkiSha256:'a'.repeat(64)}),null);
 const bad={bundleSha256:'a'.repeat(64),setId,signerSpkiSha256:'b'.repeat(64)};Object.defineProperty(bad,'setId',{enumerable:true,get(){calls++;return setId;}});
 assert.equal(statementOf(bad),null);assert.equal(calls,0);
});
test('completed held findings remain immutable across caller mutation and repeated signature verification',()=>{
 const {input}=signedOf([sample(1,true)]),v=verifyAttestation(input),old=input.bundleJson;
 assert.equal(v.bundleVerification.setVerification.members[0].referenceVerification.evidence.assessment.drain,'NOT_CONFIRMED');
 input.bundleJson='{}';assert.equal(v.count,1);assert.equal(v.acceptance,'HOLD');assert.equal(v.authorization,'NONE');assert.equal(v.productionReady,false);
 input.bundleJson=old;assert.equal(verifyAttestation(input).result,'PASS');assert.equal(verifyAttestation(input).result,'PASS');
});
test('statement helper produces deterministic canonical public claims without granting trust',()=>{
 const c={bundleSha256:'a'.repeat(64),setId,signerSpkiSha256:'b'.repeat(64)},a=statementOf(c),b=statementOf(c);
 assert.equal(a.attestationJson,b.attestationJson);assert.ok(Object.isFrozen(a));assert.deepEqual(Object.keys(JSON.parse(a.attestationJson)),['bundleSha256','format','setId','signerSpkiSha256']);
 assert.equal(a.sourceAuthenticity,'NOT_VERIFIED');assert.equal(a.authorization,'NONE');
});
