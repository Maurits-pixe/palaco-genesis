/** Explicit caller-scoped closure reference over preserved v334 replay. No authentication or replay ledger. */
import {verifyRioClosureEvidenceV334} from './rio-closure-evidence-v334.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
const REF='rio-closure-reference-v335',ASSESSMENT='rio-shutdown-context-coherent-closure-assessment-v333';
const keys=['format','contextId','runtimeId','origin','recordSha256','assessmentFormat','expectedOperationalState',
 'expectedStartupOutcome','expectedDrain','sourceAuthenticity','acceptance','authorization','productionReady'];
function data(value,required){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==required.length||required.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(required.map(k=>[k,d[k].value]));}catch{return null;}
}
const canonicalId=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
function localOrigin(v){
 try{if(typeof v!=='string'||v.length>128)return false;const u=new URL(v);
 return u.protocol==='https:'&&u.hostname==='127.0.0.1'&&u.origin===v;}catch{return false;}
}
function reference(value){
 const r=data(value,keys);
 if(!r||r.format!==REF||!canonicalId(r.contextId)||!canonicalId(r.runtimeId)||!localOrigin(r.origin)||
  typeof r.recordSha256!=='string'||!/^[a-f0-9]{64}$/.test(r.recordSha256)||r.assessmentFormat!==ASSESSMENT||
  !['CLOSED','HELD'].includes(r.expectedOperationalState)||
  !['STARTED','CANCELLED','FAILED','TIMED_OUT'].includes(r.expectedStartupOutcome)||
  !['CONFIRMED','NOT_CONFIRMED','NOT_ASSEMBLED'].includes(r.expectedDrain)||
  r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)return null;
 return Object.freeze(r);
}
const refused=(issue,evidenceIssue=null)=>Object.freeze({format:'rio-closure-reference-verification-v335',
 result:'REFUSED',issue,evidenceIssue,sourceAuthenticity:'NOT_VERIFIED',...B});
export function createRioClosureReferenceV335(configuration){
 const c=data(configuration,['recordJson','expectedSha256','contextId']);
 if(!c||!canonicalId(c.contextId))return null;
 const evidence=verifyRioClosureEvidenceV334({recordJson:c.recordJson,expectedSha256:c.expectedSha256});
 if(evidence.result!=='PASS')return null;
 const record=JSON.parse(c.recordJson),a=evidence.assessment;
 return reference({format:REF,contextId:c.contextId,runtimeId:evidence.runtimeId,origin:record.snapshot.origin,
  recordSha256:evidence.sha256,assessmentFormat:a.format,expectedOperationalState:a.operationalState,
  expectedStartupOutcome:a.startupOutcome,expectedDrain:a.drain,sourceAuthenticity:'NOT_VERIFIED',...B});
}
export function verifyRioClosureReferenceV335(configuration){
 const c=data(configuration,['recordJson','reference','expectedContextId']);
 if(!c||!canonicalId(c.expectedContextId))return refused('CONFIGURATION_INVALID');
 const r=reference(c.reference);if(!r)return refused('REFERENCE_INVALID');
 if(r.contextId!==c.expectedContextId)return refused('CONTEXT_MISMATCH');
 const evidence=verifyRioClosureEvidenceV334({recordJson:c.recordJson,expectedSha256:r.recordSha256});
 if(evidence.result!=='PASS')return refused('EVIDENCE_REFUSED',evidence.issue);
 const record=JSON.parse(c.recordJson),a=evidence.assessment;
 if(evidence.runtimeId!==r.runtimeId||record.snapshot.origin!==r.origin||a.format!==r.assessmentFormat||
  a.operationalState!==r.expectedOperationalState||a.startupOutcome!==r.expectedStartupOutcome||a.drain!==r.expectedDrain)
  return refused('SCOPE_MISMATCH');
 return Object.freeze({format:'rio-closure-reference-verification-v335',result:'PASS',issue:null,evidenceIssue:null,
  contextId:c.expectedContextId,runtimeId:evidence.runtimeId,contextMatched:true,referenceMatched:true,reference:r,evidence,
  sourceAuthenticity:'NOT_VERIFIED',...B});
}
