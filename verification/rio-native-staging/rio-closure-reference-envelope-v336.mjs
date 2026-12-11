/** Separately pinned canonical transport for v335 references. Integrity is not source authentication. */
import {createHash} from 'node:crypto';
import {verifyRioClosureReferenceV335} from './rio-closure-reference-v335.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-reference-envelope-v336',MAX_BYTES=8192;
const keys=['format','contextId','runtimeId','origin','recordSha256','assessmentFormat','expectedOperationalState',
 'expectedStartupOutcome','expectedDrain','sourceAuthenticity','acceptance','authorization','productionReady'];
const hash=text=>createHash('sha256').update(text,'utf8').digest('hex');
function data(value,required){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==required.length||required.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(required.map(k=>[k,d[k].value]));}catch{return null;}
}
const canonicalId=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
function encode(reference){
 const r=data(reference,keys);if(!r||Object.values(r).some(v=>!['string','boolean'].includes(typeof v)))return null;
 const body=keys.slice().sort().map(k=>JSON.stringify(k)+':'+JSON.stringify(r[k])).join(',');
 const text='{"format":'+JSON.stringify(FORMAT)+',"reference":{'+body+'}}';
 return Buffer.byteLength(text,'utf8')<=MAX_BYTES?text:null;
}
const refused=(issue,referenceIssue=null,evidenceIssue=null)=>Object.freeze({
 format:'rio-closure-reference-envelope-verification-v336',result:'REFUSED',issue,referenceIssue,evidenceIssue,
 sourceAuthenticity:'NOT_VERIFIED',...B});
export function createRioClosureReferenceEnvelopeV336(configuration){
 try{
  const c=data(configuration,['recordJson','reference','expectedContextId']);if(!c)return null;
  const verification=verifyRioClosureReferenceV335(c);if(verification.result!=='PASS')return null;
  const referenceJson=encode(verification.reference);if(referenceJson===null)return null;
  return Object.freeze({format:'rio-closure-reference-envelope-export-v336',contextId:verification.contextId,
   runtimeId:verification.runtimeId,referenceJson,referenceSha256:hash(referenceJson),sourceAuthenticity:'NOT_VERIFIED',...B});
 }catch{return null;}
}
export function verifyRioClosureReferenceEnvelopeV336(configuration){
 const c=data(configuration,['recordJson','referenceJson','expectedReferenceSha256','expectedContextId']);
 if(!c||typeof c.referenceJson!=='string'||Buffer.byteLength(c.referenceJson,'utf8')<1||
  Buffer.byteLength(c.referenceJson,'utf8')>MAX_BYTES||typeof c.expectedReferenceSha256!=='string'||
  !/^[a-f0-9]{64}$/.test(c.expectedReferenceSha256)||!canonicalId(c.expectedContextId))return refused('CONFIGURATION_INVALID');
 const referenceSha256=hash(c.referenceJson);
 if(referenceSha256!==c.expectedReferenceSha256)return refused('REFERENCE_PIN_MISMATCH');
 try{
  const e=data(JSON.parse(c.referenceJson),['format','reference']);
  if(!e||e.format!==FORMAT||encode(e.reference)!==c.referenceJson)return refused('ENVELOPE_INVALID');
  const verification=verifyRioClosureReferenceV335({recordJson:c.recordJson,reference:e.reference,expectedContextId:c.expectedContextId});
  if(verification.result!=='PASS')return refused('REFERENCE_REFUSED',verification.issue,verification.evidenceIssue);
  return Object.freeze({format:'rio-closure-reference-envelope-verification-v336',result:'PASS',issue:null,referenceIssue:null,evidenceIssue:null,
   referencePinMatched:true,referenceSha256,contextId:verification.contextId,runtimeId:verification.runtimeId,
   referenceVerification:verification,sourceAuthenticity:'NOT_VERIFIED',...B});
 }catch{return refused('ENVELOPE_INVALID');}
}
