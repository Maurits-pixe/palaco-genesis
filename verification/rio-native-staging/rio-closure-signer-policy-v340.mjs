/** Caller-pinned signer policy over v339. Snapshot consistency, not independent identity or execution authority. */
import {createHash} from 'node:crypto';
import {verifyRioClosureAttestationV339} from './rio-closure-attestation-v339.mjs';
const B=Object.freeze({policyAuthenticity:'NOT_VERIFIED',sourceAuthenticity:'NOT_VERIFIED',acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-signer-policy-v340',MAX_BYTES=16384;
const hash=s=>createHash('sha256').update(s,'utf8').digest('hex');
const pin=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const revision=v=>Number.isSafeInteger(v)&&v>=1;
const ATTESTATION_KEYS=['bundleJson','expectedBundleSha256','expectedSetId','attestationJson','signatureBase64url','publicKeySpkiBase64url','expectedSignerSpkiSha256'];
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
  const d=Object.getOwnPropertyDescriptors(value);
  if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
  return Object.fromEntries(keys.map(k=>[k,d[k].value]));
 }catch{return null;}
}
function signers(value){
 try{if(!Array.isArray(value))return null;const d=Object.getOwnPropertyDescriptors(value),n=d.length?.value;
  if(!Number.isSafeInteger(n)||n<1||n>64||d.length.enumerable||Reflect.ownKeys(d).length!==n+1)return null;
  const rows=[],seen=new Set();
  for(let i=0;i<n;i++){
   const entry=d[String(i)];if(!entry||!entry.enumerable||!Object.hasOwn(entry,'value'))return null;
   const s=data(entry.value,['signerSpkiSha256','state']);
   if(!s||!pin(s.signerSpkiSha256)||!['ACTIVE','REVOKED'].includes(s.state)||seen.has(s.signerSpkiSha256))return null;
   seen.add(s.signerSpkiSha256);rows.push(Object.freeze(s));
  }
  rows.sort((a,b)=>a.signerSpkiSha256<b.signerSpkiSha256?-1:1);return Object.freeze(rows);
 }catch{return null;}
}
function encode(p){
 const rows=p.signers.map(s=>'{"signerSpkiSha256":'+JSON.stringify(s.signerSpkiSha256)+',"state":'+JSON.stringify(s.state)+'}').join(',');
 return '{"format":'+JSON.stringify(FORMAT)+',"policyId":'+JSON.stringify(p.policyId)+',"revision":'+p.revision+
  ',"setId":'+JSON.stringify(p.setId)+',"signers":['+rows+']}';
}
function parse(text){
 try{const p=data(JSON.parse(text),['format','policyId','revision','setId','signers']),rows=p&&signers(p.signers);
  if(!p||p.format!==FORMAT||!id(p.policyId)||!revision(p.revision)||!id(p.setId)||!rows)return null;
  const result={...p,signers:rows};return encode(result)===text?Object.freeze(result):null;
 }catch{return null;}
}
const refused=(issue,attestation=null)=>Object.freeze({format:'rio-closure-signer-policy-verification-v340',result:'REFUSED',issue,
 signatureVerification:'NOT_ESTABLISHED',attestationIssue:attestation?.issue??null,bundleIssue:attestation?.bundleIssue??null,
 setIssue:attestation?.setIssue??null,memberIndex:attestation?.memberIndex??null,memberIssue:attestation?.memberIssue??null,...B});
export function createRioClosureSignerPolicyV340(configuration){
 const c=data(configuration,['policyId','revision','setId','signers']),rows=c&&signers(c.signers);
 if(!c||!id(c.policyId)||!revision(c.revision)||!id(c.setId)||!rows)return null;
 const policyJson=encode({...c,signers:rows});if(Buffer.byteLength(policyJson,'utf8')>MAX_BYTES)return null;
 return Object.freeze({format:'rio-closure-signer-policy-export-v340',policyId:c.policyId,revision:c.revision,
  setId:c.setId,signerCount:rows.length,policyJson,policySha256:hash(policyJson),...B});
}
export function verifyRioClosureSignerPolicyV340(configuration){
 const c=data(configuration,['attestation','policyJson','expectedPolicySha256','expectedPolicyId','minimumPolicyRevision']);
 const input=c&&data(c.attestation,ATTESTATION_KEYS);
 if(!c||!input||!pin(input.expectedSignerSpkiSha256)||!id(input.expectedSetId)||!pin(c.expectedPolicySha256)||
  !id(c.expectedPolicyId)||!revision(c.minimumPolicyRevision)||typeof c.policyJson!=='string'||
  Buffer.byteLength(c.policyJson,'utf8')<1||Buffer.byteLength(c.policyJson,'utf8')>MAX_BYTES)return refused('CONFIGURATION_INVALID');
 const policySha256=hash(c.policyJson);if(policySha256!==c.expectedPolicySha256)return refused('POLICY_PIN_MISMATCH');
 const p=parse(c.policyJson);if(!p)return refused('POLICY_INVALID');
 if(p.policyId!==c.expectedPolicyId)return refused('POLICY_ID_MISMATCH');
 if(p.revision<c.minimumPolicyRevision)return refused('POLICY_ROLLBACK');
 if(p.setId!==input.expectedSetId)return refused('POLICY_SCOPE_MISMATCH');
 const signer=p.signers.find(s=>s.signerSpkiSha256===input.expectedSignerSpkiSha256);
 if(!signer)return refused('SIGNER_NOT_LISTED');if(signer.state==='REVOKED')return refused('SIGNER_REVOKED');
 const attestationVerification=verifyRioClosureAttestationV339(input);
 if(attestationVerification.result!=='PASS')return refused('ATTESTATION_REFUSED',attestationVerification);
 return Object.freeze({format:'rio-closure-signer-policy-verification-v340',result:'PASS',issue:null,
  policyDecision:'ALLOWED_BY_CALLER_SNAPSHOT',policyId:p.policyId,policyRevision:p.revision,policySha256,
  setId:p.setId,signerState:signer.state,signerSpkiSha256:signer.signerSpkiSha256,
  signatureVerification:attestationVerification.signatureVerification,count:attestationVerification.count,attestationVerification,...B});
}
