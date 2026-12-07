/** Detached Ed25519 evidence over a complete pinned bundle; signer identity is not independently authenticated. */
import {createHash,createPublicKey,verify} from 'node:crypto';
import {verifyRioClosureBundleV338} from './rio-closure-bundle-v338.mjs';
export const RIO_CLOSURE_ATTESTATION_DOMAIN_V339='PALACO_RIO_CLOSURE_BUNDLE_ATTESTATION_V339\0';
const B=Object.freeze({sourceAuthenticity:'NOT_VERIFIED',acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-attestation-statement-v339';
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const pin=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
  const d=Object.getOwnPropertyDescriptors(value);
  if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
  return Object.fromEntries(keys.map(k=>[k,d[k].value]));
 }catch{return null;}
}
function decode(text,bytes){
 if(!/^[A-Za-z0-9_-]+$/.test(text))return null;
 const b=Buffer.from(text,'base64url');return b.length===bytes&&b.toString('base64url')===text?b:null;
}
const statement=c=>'{"bundleSha256":'+JSON.stringify(c.bundleSha256)+',"format":'+JSON.stringify(FORMAT)+
 ',"setId":'+JSON.stringify(c.setId)+',"signerSpkiSha256":'+JSON.stringify(c.signerSpkiSha256)+'}';
const refused=(issue,bundle=null)=>Object.freeze({format:'rio-closure-attestation-verification-v339',result:'REFUSED',issue,
 signatureVerification:'NOT_ESTABLISHED',bundleIssue:bundle?.issue??null,setIssue:bundle?.setIssue??null,
 memberIndex:bundle?.memberIndex??null,memberIssue:bundle?.memberIssue??null,...B});
export function createRioClosureAttestationStatementV339(configuration){
 const c=data(configuration,['bundleSha256','setId','signerSpkiSha256']);
 if(!c||!pin(c.bundleSha256)||!id(c.setId)||!pin(c.signerSpkiSha256))return null;
 return Object.freeze({format:'rio-closure-attestation-statement-export-v339',attestationJson:statement(c),...B});
}
export function verifyRioClosureAttestationV339(configuration){
 const c=data(configuration,['bundleJson','expectedBundleSha256','expectedSetId','attestationJson','signatureBase64url',
  'publicKeySpkiBase64url','expectedSignerSpkiSha256']);
 if(!c||!pin(c.expectedBundleSha256)||!pin(c.expectedSignerSpkiSha256)||!id(c.expectedSetId)||
  typeof c.bundleJson!=='string'||Buffer.byteLength(c.bundleJson,'utf8')<1||Buffer.byteLength(c.bundleJson,'utf8')>2097152||
  typeof c.attestationJson!=='string'||Buffer.byteLength(c.attestationJson,'utf8')<1||Buffer.byteLength(c.attestationJson,'utf8')>1024||
  typeof c.publicKeySpkiBase64url!=='string'||c.publicKeySpkiBase64url.length<1||c.publicKeySpkiBase64url.length>172||
  typeof c.signatureBase64url!=='string'||c.signatureBase64url.length<1||c.signatureBase64url.length>128)return refused('CONFIGURATION_INVALID');
 const der=decode(c.publicKeySpkiBase64url,44);if(!der)return refused('PUBLIC_KEY_INVALID');
 const signerSpkiSha256=hash(der);if(signerSpkiSha256!==c.expectedSignerSpkiSha256)return refused('SIGNER_PIN_MISMATCH');
 let key;try{key=createPublicKey({key:der,format:'der',type:'spki'});
  if(key.asymmetricKeyType!=='ed25519'||!key.export({format:'der',type:'spki'}).equals(der))return refused('PUBLIC_KEY_INVALID');
 }catch{return refused('PUBLIC_KEY_INVALID');}
 let s;try{s=data(JSON.parse(c.attestationJson),['bundleSha256','format','setId','signerSpkiSha256']);
  if(!s||s.format!==FORMAT||!pin(s.bundleSha256)||!id(s.setId)||!pin(s.signerSpkiSha256)||statement(s)!==c.attestationJson)return refused('STATEMENT_INVALID');
 }catch{return refused('STATEMENT_INVALID');}
 if(s.bundleSha256!==c.expectedBundleSha256||s.setId!==c.expectedSetId||s.signerSpkiSha256!==signerSpkiSha256)return refused('STATEMENT_MISMATCH');
 const signature=decode(c.signatureBase64url,64);if(!signature)return refused('SIGNATURE_ENCODING_INVALID');
 try{if(!verify(null,Buffer.from(RIO_CLOSURE_ATTESTATION_DOMAIN_V339+c.attestationJson,'utf8'),key,signature))return refused('SIGNATURE_INVALID');
 }catch{return refused('SIGNATURE_INVALID');}
 const bundleVerification=verifyRioClosureBundleV338({bundleJson:c.bundleJson,
  expectedBundleSha256:c.expectedBundleSha256,expectedSetId:c.expectedSetId});
 if(bundleVerification.result!=='PASS')return refused('BUNDLE_REFUSED',bundleVerification);
 return Object.freeze({format:'rio-closure-attestation-verification-v339',result:'PASS',issue:null,
  signatureVerification:'VALID',signerSpkiSha256,keyTrust:'CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED',
  bundleSha256:c.expectedBundleSha256,setId:c.expectedSetId,count:bundleVerification.count,bundleVerification,...B});
}
