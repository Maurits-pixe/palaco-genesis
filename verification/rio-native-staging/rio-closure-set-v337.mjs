/** Bounded ordered closure set over v336 replay. Caller-pinned consistency, not authority or source authentication. */
import {createHash} from 'node:crypto';
import {verifyRioClosureReferenceEnvelopeV336} from './rio-closure-reference-envelope-v336.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-set-manifest-v337',MAX_COUNT=32,MAX_PAYLOAD=1048576,MAX_MANIFEST=16384;
const hash=text=>createHash('sha256').update(text,'utf8').digest('hex');
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const pin=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
function array(value){
 try{if(!Array.isArray(value))return null;const d=Object.getOwnPropertyDescriptors(value),n=d.length?.value;
 if(!Number.isSafeInteger(n)||n<1||n>MAX_COUNT||d.length.enumerable||Reflect.ownKeys(d).length!==n+1)return null;
 for(let i=0;i<n;i++)if(!d[String(i)]||!d[String(i)].enumerable||!Object.hasOwn(d[String(i)],'value'))return null;
 return Array.from({length:n},(_,i)=>d[String(i)].value);}catch{return null;}
}
function entries(value){
 const list=array(value);if(!list)return null;let bytes=0;
 const result=[];
 for(const raw of list){
  const e=data(raw,['recordJson','referenceJson','expectedReferenceSha256','expectedContextId']);
  if(!e||typeof e.recordJson!=='string'||typeof e.referenceJson!=='string')return null;
  bytes+=Buffer.byteLength(e.recordJson,'utf8')+Buffer.byteLength(e.referenceJson,'utf8');
  if(bytes>MAX_PAYLOAD)return null;result.push(Object.freeze(e));
 }
 return Object.freeze(result);
}
function evaluate(list){
 const items=[],members=[],seen=[new Set(),new Set(),new Set(),new Set()];
 for(let i=0;i<list.length;i++){
  const v=verifyRioClosureReferenceEnvelopeV336(list[i]);
  if(v.result!=='PASS')return {issue:'MEMBER_REFUSED',memberIndex:i,memberIssue:v.issue};
  const item=Object.freeze({contextId:v.contextId,recordSha256:v.referenceVerification.evidence.sha256,
   referenceSha256:v.referenceSha256,runtimeId:v.runtimeId});
  const values=[item.contextId,item.runtimeId,item.referenceSha256,item.recordSha256];
  if(values.some((x,j)=>seen[j].has(x)))return {issue:'DUPLICATE_MEMBER',memberIndex:i,memberIssue:null};
  values.forEach((x,j)=>seen[j].add(x));items.push(item);members.push(v);
 }
 return {items:Object.freeze(items),members:Object.freeze(members)};
}
function encode(setId,items){
 const fields=['contextId','recordSha256','referenceSha256','runtimeId'];
 const body=items.map(e=>'{'+fields.map(k=>JSON.stringify(k)+':'+JSON.stringify(e[k])).join(',')+'}').join(',');
 const text='{"count":'+items.length+',"entries":['+body+'],"format":'+JSON.stringify(FORMAT)+',"setId":'+JSON.stringify(setId)+'}';
 return Buffer.byteLength(text,'utf8')<=MAX_MANIFEST?text:null;
}
function manifest(text){
 try{
  const m=data(JSON.parse(text),['format','setId','count','entries']),raw=m&&array(m.entries);
  if(!m||m.format!==FORMAT||!id(m.setId)||!Number.isSafeInteger(m.count)||m.count!==raw?.length)return null;
  const items=[],seen=[new Set(),new Set(),new Set(),new Set()];
  for(const entry of raw){
   const e=data(entry,['contextId','recordSha256','referenceSha256','runtimeId']);
   if(!e||!id(e.contextId)||!id(e.runtimeId)||!pin(e.recordSha256)||!pin(e.referenceSha256))return null;
   const values=[e.contextId,e.runtimeId,e.referenceSha256,e.recordSha256];
   if(values.some((v,i)=>seen[i].has(v)))return null;values.forEach((v,i)=>seen[i].add(v));items.push(Object.freeze(e));
  }
  if(encode(m.setId,items)!==text)return null;return {setId:m.setId,count:m.count,items:Object.freeze(items)};
 }catch{return null;}
}
const refused=(issue,memberIndex=null,memberIssue=null)=>Object.freeze({format:'rio-closure-set-verification-v337',
 result:'REFUSED',issue,memberIndex,memberIssue,sourceAuthenticity:'NOT_VERIFIED',...B});
export function createRioClosureSetV337(configuration){
 const c=data(configuration,['setId','entries']),list=c&&entries(c.entries);
 if(!c||!id(c.setId)||!list)return null;
 const evaluated=evaluate(list);if(evaluated.issue)return null;
 const manifestJson=encode(c.setId,evaluated.items);if(manifestJson===null)return null;
 return Object.freeze({format:'rio-closure-set-export-v337',setId:c.setId,count:list.length,manifestJson,
  manifestSha256:hash(manifestJson),sourceAuthenticity:'NOT_VERIFIED',...B});
}
export function verifyRioClosureSetV337(configuration){
 const c=data(configuration,['entries','manifestJson','expectedManifestSha256','expectedSetId']),list=c&&entries(c.entries);
 if(!c||!list||!id(c.expectedSetId)||!pin(c.expectedManifestSha256)||typeof c.manifestJson!=='string'||
  Buffer.byteLength(c.manifestJson,'utf8')<1||Buffer.byteLength(c.manifestJson,'utf8')>MAX_MANIFEST)return refused('CONFIGURATION_INVALID');
 const manifestSha256=hash(c.manifestJson);if(manifestSha256!==c.expectedManifestSha256)return refused('MANIFEST_PIN_MISMATCH');
 const m=manifest(c.manifestJson);if(!m)return refused('MANIFEST_INVALID');
 if(m.setId!==c.expectedSetId)return refused('SET_MISMATCH');
 if(m.count!==list.length)return refused('MEMBERSHIP_MISMATCH');
 const evaluated=evaluate(list);if(evaluated.issue)return refused(evaluated.issue,evaluated.memberIndex,evaluated.memberIssue);
 if(evaluated.items.some((e,i)=>Object.keys(e).some(k=>e[k]!==m.items[i][k])))return refused('MEMBERSHIP_MISMATCH');
 return Object.freeze({format:'rio-closure-set-verification-v337',result:'PASS',issue:null,setId:m.setId,count:m.count,
  manifestSha256,membershipMatched:true,members:evaluated.members,sourceAuthenticity:'NOT_VERIFIED',...B});
}
