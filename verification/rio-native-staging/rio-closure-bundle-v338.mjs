/** Portable bounded closure-set bytes. A caller-held digest binds content, not source authority. */
import {createHash} from 'node:crypto';
import {createRioClosureSetV337,verifyRioClosureSetV337} from './rio-closure-set-v337.mjs';
const B=Object.freeze({sourceAuthenticity:'NOT_VERIFIED',acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-bundle-v338',MAX_BUNDLE=2097152,MAX_PAYLOAD=1048576,MAX_MANIFEST=16384;
const hash=text=>createHash('sha256').update(text,'utf8').digest('hex');
const id=v=>typeof v==='string'&&/^[A-Za-z0-9_-]{43}$/.test(v)&&Buffer.from(v,'base64url').toString('base64url')===v;
const pin=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
  const d=Object.getOwnPropertyDescriptors(value);
  if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
  return Object.fromEntries(keys.map(k=>[k,d[k].value]));
 }catch{return null;}
}
function array(value){
 try{if(!Array.isArray(value))return null;const d=Object.getOwnPropertyDescriptors(value),n=d.length?.value;
  if(!Number.isSafeInteger(n)||n<1||n>32||d.length.enumerable||Reflect.ownKeys(d).length!==n+1)return null;
  for(let i=0;i<n;i++)if(!d[String(i)]||!d[String(i)].enumerable||!Object.hasOwn(d[String(i)],'value'))return null;
  return Array.from({length:n},(_,i)=>d[String(i)].value);
 }catch{return null;}
}
function entries(value,withExpected){
 const list=array(value);if(!list)return null;let bytes=0;const rows=[];
 const keys=withExpected?['recordJson','referenceJson','expectedReferenceSha256','expectedContextId']:['recordJson','referenceJson'];
 for(const raw of list){const e=data(raw,keys);
  if(!e||typeof e.recordJson!=='string'||typeof e.referenceJson!=='string')return null;
  bytes+=Buffer.byteLength(e.recordJson,'utf8')+Buffer.byteLength(e.referenceJson,'utf8');
  if(bytes>MAX_PAYLOAD)return null;rows.push(Object.freeze(e));
 }
 return Object.freeze(rows);
}
function encode(rows,manifestJson){
 const body=rows.map(e=>'{"recordJson":'+JSON.stringify(e.recordJson)+',"referenceJson":'+JSON.stringify(e.referenceJson)+'}').join(',');
 return '{"entries":['+body+'],"format":'+JSON.stringify(FORMAT)+',"manifestJson":'+JSON.stringify(manifestJson)+'}';
}
const refused=(issue,setIssue=null,memberIndex=null,memberIssue=null)=>Object.freeze({format:'rio-closure-bundle-verification-v338',
 result:'REFUSED',issue,setIssue,memberIndex,memberIssue,...B});
export function createRioClosureBundleV338(configuration){
 const c=data(configuration,['setId','entries']),rows=c&&entries(c.entries,true);
 if(!c||!id(c.setId)||!rows)return null;
 const set=createRioClosureSetV337({setId:c.setId,entries:rows});if(!set)return null;
 const bundleJson=encode(rows,set.manifestJson);if(Buffer.byteLength(bundleJson,'utf8')>MAX_BUNDLE)return null;
 return Object.freeze({format:'rio-closure-bundle-export-v338',setId:set.setId,count:set.count,
  bundleJson,bundleSha256:hash(bundleJson),...B});
}
export function verifyRioClosureBundleV338(configuration){
 const c=data(configuration,['bundleJson','expectedBundleSha256','expectedSetId']);
 if(!c||!id(c.expectedSetId)||!pin(c.expectedBundleSha256)||typeof c.bundleJson!=='string'||
  Buffer.byteLength(c.bundleJson,'utf8')<1||Buffer.byteLength(c.bundleJson,'utf8')>MAX_BUNDLE)return refused('CONFIGURATION_INVALID');
 const bundleSha256=hash(c.bundleJson);if(bundleSha256!==c.expectedBundleSha256)return refused('BUNDLE_PIN_MISMATCH');
 let b,rows,m,items;
 try{
  b=data(JSON.parse(c.bundleJson),['entries','format','manifestJson']);rows=b&&entries(b.entries,false);
  if(!b||b.format!==FORMAT||!rows||typeof b.manifestJson!=='string'||
   Buffer.byteLength(b.manifestJson,'utf8')<1||Buffer.byteLength(b.manifestJson,'utf8')>MAX_MANIFEST||
   encode(rows,b.manifestJson)!==c.bundleJson)return refused('BUNDLE_INVALID');
  m=data(JSON.parse(b.manifestJson),['count','entries','format','setId']);items=m&&array(m.entries);
  if(!m||!items||items.length!==rows.length)return refused('BUNDLE_INVALID');
  items=items.map(e=>data(e,['contextId','recordSha256','referenceSha256','runtimeId']));
  if(items.some(e=>!e||!id(e.contextId)||!pin(e.referenceSha256)))return refused('BUNDLE_INVALID');
 }catch{return refused('BUNDLE_INVALID');}
 const complete=rows.map((e,i)=>({...e,expectedReferenceSha256:items[i].referenceSha256,expectedContextId:items[i].contextId}));
 const setVerification=verifyRioClosureSetV337({entries:complete,manifestJson:b.manifestJson,
  expectedManifestSha256:hash(b.manifestJson),expectedSetId:c.expectedSetId});
 if(setVerification.result!=='PASS')return refused('SET_REFUSED',setVerification.issue,setVerification.memberIndex??null,setVerification.memberIssue??null);
 return Object.freeze({format:'rio-closure-bundle-verification-v338',result:'PASS',issue:null,
  setId:setVerification.setId,count:setVerification.count,bundleSha256,setVerification,...B});
}
