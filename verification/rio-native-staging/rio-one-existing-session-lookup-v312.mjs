/** Existing server-session lookup behind the v311 context boundary. DRAFT. */
import {createHash} from 'node:crypto';
import {RIO_ONE_SESSION_FORMAT_V295 as FORMAT} from './rio-palaco-one-session-reader-v295.mjs';
import {RIO_RECEIPT_INSPECTION_PATH_V269 as PATH} from './rio-receipt-http-route-v269.mjs';
export const RIO_ONE_SESSION_COOKIE_V312='__Host-palaco_one';
const ID=/^[A-Za-z0-9_-]{1,128}$/,HEX=/^[a-f0-9]{64}$/;
const SESSION=['format','state','assurance','tenantRef','subjectId','sessionRef','credentialId','ppReference',
 'deviceBindingSha256','subjectEpoch','sessionEpoch','revocationRevision','ppRegistryRevision','issuedAt','expiresAt','observedAt'];
const STABLE=SESSION.filter(k=>k!=='observedAt'),DENIED=Symbol('REQUEST_DENIED');
function snapshot(v,keys){
 try{if(v===null||typeof v!=='object'||Array.isArray(v))return null;
 const d=Object.getOwnPropertyDescriptors(v);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
function headers(v){
 try{if(!v||typeof v!=='object'||!Object.isFrozen(v))return null;
 const d=Object.getOwnPropertyDescriptors(v),entries=[];
 for(const key of Reflect.ownKeys(d)){
  if(typeof key!=='string'||key!==key.toLowerCase()||!Object.hasOwn(d[key],'value')||
   !d[key].enumerable||typeof d[key].value!=='string'||key==='forwarded'||key.startsWith('x-forwarded-'))return null;
  entries.push([key,d[key].value]);
 }
 return Object.fromEntries(entries);}catch{return null;}
}
function cookie(value){
 if(typeof value!=='string'||Buffer.byteLength(value)>4096||!/^[\x20-\x7E]+$/.test(value))return null;
 const names=new Set();let token;
 for(const segment of value.split(';')){
  const pair=segment.trim(),i=pair.indexOf('=');
  if(i<1)return null;const name=pair.slice(0,i),v=pair.slice(i+1);
  if(!/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(name)||names.has(name)||
   !/^[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*$/.test(v)||
   (name.toLowerCase()===RIO_ONE_SESSION_COOKIE_V312.toLowerCase()&&name!==RIO_ONE_SESSION_COOKIE_V312))return null;
  names.add(name);if(name===RIO_ONE_SESSION_COOKIE_V312)token=v;
 }
 if(typeof token!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(token))return null;
 const bytes=Buffer.from(token,'base64url');
 return bytes.length===32&&bytes.toString('base64url')===token?token:null;
}
const iso=v=>typeof v==='string'&&Number.isFinite(Date.parse(v))&&new Date(v).toISOString()===v;
function clock(now){const d=now();if(!(d instanceof Date)||!Number.isFinite(d.getTime()))throw Error('CLOCK_REQUIRED');return d.getTime();}
function session(value,tenantRef,started,finished){
 const s=snapshot(value,SESSION);
 if(!s||s.format!==FORMAT||s.state!=='ACTIVE'||s.assurance!=='SERVER_AUTHENTICATED'||s.tenantRef!==tenantRef||
 !['subjectId','sessionRef'].every(k=>typeof s[k]==='string'&&ID.test(s[k]))||
 typeof s.credentialId!=='string'||!/^[A-Za-z0-9_-]{16,1366}$/.test(s.credentialId)||
 typeof s.ppReference!=='string'||!/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(s.ppReference)||
 typeof s.deviceBindingSha256!=='string'||!HEX.test(s.deviceBindingSha256)||
 !['subjectEpoch','sessionEpoch','revocationRevision','ppRegistryRevision'].every(k=>Number.isSafeInteger(s[k])&&s[k]>0)||
 !['issuedAt','expiresAt','observedAt'].every(k=>iso(s[k]))||
 Date.parse(s.issuedAt)>Date.parse(s.observedAt)||Date.parse(s.observedAt)<started||
 Date.parse(s.observedAt)>finished||finished-Date.parse(s.observedAt)>1000||finished>=Date.parse(s.expiresAt))return null;
 return Object.freeze(s);
}
export function createRioOneExistingSessionLookupV312(configuration){
 const c=snapshot(configuration,['tenantRef','allowedOrigin','readRequestContext','readExistingServerSession','now','maxConcurrentLookups']);
 let origin;try{origin=new URL(c?.allowedOrigin);}catch{}
 if(!c||typeof c.tenantRef!=='string'||!ID.test(c.tenantRef)||!origin||typeof c.allowedOrigin!=='string'||
 origin.protocol!=='https:'||origin.origin!==c.allowedOrigin||origin.username||origin.password||
 [c.readRequestContext,c.readExistingServerSession,c.now].some(f=>typeof f!=='function')||
 !Number.isSafeInteger(c.maxConcurrentLookups)||c.maxConcurrentLookups<1||c.maxConcurrentLookups>16)
 throw TypeError('EXACT_TRUSTED_EXISTING_SESSION_LOOKUP_CONFIGURATION_REQUIRED');
 configuration=undefined;
 const tenantRef=c.tenantRef,allowedOrigin=c.allowedOrigin,host=origin.host,readContext=c.readRequestContext;
 const readSession=c.readExistingServerSession,now=c.now,capacity=c.maxConcurrentLookups;
 const pinned=new WeakMap(),busy=new WeakSet();let active=0;
 function deny(request){pinned.set(request,DENIED);return null;}
 function context(request){
  if(request.signal.aborted||request.method!=='POST')return null;
  const u=new URL(request.url);if(u.origin!==allowedOrigin||u.pathname!==PATH||u.search||u.hash)return null;
  const raw=readContext(request),ctx=snapshot(raw,['format','origin','method','target','tlsProtocol','headers','sessionAuthentication']);
  const h=ctx&&headers(ctx.headers);
  if(!ctx||!Object.isFrozen(raw)||ctx.format!=='rio-direct-https-request-context-v311'||
   ctx.origin!==allowedOrigin||ctx.method!=='POST'||ctx.target!==PATH||ctx.tlsProtocol!=='TLSv1.3'||
   ctx.sessionAuthentication!=='NOT_PROVIDED'||!h||h.host?.toLowerCase()!==host||h.origin!==allowedOrigin||
   h['x-rio-inspection']!=='1'||request.headers.get('Origin')!==allowedOrigin||
   request.headers.get('Host')?.toLowerCase()!==host||request.headers.get('X-RIO-Inspection')!=='1'||
   request.headers.get('Cookie')!==h.cookie)return null;
  return {raw,cookie:h.cookie};
 }
 async function readAuthenticatedOneSession(request){
  if(!(request instanceof Request))return null;
  if(pinned.get(request)===DENIED)return null;
  if(busy.has(request)||active>=capacity)return deny(request);
  busy.add(request);active++;
  try{
   const started=clock(now),before=context(request);if(!before)return deny(request);
   let token=cookie(before.cookie);if(!token)return deny(request);
   const digest=createHash('sha256').update('RIO_ONE_HTTP_SESSION_LOOKUP_V312\0'+JSON.stringify({
    tenantRef,origin:allowedOrigin,token})).digest('hex');token=undefined;
   const lookup=Object.freeze({format:'rio-one-existing-http-session-lookup-v312',tenantRef,origin:allowedOrigin,tokenSha256:digest});
   if(pinned.get(request)===DENIED)return null;
   const record=snapshot(await readSession(lookup),['format','state','tenantRef','origin','tokenSha256','recordRevision','session']);
   const finished=clock(now),after=context(request);
   if(pinned.get(request)===DENIED||finished<started||finished-started>1000||!after||after.raw!==before.raw||
    !record||record.format!=='rio-one-existing-http-session-record-v312'||record.state!=='ACTIVE'||
    record.tenantRef!==tenantRef||record.origin!==allowedOrigin||record.tokenSha256!==digest||
    !Number.isSafeInteger(record.recordRevision)||record.recordRevision<1)return deny(request);
   const s=session(record.session,tenantRef,started,finished);if(!s)return deny(request);
   const prior=pinned.get(request);
   if(prior&&(prior.tokenSha256!==digest||prior.recordRevision!==record.recordRevision||
    STABLE.some(k=>prior.session[k]!==s[k])))return deny(request);
   pinned.set(request,Object.freeze({tokenSha256:digest,recordRevision:record.recordRevision,session:s}));
   return s;
  }catch{return deny(request);}
  finally{busy.delete(request);active--;}
 }
 function getStatus(){return Object.freeze({format:'rio-one-existing-session-lookup-status-v312',inFlightLookups:active,
  capacity,sessionIssuance:false,realIdpVerified:false,acceptance:'HOLD',authorization:'NONE',productionReady:false});}
 return Object.freeze({readAuthenticatedOneSession,getStatus,format:'rio-one-existing-session-lookup-v312',
  sessionIssuance:false,realIdpVerified:false,acceptance:'HOLD',authorization:'NONE',productionReady:false});
}
