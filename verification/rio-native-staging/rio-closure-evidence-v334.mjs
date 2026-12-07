/** Bounded offline closure evidence. SHA-256 integrity and recomputation are not source authentication. */
import {createHash} from 'node:crypto';
import {assessRioShutdownContextCoherentClosureV333 as assess} from './rio-shutdown-context-coherent-closure-v333.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
const FORMAT='rio-closure-evidence-record-v334',MAX_BYTES=65536;
const hash=text=>createHash('sha256').update(text,'utf8').digest('hex');
function data(value,keys,exact=false){
 if(value===null||typeof value!=='object'||Array.isArray(value))throw Error('DATA');
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))throw Error('DATA');
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));
}
function flat(value,keys){
 const x=data(value,keys);if(Object.values(x).some(v=>v!==null&&!['string','number','boolean'].includes(typeof v)))throw Error('SCALAR');
 return x;
}
const marked=['format','state','acceptance','authorization'];
const notice=['format','runtimeId','source','phase','observedAtMonotonicMs','acceptance','authorization'];
function project(value){
 const s=data(value,['format','runtimeId','origin','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'ownerStopRequested','stopInitiation','stopBudget','deadline','deadlineObservedPhase','deadlineIssues','runtime',
  'acceptance','authorization','productionReady']);
 s.stopInitiation=flat(s.stopInitiation,notice);
 s.stopBudget=flat(s.stopBudget,['format','runtimeId','timeoutMs','state','exceeded','settlementObserved','overdueAtElapsedMs',
  'settledAtElapsedMs','issue','acceptance','authorization']);
 s.deadline=flat(s.deadline,['format','runtimeId','timeoutMs','state','exceeded','observedElapsedMs','issue','closeRequestThrew','acceptance','authorization']);
 const r=data(s.runtime,['format','state','runtimeId','origin','startup','issuerReads','listener','host','stopInitiation',
  'listenerFailure','binding','acceptance','authorization','productionReady']);s.runtime=r;
 r.startup=flat(r.startup,['format','outcome','phase','inFlight','closeRequestedBeforeReady','failureObserved','cleanupState']);
 r.issuerReads=flat(r.issuerReads,['format','runtimeId','stopRequested','readsInFlight','initialReadsInFlight','runtimeReadsInFlight',
  'initialCancellationSettled','initialCancellationDisposition','initialCallbackFailed','runtimeCallbackFailed','runtimeAbortAcknowledged','acceptance','authorization']);
 r.listener=flat(r.listener,['state','activeNetworkConnections','errorObserved','everListened','binding','address','port']);
 r.stopInitiation=flat(r.stopInitiation,notice);
 r.binding=flat(r.binding,['format','runtimeId','address','port','state','issue','closeRequestedAtOutcome','acceptance','authorization']);
 const latch=data(r.listenerFailure,['format','runtimeId','sealed','report','closeRequestThrew','acceptance','authorization']);
 latch.report=latch.report===null?null:flat(latch.report,['format','runtimeId','source','phase','issue','acceptance','authorization']);r.listenerFailure=latch;
 if(r.host!==null){
  const h=data(r.host,[...marked,'host','source','service','transport','productionReady']);r.host=h;
  h.host=flat(h.host,[...marked,'httpAdmissionStop','serviceDrain','hostResourceRelease','productionReady']);
  h.source=flat(h.source,[...marked,'inFlightAuthentications','inFlightLookups','activeDatabaseReads','productionReady']);
  h.transport=flat(h.transport,[...marked,'inFlightTransport','productionReady']);
  h.service=data(h.service,[...marked,'inFlightInspections','readerCancellationsInFlight','signer']);
  h.service.signer=flat(h.service.signer,[...marked,'backendState','inFlight','candidateChecksInFlight','acceptingWork']);
 }
 return s;
}
function canonical(value){
 let nodes=0;const path=new Set();
 const str=v=>{if(Buffer.byteLength(v,'utf8')>2048)throw Error('STRING');return JSON.stringify(v);};
 function visit(v,depth){
  if(++nodes>2048||depth>12)throw Error('BOUND');
  if(v===null)return 'null';
  if(typeof v==='string')return str(v);
  if(typeof v==='boolean')return v?'true':'false';
  if(typeof v==='number'){if(!Number.isFinite(v)||Object.is(v,-0))throw Error('NUMBER');return JSON.stringify(v);}
  if(typeof v!=='object'||path.has(v))throw Error('JSON');
  path.add(v);let out;
  const d=Object.getOwnPropertyDescriptors(v);
  if(Array.isArray(v)){
   const n=d.length?.value;
   if(!Number.isSafeInteger(n)||n<0||n>128||d.length.enumerable||Reflect.ownKeys(d).length!==n+1)throw Error('ARRAY');
   const parts=Array.from({length:n},(_,i)=>{
    const x=d[String(i)];if(!x||!Object.hasOwn(x,'value')||!x.enumerable)throw Error('ARRAY');
    return visit(x.value,depth+1);
   });out='['+parts.join(',')+']';
  }else{
   const proto=Object.getPrototypeOf(v),keys=Reflect.ownKeys(d);
   if((proto!==Object.prototype&&proto!==null)||keys.length>128||
    keys.some(k=>typeof k!=='string'||!d[k].enumerable||!Object.hasOwn(d[k],'value')))throw Error('OBJECT');
   keys.sort();out='{'+keys.map(k=>str(k)+':'+visit(d[k].value,depth+1)).join(',')+'}';
  }
  path.delete(v);return out;
 }
 const text=visit(value,0);if(Buffer.byteLength(text,'utf8')>MAX_BYTES)throw Error('SIZE');return text;
}
const refused=issue=>Object.freeze({format:'rio-closure-evidence-verification-v334',result:'REFUSED',issue,
 sourceAuthenticity:'NOT_VERIFIED',...B});
export function createRioClosureEvidenceV334(configuration){
 try{
  const c=data(configuration,['snapshot','assessment'],true);
  // Detach every selected fact before assessment; never serialize a live status or an ignored property.
  const snapshot=JSON.parse(canonical(project(c.snapshot))),expected=assess(snapshot);
  if(!expected||canonical(c.assessment)!==canonical(expected))return null;
  const recordJson=canonical({format:FORMAT,runtimeId:snapshot.runtimeId,snapshot,assessment:expected});
  return Object.freeze({format:'rio-closure-evidence-export-v334',runtimeId:snapshot.runtimeId,
   recordJson,sha256:hash(recordJson),sourceAuthenticity:'NOT_VERIFIED',...B});
 }catch{return null;}
}
export function verifyRioClosureEvidenceV334(configuration){
 let c;
 try{c=data(configuration,['recordJson','expectedSha256'],true);}catch{return refused('CONFIGURATION_INVALID');}
 if(typeof c.recordJson!=='string'||Buffer.byteLength(c.recordJson,'utf8')<1||Buffer.byteLength(c.recordJson,'utf8')>MAX_BYTES||
  typeof c.expectedSha256!=='string'||!/^[a-f0-9]{64}$/.test(c.expectedSha256))return refused('CONFIGURATION_INVALID');
 const sha256=hash(c.recordJson);if(sha256!==c.expectedSha256)return refused('PIN_MISMATCH');
 try{
  const parsed=JSON.parse(c.recordJson);
  if(canonical(parsed)!==c.recordJson)return refused('RECORD_INVALID');
  const r=data(parsed,['format','runtimeId','snapshot','assessment'],true);
  if(r.format!==FORMAT||typeof r.runtimeId!=='string'||r.runtimeId!==r.snapshot?.runtimeId)return refused('RECORD_INVALID');
  const snapshot=project(r.snapshot);
  if(canonical(snapshot)!==canonical(r.snapshot))return refused('RECORD_INVALID');
  const expected=assess(snapshot);
  if(!expected||canonical(r.assessment)!==canonical(expected))return refused('ASSESSMENT_MISMATCH');
  return Object.freeze({format:'rio-closure-evidence-verification-v334',result:'PASS',issue:null,runtimeId:r.runtimeId,
   sha256,pinMatch:true,recomputed:true,assessment:expected,sourceAuthenticity:'NOT_VERIFIED',...B});
 }catch{return refused('RECORD_INVALID');}
}
