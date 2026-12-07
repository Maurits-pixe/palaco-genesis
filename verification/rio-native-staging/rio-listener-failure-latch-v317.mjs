/** Bounded first listener-failure observation. Trusted host notification; no OS attestation. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioListenerFailureLatchV317(configuration){
 const c=data(configuration,['runtimeId','readPhase','requestClose']);
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId||
  typeof c.readPhase!=='function'||typeof c.requestClose!=='function')
  throw TypeError('EXACT_LISTENER_FAILURE_LATCH_CONFIGURATION_REQUIRED');
 configuration=undefined;
 const runtimeId=c.runtimeId,readPhase=c.readPhase,requestClose=c.requestClose;
 let sealed=false,report=null,closeRequestThrew=false;
 function getStatus(){return Object.freeze({format:'rio-listener-failure-latch-status-v317',runtimeId,
  sealed,report,closeRequestThrew,acceptance:'HOLD',authorization:'NONE'});}
 function observe(source){
  if(sealed)return null;if(report)return report;
  let phase;try{phase=readPhase();}catch{}
  if(!['LISTENING','STOPPING','STOPPED'].includes(phase))phase='UNKNOWN';
  report=Object.freeze({format:'rio-listener-failure-report-v317',runtimeId,source,phase,
   issue:'HTTPS_LISTENER_ERROR_OBSERVED',acceptance:'HOLD',authorization:'NONE'});
  try{requestClose();}catch{closeRequestThrew=true;}
  return report;
 }
 function reportHostFailure(command){
  if(sealed)return null;
  const next=data(command,['runtimeId','reason']);
  if(!next||next.runtimeId!==runtimeId||next.reason!=='HOST_LISTENER_FAILURE')return null;
  return observe('TRUSTED_HOST_REPORT');
 }
 function seal(){sealed=true;return getStatus();}
 return Object.freeze({getStatus,reportHostFailure,observeNativeFailure:()=>observe('NATIVE_LISTENER_EVENT'),seal});
}
