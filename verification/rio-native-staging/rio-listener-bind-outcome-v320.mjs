/** One immutable bind attempt outcome; historical observation, never runtime authority. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioListenerBindOutcomeV320(configuration){
 const c=data(configuration,['runtimeId','port']);
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId||
  !Number.isSafeInteger(c.port)||c.port<1||c.port>65535)
  throw TypeError('EXACT_LISTENER_BIND_SCOPE_REQUIRED');
 configuration=undefined;
 const runtimeId=c.runtimeId,port=c.port;
 let state='NOT_ATTEMPTED',issue=null,closeRequestedAtOutcome=null,snapshot;
 function refresh(){snapshot=Object.freeze({format:'rio-listener-bind-outcome-v320',runtimeId,address:'127.0.0.1',port,
  state,issue,closeRequestedAtOutcome,acceptance:'HOLD',authorization:'NONE'});}
 refresh();
 function begin(){if(state!=='NOT_ATTEMPTED')return false;state='PENDING';refresh();return true;}
 function recordBound(closeRequested){
  if(state!=='PENDING'||typeof closeRequested!=='boolean')return false;
  state='BOUND';closeRequestedAtOutcome=closeRequested;refresh();return true;
 }
 function recordFailure(code,closeRequested){
  if(state!=='PENDING'||typeof closeRequested!=='boolean')return false;
  state='FAILED';closeRequestedAtOutcome=closeRequested;
  issue=code==='EADDRINUSE'?'HTTPS_ADDRESS_IN_USE':code==='EACCES'?'HTTPS_BIND_PERMISSION_DENIED':'HTTPS_BIND_NOT_CONFIRMED';
  refresh();return true;
 }
 return Object.freeze({begin,recordBound,recordFailure,getStatus:()=>snapshot});
}
