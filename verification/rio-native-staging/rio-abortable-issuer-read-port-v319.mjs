/** Cooperative issuer-read cancellation. Signal delivery never substitutes for callback settlement. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioAbortableIssuerReadPortV319(configuration){
 const c=data(configuration,['runtimeId','readIssuerKeyState']);
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId||typeof c.readIssuerKeyState!=='function')
  throw TypeError('EXACT_ABORTABLE_ISSUER_READ_PORT_REQUIRED');
 configuration=undefined;
 const runtimeId=c.runtimeId,read=c.readIssuerKeyState,abort=new AbortController();
 const reason=new DOMException('RIO_RUNTIME_STOP_REQUESTED','AbortError');
 let initial=0,runtime=0,initialCancellationDisposition=null,initialCallbackFailed=false,runtimeCallbackFailed=false,runtimeAbortAcknowledged=false;
 const markInitial=disposition=>{if(initialCancellationDisposition===null)initialCancellationDisposition=disposition;};
 function getStatus(){return Object.freeze({format:'rio-abortable-issuer-read-status-v319',runtimeId,
  stopRequested:abort.signal.aborted,readsInFlight:initial+runtime,initialReadsInFlight:initial,runtimeReadsInFlight:runtime,
  initialCancellationSettled:initialCancellationDisposition!==null,initialCancellationDisposition,
  initialCallbackFailed,runtimeCallbackFailed,runtimeAbortAcknowledged,acceptance:'HOLD',authorization:'NONE'});}
 async function invoke(purpose){
  const startup=purpose==='INITIAL_HOST_ASSESSMENT';
  if(abort.signal.aborted){if(startup)markInitial('NOT_STARTED_AFTER_STOP');return null;}
  if(startup)initial++;else runtime++;
  const context=Object.freeze({format:'rio-issuer-key-read-context-v319',runtimeId,purpose,signal:abort.signal});
  try{
   const value=await read(context);
   if(abort.signal.aborted){if(startup)markInitial('RESULT_WITHHELD_AFTER_STOP');return null;}
   return value;
  }catch(error){
   if(abort.signal.aborted&&error===abort.signal.reason){
    if(startup)markInitial('ABORT_ACKNOWLEDGED');else runtimeAbortAcknowledged=true;
   }else{if(startup)initialCallbackFailed=true;else runtimeCallbackFailed=true;}
   return null;
  }finally{if(startup)initial--;else runtime--;}
 }
 function requestStop(){if(!abort.signal.aborted)abort.abort(reason);return getStatus();}
 return Object.freeze({readInitialIssuerKeyState:()=>invoke('INITIAL_HOST_ASSESSMENT'),
  readRuntimeIssuerKeyState:()=>invoke('RUNTIME_ISSUER_CHECK'),getStatus,requestStop});
}
