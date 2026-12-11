/** Coherent historical bind outcome and local origin over preserved listener/cleanup assessment. */
import {assessRioListenerCoherentClosureV329} from './rio-listener-coherent-closure-v329.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const bindingKeys=['format','runtimeId','address','port','state','issue','closeRequestedAtOutcome','acceptance','authorization'];
const issues=['HTTPS_ADDRESS_IN_USE','HTTPS_BIND_PERMISSION_DENIED','HTTPS_BIND_NOT_CONFIRMED'];
export function assessRioBindingCoherentClosureV330(snapshot){
 const r=data(snapshot,['format','runtimeId','origin','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-binding-coherent-startup-controller-status-v330')return null;
 const runtime=data(r.runtime,['format','state','runtimeId','origin','startup','issuerReads','listener','host',
  'stopInitiation','listenerFailure','binding','acceptance','authorization','productionReady']);
 const b=runtime&&data(runtime.binding,bindingKeys,true);
 const listener=runtime&&data(runtime.listener,['state','activeNetworkConnections','errorObserved','everListened','binding','address','port']);
 const startup=runtime&&data(runtime.startup,['outcome','closeRequestedBeforeReady']);
 if(!runtime||!b||!listener||!startup||b.format!=='rio-listener-bind-outcome-v320'||b.runtimeId!==r.runtimeId||
  b.address!=='127.0.0.1'||!Number.isSafeInteger(b.port)||b.port<1||b.port>65535||
  b.acceptance!=='HOLD'||b.authorization!=='NONE'||listener.binding!=='LOOPBACK_ONLY'||
  listener.address!==b.address||listener.port!==b.port||typeof listener.everListened!=='boolean')return null;
 const origin=new URL('https://127.0.0.1:'+b.port).origin;
 if(r.origin!==origin||runtime.origin!==origin)return null;
 if(b.state==='NOT_ATTEMPTED'){
  if(b.issue!==null||b.closeRequestedAtOutcome!==null||listener.everListened||startup.outcome==='STARTED')return null;
 }else if(b.state==='BOUND'||b.state==='FAILED'){
  if(typeof b.closeRequestedAtOutcome!=='boolean'||runtime.host===null||
   (b.closeRequestedAtOutcome&&startup.closeRequestedBeforeReady!==true))return null;
  if(b.state==='BOUND'){
   if(b.issue!==null||!listener.everListened||(b.closeRequestedAtOutcome&&startup.outcome==='STARTED'))return null;
  }else if(!issues.includes(b.issue)||listener.everListened||startup.outcome!=='FAILED'||r.readyOutcome!=='FAILED')return null;
 }else return null;
 const binding=Object.freeze(b);
 const base=assessRioListenerCoherentClosureV329({...r,format:'rio-listener-coherent-startup-controller-status-v329',
  runtime:{...runtime,listener,binding}});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-binding-coherent-closure-assessment-v330',bindingFacts:'COHERENT',
  bindingOrigin:origin,binding});
}
