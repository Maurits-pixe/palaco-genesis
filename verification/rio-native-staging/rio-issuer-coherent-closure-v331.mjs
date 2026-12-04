/** Complete settled issuer-read cancellation/failure facts over preserved binding/listener assessment. */
import {assessRioBindingCoherentClosureV330} from './rio-binding-coherent-closure-v330.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const readKeys=['format','runtimeId','stopRequested','readsInFlight','initialReadsInFlight','runtimeReadsInFlight',
 'initialCancellationSettled','initialCancellationDisposition','initialCallbackFailed','runtimeCallbackFailed',
 'runtimeAbortAcknowledged','acceptance','authorization'];
const dispositions=['ABORT_ACKNOWLEDGED','RESULT_WITHHELD_AFTER_STOP','NOT_STARTED_AFTER_STOP'];
export function assessRioIssuerCoherentClosureV331(snapshot){
 const r=data(snapshot,['format','runtimeId','origin','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-issuer-coherent-startup-controller-status-v331')return null;
 const runtime=data(r.runtime,['format','state','runtimeId','origin','startup','issuerReads','listener','host',
  'stopInitiation','listenerFailure','binding','acceptance','authorization','productionReady']);
 const reads=runtime&&data(runtime.issuerReads,readKeys,true);
 const startup=runtime&&data(runtime.startup,['outcome','closeRequestedBeforeReady']);
 const binding=runtime&&data(runtime.binding,['state']);
 if(!runtime||!reads||!startup||!binding||reads.format!=='rio-abortable-issuer-read-status-v319'||
  reads.runtimeId!==r.runtimeId||reads.acceptance!=='HOLD'||reads.authorization!=='NONE'||reads.stopRequested!==true||
  [reads.readsInFlight,reads.initialReadsInFlight,reads.runtimeReadsInFlight].some(n=>n!==0||Object.is(n,-0))||
  ['initialCancellationSettled','initialCallbackFailed','runtimeCallbackFailed','runtimeAbortAcknowledged'].some(k=>typeof reads[k]!=='boolean'))
  return null;
 const cancelled=reads.initialCancellationDisposition!==null;
 if(reads.initialCancellationSettled!==cancelled||(cancelled&&!dispositions.includes(reads.initialCancellationDisposition)))return null;
 if(cancelled&&(startup.closeRequestedBeforeReady!==true||startup.outcome==='STARTED'||runtime.host!==null||binding.state!=='NOT_ATTEMPTED'))return null;
 if(reads.initialCallbackFailed&&(startup.outcome!=='FAILED'||r.readyOutcome!=='FAILED'||runtime.host!==null||binding.state!=='NOT_ATTEMPTED'))return null;
 if((reads.runtimeCallbackFailed||reads.runtimeAbortAcknowledged)&&
  (startup.outcome!=='STARTED'||runtime.host===null||binding.state!=='BOUND'))return null;
 const issuerReads=Object.freeze(reads);
 const base=assessRioBindingCoherentClosureV330({...r,format:'rio-binding-coherent-startup-controller-status-v330',
  runtime:{...runtime,issuerReads}});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-issuer-coherent-closure-assessment-v331',issuerReadFacts:'COHERENT',issuerReads});
}
