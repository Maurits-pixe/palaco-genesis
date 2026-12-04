/** Coherent sealed listener-failure facts over preserved cleanup and timing assessment. */
import {assessRioCleanupCoherentClosureV328} from './rio-cleanup-coherent-closure-v328.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const latchKeys=['format','runtimeId','sealed','report','closeRequestThrew','acceptance','authorization'];
const reportKeys=['format','runtimeId','source','phase','issue','acceptance','authorization'];
export function assessRioListenerCoherentClosureV329(snapshot){
 const r=data(snapshot,['format','runtimeId','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-listener-coherent-startup-controller-status-v329')return null;
 const runtime=data(r.runtime,['format','state','runtimeId','startup','issuerReads','listener','host',
  'stopInitiation','listenerFailure','acceptance','authorization','productionReady']);
 const latch=runtime&&data(runtime.listenerFailure,latchKeys,true);
 const listener=runtime&&data(runtime.listener,['state','activeNetworkConnections','errorObserved']);
 const first=data(r.stopInitiation,['source']);
 if(!runtime||!latch||!listener||!first||latch.format!=='rio-listener-failure-latch-status-v317'||
  latch.runtimeId!==r.runtimeId||latch.sealed!==true||typeof latch.closeRequestThrew!=='boolean'||
  latch.acceptance!=='HOLD'||latch.authorization!=='NONE'||typeof listener.errorObserved!=='boolean')return null;
 let report=null;
 if(latch.report!==null){
  report=data(latch.report,reportKeys,true);
  if(!report||report.format!=='rio-listener-failure-report-v317'||report.runtimeId!==r.runtimeId||
   !['TRUSTED_HOST_REPORT','NATIVE_LISTENER_EVENT'].includes(report.source)||
   !['LISTENING','STOPPING','STOPPED','UNKNOWN'].includes(report.phase)||report.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
   report.acceptance!=='HOLD'||report.authorization!=='NONE'||r.state!=='HELD'||runtime.state!=='HELD')return null;
  report=Object.freeze(report);
 }
 if(listener.errorObserved!==(report!==null)||(latch.closeRequestThrew&&report===null)||
  (first.source==='LISTENER_FAILURE'&&report===null))return null;
 const listenerFailure=Object.freeze({...latch,report});
 const base=assessRioCleanupCoherentClosureV328({...r,format:'rio-cleanup-coherent-startup-controller-status-v328',
  runtime:{...runtime,listener,listenerFailure}});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-listener-coherent-closure-assessment-v329',listenerFacts:'COHERENT',
  listenerFault:report?'RECORDED':'NOT_RECORDED',listenerFailure});
}
