/** Complete first-stop context binding over the preserved v324 closure rules. */
import {assessRioClosureV324} from './rio-closure-assessment-v324.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const noticeKeys=['format','runtimeId','source','phase','observedAtMonotonicMs','acceptance','authorization'];
function notice(value,id){
 const n=data(value,noticeKeys,true);
 if(!n||n.format!=='rio-stop-initiation-report-v323'||n.runtimeId!==id||
  !['OWNER_CLOSE','STARTUP_FAILURE','LISTENER_FAILURE'].includes(n.source)||
  !['ASSESSING_HOST','BINDING_LISTENER','SETTLING','SETTLED'].includes(n.phase)||
  typeof n.observedAtMonotonicMs!=='number'||!Number.isFinite(n.observedAtMonotonicMs)||
  n.observedAtMonotonicMs<0||Object.is(n.observedAtMonotonicMs,-0)||n.acceptance!=='HOLD'||n.authorization!=='NONE')return null;
 return n;
}
export function assessRioContextBoundClosureV326(snapshot){
 const r=data(snapshot,['format','runtimeId','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-context-bound-startup-controller-status-v326')return null;
 const runtime=data(r.runtime,['format','state','runtimeId','startup','issuerReads','listener','host',
  'stopInitiation','acceptance','authorization','productionReady']);
 if(!runtime||runtime.format!=='rio-loopback-startup-controller-status-v323'||runtime.runtimeId!==r.runtimeId)return null;
 const outer=notice(r.stopInitiation,r.runtimeId),inner=notice(runtime.stopInitiation,r.runtimeId);
 if(!outer||!inner||noticeKeys.some(k=>!Object.is(outer[k],inner[k])))return null;
 const boundNotice=Object.freeze(outer);
 const base=assessRioClosureV324({...r,format:'rio-closure-assessed-startup-controller-status-v324',
  stopInitiation:boundNotice,runtime:{...runtime,stopInitiation:boundNotice}});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-context-bound-closure-assessment-v326',
  stopContextBinding:'ROOT_AND_RUNTIME_MATCH',stopInitiation:boundNotice});
}
