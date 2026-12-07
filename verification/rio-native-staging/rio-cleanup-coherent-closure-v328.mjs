/** Coherent runtime startup/host cleanup disposition over the preserved v327 assessment. */
import {assessRioBudgetConsistentClosureV327} from './rio-budget-consistent-closure-v327.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const startupKeys=['format','outcome','phase','inFlight','closeRequestedBeforeReady','failureObserved','cleanupState'];
export function assessRioCleanupCoherentClosureV328(snapshot){
 const r=data(snapshot,['format','runtimeId','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-cleanup-coherent-startup-controller-status-v328')return null;
 const runtime=data(r.runtime,['format','state','runtimeId','startup','issuerReads','listener','host',
  'stopInitiation','acceptance','authorization','productionReady']);
 const s=runtime&&data(runtime.startup,startupKeys,true);
 if(!runtime||!s||s.format!=='rio-loopback-startup-status-v323'||s.phase!=='SETTLED'||s.inFlight!==0||
  !['STARTED','CANCELLED','FAILED'].includes(s.outcome)||typeof s.closeRequestedBeforeReady!=='boolean'||
  typeof s.failureObserved!=='boolean'||s.failureObserved!==(s.outcome==='FAILED')||
  (s.outcome==='CANCELLED'&&!s.closeRequestedBeforeReady))return null;
 if((s.outcome==='FAILED'&&(r.readyOutcome!=='FAILED'||runtime.state!=='HELD'))||
  (r.readyOutcome==='STARTED'&&s.outcome!=='STARTED')||
  (['CANCELLED','TIMED_OUT'].includes(r.readyOutcome)&&s.outcome==='FAILED'))return null;
 const assembled=runtime.host!==null,host=assembled?data(runtime.host,['state']):null;
 if(assembled){
  if(!host||typeof host.state!=='string'||!['CLOSED','HELD','NOT_CONFIRMED'].includes(s.cleanupState)||
   (s.cleanupState==='CLOSED'&&host.state!=='CLOSED')||(s.cleanupState==='HELD'&&host.state!=='HELD'))return null;
 }else if(!['NOT_ASSEMBLED','NOT_CONFIRMED'].includes(s.cleanupState)||s.outcome==='STARTED')return null;
 if(['HELD','NOT_CONFIRMED'].includes(s.cleanupState)&&runtime.state!=='HELD')return null;
 const runtimeStartup=Object.freeze(s);
 const base=assessRioBudgetConsistentClosureV327({...r,format:'rio-budget-consistent-startup-controller-status-v327',
  runtime:{...runtime,startup:runtimeStartup}});
 if(!base)return null;
 const unconfirmed=s.cleanupState==='NOT_CONFIRMED';
 const issues=unconfirmed?Object.freeze([...base.issues,'HOST_CLOSE_COMPLETION_NOT_CONFIRMED']):base.issues;
 return Object.freeze({...base,format:'rio-cleanup-coherent-closure-assessment-v328',cleanupFacts:'COHERENT',
  runtimeStartup,hostAssembly:assembled?'ASSEMBLED':'NOT_ASSEMBLED',drain:unconfirmed?'NOT_CONFIRMED':base.drain,issues});
}
