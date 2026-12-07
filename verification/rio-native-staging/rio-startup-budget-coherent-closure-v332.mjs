/** Coherent historical startup deadline over preserved settled issuer/binding/cleanup assessment. */
import {assessRioIssuerCoherentClosureV331} from './rio-issuer-coherent-closure-v331.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const budgetKeys=['format','runtimeId','timeoutMs','state','exceeded','observedElapsedMs','issue','closeRequestThrew','acceptance','authorization'];
export function assessRioStartupBudgetCoherentClosureV332(snapshot){
 const r=data(snapshot,['format','runtimeId','origin','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','deadline','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-startup-budget-coherent-startup-controller-status-v332')return null;
 const b=data(r.deadline,budgetKeys,true),runtime=data(r.runtime,['startup']);
 const startup=runtime&&data(runtime.startup,['outcome','cleanupState']);
 if(!b||!startup||b.format!=='rio-startup-budget-status-v321'||b.runtimeId!==r.runtimeId||
  !Number.isSafeInteger(b.timeoutMs)||b.timeoutMs<10||b.timeoutMs>30000||
  typeof b.exceeded!=='boolean'||typeof b.closeRequestThrew!=='boolean'||b.acceptance!=='HOLD'||b.authorization!=='NONE')return null;
 const failed=startup.outcome==='FAILED'||['HELD','NOT_CONFIRMED'].includes(startup.cleanupState);
 if(b.state==='EXCEEDED'){
  if(!b.exceeded||typeof b.observedElapsedMs!=='number'||!Number.isFinite(b.observedElapsedMs)||
   b.observedElapsedMs<b.timeoutMs||b.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED'||r.state!=='HELD'||
   r.readyOutcome!==(failed||b.closeRequestThrew?'FAILED':'TIMED_OUT'))return null;
 }else if(b.state==='CLOCK_FAILED'){
  if(b.exceeded||b.observedElapsedMs!==null||b.issue!=='HTTPS_STARTUP_CLOCK_NOT_CONFIRMED'||
   r.state!=='HELD'||r.readyOutcome!=='FAILED')return null;
 }else if(b.state==='OWNER_STOPPED'||b.state==='SETTLED_WITHIN_BUDGET'){
  if(b.exceeded||b.observedElapsedMs!==null||b.issue!==null||b.closeRequestThrew)return null;
  if(b.state==='OWNER_STOPPED'){
   if(r.readyOutcome!==(failed?'FAILED':'CANCELLED'))return null;
  }else if(!['STARTED','FAILED'].includes(r.readyOutcome)||(r.readyOutcome==='FAILED'&&!failed))return null;
 }else return null;
 const startupBudget=Object.freeze(b);
 const base=assessRioIssuerCoherentClosureV331({...r,format:'rio-issuer-coherent-startup-controller-status-v331'});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-startup-budget-coherent-closure-assessment-v332',startupBudgetFacts:'COHERENT',startupBudget});
}
