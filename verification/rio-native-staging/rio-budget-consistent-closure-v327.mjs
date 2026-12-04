/** Coherent settled stop-budget facts over the preserved context-bound closure rules. */
import {assessRioContextBoundClosureV326} from './rio-context-bound-closure-v326.mjs';
function data(value,keys,exact=false){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if((exact&&Reflect.ownKeys(d).length!==keys.length)||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const elapsed=n=>typeof n==='number'&&Number.isFinite(n)&&n>=0&&!Object.is(n,-0);
const budgetKeys=['format','runtimeId','timeoutMs','state','exceeded','settlementObserved',
 'overdueAtElapsedMs','settledAtElapsedMs','issue','acceptance','authorization'];
function budget(value,id){
 const b=data(value,budgetKeys,true);
 if(!b||b.format!=='rio-stop-budget-status-v322'||b.runtimeId!==id||
  !Number.isSafeInteger(b.timeoutMs)||b.timeoutMs<10||b.timeoutMs>30000||
  b.settlementObserved!==true||typeof b.exceeded!=='boolean'||b.acceptance!=='HOLD'||b.authorization!=='NONE')return null;
 if(b.state==='SETTLED_WITHIN_BUDGET'){
  if(b.exceeded||b.overdueAtElapsedMs!==null||b.issue!==null||!elapsed(b.settledAtElapsedMs)||b.settledAtElapsedMs>=b.timeoutMs)return null;
 }else if(b.state==='SETTLED_OVERDUE'){
  if(!b.exceeded||!elapsed(b.overdueAtElapsedMs)||b.overdueAtElapsedMs<b.timeoutMs||
   !elapsed(b.settledAtElapsedMs)||b.settledAtElapsedMs<b.overdueAtElapsedMs||b.issue!=='HTTPS_STOP_BUDGET_EXCEEDED')return null;
 }else if(b.state==='CLOCK_FAILED'){
  if(b.issue!=='HTTPS_STOP_CLOCK_NOT_CONFIRMED'||b.settledAtElapsedMs!==null||
   (b.exceeded?(!elapsed(b.overdueAtElapsedMs)||b.overdueAtElapsedMs<b.timeoutMs):b.overdueAtElapsedMs!==null))return null;
 }else return null;
 return Object.freeze(b);
}
export function assessRioBudgetConsistentClosureV327(snapshot){
 const r=data(snapshot,['format','runtimeId','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-budget-consistent-startup-controller-status-v327')return null;
 const b=budget(r.stopBudget,r.runtimeId),runtime=data(r.runtime,['state']);
 if(!b||!runtime||(b.state!=='SETTLED_WITHIN_BUDGET'&&r.state!=='HELD')||
  (r.state==='CLOSED'&&(runtime.state!=='CLOSED'||['FAILED','TIMED_OUT'].includes(r.readyOutcome))))return null;
 const base=assessRioContextBoundClosureV326({...r,format:'rio-context-bound-startup-controller-status-v326',stopBudget:b});
 if(!base)return null;
 return Object.freeze({...base,format:'rio-budget-consistent-closure-assessment-v327',stopBudgetFacts:'COHERENT',stopBudget:b});
}
