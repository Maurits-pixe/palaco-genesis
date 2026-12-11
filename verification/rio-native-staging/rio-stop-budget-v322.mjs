/** Elapsed stop observation; never forces or substitutes for provider settlement. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioStopBudgetV322(configuration){
 const c=data(configuration,['runtimeId','timeoutMs','readElapsedMs']);configuration=undefined;
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId||
  !Number.isSafeInteger(c.timeoutMs)||c.timeoutMs<10||c.timeoutMs>30000||typeof c.readElapsedMs!=='function')
  throw TypeError('EXACT_STOP_BUDGET_CONFIGURATION_REQUIRED');
 const runtimeId=c.runtimeId,timeoutMs=c.timeoutMs,readElapsed=c.readElapsedMs;
 let state='IDLE',exceeded=false,settlementObserved=false,overdueAtElapsedMs=null,settledAtElapsedMs=null,issue=null;
 function getStatus(){return Object.freeze({format:'rio-stop-budget-status-v322',runtimeId,timeoutMs,state,exceeded,
  settlementObserved,overdueAtElapsedMs,settledAtElapsedMs,issue,acceptance:'HOLD',authorization:'NONE'});}
 function sample(){
  try{const elapsed=readElapsed();if(typeof elapsed!=='number'||!Number.isFinite(elapsed)||elapsed<0)throw Error('CLOCK');
   return elapsed;}catch{state='CLOCK_FAILED';issue='HTTPS_STOP_CLOCK_NOT_CONFIRMED';return null;}
 }
 function observe(){
  const elapsed=sample();
  if(state==='WAITING'&&elapsed!==null&&elapsed>=timeoutMs){state='OVERDUE';exceeded=true;overdueAtElapsedMs=elapsed;issue='HTTPS_STOP_BUDGET_EXCEEDED';}
  return elapsed;
 }
 function check(){if(state==='WAITING')observe();return getStatus();}
 function start(){if(state!=='IDLE')return null;state='WAITING';return check();}
 function settle(){
  if(state==='IDLE')return null;if(settlementObserved)return getStatus();
  const elapsed=state==='CLOCK_FAILED'?null:observe();
  settlementObserved=true;settledAtElapsedMs=elapsed;
  if(state!=='CLOCK_FAILED')state=exceeded?'SETTLED_OVERDUE':'SETTLED_WITHIN_BUDGET';
  return getStatus();
 }
 return Object.freeze({getStatus,start,check,settle});
}
