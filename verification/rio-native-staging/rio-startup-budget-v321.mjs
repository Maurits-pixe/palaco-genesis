/** Monotonic startup-budget observation; never a provider-completion assertion. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioStartupBudgetV321(configuration){
 const c=data(configuration,['runtimeId','timeoutMs','readElapsedMs','requestStop']);
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId||
  !Number.isSafeInteger(c.timeoutMs)||c.timeoutMs<10||c.timeoutMs>30000||
  typeof c.readElapsedMs!=='function'||typeof c.requestStop!=='function')
  throw TypeError('EXACT_STARTUP_BUDGET_CONFIGURATION_REQUIRED');
 configuration=undefined;
 const runtimeId=c.runtimeId,timeoutMs=c.timeoutMs,readElapsed=c.readElapsedMs,requestStop=c.requestStop;
 let state='ARMED',observedElapsedMs=null,issue=null,closeRequestThrew=false;
 function getStatus(){return Object.freeze({format:'rio-startup-budget-status-v321',runtimeId,timeoutMs,state,
  exceeded:state==='EXCEEDED',observedElapsedMs,issue,closeRequestThrew,acceptance:'HOLD',authorization:'NONE'});}
 function stop(){try{requestStop();}catch{closeRequestThrew=true;}}
 function check(){
  if(state!=='ARMED')return getStatus();
  let elapsed;try{elapsed=readElapsed();if(typeof elapsed!=='number'||!Number.isFinite(elapsed)||elapsed<0)throw Error('CLOCK');}
  catch{state='CLOCK_FAILED';issue='HTTPS_STARTUP_CLOCK_NOT_CONFIRMED';stop();return getStatus();}
  if(elapsed>=timeoutMs){state='EXCEEDED';observedElapsedMs=elapsed;issue='HTTPS_STARTUP_BUDGET_EXCEEDED';stop();}
  return getStatus();
 }
 function ownerStop(){if(state==='ARMED')state='OWNER_STOPPED';return getStatus();}
 function observeReady(){check();if(state==='ARMED')state='SETTLED_WITHIN_BUDGET';return getStatus();}
 return Object.freeze({getStatus,check,ownerStop,observeReady});
}
