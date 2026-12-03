/** First immutable runtime stop notice; a promise observes intent, never cleanup completion. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioStopInitiationV323(configuration){
 const c=data(configuration,['runtimeId']);configuration=undefined;
 if(!c||typeof c.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(c.runtimeId)||
  Buffer.from(c.runtimeId,'base64url').toString('base64url')!==c.runtimeId)
  throw TypeError('EXACT_STOP_INITIATION_SCOPE_REQUIRED');
 const runtimeId=c.runtimeId;let report=null,resolveInitiated;
 const initiated=new Promise(resolve=>{resolveInitiated=resolve;});
 function getStatus(){return Object.freeze({format:'rio-stop-initiation-status-v323',runtimeId,report,acceptance:'HOLD',authorization:'NONE'});}
 function observe(observation){
  if(report)return report;
  const o=data(observation,['source','phase','observedAtMonotonicMs']);
  if(!o||!['OWNER_CLOSE','STARTUP_FAILURE','LISTENER_FAILURE'].includes(o.source)||
   !['ASSESSING_HOST','BINDING_LISTENER','SETTLING','SETTLED'].includes(o.phase)||
   typeof o.observedAtMonotonicMs!=='number'||!Number.isFinite(o.observedAtMonotonicMs)||o.observedAtMonotonicMs<0)return null;
  report=Object.freeze({format:'rio-stop-initiation-report-v323',runtimeId,source:o.source,phase:o.phase,
   observedAtMonotonicMs:o.observedAtMonotonicMs,acceptance:'HOLD',authorization:'NONE'});
  resolveInitiated(report);return report;
 }
 return Object.freeze({getStatus,observe,initiated});
}
