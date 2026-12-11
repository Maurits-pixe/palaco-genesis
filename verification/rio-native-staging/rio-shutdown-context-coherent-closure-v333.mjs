/** Coherent first-stop provenance and deadline diagnostics over preserved startup-budget assessment. */
import {assessRioStartupBudgetCoherentClosureV332} from './rio-startup-budget-coherent-closure-v332.mjs';
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
function diagnostics(value){
 try{if(!Array.isArray(value))return null;const d=Object.getOwnPropertyDescriptors(value),n=d.length?.value;
 if(!Number.isSafeInteger(n)||n<0||n>2||d.length.enumerable||Reflect.ownKeys(d).length!==n+1)return null;
 for(let i=0;i<n;i++)if(!d[String(i)]||!Object.hasOwn(d[String(i)],'value')||!d[String(i)].enumerable)return null;
 return Object.freeze(Array.from({length:n},(_,i)=>d[String(i)].value));}catch{return null;}
}
export function assessRioShutdownContextCoherentClosureV333(snapshot){
 const r=data(snapshot,['format','runtimeId','origin','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'ownerStopRequested','stopInitiation','stopBudget','deadline','deadlineObservedPhase','deadlineIssues','runtime',
  'acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-shutdown-context-coherent-startup-controller-status-v333'||typeof r.ownerStopRequested!=='boolean')return null;
 const first=data(r.stopInitiation,['source','phase']),b=data(r.deadline,['state','issue','closeRequestThrew']);
 const runtime=data(r.runtime,['startup','binding']),startup=runtime&&data(runtime.startup,['outcome']);
 const binding=runtime&&data(runtime.binding,['state']),issues=diagnostics(r.deadlineIssues);
 if(!first||!b||!runtime||!startup||!binding||!issues)return null;
 const alarm=['EXCEEDED','CLOCK_FAILED'].includes(b.state);
 const phases=['ASSESSING_HOST','BINDING_LISTENER','SETTLING','SETTLED'];
 if(alarm?(!phases.includes(r.deadlineObservedPhase)&&!(r.deadlineObservedPhase===null&&b.closeRequestThrew===true)):
  r.deadlineObservedPhase!==null)return null;
 const expected=[...(b.issue?[b.issue]:[]),...(b.closeRequestThrew?['STARTUP_BUDGET_CLOSE_REQUEST_THREW']:[])];
 if(issues.length!==expected.length||issues.some((x,i)=>x!==expected[i])||
  (b.state==='OWNER_STOPPED'&&!r.ownerStopRequested))return null;
 if(first.source==='STARTUP_FAILURE'){
  if(startup.outcome!=='FAILED'||!['ASSESSING_HOST','BINDING_LISTENER'].includes(first.phase))return null;
 }else if(first.source==='LISTENER_FAILURE'){
  if(binding.state!=='BOUND'||!['BINDING_LISTENER','SETTLED'].includes(first.phase))return null;
 }else if(first.source==='OWNER_CLOSE'){
  if(!['ASSESSING_HOST','BINDING_LISTENER','SETTLED'].includes(first.phase)||(!r.ownerStopRequested&&!alarm))return null;
 }else return null;
 if((first.phase==='ASSESSING_HOST'&&binding.state!=='NOT_ATTEMPTED')||
  (first.phase==='BINDING_LISTENER'&&!['BOUND','FAILED'].includes(binding.state))||
  (first.phase==='SETTLED'&&startup.outcome!=='STARTED'))return null;
 const base=assessRioStartupBudgetCoherentClosureV332({...r,format:'rio-startup-budget-coherent-startup-controller-status-v332'});
 if(!base)return null;
 const shutdownContext=Object.freeze({format:'rio-shutdown-context-v333',runtimeId:r.runtimeId,
  ownerStopRequested:r.ownerStopRequested,firstStopSource:first.source,firstStopPhase:first.phase,
  deadlineObservedPhase:r.deadlineObservedPhase,deadlineIssues:issues,acceptance:'HOLD',authorization:'NONE'});
 return Object.freeze({...base,format:'rio-shutdown-context-coherent-closure-assessment-v333',
  shutdownContextFacts:'COHERENT',shutdownContext});
}
