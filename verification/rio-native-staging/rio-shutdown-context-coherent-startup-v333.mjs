/** Separate startup and stop observation over the preserved v320 runtime; actual work remains awaited. */
import {assessRioShutdownContextCoherentClosureV333} from './rio-shutdown-context-coherent-closure-v333.mjs';
import {createRioStopBudgetV322} from './rio-stop-budget-v322.mjs';
import {performance} from 'node:perf_hooks';
import {createRioLoopbackStartupV323} from './rio-loopback-startup-v323.mjs';
import {createRioStartupBudgetV321} from './rio-startup-budget-v321.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
export function createRioShutdownContextCoherentStartupV333(configuration){
 const c=data(configuration,['startupTimeoutMs','stopTimeoutMs','runtimeConfiguration']);configuration=undefined;
 if(!c||!Number.isSafeInteger(c.startupTimeoutMs)||c.startupTimeoutMs<10||c.startupTimeoutMs>30000||
  !Number.isSafeInteger(c.stopTimeoutMs)||c.stopTimeoutMs<10||c.stopTimeoutMs>30000)
  throw TypeError('EXACT_STOP_BUDGET_STARTUP_CONFIGURATION_REQUIRED');
 const timeoutMs=c.startupTimeoutMs,stopTimeoutMs=c.stopTimeoutMs,startedAt=performance.now();
 const runtime=createRioLoopbackStartupV323(c.runtimeConfiguration);c.runtimeConfiguration=undefined;
 let stopTimer=null,stopStartedAt=null,stopInitiation=null,closureAssessment=null;
 let timer=null,ownerStopRequested=false,closeStarted=false,closeResolved=false,readyResolved=false;
 let outcome='PENDING',observedPhase=null,closedRuntime=null,resolveReady,resolveCompletion,resolveInnerClose;
 const ready=new Promise(resolve=>{resolveReady=resolve;});
 const completion=new Promise(resolve=>{resolveCompletion=resolve;});
 const innerClose=new Promise(resolve=>{resolveInnerClose=resolve;});
 const elapsed=()=>Math.max(0,performance.now()-startedAt);
 function clearTimer(){if(timer!==null){clearTimeout(timer);timer=null;}}
 function clearStopTimer(){if(stopTimer!==null){clearTimeout(stopTimer);stopTimer=null;}}
 function armStop(){
  if(stopBudget.getStatus().state!=='WAITING')return;
  stopTimer=setTimeout(()=>{stopTimer=null;stopBudget.check();if(stopBudget.getStatus().state==='WAITING')armStop();},
   Math.max(1,Math.ceil(stopTimeoutMs-(performance.now()-stopStartedAt))));
 }
 function getStatus(){
  const s=runtime.control.getStatus(),b=budget.getStatus(),stop=stopBudget.getStatus();
  const stoppedByBudget=b.state==='EXCEEDED'||b.state==='CLOCK_FAILED'||b.closeRequestThrew||stop.issue!==null;
  const state=stoppedByBudget?(closedRuntime&&readyResolved?'HELD':'STOPPING'):s.state;
  return Object.freeze({format:'rio-shutdown-context-coherent-startup-controller-status-v333',state,runtimeId:runtime.runtimeId,origin:runtime.origin,
   readyOutcome:outcome,readyResultAvailable:readyResolved,closeCompletionConfirmed:closeResolved,
   ownerStopRequested,stopInitiation,closureAssessment,stopBudget:stop,deadline:b,deadlineObservedPhase:observedPhase,
   deadlineIssues:Object.freeze([...(b.issue?[b.issue]:[]),...(b.closeRequestThrew?['STARTUP_BUDGET_CLOSE_REQUEST_THREW']:[])]),
   runtime:s,...B});
 }
 function maybeCompleteClose(){
  if(closedRuntime&&readyResolved&&!closeResolved){stopBudget.settle();clearStopTimer();closeResolved=true;closureAssessment=assessRioShutdownContextCoherentClosureV333(getStatus());resolveCompletion(getStatus());}
 }
 function beginClose(){
  if(!closeStarted){
   closeStarted=true;if(stopStartedAt===null)stopStartedAt=performance.now();stopBudget.start();armStop();
   void runtime.control.close().then(s=>{closedRuntime=s;resolveInnerClose(s);maybeCompleteClose();});
  }
  return innerClose;
 }
 const stopBudget=createRioStopBudgetV322({runtimeId:runtime.runtimeId,timeoutMs:stopTimeoutMs,
  readElapsedMs:()=>Math.max(0,performance.now()-stopStartedAt)});
 const budget=createRioStartupBudgetV321({runtimeId:runtime.runtimeId,timeoutMs,readElapsedMs:elapsed,
  requestStop:()=>{clearTimer();observedPhase=runtime.control.getStatus().startup.phase;void beginClose();}});
 function arm(){
  if(budget.getStatus().state!=='ARMED')return;
  timer=setTimeout(()=>{timer=null;budget.check();if(budget.getStatus().state==='ARMED')arm();},
   Math.max(1,Math.ceil(timeoutMs-elapsed())));
 }
 function close(){
  ownerStopRequested=true;budget.ownerStop();clearTimer();void beginClose();return completion;
 }
 async function observeReady(result){
  if(!ownerStopRequested)budget.observeReady();clearTimer();
  const b=budget.getStatus(),deadlineStop=b.state==='EXCEEDED'||b.state==='CLOCK_FAILED'||b.closeRequestThrew;
  let cleanupState=result.cleanupState;
  if(deadlineStop||ownerStopRequested||result.outcome!=='STARTED'){
   const end=await beginClose();cleanupState=end.startup.cleanupState;
  }
  const failed=result.outcome==='FAILED'||['HELD','NOT_CONFIRMED'].includes(cleanupState)||
   b.state==='CLOCK_FAILED'||b.closeRequestThrew;
  outcome=failed?'FAILED':b.state==='EXCEEDED'?'TIMED_OUT':ownerStopRequested?'CANCELLED':result.outcome;
  const record=Object.freeze({format:'rio-shutdown-context-coherent-startup-result-v333',outcome,underlyingOutcome:result.outcome,
   runtimeId:runtime.runtimeId,origin:runtime.origin,cleanupState,binding:result.binding,deadline:b,...B});
  readyResolved=true;resolveReady(record);maybeCompleteClose();
 }
 void runtime.stopInitiated.then(report=>{
  stopInitiation=report;
  if(!closeStarted){stopStartedAt=report.observedAtMonotonicMs;void beginClose();}
 });
 void runtime.ready.then(observeReady);
 budget.check();arm();
 const signer=runtime.signerControl;
 const canManage=()=>outcome==='STARTED'&&!ownerStopRequested&&!closeStarted;
 return Object.freeze({format:'rio-shutdown-context-coherent-startup-controller-v333',runtimeId:runtime.runtimeId,origin:runtime.origin,
  binding:'LOOPBACK_ONLY',ready,
  control:Object.freeze({getStatus,close,reportListenerFailure:command=>{
   if(outcome!=='STARTED')return null;const report=runtime.control.reportListenerFailure(command);
   return report;
  },acceptance:'HOLD',authorization:'NONE'}),
  signerControl:Object.freeze({getStatus:signer.getStatus,getLastAttemptResult:signer.getLastAttemptResult,
   retireGeneration:command=>canManage()?signer.retireGeneration(command):null,
   installReplacement:command=>canManage()?signer.installReplacement(command):Promise.resolve(null),
   cancelReplacement:command=>canManage()?signer.cancelReplacement(command):null,acceptance:'HOLD',authorization:'NONE'}),
  realOneGatewayConnected:false,sessionIssuance:false,...B});
}
