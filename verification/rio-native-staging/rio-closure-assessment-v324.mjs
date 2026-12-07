/** Closure assessment from settled runtime facts; no physical pool verification or authority. */
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const marked=x=>x?.acceptance==='HOLD'&&x?.authorization==='NONE';
const scoped=(x,id,format)=>x?.format===format&&x.runtimeId===id&&marked(x);
const baseKeys=['format','state','acceptance','authorization'];
export function assessRioClosureV324(snapshot){
 const r=data(snapshot,['format','runtimeId','state','readyOutcome','readyResultAvailable','closeCompletionConfirmed',
  'stopInitiation','stopBudget','runtime','acceptance','authorization','productionReady']);
 if(!r||r.format!=='rio-closure-assessed-startup-controller-status-v324'||!marked(r)||r.productionReady!==false||
  typeof r.runtimeId!=='string'||!/^[A-Za-z0-9_-]{43}$/.test(r.runtimeId)||
  Buffer.from(r.runtimeId,'base64url').toString('base64url')!==r.runtimeId||
  !['CLOSED','HELD'].includes(r.state)||r.readyResultAvailable!==true||r.closeCompletionConfirmed!==true||
  !['STARTED','CANCELLED','FAILED','TIMED_OUT'].includes(r.readyOutcome))return null;
 const id=r.runtimeId,notice=data(r.stopInitiation,['format','runtimeId','source','acceptance','authorization']);
 const budget=data(r.stopBudget,['format','runtimeId','state','settlementObserved','acceptance','authorization']);
 const runtime=data(r.runtime,[...baseKeys,'runtimeId','startup','issuerReads','listener','host','productionReady']);
 if(!scoped(notice,id,'rio-stop-initiation-report-v323')||!['OWNER_CLOSE','STARTUP_FAILURE','LISTENER_FAILURE'].includes(notice.source)||
  !scoped(budget,id,'rio-stop-budget-status-v322')||budget.settlementObserved!==true||
  !['SETTLED_WITHIN_BUDGET','SETTLED_OVERDUE','CLOCK_FAILED'].includes(budget.state)||
  !scoped(runtime,id,'rio-loopback-startup-controller-status-v323')||!['CLOSED','HELD'].includes(runtime.state)||runtime.productionReady!==false)return null;
 const issues=[];
 const startup=data(runtime.startup,['format','phase','inFlight','cleanupState']);
 const reads=data(runtime.issuerReads,['format','runtimeId','readsInFlight','initialReadsInFlight','runtimeReadsInFlight','acceptance','authorization']);
 const listener=data(runtime.listener,['state','activeNetworkConnections']);
 if(!startup||startup.format!=='rio-loopback-startup-status-v323'||startup.phase!=='SETTLED'||startup.inFlight!==0)
  issues.push('STARTUP_SETTLEMENT_NOT_CONFIRMED');
 if(!scoped(reads,id,'rio-abortable-issuer-read-status-v319')||
  [reads.readsInFlight,reads.initialReadsInFlight,reads.runtimeReadsInFlight].some(n=>n!==0))issues.push('ISSUER_DRAIN_NOT_CONFIRMED');
 if(!listener||listener.state!=='STOPPED'||listener.activeNetworkConnections!==0)issues.push('LISTENER_DRAIN_NOT_CONFIRMED');
 let resource='NOT_CONFIRMED',drain='NOT_CONFIRMED';
 if(runtime.host===null){
  if(startup?.cleanupState==='NOT_ASSEMBLED'&&issues.length===0){resource='NOT_ASSEMBLED';drain='NOT_ASSEMBLED';
   issues.push('UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE');}
  else issues.push('HOST_ASSEMBLY_DISPOSITION_NOT_CONFIRMED');
 }else{
  const host=data(runtime.host,[...baseKeys,'host','source','service','transport','productionReady']);
  const life=host&&data(host.host,[...baseKeys,'httpAdmissionStop','serviceDrain','hostResourceRelease','productionReady']);
  const source=host&&data(host.source,[...baseKeys,'inFlightAuthentications','inFlightLookups','activeDatabaseReads','productionReady']);
  const service=host&&data(host.service,[...baseKeys,'inFlightInspections','readerCancellationsInFlight','signer']);
  const transport=host&&data(host.transport,[...baseKeys,'inFlightTransport','productionReady']);
  const signer=service&&data(service.signer,[...baseKeys,'backendState','inFlight','candidateChecksInFlight','acceptingWork']);
  if(!host||host.format!=='rio-postgres-inspection-host-status-v315'||!marked(host)||host.productionReady!==false||
   !life||life.format!=='rio-inspection-host-lifecycle-status-v310'||!marked(life)||life.productionReady!==false)issues.push('HOST_STATUS_NOT_CONFIRMED');
  if(!source||source.format!=='rio-drainable-postgres-source-status-v314'||!marked(source)||source.productionReady!==false||source.state!=='CLOSED'||
   [source.inFlightAuthentications,source.inFlightLookups,source.activeDatabaseReads].some(n=>n!==0))issues.push('SESSION_SOURCE_DRAIN_NOT_CONFIRMED');
  if(!service||service.format!=='rio-managed-inspection-service-status-v309'||!marked(service)||service.state!=='CLOSED'||
   service.inFlightInspections!==0||service.readerCancellationsInFlight!==0)issues.push('INSPECTION_SERVICE_DRAIN_NOT_CONFIRMED');
  if(!transport||transport.format!=='rio-direct-https-bridge-status-v311'||!marked(transport)||transport.productionReady!==false||transport.state!=='CLOSED'||
   transport.inFlightTransport!==0)issues.push('HTTPS_BRIDGE_DRAIN_NOT_CONFIRMED');
  if(!signer||signer.format!=='rio-one-history-bound-handover-v307'||!marked(signer)||signer.state!=='CLOSED'||
   signer.backendState!=='STOPPED'||signer.inFlight!==0||signer.candidateChecksInFlight!==0||signer.acceptingWork!==false)
   issues.push('SIGNER_DRAIN_NOT_CONFIRMED');
  if(life?.hostResourceRelease==='COMPLETED'&&life.format==='rio-inspection-host-lifecycle-status-v310'&&marked(life)&&life.productionReady===false)
   resource='CALLBACK_CONFIRMED';
  else issues.push('HOST_RESOURCE_RELEASE_NOT_CONFIRMED');
  if(host?.state!=='CLOSED'||life?.state!=='CLOSED'||life?.httpAdmissionStop!=='COMPLETED'||life?.serviceDrain!=='COMPLETED')
   issues.push('HOST_DRAIN_NOT_CONFIRMED');
  if(issues.length===0&&resource==='CALLBACK_CONFIRMED')drain='CONFIRMED';
 }
 return Object.freeze({format:'rio-closure-assessment-v324',runtimeId:id,barriersSettled:true,drain,
  registeredResourceRelease:resource,operationalState:r.state,startupOutcome:r.readyOutcome,stopSource:notice.source,
  stopBudgetState:budget.state,issues:Object.freeze(issues),resourceScope:'REGISTERED_HOST_RESOURCES_ONLY',
  physicalResourceVerification:'NOT_PROVIDED',acceptance:'HOLD',authorization:'NONE',productionReady:false});
}
