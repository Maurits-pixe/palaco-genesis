/** Fixed v314/v309/v310/v311 composition. DRAFT; caller owns actual HTTPS listener and pools. */
import {createRioDrainablePostgresSessionSourceV314} from './rio-drainable-postgres-session-source-v314.mjs';
import {createRioManagedInspectionServiceV309} from './rio-managed-inspection-service-v309.mjs';
import {createRioInspectionHostLifecycleV310} from './rio-inspection-host-lifecycle-v310.mjs';
import {createRioDirectHttpsInspectionBridgeV311} from './rio-direct-https-inspection-bridge-v311.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
const invoke=fn=>{try{return Promise.resolve(fn());}catch{return Promise.reject(Error('HOST_STOP_NOT_CONFIRMED'));}};
export async function createRioPostgresInspectionHostV315(configuration){
 const c=data(configuration,['tenantRef','allowedOrigin','issuerKey','privateSigningKey','readIssuerKeyState',
  'acquireSessionReadConnection','acquireOneReadConnection','receiptServices','now','limits','stopHttpAdmission','releaseHostResources']);
 const limits=c&&data(c.limits,['requestTimeoutMs','maxConcurrentInspections','maxConcurrentSignatures',
  'maxConcurrentSessionLookups','maxConcurrentTransportRequests']);
 configuration=undefined;
 if(!c||!limits||[c.readIssuerKeyState,c.acquireSessionReadConnection,c.acquireOneReadConnection,c.now,
  c.stopHttpAdmission,c.releaseHostResources].some(f=>typeof f!=='function')||
  !Number.isSafeInteger(limits.requestTimeoutMs)||limits.requestTimeoutMs<10||limits.requestTimeoutMs>30000||
  ['maxConcurrentInspections','maxConcurrentSignatures','maxConcurrentSessionLookups','maxConcurrentTransportRequests']
   .some(k=>!Number.isSafeInteger(limits[k])||limits[k]<1||limits[k]>16))
  throw TypeError('EXACT_POSTGRES_INSPECTION_HOST_CONFIGURATION_REQUIRED');
 const stopAdmission=c.stopHttpAdmission,releaseResources=c.releaseHostResources;
 let source,service,host,bridge;
 try{
  source=createRioDrainablePostgresSessionSourceV314({tenantRef:c.tenantRef,allowedOrigin:c.allowedOrigin,
   readRequestContext:request=>bridge?.context.readRequestContext(request)??null,
   acquireSessionReadConnection:c.acquireSessionReadConnection,now:c.now,maxConcurrentLookups:limits.maxConcurrentSessionLookups});
  service=await createRioManagedInspectionServiceV309({tenantRef:c.tenantRef,allowedOrigin:c.allowedOrigin,
   issuerKey:c.issuerKey,privateSigningKey:c.privateSigningKey,readIssuerKeyState:c.readIssuerKeyState,
   readAuthenticatedOneSession:source.authentication.readAuthenticatedOneSession,acquireOneReadConnection:c.acquireOneReadConnection,
   receiptServices:c.receiptServices,now:c.now,limits:{requestTimeoutMs:limits.requestTimeoutMs,
    maxConcurrentInspections:limits.maxConcurrentInspections,maxConcurrentSignatures:limits.maxConcurrentSignatures}});
  host=createRioInspectionHostLifecycleV310({service,stopHttpAdmission:async()=>{
   // Close owned admission first, including if the trusted external stop callback throws.
   const transport=bridge.control.close(),session=source.control.close(),external=invoke(stopAdmission);
   const completed=await Promise.allSettled([transport,session,external]);
   const t=bridge.control.getStatus(),s=source.control.getStatus();
   if(completed.some(r=>r.status!=='fulfilled')||t.state!=='CLOSED'||t.inFlightTransport!==0||
    s.state!=='CLOSED'||s.inFlightAuthentications!==0||s.inFlightLookups!==0||s.activeDatabaseReads!==0)
    throw Error('COMPOSED_ADMISSION_STOP_NOT_CONFIRMED');
  },releaseHostResources:releaseResources});
  bridge=createRioDirectHttpsInspectionBridgeV311({allowedOrigin:c.allowedOrigin,inspection:host.inspection,
   maxConcurrentRequests:limits.maxConcurrentTransportRequests});
 }catch{
  await Promise.allSettled([source?.control.close(),service?.control.close(),bridge?.control.close()]);
  throw TypeError('POSTGRES_INSPECTION_HOST_ASSEMBLY_NOT_AVAILABLE');
 }finally{c.privateSigningKey=undefined;}
 let closing=false,resolveCompletion;
 const completion=new Promise(resolve=>{resolveCompletion=resolve;});
 function getStatus(){
  const h=host.control.getStatus();
  return Object.freeze({format:'rio-postgres-inspection-host-status-v315',state:h.state,host:h,
   source:source.control.getStatus(),service:service.control.getStatus(),transport:bridge.control.getStatus(),...B});
 }
 function close(){
  if(!closing){closing=true;void host.control.close().then(()=>{resolveCompletion(getStatus());});}
  return completion;
 }
 const signer=service.control;
 return Object.freeze({format:'rio-postgres-inspection-host-v315',transport:bridge.transport,
  control:Object.freeze({getStatus,close,acceptance:'HOLD',authorization:'NONE'}),
  signerControl:Object.freeze({getStatus:()=>signer.getStatus().signer,getLastAttemptResult:signer.getLastAttemptResult,
   retireGeneration:command=>closing?null:signer.retireGeneration(command),
   installReplacement:command=>closing?Promise.resolve(null):signer.installReplacement(command),
   cancelReplacement:command=>closing?null:signer.cancelReplacement(command),acceptance:'HOLD',authorization:'NONE'}),
  realOneGatewayConnected:false,sessionIssuance:false,...B});
}
