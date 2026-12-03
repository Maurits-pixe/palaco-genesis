/** Synchronous startup controller over the fixed local v315/v317 runtime contracts. DRAFT. */
import {performance} from 'node:perf_hooks';
import {createRioStopInitiationV323} from './rio-stop-initiation-v323.mjs';
import {createServer} from 'node:https';
import {createRioListenerBindOutcomeV320} from './rio-listener-bind-outcome-v320.mjs';
import {createRioAbortableIssuerReadPortV319} from './rio-abortable-issuer-read-port-v319.mjs';
import {randomBytes} from 'node:crypto';
import {createRioListenerFailureLatchV317} from './rio-listener-failure-latch-v317.mjs';
import {createRioPostgresInspectionHostV315} from './rio-postgres-inspection-host-v315.mjs';
const B=Object.freeze({acceptance:'HOLD',authorization:'NONE',productionReady:false});
function data(value,keys){
 try{if(value===null||typeof value!=='object'||Array.isArray(value))return null;
 const d=Object.getOwnPropertyDescriptors(value);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
function pem(value){
 if(typeof value==='string')return Buffer.byteLength(value)>0&&Buffer.byteLength(value)<=65536?Buffer.from(value):null;
 if(Buffer.isBuffer(value)&&value.length>0&&value.length<=65536)return Buffer.from(value);
 return null;
}
export function createRioLoopbackStartupV323(configuration){
 const c=data(configuration,['port','tls','hostConfiguration']);
 const t=c&&data(c.tls,['key','cert']);
 const h=c&&data(c.hostConfiguration,['tenantRef','issuerKey','privateSigningKey','readIssuerKeyState',
  'acquireSessionReadConnection','acquireOneReadConnection','receiptServices','now','limits','releaseHostResources']);
 configuration=undefined;
 if(!c||!t||!h||!Number.isSafeInteger(c.port)||c.port<1||c.port>65535||
  [h.readIssuerKeyState,h.acquireSessionReadConnection,h.acquireOneReadConnection,h.now,h.releaseHostResources].some(f=>typeof f!=='function'))
  throw TypeError('EXACT_LOOPBACK_HTTPS_CONFIGURATION_REQUIRED');
 let key=pem(t.key),cert=pem(t.cert);
 if(!key||!cert)throw TypeError('BOUNDED_TLS_PEM_MATERIAL_REQUIRED');
 const port=c.port,origin=new URL('https://127.0.0.1:'+port).origin,runtimeId=randomBytes(32).toString('base64url');
 let host,server,listenerState='NOT_STARTED',hasListened=false,stopping=false,closing=false;
 let outcome='PENDING',phase='ASSESSING_HOST',startupInFlight=1,closeRequestedBeforeReady=false;
 let startupFailureObserved=false,cleanupState='NOT_REQUESTED',stopPromise,ownedStopPromise;
 let resolveNetwork,resolveCompletion,resolveReady;
 const sockets=new Set(),networkClosed=new Promise(resolve=>{resolveNetwork=resolve;});
 const completion=new Promise(resolve=>{resolveCompletion=resolve;});
 const ready=new Promise(resolve=>{resolveReady=resolve;});
 const issuerReads=createRioAbortableIssuerReadPortV319({runtimeId,readIssuerKeyState:h.readIssuerKeyState});
 const binding=createRioListenerBindOutcomeV320({runtimeId,port});
 const stopNotice=createRioStopInitiationV323({runtimeId});
 const observeStop=source=>stopNotice.observe({source,phase,observedAtMonotonicMs:performance.now()});
 const completeNetwork=()=>{if(stopping&&sockets.size===0)resolveNetwork();};
 function getStatus(){
  const status=host?.control.getStatus()??null,failure=latch.getStatus();
  let state=startupInFlight?(closing?'STOPPING':'STARTING'):
   outcome==='FAILED'||cleanupState==='NOT_CONFIRMED'?'HELD':
   outcome==='CANCELLED'?(status?.state==='HELD'?'HELD':'CLOSED'):status.state;
  if(state==='CLOSED'&&failure.report)state='HELD';
  return Object.freeze({format:'rio-loopback-startup-controller-status-v323',state,origin,runtimeId,
   startup:Object.freeze({format:'rio-loopback-startup-status-v323',outcome,phase,inFlight:startupInFlight,
    closeRequestedBeforeReady,failureObserved:startupFailureObserved,cleanupState}),
   stopInitiation:stopNotice.getStatus().report,binding:binding.getStatus(),listenerFailure:failure,issuerReads:issuerReads.getStatus(),
   listener:Object.freeze({state:listenerState,everListened:hasListened,binding:'LOOPBACK_ONLY',address:'127.0.0.1',port,
    activeNetworkConnections:sockets.size,errorObserved:failure.report!==null,tlsProtocol:'TLSv1.3',
    maxHeaderBytes:16384,handshakeTimeoutMs:5000,headersTimeoutMs:10000,requestTimeoutMs:35000,
    socketTimeoutMs:35000,maxConnections:64}),
   host:status,listenerIssues:Object.freeze([...(failure.report?['HTTPS_LISTENER_ERROR_OBSERVED']:[]),
    ...(failure.closeRequestThrew?['LISTENER_FAILURE_CLOSE_REQUEST_THREW']:[]),
    ...(startupFailureObserved?['HTTPS_RUNTIME_STARTUP_FAILED']:[]),
    ...(binding.getStatus().issue?[binding.getStatus().issue]:[])]),...B});
 }
 function stopListener(){
  if(stopPromise)return stopPromise;
  stopping=true;listenerState='STOPPING';
  const stopped=new Promise((resolve,reject)=>{
   server.close(error=>{
    if(error&&error.code!=='ERR_SERVER_NOT_RUNNING')reject(Error('HTTPS_LISTENER_STOP_NOT_CONFIRMED'));else resolve();
   });
  });
  server.closeAllConnections();for(const socket of sockets)socket.destroy();completeNetwork();
  stopPromise=Promise.all([stopped,networkClosed]).then(()=>{listenerState='STOPPED';});return stopPromise;
 }
 function settleOwnedStop(){
  if(ownedStopPromise)return ownedStopPromise;
  ownedStopPromise=(async()=>{
   try{if(host)cleanupState=(await host.control.close()).state;else{await stopListener();cleanupState='NOT_ASSEMBLED';}}
   catch{cleanupState='NOT_CONFIRMED';}
  })();return ownedStopPromise;
 }
 async function finishClose(){await settleOwnedStop();latch.seal();resolveCompletion(getStatus());}
 function closeFor(source){
  if(!closing){
   closing=true;observeStop(source);
   if(startupInFlight)closeRequestedBeforeReady=true;
   issuerReads.requestStop();
   if(!startupInFlight)void finishClose();
  }
  return completion;
 }
 const close=()=>closeFor('OWNER_CLOSE');
 const latch=createRioListenerFailureLatchV317({runtimeId,readPhase:()=>listenerState,requestClose:()=>{void closeFor('LISTENER_FAILURE');}});
 try{
  server=createServer({key,cert,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ALPNProtocols:['http/1.1'],
   handshakeTimeout:5000,maxHeaderSize:16384,insecureHTTPParser:false},(incoming,outgoing)=>{
   if(host&&outcome==='STARTED'&&!closing)void host.transport.handleIncoming(incoming,outgoing);
   else{outgoing.writeHead(503,{'Connection':'close','Cache-Control':'no-store'});outgoing.end();}
  });
 }catch{throw TypeError('LOOPBACK_HTTPS_TLS_MATERIAL_NOT_AVAILABLE');}
 finally{key=undefined;cert=undefined;t.key=undefined;t.cert=undefined;}
 server.requestTimeout=35000;server.headersTimeout=10000;server.timeout=35000;server.keepAliveTimeout=1000;
 server.maxHeadersCount=0;server.maxConnections=64;
 server.on('connection',socket=>{
  sockets.add(socket);socket.once('close',()=>{sockets.delete(socket);completeNetwork();});if(stopping)socket.destroy();
 });
 server.on('upgrade',(_request,socket)=>socket.destroy());server.on('connect',(_request,socket)=>socket.destroy());
 for(const event of ['checkContinue','checkExpectation'])server.on(event,(_request,response)=>{
  response.writeHead(417,{'Connection':'close','Cache-Control':'no-store'});response.end();
 });
 server.on('clientError',(_error,socket)=>socket.destroy());
 server.on('tlsClientError',(_error,socket)=>socket?.destroy());
 server.on('error',()=>{if(hasListened)latch.observeNativeFailure();});
 async function initialize(){
  try{
   host=await createRioPostgresInspectionHostV315({...h,allowedOrigin:origin,stopHttpAdmission:stopListener,
    readIssuerKeyState:()=>startupInFlight?issuerReads.readInitialIssuerKeyState():issuerReads.readRuntimeIssuerKeyState()});
   if(!closing){
    phase='BINDING_LISTENER';listenerState='STARTING';binding.begin();
    await new Promise((resolve,reject)=>{
     const failed=error=>{server.removeListener('listening',listening);server.removeListener('error',failed);
      binding.recordFailure(error?.code,closing);reject(Error('HTTPS_LISTEN_NOT_CONFIRMED'));};
     const listening=()=>{server.removeListener('error',failed);listenerState='LISTENING';hasListened=true;
      if(binding.recordBound(closing))resolve();else reject(Error('HTTPS_BIND_OUTCOME_NOT_CONFIRMED'));};
     server.once('error',failed);server.once('listening',listening);
     try{server.listen({host:'127.0.0.1',port,exclusive:true});}catch(error){failed(error);}
    });
    if(latch.getStatus().report)throw Error('LISTENER_FAILED_DURING_START');
   }
   if(closing){outcome='CANCELLED';phase='SETTLING';await settleOwnedStop();}
   else outcome='STARTED';
  }catch{
   const r=issuerReads.getStatus();
   const cancelled=closeRequestedBeforeReady&&r.initialCancellationSettled&&!r.initialCallbackFailed&&!latch.getStatus().report&&binding.getStatus().state!=='FAILED';
   startupFailureObserved=!cancelled;outcome=cancelled?'CANCELLED':'FAILED';closing=true;observeStop('STARTUP_FAILURE');issuerReads.requestStop();
   phase='SETTLING';await settleOwnedStop();
  }finally{
   h.privateSigningKey=undefined;startupInFlight=0;phase='SETTLED';
   if(closing)latch.seal();
   resolveReady(Object.freeze({format:'rio-loopback-startup-result-v323',outcome,runtimeId,origin,cleanupState,binding:binding.getStatus(),...B}));
   if(closing)resolveCompletion(getStatus());
  }
 }
 void initialize();
 const signerControl=Object.freeze({
  getStatus:()=>host?.signerControl.getStatus()??null,
  getLastAttemptResult:()=>host?.signerControl.getLastAttemptResult()??null,
  retireGeneration:command=>outcome==='STARTED'&&!closing?host.signerControl.retireGeneration(command):null,
  installReplacement:command=>outcome==='STARTED'&&!closing?host.signerControl.installReplacement(command):Promise.resolve(null),
  cancelReplacement:command=>outcome==='STARTED'&&!closing?host.signerControl.cancelReplacement(command):null,
  acceptance:'HOLD',authorization:'NONE'});
 return Object.freeze({format:'rio-loopback-startup-controller-v323',runtimeId,origin,binding:'LOOPBACK_ONLY',ready,stopInitiated:stopNotice.initiated,
  control:Object.freeze({getStatus,close,reportListenerFailure:command=>
   outcome==='STARTED'?latch.reportHostFailure(command):null,acceptance:'HOLD',authorization:'NONE'}),
  signerControl,realOneGatewayConnected:false,sessionIssuance:false,...B});
}
