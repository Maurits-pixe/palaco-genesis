/** Owned loopback HTTPS/1 listener for v315. DRAFT; fixed local port, no public deployment. */
import {createServer} from 'node:https';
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
export async function startRioLoopbackHttpsServerV317(configuration){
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
 const port=c.port,origin=new URL('https://127.0.0.1:'+port).origin;
 const runtimeId=randomBytes(32).toString('base64url');
 let host,server,listenerState='NOT_STARTED',hasListened=false,stopping=false,closing=false;
 let resolveNetwork,resolveCompletion,stopPromise;
 const sockets=new Set(),networkClosed=new Promise(resolve=>{resolveNetwork=resolve;});
 const completion=new Promise(resolve=>{resolveCompletion=resolve;});
 const completeNetwork=()=>{if(stopping&&sockets.size===0)resolveNetwork();};
 function getStatus(){
  const status=host.control.getStatus(),failure=latch.getStatus();
  return Object.freeze({format:'rio-loopback-https-server-status-v317',
   state:status.state==='CLOSED'&&failure.report?'HELD':status.state,origin,runtimeId,listenerFailure:failure,
   listener:Object.freeze({state:listenerState,binding:'LOOPBACK_ONLY',address:'127.0.0.1',port,
    activeNetworkConnections:sockets.size,errorObserved:failure.report!==null,tlsProtocol:'TLSv1.3',
    maxHeaderBytes:16384,handshakeTimeoutMs:5000,headersTimeoutMs:10000,requestTimeoutMs:35000,
    socketTimeoutMs:35000,maxConnections:64}),
   host:status,listenerIssues:Object.freeze([...(failure.report?['HTTPS_LISTENER_ERROR_OBSERVED']:[]),
    ...(failure.closeRequestThrew?['LISTENER_FAILURE_CLOSE_REQUEST_THREW']:[])]),...B});
 }
 function close(){
  if(!closing){closing=true;void host.control.close().then(()=>{latch.seal();resolveCompletion(getStatus());});}
  return completion;
 }
 const latch=createRioListenerFailureLatchV317({runtimeId,readPhase:()=>listenerState,requestClose:()=>{void close();}});
 function stopListener(){
  if(stopPromise)return stopPromise;
  stopping=true;listenerState='STOPPING';
  const stopped=new Promise((resolve,reject)=>{
   server.close(error=>{
    if(error&&error.code!=='ERR_SERVER_NOT_RUNNING')reject(Error('HTTPS_LISTENER_STOP_NOT_CONFIRMED'));else resolve();
   });
  });
  // Disconnect native clients, including raw connections with no TLS/HTTP request.
  // Database/provider work remains tracked by v315 and is never force-completed here.
  server.closeAllConnections();
  for(const socket of sockets)socket.destroy();
  completeNetwork();
  stopPromise=Promise.all([stopped,networkClosed]).then(()=>{listenerState='STOPPED';});
  return stopPromise;
 }
 try{
  server=createServer({key,cert,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',ALPNProtocols:['http/1.1'],
   handshakeTimeout:5000,maxHeaderSize:16384,insecureHTTPParser:false},(incoming,outgoing)=>{
   if(host)void host.transport.handleIncoming(incoming,outgoing);
   else{outgoing.writeHead(503,{'Connection':'close','Cache-Control':'no-store'});outgoing.end();}
  });
 }catch{throw TypeError('LOOPBACK_HTTPS_TLS_MATERIAL_NOT_AVAILABLE');}
 finally{key=undefined;cert=undefined;t.key=undefined;t.cert=undefined;}
 server.requestTimeout=35000;server.headersTimeout=10000;server.timeout=35000;server.keepAliveTimeout=1000;
 server.maxHeadersCount=0;server.maxConnections=64;
 server.on('connection',socket=>{
  sockets.add(socket);socket.once('close',()=>{sockets.delete(socket);completeNetwork();});
  if(stopping)socket.destroy();
 });
 server.on('upgrade',(_request,socket)=>socket.destroy());
 server.on('connect',(_request,socket)=>socket.destroy());
 for(const event of ['checkContinue','checkExpectation'])server.on(event,(_request,response)=>{
  response.writeHead(417,{'Connection':'close','Cache-Control':'no-store'});response.end();
 });
 server.on('clientError',(_error,socket)=>socket.destroy());
 server.on('tlsClientError',(_error,socket)=>socket?.destroy());
 server.on('error',()=>{
  if(hasListened)latch.observeNativeFailure();
 });
 try{
  host=await createRioPostgresInspectionHostV315({...h,allowedOrigin:origin,stopHttpAdmission:stopListener});
  listenerState='STARTING';
  await new Promise((resolve,reject)=>{
   const failed=()=>{server.removeListener('listening',ready);reject(Error('HTTPS_LISTEN_NOT_CONFIRMED'));};
   const ready=()=>{server.removeListener('error',failed);listenerState='LISTENING';hasListened=true;resolve();};
   server.once('error',failed);server.once('listening',ready);
   server.listen({host:'127.0.0.1',port,exclusive:true});
  });
  if(latch.getStatus().report)throw Error('LISTENER_FAILED_DURING_START');
 }catch{
  const cleanup=host?await host.control.close():(await stopListener(),null);
  latch.seal();
  const error=new Error('LOOPBACK_HTTPS_START_NOT_AVAILABLE');
  Object.defineProperty(error,'cleanupState',{value:cleanup?.state??'NOT_ASSEMBLED',enumerable:true});
  throw error;
 }finally{h.privateSigningKey=undefined;}
 return Object.freeze({format:'rio-loopback-https-server-v317',origin,runtimeId,binding:'LOOPBACK_ONLY',
  control:Object.freeze({getStatus,close,reportListenerFailure:latch.reportHostFailure,acceptance:'HOLD',authorization:'NONE'}),signerControl:host.signerControl,
  realOneGatewayConnected:false,sessionIssuance:false,...B});
}
