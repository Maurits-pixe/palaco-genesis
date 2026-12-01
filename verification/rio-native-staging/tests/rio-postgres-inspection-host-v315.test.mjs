import {IncomingMessage,ServerResponse} from 'node:http';
import {PassThrough} from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,createPublicKey,generateKeyPairSync,webcrypto} from 'node:crypto';
import {createRioPostgresInspectionHostV315} from '../rio-postgres-inspection-host-v315.mjs';
import {RIO_RECEIPT_INSPECTION_PATH_V269 as PATH} from '../rio-receipt-http-route-v269.mjs';

const at=Date.parse('2026-11-20T07:00:00Z'),origin='https://rio.example.invalid';
async function setup(){
  const pair=await webcrypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
  const pub=createPublicKey({key:Buffer.from(await webcrypto.subtle.exportKey('spki',pair.publicKey)),format:'der',type:'spki'});
  const issuerKey={issuerId:'synthetic-one',keyId:'source-key',publicKeyPem:pub.export({format:'pem',type:'spki'}),
    spkiSha256:createHash('sha256').update(pub.export({format:'der',type:'spki'})).digest('hex')};
  const receipt=generateKeyPairSync('ed25519');
  const pin={keyId:'receipt-key',algorithm:'Ed25519',spkiSha256:createHash('sha256').update(receipt.publicKey.export({format:'der',type:'spki'})).digest('hex')};
  const state={keyReads:0,sessionReads:0,oneReads:0,policyReads:0,stops:0,releases:0,key:{state:'ACTIVE',issuerId:issuerKey.issuerId,keyId:issuerKey.keyId,
    revision:1,notBefore:new Date(at-60000).toISOString(),notAfter:new Date(at+60000).toISOString()}};
  const config={tenantRef:'STAGING_TENANT_001',allowedOrigin:origin,issuerKey,privateSigningKey:pair.privateKey,
    readIssuerKeyState:async()=>{state.keyReads++;await state.onRegistry?.();return {...state.key};},
    acquireSessionReadConnection:async()=>{state.sessionReads++;throw Error('UNAVAILABLE_SESSION_DATABASE');},
    stopHttpAdmission:async()=>{state.stops++;},releaseHostResources:async()=>{state.releases++;},
    acquireOneReadConnection:async()=>{state.oneReads++;throw Error('UNAVAILABLE_ONE_DATABASE');},
    receiptServices:{keyPins:[pin],readInspectionPolicy:async()=>{state.policyReads++;return null;},
      readOriginalRevocationRequest:async()=>null,confirmCurrentRevocation:async()=>null,queryVerificationKeys:async()=>({rows:[]})},
    now:()=>new Date(at),limits:{requestTimeoutMs:5000,maxConcurrentInspections:1,maxConcurrentSignatures:1,maxConcurrentSessionLookups:1,maxConcurrentTransportRequests:1}};
  return {pair,issuerKey,pin,state,config,build:()=>createRioPostgresInspectionHostV315(config)};
}
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const scope=service=>{const s=service.signerControl.getStatus();return {controllerId:s.controllerId,expectedGeneration:s.generation};};
const replacement=(x,service)=>({...scope(service),expectedLastCompletedAttemptId:service.signerControl.getStatus().lastCompletedAttemptId,
  privateSigningKey:x.pair.privateKey});
const request=()=>new Request(origin+PATH,{method:'POST',headers:{Origin:origin,'X-RIO-Inspection':'1','Content-Type':'application/json'},
  body:JSON.stringify({requestId:'request-001',receiptJson:'{}'})});

function pair(overrides={}){
 const socket=new PassThrough();socket.encrypted=true;socket.getProtocol=()=>'TLSv1.3';
 const incoming=new IncomingMessage(socket);incoming.httpVersionMajor=1;incoming.method='POST';incoming.url=PATH;incoming.complete=true;
 incoming.rawHeaders=['Host',new URL(origin).host,'Origin',origin,'X-RIO-Inspection','1','Content-Type','application/json'];
 const outgoing=new ServerResponse(incoming);outgoing.assignSocket(socket);const wire=[];
 socket.on('data',chunk=>wire.push(Buffer.from(chunk)));const body=overrides.body??'{}';
 if(overrides.rawHeaders)incoming.rawHeaders=overrides.rawHeaders;
 if(overrides.url)incoming.url=overrides.url;if(overrides.method)incoming.method=overrides.method;
 if(overrides.protocol)socket.getProtocol=()=>overrides.protocol;if(overrides.plain)socket.encrypted=false;
 if(!overrides.stalled){incoming.push(Buffer.from(body));incoming.push(null);}
 return {incoming,outgoing,socket,text:()=>Buffer.concat(wire).toString('utf8')};
}
const status=p=>Number(p.text().match(/^HTTP\/1.1 (\d+)/)?.[1]);

function terminal(s){
 assert.equal(s.state,'CLOSED');assert.equal(s.source.state,'CLOSED');assert.equal(s.transport.state,'CLOSED');
 assert.equal(s.source.inFlightAuthentications,0);assert.equal(s.source.inFlightLookups,0);assert.equal(s.source.activeDatabaseReads,0);
 assert.equal(s.transport.inFlightTransport,0);assert.equal(s.service.state,'CLOSED');
 assert.equal(s.service.inFlightInspections,0);assert.equal(s.service.signer.backendState,'STOPPED');
}
test('exact static and nested configuration is refused before provider callbacks or host effects',async()=>{
 const x=await setup();let evaluated=0;const bad={...x.config};Object.defineProperty(bad,'stopHttpAdmission',{enumerable:true,get(){evaluated++;throw Error('NO');}});
 const limits={...x.config.limits};Object.defineProperty(limits,'maxConcurrentSessionLookups',{enumerable:true,get(){evaluated++;return 1;}});
 for(const c of [bad,{...x.config,readAuthenticatedOneSession:async()=>null},{...x.config,readRequestContext:()=>null},
 {...x.config,stopHttpAdmission:null},{...x.config,releaseHostResources:null},{...x.config,limits},
 {...x.config,limits:{...x.config.limits,maxConcurrentSessionLookups:0}},
 {...x.config,limits:{...x.config.limits,maxConcurrentTransportRequests:17}},
 {...x.config,limits:{...x.config.limits,requestTimeoutMs:9}},
 {...x.config,receiptServices:{...x.config.receiptServices,authenticateHostRequest:()=>null}}])
  await assert.rejects(createRioPostgresInspectionHostV315(c),TypeError);
 assert.equal(evaluated,0);assert.equal(x.state.keyReads,0);assert.equal(x.state.stops,0);assert.equal(x.state.releases,0);
});
test('successful construction performs real signer assessment and exposes only frozen selected ports',async()=>{
 const x=await setup(),h=await x.build();assert.equal(x.state.keyReads,2);assert.equal(x.state.sessionReads,0);
 for(const o of [h,h.transport,h.control,h.signerControl,h.control.getStatus()])assert.ok(Object.isFrozen(o));
 assert.deepEqual(Object.keys(h.transport),['handleIncoming']);assert.equal(h.control.getStatus().state,'RUNNING');
 assert.equal(h.signerControl.getStatus().keyCorrespondence,'VERIFIED_AT_INSTALL');
 for(const name of ['privateSigningKey','source','context','inspection','readAuthenticatedOneSession','signSessionStatement'])
  assert.equal(Object.hasOwn(h,name),false);
 assert.equal(Object.hasOwn(h.transport,'close'),false);assert.equal(Object.hasOwn(h.signerControl,'close'),false);
 assert.equal(h.sessionIssuance,false);assert.equal(h.realOneGatewayConnected,false);terminal(await h.control.close());
});
test('failed initial registry assessment returns no host and does not invoke caller-owned resource callbacks',async()=>{
 const x=await setup();x.state.key.state='REVOKED';
 await assert.rejects(x.build(),{name:'TypeError',message:'POSTGRES_INSPECTION_HOST_ASSEMBLY_NOT_AVAILABLE'});
 assert.equal(x.state.stops,0);assert.equal(x.state.releases,0);assert.equal(x.state.sessionReads,0);assert.equal(x.state.oneReads,0);
});
test('native-object boundary and missing session cannot bypass the internally assembled request context',async()=>{
 const x=await setup(),h=await x.build();assert.equal(await h.transport.handleIncoming({},{}),false);
 const old=pair({protocol:'TLSv1.2'});await h.transport.handleIncoming(old.incoming,old.outgoing);assert.equal(status(old),403);
 const missing=pair({body:JSON.stringify({requestId:'request-001',receiptJson:'{}'})});
 await h.transport.handleIncoming(missing.incoming,missing.outgoing);assert.equal(status(missing),403);assert.equal(x.state.sessionReads,0);
 const cookie=pair({body:JSON.stringify({requestId:'request-001',receiptJson:'{}'})});
 cookie.incoming.rawHeaders.push('Cookie','__Host-palaco_one='+Buffer.alloc(32,7).toString('base64url'));
 await h.transport.handleIncoming(cookie.incoming,cookie.outgoing);assert.equal(status(cookie),403);
 assert.equal(x.state.sessionReads,1);assert.equal(x.state.oneReads,0);assert.equal(x.state.policyReads,0);terminal(await h.control.close());
});
test('configuration and nested limits keys callbacks are captured before initial asynchronous registry assessment',async()=>{
 const x=await setup(),entered=deferred(),release=deferred();x.state.onRegistry=async()=>{entered.resolve();await release.promise;};
 const pending=x.build();await entered.promise;
 x.config.stopHttpAdmission=()=>{throw Error('REDIRECTED_STOP');};x.config.releaseHostResources=()=>{throw Error('REDIRECTED_RELEASE');};
 x.config.allowedOrigin='http://other.invalid';x.config.limits.maxConcurrentTransportRequests=0;
 x.config.limits.maxConcurrentSessionLookups=0;x.config.issuerKey.publicKeyPem='INVALID';
 x.config.receiptServices.keyPins[0].spkiSha256='0'.repeat(64);x.config.readIssuerKeyState=()=>null;
 release.resolve();const h=await pending;assert.equal(h.control.getStatus().transport.capacity,1);
 assert.equal(h.control.getStatus().source.capacity,1);terminal(await h.control.close());
 assert.equal(x.state.stops,1);assert.equal(x.state.releases,1);
});
test('idle host close has one terminal aggregate completion and blocks management before getters',async()=>{
 const x=await setup(),h=await x.build(),closed=h.control.close();assert.strictEqual(h.control.close(),closed);
 assert.equal(h.control.getStatus().source.state,'CLOSED');terminal(await closed);
 let getters=0;const command={get controllerId(){getters++;throw Error('NO');}},reads=x.state.keyReads;
 assert.equal(h.signerControl.retireGeneration(command),null);assert.equal(await h.signerControl.installReplacement(command),null);
 assert.equal(h.signerControl.cancelReplacement(command),null);assert.equal(getters,0);assert.equal(x.state.keyReads,reads);
 assert.equal(x.state.stops,1);assert.equal(x.state.releases,1);
 const p=pair();await h.transport.handleIncoming(p.incoming,p.outgoing);assert.equal(status(p),503);
 assert.equal(x.state.sessionReads,0);
});
test('host resource disposal waits for the trusted external admission-stop promise',async()=>{
 const x=await setup(),entered=deferred(),release=deferred();x.config.stopHttpAdmission=async()=>{x.state.stops++;entered.resolve();await release.promise;};
 const h=await x.build(),closed=h.control.close();await entered.promise;let complete=false;void closed.then(()=>{complete=true;});
 await new Promise(r=>setImmediate(r));assert.equal(complete,false);assert.equal(x.state.releases,0);
 assert.equal(h.control.getStatus().source.state,'CLOSED');assert.equal(h.control.getStatus().transport.state,'CLOSED');
 release.resolve();terminal(await closed);assert.equal(x.state.releases,1);
});
test('external stop failure still drains owned components and holds disposal without automatic retry',async()=>{
 const x=await setup();x.config.stopHttpAdmission=()=>{x.state.stops++;throw Error('PRIVATE_STOP_DIAGNOSTIC');};
 const h=await x.build(),closed=h.control.close(),s=await closed;assert.equal(s.state,'HELD');
 assert.equal(s.source.state,'CLOSED');assert.equal(s.transport.state,'CLOSED');assert.equal(s.service.state,'CLOSED');
 assert.equal(x.state.releases,0);assert.equal(s.host.hostResourceRelease,'NOT_STARTED');
 assert.deepEqual(s.host.issues,['HTTP_ADMISSION_STOP_NOT_CONFIRMED']);assert.equal(JSON.stringify(s).includes('PRIVATE_'),false);
 assert.strictEqual(h.control.close(),closed);assert.equal(x.state.stops,1);
});
test('resource release error leaves an aggregate HELD result after all owned drains settle exactly once',async()=>{
 const x=await setup();x.config.releaseHostResources=async()=>{x.state.releases++;throw Error('PRIVATE_POOL_DIAGNOSTIC');};
 const h=await x.build(),closed=h.control.close(),s=await closed;assert.equal(s.state,'HELD');
 assert.equal(s.source.state,'CLOSED');assert.equal(s.service.state,'CLOSED');assert.equal(s.transport.state,'CLOSED');
 assert.equal(s.host.hostResourceRelease,'NOT_CONFIRMED');assert.equal(x.state.releases,1);
 assert.deepEqual(s.host.issues,['HOST_RESOURCE_RELEASE_NOT_CONFIRMED']);assert.equal(JSON.stringify(s).includes('PRIVATE_'),false);
 assert.strictEqual(h.control.close(),closed);assert.equal(x.state.releases,1);
});
test('reentrant close during trusted stop shares the completion and refuses signer commands immediately',async()=>{
 const x=await setup();let h,reentrant,getters=0,retired;
 x.config.stopHttpAdmission=()=>{x.state.stops++;reentrant=h.control.close();retired=h.signerControl.retireGeneration({
 get controllerId(){getters++;throw Error('NO');}});};
 h=await x.build();const closed=h.control.close();assert.strictEqual(reentrant,closed);assert.equal(retired,null);
 assert.equal(getters,0);terminal(await closed);assert.equal(x.state.stops,1);
});
test('aggregate close waits an actual admitted signer replacement assessment and withholds installation',async()=>{
 const x=await setup(),h=await x.build(),s=h.signerControl.getStatus();
 await h.signerControl.retireGeneration({controllerId:s.controllerId,expectedGeneration:s.generation});
 const entered=deferred(),release=deferred();x.state.onRegistry=async()=>{entered.resolve();await release.promise;};
 const pending=h.signerControl.installReplacement(replacement(x,h));await entered.promise;
 const closed=h.control.close();let complete=false;void closed.then(()=>{complete=true;});await new Promise(r=>setImmediate(r));
 assert.equal(complete,false);assert.equal(x.state.releases,0);release.resolve();assert.equal(await pending,null);terminal(await closed);
 assert.equal(h.signerControl.getLastAttemptResult().outcome,'WITHHELD_AFTER_CLOSE');assert.equal(h.signerControl.getStatus().generation,1);
});
test('selected signer management preserves shared registry and history without accepting an alternate provider',async()=>{
 const x=await setup(),h=await x.build(),s=h.signerControl.getStatus();
 await h.signerControl.retireGeneration({controllerId:s.controllerId,expectedGeneration:s.generation});
 let alternate=0;assert.equal(await h.signerControl.installReplacement({...replacement(x,h),readIssuerKeyState:()=>{alternate++;return null;}}),null);
 assert.equal(alternate,0);const before=x.state.keyReads;await h.signerControl.installReplacement(replacement(x,h));
 assert.equal(h.signerControl.getStatus().generation,2);assert.equal(x.state.keyReads-before,2);
 assert.equal(h.signerControl.getLastAttemptResult().outcome,'INSTALLED');terminal(await h.control.close());
});
