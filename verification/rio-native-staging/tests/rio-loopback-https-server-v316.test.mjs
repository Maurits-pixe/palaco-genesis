import test from 'node:test';
import assert from 'node:assert/strict';
import {startRioLoopbackHttpsServerV316} from '../rio-loopback-https-server-v316.mjs';
function setup(){
 const calls={registry:0,session:0,one:0,release:0,clock:0};
 const config={port:41443,tls:{key:'INVALID_PRIVATE_PEM',cert:'INVALID_CERTIFICATE_PEM'},
  hostConfiguration:{tenantRef:'SYNTHETIC_TENANT',issuerKey:{},privateSigningKey:{},
   readIssuerKeyState:async()=>{calls.registry++;return null;},
   acquireSessionReadConnection:async()=>{calls.session++;throw Error('NO_SESSION');},
   acquireOneReadConnection:async()=>{calls.one++;throw Error('NO_ONE');},receiptServices:{},
   now:()=>{calls.clock++;return new Date();},limits:{},releaseHostResources:async()=>{calls.release++;}}};
 return {config,calls,empty:()=>assert.deepEqual(calls,{registry:0,session:0,one:0,release:0,clock:0})};
}
test('root must be exact own data without invoking accessors or any host provider',async()=>{
 const x=setup();let getters=0;const bad={...x.config};
 Object.defineProperty(bad,'port',{enumerable:true,get(){getters++;throw Error('PRIVATE_GETTER');}});
 for(const c of [bad,null,[],{...x.config,listenAddress:'0.0.0.0'},{...x.config,server:{}}])
  await assert.rejects(startRioLoopbackHttpsServerV316(c),TypeError);
 assert.equal(getters,0);x.empty();
});
test('fixed port rejects ephemeral wildcard aliases and invalid numeric values before TLS or host effects',async()=>{
 const x=setup();
 for(const port of [0,-1,65536,1.5,NaN,Infinity,'443',null])
  await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,port}),TypeError);
 x.empty();
});
test('TLS material is exact bounded nonempty PEM bytes without caller TLS-policy overrides',async()=>{
 const x=setup();let getters=0;const getter={cert:'x'};
 Object.defineProperty(getter,'key',{enumerable:true,get(){getters++;return 'x';}});
 for(const tls of [getter,{key:'',cert:'x'},{key:'x',cert:Buffer.alloc(0)},
 {key:'x'.repeat(65537),cert:'x'},{key:Buffer.alloc(65537),cert:'x'},
 {key:42,cert:'x'},{...x.config.tls,minVersion:'TLSv1.2'},{...x.config.tls,rejectUnauthorized:false}])
  await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,tls}),TypeError);
 assert.equal(getters,0);x.empty();
});
test('caller cannot override origin transport authentication or actual admission-stop ownership',async()=>{
 const x=setup();
 for(const extra of [{allowedOrigin:'https://public.invalid'},{stopHttpAdmission:()=>{}},
 {readAuthenticatedOneSession:()=>null},{readRequestContext:()=>null},{transport:{}}])
  await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,hostConfiguration:{...x.config.hostConfiguration,...extra}}),TypeError);
 x.empty();
});
test('required host callbacks and accessor resource disposal are refused before key assessment',async()=>{
 const x=setup();let getters=0;const bad={...x.config.hostConfiguration};
 Object.defineProperty(bad,'releaseHostResources',{enumerable:true,get(){getters++;return ()=>{};}});
 await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,hostConfiguration:bad}),TypeError);
 for(const key of ['readIssuerKeyState','acquireSessionReadConnection','acquireOneReadConnection','now','releaseHostResources'])
  await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,hostConfiguration:{...x.config.hostConfiguration,[key]:null}}),TypeError);
 assert.equal(getters,0);x.empty();
});
test('unusable TLS PEM fails before host assessment and returns a fixed message without private material',async()=>{
 const x=setup();
 for(const tls of [x.config.tls,{key:Buffer.from('PRIVATE_UNUSABLE_KEY'),cert:Buffer.from('PRIVATE_UNUSABLE_CERT')}])
  await assert.rejects(startRioLoopbackHttpsServerV316({...x.config,tls}),
   {name:'TypeError',message:'LOOPBACK_HTTPS_TLS_MATERIAL_NOT_AVAILABLE'});
 x.empty();
});
