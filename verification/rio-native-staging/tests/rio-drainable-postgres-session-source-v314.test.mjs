import {createRioDrainablePostgresSessionSourceV314} from '../rio-drainable-postgres-session-source-v314.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {RIO_SESSION_SECURITY_QUERY_V313 as GUARD,RIO_SESSION_RECORD_QUERY_V313 as RECORD}
 from '../rio-one-postgres-session-source-v313.mjs';
import {RIO_ONE_SESSION_FORMAT_V295 as FORMAT} from '../rio-palaco-one-session-reader-v295.mjs';
import {RIO_ONE_SESSION_COOKIE_V312 as COOKIE} from '../rio-one-existing-session-lookup-v312.mjs';
import {RIO_RECEIPT_INSPECTION_PATH_V269 as PATH} from '../rio-receipt-http-route-v269.mjs';
const at=Date.parse('2026-12-01T00:00:00Z'),origin='https://rio.example.invalid',tenantRef='SYNTHETIC_TENANT';
const token=Buffer.alloc(32,9).toString('base64url');
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const flush=()=>new Promise(r=>setImmediate(r));
const safe=()=>({principal:'fixture_reader',login_principal:'fixture_reader',read_only:'on',isolation:'read committed',
 rolcanlogin:true,rolsuper:false,rolbypassrls:false,rolcreatedb:false,rolcreaterole:false,rolreplication:false,
 projection_oid:'1234',owner_oid:'10',table_kind:'r',rls_enabled:true,rls_forced:true,owner_differs:true,
 schema_create:false,database_create:false,can_select:true,can_mutate:false,public_table_grant:false,exposed_app_role:false});
function setup(){
 const contexts=new WeakMap(),state={acquires:0,releases:0,guards:0,sql:[],params:[],discard:[],at};
 const payload=()=>({format:FORMAT,state:'ACTIVE',assurance:'SERVER_AUTHENTICATED',tenantRef,subjectId:'synthetic-user',
 sessionRef:'synthetic-session',credentialId:'synthetic_credential_001',ppReference:'synthetic-pp-001',
 deviceBindingSha256:'a'.repeat(64),subjectEpoch:2,sessionEpoch:3,revocationRevision:4,ppRegistryRevision:5,
 issuedAt:new Date(at-1000).toISOString(),expiresAt:new Date(at+60000).toISOString()});
 const row=params=>({tenant_ref:params[0],origin:params[1],token_sha256:params[2],state:'ACTIVE',record_revision:'1',
 session_data:payload(),observed_at:new Date(state.at),projection_oid:'1234'});
 const config={tenantRef,allowedOrigin:origin,maxConcurrentLookups:1,now:()=>new Date(state.at),
 readRequestContext:r=>{state.contextReads=(state.contextReads??0)+1;return contexts.get(r)??null;},
 acquireSessionReadConnection:async()=>{
  state.acquires++;await state.onAcquire?.();
  return {query:async(sql,params)=>{
   state.sql.push(sql);await state.onQuery?.(sql,params);
   if(sql===GUARD){state.guards++;const value=state.guard?state.guard(state.guards):safe();return {rowCount:value?1:0,rows:value?[value]:[]};}
   if(sql===RECORD){state.params.push(params);const value=state.row?state.row(params):row(params);
    return state.result??{rowCount:value?1:0,rows:value?[value]:[]};}
   return {rowCount:0,rows:[]};
  },release:async error=>{state.releases++;state.discard.push(Boolean(error));await state.onRelease?.();}};
 }};
 const make=(signal)=>{
  const r=new Request(origin+PATH,{method:'POST',headers:{Host:new URL(origin).host,Origin:origin,'X-RIO-Inspection':'1',
  Cookie:COOKIE+'='+token,'Content-Type':'application/json'},body:'{}',signal});
  contexts.set(r,Object.freeze({format:'rio-direct-https-request-context-v311',origin,method:'POST',target:PATH,
   tlsProtocol:'TLSv1.3',headers:Object.freeze(Object.fromEntries(r.headers)),sessionAuthentication:'NOT_PROVIDED'}));return r;
 };
 return {contexts,state,config,make,row,payload,build:()=>createRioDrainablePostgresSessionSourceV314(config)};
}

test('exact trusted configuration gives separate frozen authentication and control ports without acquiring',()=>{
 const x=setup();let called=0;const bad={...x.config};Object.defineProperty(bad,'tenantRef',{enumerable:true,get(){called++;return tenantRef;}});
 for(const c of [bad,{...x.config,source:{}},{...x.config,acquireSessionReadConnection:null},
 {...x.config,allowedOrigin:'http://rio.example.invalid'},{...x.config,maxConcurrentLookups:0}])
  assert.throws(()=>createRioDrainablePostgresSessionSourceV314(c),TypeError);
 const s=x.build();assert.ok(Object.isFrozen(s));assert.ok(Object.isFrozen(s.authentication));assert.ok(Object.isFrozen(s.control));
 assert.ok(Object.isFrozen(s.control.getStatus()));assert.equal(called,0);assert.equal(x.state.acquires,0);
 assert.deepEqual(Object.keys(s.authentication),['readAuthenticatedOneSession','acceptance','authorization']);
 assert.deepEqual(Object.keys(s.control),['getStatus','close','acceptance','authorization']);
 assert.equal(Object.hasOwn(s,'readExistingServerSession'),false);assert.equal(Object.hasOwn(s,'readAuthenticatedOneSession'),false);
});
test('open source preserves exact Request observations and immutable session facts',async()=>{
 const x=setup(),s=x.build(),r=x.make(),value=await s.authentication.readAuthenticatedOneSession(r);
 assert.ok(value);assert.equal(value.tenantRef,tenantRef);assert.ok(Object.isFrozen(value));assert.equal(x.state.contextReads,2);
 assert.equal(s.control.getStatus().state,'OPEN');assert.equal(s.control.getStatus().inFlightAuthentications,0);
 assert.equal(s.control.getStatus().activeDatabaseReads,0);assert.equal(x.state.releases,1);
 assert.equal(await s.authentication.readAuthenticatedOneSession(r.clone()),null);assert.equal(x.state.acquires,1);
});
test('idle close is terminal returns one promise and refuses new authentication before every provider',async()=>{
 const x=setup(),s=x.build(),close=s.control.close(),before={...x.state};
 assert.equal(s.control.getStatus().state,'CLOSED');assert.strictEqual(s.control.close(),close);
 const end=await close;assert.ok(Object.isFrozen(end));assert.equal(end.state,'CLOSED');
 for(const r of [x.make(),{},null])assert.equal(await s.authentication.readAuthenticatedOneSession(r),null);
 assert.equal(x.state.acquires,before.acquires);assert.equal(x.state.contextReads,undefined);
 assert.equal(s.control.getStatus().authorization,'NONE');assert.equal(s.control.getStatus().acceptance,'HOLD');
});
test('close waits through pending acquisition and actual cleanup then withholds the admitted session',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred();
 x.state.onAcquire=async()=>{entered.resolve();await release.promise;};
 const call=s.authentication.readAuthenticatedOneSession(x.make());await entered.promise;
 const done=s.control.close();let completed=false;void done.then(()=>{completed=true;});await flush();
 assert.equal(completed,false);assert.equal(s.control.getStatus().state,'DRAINING');
 assert.equal(s.control.getStatus().activeDatabaseReads,1);assert.equal(s.control.getStatus().inFlightAuthentications,1);
 const contextReads=x.state.contextReads;assert.equal(await s.authentication.readAuthenticatedOneSession(x.make()),null);
 assert.equal(x.state.acquires,1);assert.equal(x.state.contextReads,contextReads);
 release.resolve();assert.equal(await call,null);assert.equal((await done).state,'CLOSED');assert.equal(x.state.releases,1);
 assert.equal(s.control.getStatus().inFlightLookups,0);assert.equal(s.control.getStatus().activeDatabaseReads,0);
 assert.equal(x.state.guards,2);
});
test('close during successful query release waits for physical lease completion and withholds facts',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred();
 x.state.onRelease=async()=>{entered.resolve();await release.promise;};
 const call=s.authentication.readAuthenticatedOneSession(x.make());await entered.promise;
 assert.equal(x.state.sql.at(-1),'ROLLBACK');const done=s.control.close();let ended=false;void done.then(()=>{ended=true;});
 await flush();assert.equal(ended,false);assert.equal(s.control.getStatus().inFlightLookups,1);
 assert.equal(s.control.getStatus().activeDatabaseReads,1);release.resolve();
 assert.equal(await call,null);assert.equal((await done).state,'CLOSED');
});
test('acquisition rejection settles the barrier without exposing its diagnostic or fabricating a lease',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred();
 x.state.onAcquire=async()=>{entered.resolve();await release.promise;throw Error('PRIVATE_ACQUISITION_SECRET');};
 const call=s.authentication.readAuthenticatedOneSession(x.make());await entered.promise;const done=s.control.close();
 release.resolve();assert.equal(await call,null);assert.equal((await done).state,'CLOSED');
 assert.equal(x.state.releases,0);assert.equal(JSON.stringify(s.control.getStatus()).includes('PRIVATE_'),false);
});
test('failed rollback and failed release remain pending until cleanup settles then return no facts',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred();
 x.state.onQuery=async sql=>{if(sql==='ROLLBACK')throw Error('PRIVATE_ROLLBACK');};
 x.state.onRelease=async()=>{entered.resolve();await release.promise;throw Error('PRIVATE_RELEASE');};
 const call=s.authentication.readAuthenticatedOneSession(x.make());await entered.promise;
 const done=s.control.close();await flush();assert.equal(s.control.getStatus().state,'DRAINING');
 assert.equal(s.control.getStatus().activeDatabaseReads,1);assert.deepEqual(x.state.discard,[true]);
 release.resolve();assert.equal(await call,null);assert.equal((await done).state,'CLOSED');
 assert.equal(JSON.stringify(s.control.getStatus()).includes('PRIVATE_'),false);
});
test('aborted Request and repeated close cannot free an actual retained database operation',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred(),controller=new AbortController();
 x.state.onRelease=async()=>{entered.resolve();await release.promise;};
 const call=s.authentication.readAuthenticatedOneSession(x.make(controller.signal));await entered.promise;controller.abort();
 const first=s.control.close();assert.strictEqual(first,s.control.close());await flush();
 assert.equal(s.control.getStatus().state,'DRAINING');assert.equal(s.control.getStatus().inFlightAuthentications,1);
 assert.equal(s.control.getStatus().activeDatabaseReads,1);release.resolve();
 assert.equal(await call,null);assert.equal((await first).state,'CLOSED');assert.strictEqual(s.control.close(),first);
});
test('busy Request and capacity refusals preserve the original retained operation through close',async()=>{
 const x=setup(),s=x.build(),entered=deferred(),release=deferred(),r=x.make();
 x.state.onAcquire=async()=>{entered.resolve();await release.promise;};
 const call=s.authentication.readAuthenticatedOneSession(r);await entered.promise;
 assert.equal(await s.authentication.readAuthenticatedOneSession(r),null);
 assert.equal(await s.authentication.readAuthenticatedOneSession(x.make()),null);
 assert.equal(x.state.acquires,1);assert.equal(s.control.getStatus().inFlightAuthentications,1);
 const done=s.control.close();release.resolve();assert.equal(await call,null);assert.equal((await done).state,'CLOSED');
 assert.equal(x.state.acquires,1);
});
test('captured configuration and minimized status cannot reveal tokens or redirect a closed source',async()=>{
 const x=setup(),s=x.build();x.config.acquireSessionReadConnection=()=>{throw Error('REDIRECTED');};
 x.config.readRequestContext=()=>null;x.config.tenantRef='OTHER';x.config.now=()=>new Date(0);
 assert.ok(await s.authentication.readAuthenticatedOneSession(x.make()));
 const status=s.control.getStatus(),serialized=JSON.stringify(status);
 assert.equal(serialized.includes(token),false);assert.equal(serialized.includes(tenantRef),false);
 assert.equal(serialized.includes('fixture_reader'),false);assert.equal(status.sessionIssuance,false);
 await s.control.close();assert.equal(await s.authentication.readAuthenticatedOneSession(x.make()),null);
 assert.equal(x.state.acquires,1);
});
