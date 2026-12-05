import test from 'node:test';
import assert from 'node:assert/strict';
import {createRioOnePostgresSessionSourceV313,RIO_SESSION_SECURITY_QUERY_V313 as GUARD,RIO_SESSION_RECORD_QUERY_V313 as RECORD}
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
 readRequestContext:r=>contexts.get(r)??null,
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
 return {contexts,state,config,make,row,payload,build:()=>createRioOnePostgresSessionSourceV313(config)};
}
test('construction validates exact trusted fields without acquiring database resources',()=>{
 const x=setup();let getters=0;const bad={...x.config};Object.defineProperty(bad,'tenantRef',{enumerable:true,get(){getters++;return tenantRef;}});
 for(const c of [bad,{...x.config,extra:1},{...x.config,acquireSessionReadConnection:null},
 {...x.config,allowedOrigin:'http://rio.example.invalid'},{...x.config,maxConcurrentLookups:0}])
 assert.throws(()=>createRioOnePostgresSessionSourceV313(c),TypeError);
 const s=x.build();assert.ok(Object.isFrozen(s));assert.ok(Object.isFrozen(s.getStatus()));assert.equal(x.state.acquires,0);assert.equal(getters,0);
});
test('successful read uses exact read-only protocol two security observations scoped values rollback and release',async()=>{
 const x=setup(),s=x.build(),result=await s.readAuthenticatedOneSession(x.make());assert.ok(result);
 assert.deepEqual(x.state.sql,['BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY','SET LOCAL search_path=pg_catalog',GUARD,RECORD,GUARD,'ROLLBACK']);
 assert.equal(x.state.params[0][0],tenantRef);assert.equal(x.state.params[0][1],origin);assert.match(x.state.params[0][2],/^[a-f0-9]{64}$/);
 assert.equal(JSON.stringify(x.state.params).includes(token),false);assert.equal(x.state.releases,1);assert.deepEqual(x.state.discard,[false]);
 assert.equal(result.observedAt,new Date(at).toISOString());assert.ok(Object.isFrozen(result));assert.equal(s.getStatus().activeDatabaseReads,0);
 assert.equal(Object.hasOwn(s,'readExistingServerSession'),false);
});
test('unbound Request never acquires a session connection or bypasses context checks',async()=>{
 const x=setup(),s=x.build(),r=x.make();assert.equal(await s.readAuthenticatedOneSession(r.clone()),null);
 assert.equal(await s.readAuthenticatedOneSession({}),null);assert.equal(x.state.acquires,0);
});
test('unsafe principal privilege relation or RLS observations refuse before data access and discard lease',async()=>{
 const patches=[{rolsuper:true},{rolbypassrls:true},{rolcanlogin:false},{rolcreatedb:true},{rolcreaterole:true},{rolreplication:true},
 {principal:'OTHER'},{read_only:'off'},{isolation:'repeatable read'},{rls_enabled:false},{rls_forced:false},{owner_differs:false},
 {schema_create:true},{database_create:true},{can_select:false},{can_mutate:true},{public_table_grant:true},{exposed_app_role:true},{table_kind:'p'}];
 for(const patch of patches){const x=setup();x.state.guard=()=>({...safe(),...patch});assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);
 assert.equal(x.state.sql.includes(RECORD),false);assert.equal(x.state.sql.at(-1),'ROLLBACK');assert.deepEqual(x.state.discard,[true]);}
});
test('security or relation identity changes after data read withhold result',async()=>{
 for(const patch of [{rls_enabled:false},{projection_oid:'9999'},{owner_oid:'42'},{public_table_grant:true}]){
 const x=setup();x.state.guard=n=>n===1?safe():({...safe(),...patch});assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);
 assert.equal(x.state.sql.includes(RECORD),true);assert.equal(x.state.guards,2);assert.deepEqual(x.state.discard,[true]);
 }
 const x=setup();x.state.row=p=>({...x.row(p),projection_oid:'9999'});assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);
});
test('missing and ambiguous data rows are refused without picking an arbitrary match',async()=>{
 for(const result of [{rowCount:0,rows:[]},{rowCount:2,rows:[{},{}]}]){
 const x=setup();x.state.result=result;assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);assert.equal(x.state.releases,1);}
 assert.match(RECORD,/FROM ONLY rio_host_session_v313.existing_sessions/);assert.match(RECORD,/LIMIT 2/);
});
test('bad scoped rows revisions timestamps or noncanonical payload fields cannot authenticate',async()=>{
 const patches=[{tenant_ref:'OTHER'},{origin:'https://other.invalid'},{token_sha256:'0'.repeat(64)},{state:'REVOKED'},
 {record_revision:'01'},{record_revision:'1.0'},{record_revision:'9007199254740993'},{observed_at:new Date(NaN)}];
 for(const patch of patches){const x=setup();x.state.row=p=>({...x.row(p),...patch});
 assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);}
 for(const patch of [{observedAt:new Date(at).toISOString()},{role:'OWNER'},{sessionEpoch:0},{subjectId:{toJSON(){throw Error('NO');}}}]){
 const x=setup();x.state.row=p=>({...x.row(p),session_data:{...x.payload(),...patch}});
 assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);}
});
test('query or rollback failure withholds the read and releases with discard without diagnostics',async()=>{
 for(const failure of [GUARD,RECORD,'ROLLBACK','BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY']){
 const x=setup();x.state.onQuery=sql=>{if(sql===failure)throw Error('PRIVATE_SQL_DETAIL');};const s=x.build();
 assert.equal(await s.readAuthenticatedOneSession(x.make()),null);assert.equal(x.state.releases,1);assert.deepEqual(x.state.discard,[true]);
 assert.equal(JSON.stringify(s.getStatus()).includes('PRIVATE_'),false);}
});
test('authentication waits for actual lease release and is withheld if release reports failure',async()=>{
 const x=setup(),entered=deferred(),gate=deferred();x.state.onRelease=async()=>{entered.resolve();await gate.promise;};
 const s=x.build(),pending=s.readAuthenticatedOneSession(x.make());let completed=false;pending.then(()=>{completed=true;});
 await entered.promise;await flush();assert.equal(completed,false);assert.equal(s.getStatus().activeDatabaseReads,1);
 assert.equal(s.getStatus().inFlightLookups,1);gate.resolve();assert.ok(await pending);assert.equal(s.getStatus().activeDatabaseReads,0);
 const y=setup();y.state.onRelease=()=>{throw Error('PRIVATE_RELEASE_DETAIL');};assert.equal(await y.build().readAuthenticatedOneSession(y.make()),null);
 assert.equal(y.state.releases,1);
});
test('accessor catalog or row payload fields are rejected without evaluation',async()=>{
 let getters=0;const bad=safe();Object.defineProperty(bad,'principal',{enumerable:true,get(){getters++;return 'fixture_reader';}});
 const x=setup();x.state.guard=()=>bad;assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);
 const y=setup();y.state.row=p=>{const r=y.row(p),d=y.payload();Object.defineProperty(d,'state',{enumerable:true,get(){getters++;return 'ACTIVE';}});
 return {...r,session_data:d};};assert.equal(await y.build().readAuthenticatedOneSession(y.make()),null);assert.equal(getters,0);
});
test('aborted acquisition stays tracked until the real provider returns and extra requests cannot acquire',async()=>{
 const x=setup(),entered=deferred(),gate=deferred(),abort=new AbortController();x.state.onAcquire=async()=>{entered.resolve();await gate.promise;};
 const s=x.build(),pending=s.readAuthenticatedOneSession(x.make(abort.signal));await entered.promise;abort.abort();
 assert.equal(await s.readAuthenticatedOneSession(x.make()),null);assert.equal(x.state.acquires,1);assert.equal(s.getStatus().activeDatabaseReads,1);
 gate.resolve();assert.equal(await pending,null);assert.equal(s.getStatus().activeDatabaseReads,0);assert.equal(x.state.releases,1);
});
test('captured configuration cannot redirect the database port or tenant later',async()=>{
 const x=setup(),s=x.build();x.config.tenantRef='OTHER';x.config.allowedOrigin='https://other.invalid';
 x.config.acquireSessionReadConnection=()=>{throw Error('MUTATED');};x.config.readRequestContext=()=>null;
 assert.ok(await s.readAuthenticatedOneSession(x.make()));assert.equal(x.state.params[0][0],tenantRef);
 assert.equal(s.getStatus().realIdpVerified,false);assert.equal(s.sessionIssuance,false);
});
