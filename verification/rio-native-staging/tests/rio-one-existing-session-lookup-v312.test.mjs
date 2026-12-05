import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {createRioOneExistingSessionLookupV312,RIO_ONE_SESSION_COOKIE_V312 as COOKIE} from '../rio-one-existing-session-lookup-v312.mjs';
import {RIO_ONE_SESSION_FORMAT_V295 as FORMAT} from '../rio-palaco-one-session-reader-v295.mjs';
import {RIO_RECEIPT_INSPECTION_PATH_V269 as PATH} from '../rio-receipt-http-route-v269.mjs';
const origin='https://rio.example.invalid',tenantRef='SYNTHETIC_TENANT',at=Date.parse('2026-11-26T00:00:00Z');
const token=Buffer.alloc(32,7).toString('base64url'),value=COOKIE+'='+token;
const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const flush=()=>new Promise(r=>setImmediate(r));
function setup(){
 const contexts=new WeakMap(),state={at,calls:0,revision:1,scope:tenantRef,observed:undefined};
 const contract=()=>({format:FORMAT,state:'ACTIVE',assurance:'SERVER_AUTHENTICATED',tenantRef,
  subjectId:'synthetic-user',sessionRef:'synthetic-session',credentialId:'synthetic_credential_001',
  ppReference:'synthetic-pp-001',deviceBindingSha256:'a'.repeat(64),subjectEpoch:2,sessionEpoch:3,
  revocationRevision:4,ppRegistryRevision:5,issuedAt:new Date(at-1000).toISOString(),
  expiresAt:new Date(at+60000).toISOString(),observedAt:new Date(state.observed??state.at).toISOString()});
 const record=lookup=>({format:'rio-one-existing-http-session-record-v312',state:'ACTIVE',tenantRef:state.scope,
  origin,tokenSha256:lookup.tokenSha256,recordRevision:state.revision,session:{...contract(),...state.sessionPatch}});
 const config={tenantRef,allowedOrigin:origin,maxConcurrentLookups:1,now:()=>new Date(state.at),
  readRequestContext:r=>contexts.get(r)??null,
  readExistingServerSession:async lookup=>{state.calls++;state.lastLookup=lookup;await state.onLookup?.();
   return state.override?state.override(lookup):record(lookup);}};
 const make=(cookie=value,signal)=>{
  const h={Host:new URL(origin).host,Origin:origin,'X-RIO-Inspection':'1','Content-Type':'application/json'};
  if(cookie!==null)h.Cookie=cookie;
  const r=new Request(origin+PATH,{method:'POST',headers:h,body:'{}',signal});
  contexts.set(r,Object.freeze({format:'rio-direct-https-request-context-v311',origin,method:'POST',target:PATH,
   tlsProtocol:'TLSv1.3',headers:Object.freeze(Object.fromEntries(r.headers)),sessionAuthentication:'NOT_PROVIDED'}));
  return r;
 };
 return {contexts,state,config,make,record,contract,build:()=>createRioOneExistingSessionLookupV312(config)};
}
test('exact configuration and immutable ports perform no provider calls',()=>{
 const x=setup();let getters=0;const bad={...x.config};Object.defineProperty(bad,'tenantRef',{enumerable:true,get(){getters++;return tenantRef;}});
 for(const c of [bad,{...x.config,extra:1},{...x.config,maxConcurrentLookups:0},
  {...x.config,readExistingServerSession:null},{...x.config,allowedOrigin:'http://rio.example.invalid'}])
  assert.throws(()=>createRioOneExistingSessionLookupV312(c),TypeError);
 const s=x.build();assert.ok(Object.isFrozen(s));assert.ok(Object.isFrozen(s.getStatus()));
 assert.equal(x.state.calls,0);assert.equal(getters,0);assert.equal(s.sessionIssuance,false);
});
test('provider receives only scoped immutable digest while source observation is preserved',async()=>{
 const x=setup(),s=x.build(),r=x.make(),session=await s.readAuthenticatedOneSession(r),lookup=x.state.lastLookup;
 const expected=createHash('sha256').update(Buffer.concat([Buffer.from('RIO_ONE_HTTP_SESSION_LOOKUP_V312'),Buffer.from([0]),
  Buffer.from(JSON.stringify({tenantRef,origin,token}))])).digest('hex');
 assert.ok(Object.isFrozen(lookup));assert.equal(lookup.tokenSha256,expected);
 assert.deepEqual(Object.keys(lookup),['format','tenantRef','origin','tokenSha256']);assert.equal(JSON.stringify(lookup).includes(token),false);
 assert.deepEqual(session,x.contract());assert.ok(Object.isFrozen(session));
 assert.equal((await s.readAuthenticatedOneSession(r)).sessionRef,session.sessionRef);assert.equal(x.state.calls,2);
 assert.equal(JSON.stringify(s.getStatus()).includes(token),false);assert.equal(s.getStatus().inFlightLookups,0);
});
test('unbound fabricated and cloned Requests cannot reach the session store',async()=>{
 const x=setup(),s=x.build(),r=x.make(),clone=r.clone(),fabricated=new Request(x.make());
 assert.equal(await s.readAuthenticatedOneSession(fabricated),null);assert.equal(await s.readAuthenticatedOneSession(clone),null);
 assert.equal(await s.readAuthenticatedOneSession({}),null);assert.equal(x.state.calls,0);
});
test('missing ambiguous noncanonical oversized and non-ASCII cookies fail before lookup',async()=>{
 const x=setup(),s=x.build(),alphabet='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
 const bad=token.slice(0,-1)+alphabet[alphabet.indexOf(token.at(-1))+1];
 for(const c of [null,'',COOKIE+'=',value+'; '+value,'__host-palaco_one='+token,COOKIE+'="'+token+'"',
  COOKIE+'='+token+'=',COOKIE+'='+bad,COOKIE+'='+bad+'!',value+'; other=a; other=b',value+';',
  value+'; other='+'x'.repeat(4096),'\u00a0'+value])assert.equal(await s.readAuthenticatedOneSession(x.make(c)),null);
 assert.equal(x.state.calls,0);
});
test('active scoped records and exact session facts reject privilege fallback',async()=>{
 for(const patch of [{state:'REVOKED'},{tenantRef:'OTHER'},{origin:'https://other.invalid'},{tokenSha256:'0'.repeat(64)},
  {recordRevision:0},{format:'OTHER'},{owner:true}]){const x=setup();x.state.override=l=>({...x.record(l),...patch});
  assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);}
 for(const patch of [{role:'OWNER'},{assurance:'SELF_REPORTED'},{sessionEpoch:0},{tenantRef:'OTHER'},
  {deviceBindingSha256:'INVALID'},{credentialId:'short'}]){const x=setup();x.state.sessionPatch=patch;
  assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);}
});
test('revision and stable tuple changes stay denied for that Request while a fresh Request can proceed',async()=>{
 for(const change of [x=>{x.state.revision=2;},x=>{x.state.sessionPatch={sessionEpoch:4};}]){
  const x=setup(),s=x.build(),r=x.make();assert.ok(await s.readAuthenticatedOneSession(r));change(x);
  assert.equal(await s.readAuthenticatedOneSession(r),null);const calls=x.state.calls;
  assert.equal(await s.readAuthenticatedOneSession(r),null);assert.equal(x.state.calls,calls);
  assert.ok(await s.readAuthenticatedOneSession(x.make()));
 }
});
test('freshness expiration elapsed time and backwards clocks cannot relabel stale observations',async()=>{
 for(const set of [x=>{x.state.observed=at-1;},x=>{x.state.observed=at+1;},
  x=>{x.state.onLookup=()=>{x.state.at=at-1;};},x=>{x.state.onLookup=()=>{x.state.at=at+1001;};},
  x=>{x.state.sessionPatch={expiresAt:new Date(at).toISOString()};}]){
  const x=setup();set(x);assert.equal(await x.build().readAuthenticatedOneSession(x.make()),null);
 }
 const x=setup();x.state.observed=at;x.state.onLookup=()=>{x.state.at=at+500;};
 assert.equal((await x.build().readAuthenticatedOneSession(x.make())).observedAt,new Date(at).toISOString());
});
test('store errors and accessor results or context are refused without diagnostic leakage',async()=>{
 let getters=0;
 for(const override of [()=>{throw Error('PRIVATE_STORE_DETAIL');},l=>{const x=setup().record(l);
  Object.defineProperty(x,'state',{enumerable:true,get(){getters++;return 'ACTIVE';}});return x;}]){
  const x=setup();x.state.override=override;const s=x.build();assert.equal(await s.readAuthenticatedOneSession(x.make()),null);
  assert.equal(JSON.stringify(s.getStatus()).includes('PRIVATE_'),false);
 }
 const x=setup(),r=x.make(),old=x.contexts.get(r),h={...old.headers};
 Object.defineProperty(h,'cookie',{enumerable:true,get(){getters++;return value;}});Object.freeze(h);
 x.contexts.set(r,Object.freeze({...old,headers:h}));assert.equal(await x.build().readAuthenticatedOneSession(r),null);
 assert.equal(x.state.calls,0);assert.equal(getters,0);
});
test('header or context mutation while lookup is pending withholds authentication',async()=>{
 for(const change of [(x,r)=>r.headers.set('Cookie',COOKIE+'='+Buffer.alloc(32,8).toString('base64url')),
  (x,r)=>x.contexts.set(r,Object.freeze({...x.contexts.get(r)}))]){
  const x=setup(),entered=deferred(),gate=deferred();x.state.onLookup=async()=>{entered.resolve();await gate.promise;};
  const s=x.build(),r=x.make(),pending=s.readAuthenticatedOneSession(r);await entered.promise;change(x,r);gate.resolve();
  assert.equal(await pending,null);assert.equal(await s.readAuthenticatedOneSession(r),null);
 }
});
test('abort retains lookup capacity until actual provider completion and withholds its reply',async()=>{
 const x=setup(),entered=deferred(),gate=deferred(),abort=new AbortController();
 x.state.onLookup=async()=>{entered.resolve();await gate.promise;};const s=x.build(),r=x.make(value,abort.signal);
 const pending=s.readAuthenticatedOneSession(r);await entered.promise;abort.abort();await flush();
 assert.equal(s.getStatus().inFlightLookups,1);gate.resolve();assert.equal(await pending,null);assert.equal(s.getStatus().inFlightLookups,0);
});
test('capacity and concurrent reuse refuse additional store work and remain denied per Request',async()=>{
 const x=setup(),entered=deferred(),gate=deferred();x.state.onLookup=async()=>{entered.resolve();await gate.promise;};
 const s=x.build(),a=x.make(),b=x.make(),pending=s.readAuthenticatedOneSession(a);await entered.promise;
 assert.equal(await s.readAuthenticatedOneSession(b),null);assert.equal(await s.readAuthenticatedOneSession(a),null);
 assert.equal(x.state.calls,1);gate.resolve();assert.equal(await pending,null);x.state.onLookup=undefined;
 assert.equal(await s.readAuthenticatedOneSession(b),null);assert.ok(await s.readAuthenticatedOneSession(x.make()));assert.equal(x.state.calls,2);
});
test('later configuration mutation cannot redirect scope or trusted source callbacks',async()=>{
 const x=setup(),s=x.build(),r=x.make();x.config.tenantRef='OTHER';x.config.allowedOrigin='https://other.invalid';
 x.config.readExistingServerSession=()=>{throw Error('MUTATED');};x.config.readRequestContext=()=>null;x.config.maxConcurrentLookups=0;
 assert.ok(await s.readAuthenticatedOneSession(r));assert.equal(x.state.lastLookup.tenantRef,tenantRef);
 assert.equal(s.getStatus().capacity,1);assert.equal(s.getStatus().realIdpVerified,false);
});
