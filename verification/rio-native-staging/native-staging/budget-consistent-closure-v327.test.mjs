import {createRioBudgetConsistentStartupV327} from '../rio-budget-consistent-startup-v327.mjs';
import {RIO_ONE_SESSION_COOKIE_V312 as COOKIE} from '../rio-one-existing-session-lookup-v312.mjs';
import {RIO_SESSION_SECURITY_QUERY_V313 as GUARD,RIO_SESSION_RECORD_QUERY_V313 as RECORD} from '../rio-one-postgres-session-source-v313.mjs';
import {createRioManagedInspectionServiceV309} from '../rio-managed-inspection-service-v309.mjs';
import {createRioInspectionHostLifecycleV310} from '../rio-inspection-host-lifecycle-v310.mjs';
import {request as httpsRequest} from 'node:https';
import {createServer as createPortReservation,connect as netConnect} from 'node:net';
import {execFileSync} from 'node:child_process';
import {checkServerIdentity,connect as tlsConnect} from 'node:tls';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createRioDirectHttpsInspectionBridgeV311} from '../rio-direct-https-inspection-bridge-v311.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync,mkdtempSync,rmSync,chmodSync} from 'node:fs';
import {generateKeyPairSync,createHash,sign,createPublicKey,webcrypto,randomBytes} from 'node:crypto';
import {startLocalClusterV279} from './local-cluster-v279.mjs';
import {RIO_ONE_SESSION_FORMAT_V295} from '../rio-palaco-one-session-reader-v295.mjs';
import {RIO_ONE_SESSION_AUDIENCE_V296 as AUDIENCE} from '../rio-one-signed-session-provider-v296.mjs';
import {RIO_RECEIPT_INSPECTION_PATH_V269 as PATH} from '../rio-receipt-http-route-v269.mjs';
import {createRioRevocationReconcilerV242} from '../rio-revocation-reconciler-v242.mjs';

const deferred=()=>{let resolve;const promise=new Promise(r=>{resolve=r;});return {promise,resolve};};
const flush=()=>new Promise(resolve=>setImmediate(resolve));

test('v327 complete stop budget facts stay coherent through actual cleanup outcomes',{timeout:60000},async t=>{
  const cluster=await startLocalClusterV279();let reservation,runtime,certDir,cert;const pendingCleanup=[];
  const fixtureToken=randomBytes(32).toString('base64url');
  const evidence={format:'rio-budget-consistent-closure-native-result-v327',syntheticDataOnly:true,
    sourceAuthority:'SYNTHETIC_SESSION_PROJECTION_NOT_A_REAL_ONE_IDP',
    loopbackHttpsTransport:true,localTlsVerified:false,syntheticSessionSource:true,
    trustedHostFaultSignalUsed:false,nativeOsListenerFaultInduced:false,nativePortConflictInduced:false,
    keyBackend:'WEBCRYPTO_SOFTWARE_ONLY',hostKeyIsolation:'NOT_PROVIDED',hardwareProtection:'NOT_VERIFIED',
    originalOneFunctionsExecuted:false,realIdpVerified:false,remoteTlsVerified:false,
    schemaScope:'MINIMAL_SELECTED_ONE_COLUMN_CONTRACT_FIXTURE_NOT_FULL_MIGRATION',
    acceptance:'HOLD',authorization:'NONE',productionReady:false,scenarios:[]};
  const scenario=async(name,fn)=>t.test(name,async()=>{await fn();evidence.scenarios.push({name,result:'PASS'});});
  try{
    certDir=mkdtempSync(join(tmpdir(),'rio-v311-tls-'));
    const keyPath=join(certDir,'private.pem'),certPath=join(certDir,'certificate.pem');
    execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-sha256','-days','1',
      '-subj','/CN=rio-fixture.invalid','-addext','subjectAltName=IP:127.0.0.1',
      '-keyout',keyPath,'-out',certPath],{stdio:'ignore',timeout:15000});
    chmodSync(keyPath,0o600);cert=readFileSync(certPath);
    reservation=createPortReservation();
    await new Promise((resolve,reject)=>{reservation.once('error',reject);reservation.listen(0,'127.0.0.1',resolve);});
    const listenerPort=reservation.address().port;
    const admin=await cluster.connect();
    evidence.postgresVersion=(await admin.query('SELECT version() AS v')).rows[0].v;
    await admin.query("SELECT set_config('palaco.rio_staging_scope','RIO_V279_LOCAL_SOCKET_DISPOSABLE_ONLY',false)");
    await admin.query(readFileSync(new URL('./native-schema-fixture-v279.sql',import.meta.url),'utf8'));
    // Selected column contracts from One v9.9/v10.3. This is not a replacement migration.
    await admin.query(`CREATE SCHEMA palaco_login_v94;CREATE SCHEMA palaco_session_v99;
      CREATE TABLE palaco_login_v94.pp_passkey_bindings_v96(
        tenant_reference text,subject_reference text,pp_reference text,credential_id_base64url text,
        ownership_state text,registry_revision bigint,PRIMARY KEY(tenant_reference,subject_reference,pp_reference,credential_id_base64url));
      CREATE TABLE palaco_login_v94.subject_session_security(
        tenant_reference text,subject_reference text,revocation_state text,session_epoch bigint,
        PRIMARY KEY(tenant_reference,subject_reference));
      CREATE TABLE palaco_session_v99.session_security_epochs(
        tenant_reference text,subject_reference text,pp_reference text,credential_id_base64url text,
        revocation_state text,session_epoch bigint,revocation_revision bigint,device_binding_sha256 text,
        PRIMARY KEY(tenant_reference,subject_reference,pp_reference,credential_id_base64url));
      REVOKE ALL ON SCHEMA palaco_login_v94,palaco_session_v99 FROM PUBLIC,anon,authenticated;
      GRANT USAGE ON SCHEMA palaco_login_v94,palaco_session_v99 TO rio_v276_reader,rio_v276_writer;`);
    const tables=['palaco_login_v94.pp_passkey_bindings_v96','palaco_login_v94.subject_session_security','palaco_session_v99.session_security_epochs'];
    for(const table of tables)await admin.query(`ALTER TABLE ${table} ENABLE ROW LEVEL SECURITY;
      ALTER TABLE ${table} FORCE ROW LEVEL SECURITY;
      GRANT SELECT ON ${table} TO rio_v276_reader,rio_v276_writer;
      GRANT UPDATE ON ${table} TO rio_v276_writer;
      CREATE POLICY fixture_tenant_read ON ${table} FOR SELECT TO rio_v276_reader,rio_v276_writer
        USING(tenant_reference='STAGING_TENANT_001');
      CREATE POLICY fixture_tenant_update ON ${table} FOR UPDATE TO rio_v276_writer
        USING(tenant_reference='STAGING_TENANT_001') WITH CHECK(tenant_reference='STAGING_TENANT_001');`);
    for(const tenant of ['STAGING_TENANT_001','OTHER_SYNTHETIC_TENANT']){
      await admin.query("INSERT INTO palaco_login_v94.pp_passkey_bindings_v96 VALUES($1,'reviewer-001','synthetic-pp-001','synthetic_credential_001','VERIFIED',5)",[tenant]);
      await admin.query("INSERT INTO palaco_login_v94.subject_session_security VALUES($1,'reviewer-001','ACTIVE',2)",[tenant]);
      await admin.query("INSERT INTO palaco_session_v99.session_security_epochs VALUES($1,'reviewer-001','synthetic-pp-001','synthetic_credential_001','ACTIVE',3,4,$2)",[tenant,'a'.repeat(64)]);
    }
    await cluster.provisionLogin(admin,'rio_v276_reader');await cluster.provisionLogin(admin,'rio_v276_writer');
    const tenantRef='STAGING_TENANT_001',origin=new URL('https://127.0.0.1:'+listenerPort).origin;
    const cryptoPair=await webcrypto.subtle.generateKey({name:'Ed25519'},false,['sign','verify']);
    const pair={publicKey:createPublicKey({key:Buffer.from(await webcrypto.subtle.exportKey('spki',cryptoPair.publicKey)),format:'der',type:'spki'})};
    const issuerKey={issuerId:'synthetic-one-issuer',keyId:'one-source-key',
      publicKeyPem:pair.publicKey.export({format:'pem',type:'spki'}),
      spkiSha256:createHash('sha256').update(pair.publicKey.export({format:'der',type:'spki'})).digest('hex')};
    await admin.query(`CREATE TABLE rio_staging_host.issuer_state(
      issuer_id text,key_id text,status text,revision integer,not_before timestamptz,not_after timestamptz);
      ALTER TABLE rio_staging_host.issuer_state ENABLE ROW LEVEL SECURITY;
      ALTER TABLE rio_staging_host.issuer_state FORCE ROW LEVEL SECURITY;
      GRANT SELECT ON rio_staging_host.issuer_state TO rio_v276_reader,rio_v276_writer;
      GRANT UPDATE ON rio_staging_host.issuer_state TO rio_v276_writer;
      CREATE POLICY fixture_read ON rio_staging_host.issuer_state FOR SELECT TO rio_v276_reader,rio_v276_writer USING(true);
      CREATE POLICY fixture_update ON rio_staging_host.issuer_state FOR UPDATE TO rio_v276_writer USING(true) WITH CHECK(true);`);
    await admin.query(`INSERT INTO rio_staging_host.issuer_state VALUES($1,$2,'ACTIVE',1,
      clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes')`,[issuerKey.issuerId,issuerKey.keyId]);
    let authCount=0;
    const born=Date.now(),session={format:RIO_ONE_SESSION_FORMAT_V295,state:'ACTIVE',assurance:'SERVER_AUTHENTICATED',
      tenantRef,subjectId:'reviewer-001',sessionRef:'one-session-001',credentialId:'synthetic_credential_001',
      ppReference:'synthetic-pp-001',deviceBindingSha256:'a'.repeat(64),subjectEpoch:2,sessionEpoch:3,
      revocationRevision:4,ppRegistryRevision:5,issuedAt:new Date(born-1000).toISOString(),
      expiresAt:new Date(born+60000).toISOString(),observedAt:new Date(born).toISOString()};
    let acquired=0;const pids=[];
    let registryReads=0,registryHook;const issuerContexts=[];
    const readIssuerKeyState=async context=>{registryReads++;
      assert.ok(Object.isFrozen(context));assert.equal(context.format,'rio-issuer-key-read-context-v319');
      assert.ok(context.signal instanceof AbortSignal);assert.ok(['INITIAL_HOST_ASSESSMENT','RUNTIME_ISSUER_CHECK'].includes(context.purpose));
      issuerContexts.push(context);
      const c=await cluster.connect('rio_v276_reader');
      try{
        const row=(await c.query('SELECT * FROM rio_staging_host.issuer_state WHERE issuer_id=$1 AND key_id=$2',
          [issuerKey.issuerId,issuerKey.keyId])).rows[0];
        await registryHook?.(c,context);
        return {state:row.status,issuerId:row.issuer_id,keyId:row.key_id,revision:row.revision,
          notBefore:row.not_before.toISOString(),notAfter:row.not_after.toISOString()};
      }finally{await c.end();}
    };


    const tokenSha256=createHash('sha256').update(Buffer.concat([Buffer.from('RIO_ONE_HTTP_SESSION_LOOKUP_V312'),
      Buffer.from([0]),Buffer.from(JSON.stringify({tenantRef,origin,token:fixtureToken}))])).digest('hex');
    const {observedAt:initialObservation,...stableSession}=session;
    await admin.query(`CREATE SCHEMA rio_host_session_v313;
      REVOKE ALL ON SCHEMA rio_host_session_v313 FROM PUBLIC,anon,authenticated;
      GRANT USAGE ON SCHEMA rio_host_session_v313 TO rio_v276_reader;
      CREATE TABLE rio_host_session_v313.existing_sessions(
        tenant_ref text,origin text,token_sha256 text,state text,record_revision bigint,session_data jsonb,
        PRIMARY KEY(tenant_ref,origin,token_sha256));
      ALTER TABLE rio_host_session_v313.existing_sessions ENABLE ROW LEVEL SECURITY;
      ALTER TABLE rio_host_session_v313.existing_sessions FORCE ROW LEVEL SECURITY;
      REVOKE ALL ON rio_host_session_v313.existing_sessions FROM PUBLIC,anon,authenticated;
      GRANT SELECT ON rio_host_session_v313.existing_sessions TO rio_v276_reader;
      CREATE POLICY fixture_projection_read ON rio_host_session_v313.existing_sessions FOR SELECT TO rio_v276_reader
        USING(tenant_ref='STAGING_TENANT_001');`);
    await admin.query("INSERT INTO rio_host_session_v313.existing_sessions VALUES($1,$2,$3,'ACTIVE',1,$4::jsonb)",
      [tenantRef,origin,tokenSha256,JSON.stringify(stableSession)]);
    let useOwner=false,onData,failRelease=false,sessionReleaseGate=null,lastSessionPid;
    let acquisitions=0,guardQueries=0,dataQueries=0,discarded=0,contextReads=0;const sessionPids=[];
    const acquireSessionReadConnection=async()=>{
      acquisitions++;const c=await cluster.connect(useOwner?'rio_fixture_owner':'rio_v276_reader');
      const pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;lastSessionPid=pid;sessionPids.push(pid);
      return {query:async(sql,params)=>{
        const result=await c.query(sql,params);
        if(sql===GUARD)guardQueries++;
        if(sql===RECORD){dataQueries++;assert.equal(params.length,3);assert.equal(JSON.stringify(params).includes(fixtureToken),false);
          await onData?.(result);}
        return result;
      },release:async error=>{
        if(error)discarded++;
        if(sessionReleaseGate){const gate=sessionReleaseGate;sessionReleaseGate=null;gate.entered.resolve();await gate.release.promise;}
        await c.end();if(failRelease)throw Error('SYNTHETIC_PRIVATE_RELEASE_FAILURE');
      }};
    };
    let releaseGate=null,parkedReleasePid;const releasedPids=new Set();
    const acquireOneReadConnection=async()=>{
      acquired++;const c=await cluster.connect('rio_v276_reader');
      const pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;pids.push(pid);
      return {query:(sql,values)=>c.query(sql,values),release:async()=>{
        if(releaseGate){const gate=releaseGate;releaseGate=null;parkedReleasePid=pid;gate.entered.resolve();await gate.release.promise;}
        await c.end();releasedPids.add(pid);
      }};
    };
    const request=body=>{
      const r=new Request(origin+PATH,{method:'POST',headers:{Origin:origin,'X-RIO-Inspection':'1',
        'Content-Type':'application/json'},body:body??'{}'});return r;
    };
    const target={requestId:'request-route-001',actorAuditRef:'synthetic-revoker',subjectId:'target-subject-001',sessionRef:'target-session-001',reason:'REVOKED'};
    await admin.query("INSERT INTO rio_identity_gate.session_generation(session_ref,subject_id,generation,active) VALUES($1,$2,2,false)",[target.sessionRef,target.subjectId]);
    await admin.query("INSERT INTO rio_identity_gate.revocation_requests(request_id,request_payload,status,result_generation) VALUES($1,$2::jsonb,'COMPLETE',2)",[target.requestId,JSON.stringify({kind:'session',...target})]);
    await admin.query("INSERT INTO rio_staging_host.request_bindings VALUES($1,$2,1,'evidence-route-001')",[tenantRef,target.requestId]);
    await admin.query("INSERT INTO rio_staging_host.inspection_policies VALUES($1,'reviewer-001','one-session-001',3,$2,1,true)",[tenantRef,target.requestId]);
    const receiptPair=generateKeyPairSync('ed25519'),receiptPin={keyId:'receipt-key-001',algorithm:'Ed25519',
      spkiSha256:createHash('sha256').update(receiptPair.publicKey.export({format:'der',type:'spki'})).digest('hex')};
    await admin.query(`INSERT INTO rio_audit_keys.verification_keys(key_id,algorithm,public_key_pem,spki_sha256,status,not_before,not_after)
      VALUES($1,'Ed25519',$2,$3,'ACTIVE',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '10 minutes')`,
      [receiptPin.keyId,receiptPair.publicKey.export({format:'pem',type:'spki'}),receiptPin.spkiSha256]);
    const rioReader=await cluster.connect('rio_v276_reader');
    const verifyTarget=async()=>{
      const r=await rioReader.query('SELECT generation FROM rio_identity_gate.session_generation WHERE session_ref=$1 AND subject_id=$2 AND active=false AND generation=2',[target.sessionRef,target.subjectId]);
      return r.rowCount===1?{state:'REVOKED_CONFIRMED',requestId:target.requestId,generation:2,evidenceRef:'evidence-route-001'}:null;
    };
    const reconciled=await createRioRevocationReconcilerV242({query:(s,v)=>rioReader.query(s,v),verifyCurrentAuthority:verifyTarget}).reconcile('session',target);
    assert.equal(reconciled.ok,true);
    const ev=reconciled.evidence,payload=JSON.stringify(ev);
    const receipt={ok:true,format:'rio-revocation-receipt-v242',evidence:ev,sha256:reconciled.sha256,
      signature:sign(null,Buffer.from(payload),receiptPair.privateKey).toString('base64url'),keyId:receiptPin.keyId,algorithm:'Ed25519',
      signatureValidation:'NOT_VERIFIED_IN_THIS_MODULE',acceptance:'HOLD',authorization:'NONE',mayMigrate:false,mayRollback:false,mayDelete:false};
    const body=JSON.stringify({requestId:target.requestId,receiptJson:JSON.stringify(receipt)});
    const receiptServices={
      keyPins:[receiptPin],
      readInspectionPolicy:async context=>{
        const r=await rioReader.query(`SELECT revision FROM rio_staging_host.inspection_policies
          WHERE tenant_ref=$1 AND reviewer_subject_id=$2 AND reviewer_session_ref=$3 AND reviewer_session_generation=$4 AND request_id=$5 AND permitted=true`,
          [context.tenantRef,context.reviewerSubjectId,context.reviewerSessionRef,context.reviewerSessionGeneration,context.requestId]);
        return r.rowCount===1?{state:'PERMITTED',purpose:AUDIENCE,...context,policyRevision:Number(r.rows[0].revision)}:null;
      },
      readOriginalRevocationRequest:async lookup=>{
        const r=await rioReader.query(`SELECT r.request_payload,r.result_generation,b.record_revision
          FROM rio_identity_gate.revocation_requests r JOIN rio_staging_host.request_bindings b ON b.request_id=r.request_id
          WHERE b.tenant_ref=$1 AND r.request_id=$2 AND r.status='COMPLETE'`,[lookup.tenantRef,lookup.requestId]);
        const row=r.rows[0];return r.rowCount===1?{state:'COMPLETE',tenantRef,recordRevision:Number(row.record_revision),request:{...row.request_payload,generation:Number(row.result_generation)}}:null;
      },
      confirmCurrentRevocation:async expected=>{
        const targetState=await verifyTarget();if(!targetState)return null;
        return {...expected,state:'REVOKED_CONFIRMED',evidenceRef:targetState.evidenceRef};
      },queryVerificationKeys:(s,v)=>rioReader.query(s,v),
    };










    let releases=0;const records=[],runtimeIds=[];
    const hostConfiguration={tenantRef,issuerKey,privateSigningKey:cryptoPair.privateKey,readIssuerKeyState,
      acquireSessionReadConnection,acquireOneReadConnection,receiptServices,now:()=>new Date(),
      limits:{requestTimeoutMs:500,maxConcurrentInspections:1,maxConcurrentSignatures:1,
        maxConcurrentSessionLookups:1,maxConcurrentTransportRequests:2}};
    await new Promise(resolve=>reservation.close(resolve));
    const createController=async(timeoutMs,stopTimeoutMs,releaseMode='NORMAL')=>{
      const resource=await cluster.connect('rio_v276_reader');
      const pid=(await resource.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
      const record={resource,pid,disposed:false,manualDisposal:false,runtime:null,releaseMode,releaseCalls:0,callbackFailed:false};records.push(record);record.releaseGate=deferred();pendingCleanup.push(record.releaseGate);
      record.runtime=createRioBudgetConsistentStartupV327({startupTimeoutMs:timeoutMs,stopTimeoutMs,runtimeConfiguration:{
        port:listenerPort,tls:{key:readFileSync(keyPath),cert},
        hostConfiguration:{...hostConfiguration,releaseHostResources:async()=>{
          const s=record.runtime.control.getStatus().runtime;assert.equal(s.listener.state,'STOPPED');
          assert.equal(s.host.source.state,'CLOSED');assert.equal(s.host.service.state,'CLOSED');
          releases++;record.releaseCalls++;record.releaseEntered=true;
          if(releaseMode==='FAIL_AFTER_RELEASE'){
            await resource.end();record.disposed=true;record.afterDisconnectEntered=true;
            await record.releaseGate.promise;record.callbackFailed=true;throw Error('SYNTHETIC_PRIVATE_RESOURCE_AFTER');
          }
          await record.releaseGate.promise;
          if(releaseMode==='FAIL_BEFORE_RELEASE'){record.callbackFailed=true;throw Error('SYNTHETIC_PRIVATE_RESOURCE_BEFORE');}
          await resource.end();record.disposed=true;
        }}}});runtimeIds.push(record.runtime.runtimeId);return record.runtime;
    };
    const manualDispose=async record=>{assert.equal(record.disposed,false);await record.resource.end();record.manualDisposal=true;};
    const holdRegistry=unexpected=>{
      const entered=deferred(),cleanup=deferred(),aborted=deferred();
      const gate={entered,cleanup,aborted,context:null,pid:null,deadlineStateAtAbort:null};
      pendingCleanup.push(cleanup);
      gate.hook=async(c,context)=>{
        gate.context=context;gate.pid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
        const stopped=()=>{gate.deadlineStateAtAbort=runtime.control.getStatus().deadline.state;gate.stopStateAtAbort=runtime.control.getStatus().stopBudget.state;aborted.resolve();};
        if(context.signal.aborted)stopped();else context.signal.addEventListener('abort',stopped,{once:true});
        entered.resolve();await aborted.promise;await cleanup.promise;
        if(unexpected)throw Error('SYNTHETIC_PRIVATE_AFTER_DEADLINE');
        context.signal.throwIfAborted();
      };return gate;
    };
    const enterGate=gate=>Promise.race([gate.entered.promise,runtime.ready.then(()=>{throw Error('STARTUP_FINISHED_BEFORE_GATE');})]);
    const refusal=()=>new Promise(resolve=>{
      const socket=netConnect({host:'127.0.0.1',port:listenerPort});
      socket.once('error',error=>{socket.destroy();resolve(error.code);});
      socket.once('connect',()=>{socket.destroy();resolve(null);});
    });
    const tlsOptions={host:'127.0.0.1',port:listenerPort,ca:cert,rejectUnauthorized:true,
      checkServerIdentity:(_name,peer)=>checkServerIdentity('127.0.0.1',peer),minVersion:'TLSv1.3',maxVersion:'TLSv1.3'};
    const cookie=COOKIE+'='+fixtureToken;
    const send=()=>new Promise((resolve,reject)=>{
      const headers={Host:new URL(origin).host,Origin:origin,'X-RIO-Inspection':'1','Content-Type':'application/json',
        'Content-Length':Buffer.byteLength(body),Cookie:cookie,Connection:'close'};
      const req=httpsRequest({...tlsOptions,path:PATH,method:'POST',agent:false,headers},res=>{
        const authorized=res.socket.authorized,protocol=res.socket.getProtocol(),chunks=[];
        res.on('data',x=>chunks.push(x));res.on('error',reject);res.on('end',()=>resolve({
          status:res.statusCode,authorized,protocol,body:Buffer.concat(chunks).toString('utf8')}));
      });
      req.on('error',reject);req.setTimeout(3000,()=>req.destroy(Error('SYNTHETIC_TRANSPORT_TIMEOUT')));req.end(body);
    });
    const waitUntil=async check=>{const until=performance.now()+4000;while(!check()&&performance.now()<until)
      await new Promise(r=>setTimeout(r,5));assert.equal(check(),true);};
    let firstClose,firstReady,firstOverdue;
    await scenario('real TLS startup followed by overdue resource callback keeps assessment and close pending with actual PostgreSQL backend live',async()=>{
      runtime=await createController(2000,100,'FAIL_BEFORE_RELEASE');firstReady=await runtime.ready;
      assert.equal(firstReady.outcome,'STARTED');const before={acquisitions,guardQueries,dataQueries},response=await send();
      assert.equal(response.status,200);assert.equal(response.authorized,true);assert.equal(response.protocol,'TLSv1.3');
      assert.equal(acquisitions-before.acquisitions,4);assert.equal(guardQueries-before.guardQueries,8);assert.equal(dataQueries-before.dataQueries,4);
      firstClose=runtime.control.close();await waitUntil(()=>runtime.control.getStatus().stopBudget.state==='OVERDUE');
      const s=runtime.control.getStatus();firstOverdue=s.stopBudget.overdueAtElapsedMs;
      assert.equal(s.state,'STOPPING');assert.equal(s.closeCompletionConfirmed,false);assert.equal(s.closureAssessment,null);
      assert.equal(s.stopBudget.settlementObserved,false);assert.ok(firstOverdue>=100);
      assert.equal(s.runtime.host.host.hostResourceRelease,'PENDING');assert.equal(records[0].releaseCalls,1);
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[0].pid])).rowCount,1);
      let done=false;void firstClose.then(()=>{done=true;});await flush();assert.equal(done,false);
      evidence.localTlsVerified=true;evidence.completeSqlCryptoChain=true;evidence.liveResourcePendingAfterDeadline=true;
      evidence.noPrematureAssessment=true;evidence.beforePendingStatus=s;evidence.distinctSessionReaderBackendPids=sessionPids.slice(0,4);
    });
    await scenario('failure after overdue but before physical release remains unconfirmed and later manual cleanup cannot rewrite it or retry disposal',async()=>{
      records[0].releaseGate.resolve();const end=await firstClose,a=end.closureAssessment;
      assert.equal(end.state,'HELD');assert.equal(end.stopBudget.state,'SETTLED_OVERDUE');
      assert.equal(end.stopBudget.overdueAtElapsedMs,firstOverdue);assert.equal(a.stopBudgetState,'SETTLED_OVERDUE');
      assert.equal(a.drain,'NOT_CONFIRMED');assert.equal(a.registeredResourceRelease,'NOT_CONFIRMED');
      assert.equal(a.barriersSettled,true);assert.ok(a.issues.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED'));
      assert.equal(end.closeCompletionConfirmed,true);assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[0].pid])).rowCount,1);
      assert.strictEqual(await runtime.control.close(),end);assert.equal(records[0].releaseCalls,1);
      await manualDispose(records[0]);assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[0].pid])).rowCount,0);
      assert.strictEqual(runtime.control.getStatus().closureAssessment,a);assert.strictEqual(await runtime.ready,firstReady);
      assert.equal(JSON.stringify(end).includes('SYNTHETIC_PRIVATE'),false);
      evidence.overdueFailureNotPromoted=true;evidence.noAutomaticDisposalRetry=true;evidence.manualCleanupDidNotRewrite=true;
      evidence.beforeReady=firstReady;evidence.beforeClosedStatus=end;
    });
    await scenario('actual disconnect before delayed callback failure never substitutes for callback settlement or confirmed registered release',async()=>{
      runtime=await createController(2000,100,'FAIL_AFTER_RELEASE');const ready=await runtime.ready,closed=runtime.control.close();
      await waitUntil(()=>records[1].afterDisconnectEntered===true);
      await waitUntil(()=>runtime.control.getStatus().stopBudget.state==='OVERDUE');const pending=runtime.control.getStatus();
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[1].pid])).rowCount,0);
      assert.equal(pending.closeCompletionConfirmed,false);assert.equal(pending.closureAssessment,null);
      assert.equal(pending.runtime.host.host.hostResourceRelease,'PENDING');assert.equal(pending.stopBudget.settlementObserved,false);
      let done=false;void closed.then(()=>{done=true;});await flush();assert.equal(done,false);
      records[1].releaseGate.resolve();const end=await closed,a=end.closureAssessment;
      assert.equal(end.state,'HELD');assert.equal(end.stopBudget.state,'SETTLED_OVERDUE');
      assert.equal(end.stopBudget.overdueAtElapsedMs,pending.stopBudget.overdueAtElapsedMs);
      assert.equal(a.drain,'NOT_CONFIRMED');assert.equal(a.registeredResourceRelease,'NOT_CONFIRMED');
      assert.equal(a.stopBudgetState,'SETTLED_OVERDUE');assert.strictEqual(await runtime.ready,ready);
      assert.equal(records[1].releaseCalls,1);assert.equal(JSON.stringify(end).includes('SYNTHETIC_PRIVATE'),false);
      evidence.disconnectedBackendDidNotSettleCallback=true;evidence.afterDisconnectFailureConservative=true;
      evidence.afterPendingStatus=pending;evidence.afterReady=ready;evidence.afterClosedStatus=end;
    });
    await scenario('successful actual release after overdue confirms drain while preserving the operational budget hold and historical readiness',async()=>{
      runtime=await createController(2000,100);const ready=await runtime.ready,closed=runtime.control.close();
      await waitUntil(()=>runtime.control.getStatus().stopBudget.state==='OVERDUE');const pending=runtime.control.getStatus();
      assert.equal(pending.closureAssessment,null);assert.equal(pending.closeCompletionConfirmed,false);
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[2].pid])).rowCount,1);
      records[2].releaseGate.resolve();const end=await closed,a=end.closureAssessment;
      assert.equal(end.state,'HELD');assert.equal(end.runtime.state,'CLOSED');assert.equal(end.runtime.listenerFailure.report,null);
      assert.equal(end.stopBudget.state,'SETTLED_OVERDUE');assert.equal(end.stopBudget.overdueAtElapsedMs,pending.stopBudget.overdueAtElapsedMs);
      assert.equal(a.drain,'CONFIRMED');assert.equal(a.registeredResourceRelease,'CALLBACK_CONFIRMED');assert.equal(a.operationalState,'HELD');
      assert.equal(a.stopBudgetState,'SETTLED_OVERDUE');assert.deepEqual(a.issues,[]);
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[2].pid])).rowCount,0);
      assert.strictEqual(await runtime.ready,ready);evidence.successfulLateDrainSeparatedFromHold=true;
      evidence.confirmedPendingStatus=pending;evidence.confirmedReady=ready;evidence.confirmedClosedStatus=end;
    });
    await scenario('overdue unassembled cancellation still waits real provider cleanup and excludes the live caller-owned resource',async()=>{
      const gate=holdRegistry(false);registryHook=gate.hook;runtime=await createController(2000,100);
      try{
        await enterGate(gate);const closed=runtime.control.close();await gate.aborted.promise;
        await waitUntil(()=>runtime.control.getStatus().stopBudget.state==='OVERDUE');const pending=runtime.control.getStatus();
        assert.equal(pending.closureAssessment,null);assert.equal(pending.closeCompletionConfirmed,false);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,1);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[3].pid])).rowCount,1);
        gate.cleanup.resolve();const ready=await runtime.ready,end=await closed,a=end.closureAssessment;
        assert.equal(ready.outcome,'CANCELLED');assert.equal(end.state,'HELD');assert.equal(end.runtime.host,null);
        assert.equal(end.stopBudget.state,'SETTLED_OVERDUE');assert.equal(end.stopBudget.overdueAtElapsedMs,pending.stopBudget.overdueAtElapsedMs);
        assert.equal(a.drain,'NOT_ASSEMBLED');assert.equal(a.registeredResourceRelease,'NOT_ASSEMBLED');
        assert.equal(a.stopBudgetState,'SETTLED_OVERDUE');assert.deepEqual(a.issues,['UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE']);
        assert.equal(records[3].releaseCalls,0);assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[3].pid])).rowCount,1);
        await manualDispose(records[3]);evidence.overdueUnassembledStillScoped=true;evidence.providerCleanupActuallyAwaited=true;
        evidence.unassembledPendingStatus=pending;evidence.cancelledReady=ready;evidence.cancelledClosedStatus=end;
      }finally{registryHook=undefined;gate.cleanup.resolve();}
    });
    await scenario('timely closure and all terminal assessments retain coherent immutable budget facts without changing One authority',async()=>{
      runtime=await createController(2000,2000);const ready=await runtime.ready;assert.equal(ready.outcome,'STARTED');
      const closed=runtime.control.close();await waitUntil(()=>records[4].releaseEntered===true);
      assert.equal(runtime.control.getStatus().closureAssessment,null);
      records[4].releaseGate.resolve();const end=await closed,a=end.closureAssessment;
      assert.equal(end.state,'CLOSED');assert.equal(a.drain,'CONFIRMED');assert.equal(a.stopBudgetFacts,'COHERENT');
      assert.equal(a.stopBudget.state,'SETTLED_WITHIN_BUDGET');assert.equal(a.stopBudget.exceeded,false);
      assert.equal(a.stopBudget.issue,null);assert.ok(a.stopBudget.settledAtElapsedMs<a.stopBudget.timeoutMs);
      assert.deepEqual(a.stopBudget,end.stopBudget);assert.strictEqual(await runtime.ready,ready);
      evidence.timelyBudgetFactsCoherent=true;evidence.timelyReady=ready;evidence.timelyClosedStatus=end;
      assert.equal(new Set(runtimeIds).size,5);assert.equal(records.filter(r=>r.disposed).length,3);
      assert.equal(records.filter(r=>r.manualDisposal).length,2);assert.equal(releases,4);
      assert.equal(records.filter(r=>r.callbackFailed).length,2);
      for(const record of records){
        const s=record.runtime.control.getStatus(),a=s.closureAssessment;
        assert.equal(s.closeCompletionConfirmed,true);assert.equal(a.runtimeId,record.runtime.runtimeId);assert.ok(Object.isFrozen(a));
        assert.equal(a.barriersSettled,true);assert.equal(a.stopBudgetState,s.stopBudget.state);assert.equal(s.stopBudget.settlementObserved,true);
        assert.equal(a.stopBudgetFacts,'COHERENT');assert.deepEqual(a.stopBudget,s.stopBudget);assert.ok(Object.isFrozen(a.stopBudget));
        assert.equal(a.stopContextBinding,'ROOT_AND_RUNTIME_MATCH');assert.deepEqual(a.stopInitiation,s.stopInitiation);
        assert.equal(a.physicalResourceVerification,'NOT_PROVIDED');assert.equal(a.resourceScope,'REGISTERED_HOST_RESOURCES_ONLY');
        assert.equal(s.runtime.startup.inFlight,0);assert.equal(s.runtime.issuerReads.readsInFlight,0);
        assert.equal(s.runtime.listener.activeNetworkConnections,0);assert.equal(s.runtime.listener.state,'STOPPED');
        assert.equal(JSON.stringify(s).includes(fixtureToken),false);assert.equal(JSON.stringify(s).includes(tokenSha256),false);
        assert.equal(JSON.stringify(s).includes('SYNTHETIC_PRIVATE'),false);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[record.pid])).rowCount,0);
      }
      const row=(await admin.query('SELECT revocation_state,session_epoch,revocation_revision FROM palaco_session_v99.session_security_epochs')).rows[0];
      const key=(await admin.query('SELECT status,revision FROM rio_staging_host.issuer_state')).rows[0];
      const projection=(await admin.query('SELECT state,record_revision FROM rio_host_session_v313.existing_sessions')).rows[0];
      assert.equal(row.revocation_state,'ACTIVE');assert.equal(Number(row.session_epoch),3);assert.equal(Number(row.revocation_revision),4);
      assert.equal(key.status,'ACTIVE');assert.equal(key.revision,1);assert.equal(projection.state,'ACTIVE');assert.equal(projection.record_revision,'1');
      await rioReader.end();evidence.allBudgetFactsCoherent=true;evidence.authorityUnaffectedObserved=true;evidence.projectionRecordUnchanged=true;
      evidence.noCredentialOrDiagnosticInStatus=true;evidence.resourceOwnershipObserved=true;evidence.runtimeIds=runtimeIds;
      evidence.disposedHostResourcePids=records.filter(r=>r.disposed).map(r=>r.pid);
      evidence.fixtureDisposedResourcePids=records.filter(r=>r.manualDisposal).map(r=>r.pid);
      evidence.resourceReleaseCalls=records.map(r=>r.releaseCalls);evidence.callbackFailures=records.filter(r=>r.callbackFailed).length;
    });
    evidence.scenarioCount=evidence.scenarios.length;assert.equal(JSON.stringify(evidence).includes(fixtureToken),false);
    assert.equal(JSON.stringify(evidence).includes(tokenSha256),false);
    writeFileSync(new URL('../BUDGET-CONSISTENT-CLOSURE-NATIVE-RESULT-v327.json',import.meta.url),JSON.stringify(evidence,null,2)+'\n');
  }finally{
    for(const cleanup of pendingCleanup)cleanup.resolve();
    if(runtime)await runtime.control.close();
    if(reservation?.listening)await new Promise(resolve=>reservation.close(resolve));
    await cluster.close();if(certDir)rmSync(certDir,{recursive:true,force:true});
  }
});
