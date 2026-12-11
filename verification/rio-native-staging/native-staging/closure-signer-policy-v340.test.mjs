import {createRioClosureSignerPolicyV340,verifyRioClosureSignerPolicyV340} from '../rio-closure-signer-policy-v340.mjs';
import {createRioClosureAttestationStatementV339,verifyRioClosureAttestationV339,RIO_CLOSURE_ATTESTATION_DOMAIN_V339} from '../rio-closure-attestation-v339.mjs';
import {createRioClosureBundleV338,verifyRioClosureBundleV338} from '../rio-closure-bundle-v338.mjs';
import {createRioClosureSetV337,verifyRioClosureSetV337} from '../rio-closure-set-v337.mjs';
import {createRioClosureReferenceEnvelopeV336,verifyRioClosureReferenceEnvelopeV336} from '../rio-closure-reference-envelope-v336.mjs';
import {createRioClosureReferenceV335,verifyRioClosureReferenceV335} from '../rio-closure-reference-v335.mjs';
import {createRioClosureEvidenceV334,verifyRioClosureEvidenceV334} from '../rio-closure-evidence-v334.mjs';
import {createRioShutdownContextCoherentStartupV333} from '../rio-shutdown-context-coherent-startup-v333.mjs';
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

test('v340 pinned signer policy refuses revoked absent stale and out-of-scope signed closure evidence',{timeout:60000},async t=>{
  const cluster=await startLocalClusterV279();let reservation,runtime,certDir,cert;const pendingCleanup=[];
  const fixtureToken=randomBytes(32).toString('base64url');
  const evidence={format:'rio-closure-signer-policy-native-result-v340',syntheticDataOnly:true,
    sourceAuthority:'SYNTHETIC_SESSION_PROJECTION_NOT_A_REAL_ONE_IDP',
    loopbackHttpsTransport:true,localTlsVerified:false,syntheticSessionSource:true,
    trustedHostFaultSignalUsed:true,nativeOsListenerFaultInduced:false,nativePortConflictInduced:true,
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
      const record={resource,pid,disposed:false,manualDisposal:false,runtime:null,releaseMode,releaseCalls:0,callbackFailed:false,releaseGate:null};records.push(record);
      record.runtime=createRioShutdownContextCoherentStartupV333({startupTimeoutMs:timeoutMs,stopTimeoutMs,runtimeConfiguration:{
        port:listenerPort,tls:{key:readFileSync(keyPath),cert},
        hostConfiguration:{...hostConfiguration,releaseHostResources:async()=>{
          const s=record.runtime.control.getStatus().runtime;assert.equal(s.listener.state,'STOPPED');
          assert.equal(s.host.source.state,'CLOSED');assert.equal(s.host.service.state,'CLOSED');
          releases++;record.releaseCalls++;
          if(releaseMode==='FAIL_BEFORE_RELEASE'){record.callbackFailed=true;throw Error('SYNTHETIC_PRIVATE_RESOURCE_BEFORE');}
          if(record.releaseGate)await record.releaseGate.promise;
          await resource.end();record.disposed=true;
          if(releaseMode==='FAIL_AFTER_RELEASE'){record.callbackFailed=true;throw Error('SYNTHETIC_PRIVATE_RESOURCE_AFTER');}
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
    await scenario('real TLS inspection and normal host closure retain matching successful startup and cleanup facts',async()=>{
      runtime=await createController(2000,2000);const ready=await runtime.ready;assert.equal(ready.outcome,'STARTED');
      const before={acquisitions,guardQueries,dataQueries},response=await send();
      assert.equal(response.status,200);assert.equal(response.authorized,true);assert.equal(response.protocol,'TLSv1.3');
      assert.equal(acquisitions-before.acquisitions,4);assert.equal(guardQueries-before.guardQueries,8);assert.equal(dataQueries-before.dataQueries,4);
      const closed=runtime.control.close();assert.strictEqual(runtime.control.close(),closed);const end=await closed,a=end.closureAssessment;
      assert.equal(a.cleanupFacts,'COHERENT');assert.equal(a.hostAssembly,'ASSEMBLED');assert.equal(a.drain,'CONFIRMED');
      assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(a.runtimeStartup.failureObserved,false);assert.equal(a.runtimeStartup.cleanupState,'CLOSED');
      assert.deepEqual(a.runtimeStartup,end.runtime.startup);assert.strictEqual(await runtime.ready,ready);
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[0].pid])).rowCount,0);
      evidence.localTlsVerified=true;evidence.completeSqlCryptoChain=true;evidence.normalCleanupFactsCoherent=true;
      evidence.normalReady=ready;evidence.normalStatus=end;evidence.distinctSessionReaderBackendPids=sessionPids.slice(0,4);
    });
    await scenario('failed registered release stays held and unconfirmed while successful historical startup remains intact',async()=>{
      runtime=await createController(2000,2000,'FAIL_BEFORE_RELEASE');const ready=await runtime.ready,end=await runtime.control.close(),a=end.closureAssessment;
      assert.equal(end.state,'HELD');assert.equal(a.cleanupFacts,'COHERENT');assert.equal(a.drain,'NOT_CONFIRMED');
      assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(a.runtimeStartup.failureObserved,false);assert.equal(a.runtimeStartup.cleanupState,'HELD');
      assert.equal(a.hostAssembly,'ASSEMBLED');assert.equal(end.runtime.host.state,'HELD');
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[1].pid])).rowCount,1);
      assert.strictEqual(await runtime.control.close(),end);assert.equal(records[1].releaseCalls,1);assert.strictEqual(await runtime.ready,ready);
      await manualDispose(records[1]);assert.strictEqual(runtime.control.getStatus().closureAssessment,a);
      assert.equal(JSON.stringify(end).includes('SYNTHETIC_PRIVATE'),false);
      evidence.heldResourceFailurePreserved=true;evidence.noAutomaticDisposalRetry=true;evidence.historicalStartupPreserved=true;
      evidence.heldReady=ready;evidence.heldStatus=end;
    });
    await scenario('an unrelated initial provider failure remains FAILED with no returned host and caller resources excluded',async()=>{
      let failedRegistryPid;registryHook=async c=>{failedRegistryPid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;throw Error('SYNTHETIC_PRIVATE_REGISTRY_FAIL');};
      try{
        runtime=await createController(2000,2000);const ready=await runtime.ready,end=await runtime.control.close(),a=end.closureAssessment;
        assert.equal(ready.outcome,'FAILED');assert.equal(ready.underlyingOutcome,'FAILED');assert.equal(end.state,'HELD');
        assert.equal(a.runtimeStartup.outcome,'FAILED');assert.equal(a.runtimeStartup.failureObserved,true);
        assert.equal(a.runtimeStartup.cleanupState,'NOT_ASSEMBLED');assert.equal(a.hostAssembly,'NOT_ASSEMBLED');
        assert.equal(a.drain,'NOT_ASSEMBLED');assert.equal(end.runtime.host,null);assert.equal(records[2].releaseCalls,0);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[failedRegistryPid])).rowCount,0);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[2].pid])).rowCount,1);
        assert.equal(JSON.stringify(end).includes('SYNTHETIC_PRIVATE'),false);await manualDispose(records[2]);
        evidence.initialProviderFailurePreserved=true;evidence.unassembledFailureNotCancelled=true;
        evidence.failedReady=ready;evidence.failedStatus=end;
      }finally{registryHook=undefined;}
    });
    await scenario('owner cancellation waits real initial callback cleanup and retains CANCELLED separately from startup failure',async()=>{
      const gate=holdRegistry(false);registryHook=gate.hook;runtime=await createController(2000,2000);
      try{
        await enterGate(gate);const closed=runtime.control.close();await gate.aborted.promise;
        assert.equal(runtime.control.getStatus().closureAssessment,null);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,1);
        gate.cleanup.resolve();const ready=await runtime.ready,end=await closed,a=end.closureAssessment;
        assert.equal(ready.outcome,'CANCELLED');assert.equal(a.runtimeStartup.outcome,'CANCELLED');assert.equal(a.runtimeStartup.failureObserved,false);
        assert.equal(a.runtimeStartup.closeRequestedBeforeReady,true);assert.equal(a.runtimeStartup.cleanupState,'NOT_ASSEMBLED');
        assert.equal(a.hostAssembly,'NOT_ASSEMBLED');assert.equal(a.drain,'NOT_ASSEMBLED');assert.equal(end.state,'CLOSED');
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[3].pid])).rowCount,1);
        await manualDispose(records[3]);evidence.ownerCancellationPreserved=true;evidence.providerCleanupActuallyAwaited=true;
        evidence.cancelledReady=ready;evidence.cancelledStatus=end;
      }finally{registryHook=undefined;gate.cleanup.resolve();}
    });
    await scenario('real bind failure can retain FAILED startup while actual constructed host cleanup is confirmed closed',async()=>{
      reservation=createPortReservation();
      await new Promise((resolve,reject)=>{
        const failed=()=>reject(Error('FIXTURE_PORT_NOT_RESERVED'));reservation.once('error',failed);
        reservation.listen({host:'127.0.0.1',port:listenerPort,exclusive:true},()=>{reservation.removeListener('error',failed);resolve();});
      });
      try{
        runtime=await createController(2000,2000);const ready=await runtime.ready,end=await runtime.control.close(),a=end.closureAssessment;
        assert.equal(ready.outcome,'FAILED');assert.equal(end.runtime.binding.issue,'HTTPS_ADDRESS_IN_USE');assert.equal(reservation.listening,true);
        assert.equal(a.runtimeStartup.outcome,'FAILED');assert.equal(a.runtimeStartup.failureObserved,true);assert.equal(a.runtimeStartup.cleanupState,'CLOSED');
        assert.equal(a.hostAssembly,'ASSEMBLED');assert.equal(a.drain,'CONFIRMED');assert.equal(end.runtime.host.state,'CLOSED');assert.equal(end.state,'HELD');
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[4].pid])).rowCount,0);
        assert.equal(a.listenerFacts,'COHERENT');assert.equal(a.listenerFault,'NOT_RECORDED');
        assert.equal(a.listenerFailure.sealed,true);assert.equal(a.listenerFailure.report,null);
        evidence.bindFailureNotMisclassifiedAsListenerFault=true;evidence.bindFailureCleanupPreserved=true;evidence.nativeOccupiedPortObserved=true;evidence.bindReady=ready;evidence.bindStatus=end;
      }finally{if(reservation.listening)await new Promise(resolve=>reservation.close(resolve));}
    });
    await scenario('runtime listener hold retains STARTED startup with closed cleanup and all current dispositions stay scoped private and coherent',async()=>{
      runtime=await createController(2000,2000);const ready=await runtime.ready;assert.equal(ready.outcome,'STARTED');
      const report=runtime.control.reportListenerFailure({runtimeId:runtime.runtimeId,reason:'HOST_LISTENER_FAILURE'});
      assert.equal(report.source,'TRUSTED_HOST_REPORT');await waitUntil(()=>runtime.control.getStatus().closeCompletionConfirmed===true);
      const end=runtime.control.getStatus(),a=end.closureAssessment;
      assert.equal(end.state,'HELD');assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(a.runtimeStartup.failureObserved,false);
      assert.equal(a.runtimeStartup.cleanupState,'CLOSED');assert.equal(a.hostAssembly,'ASSEMBLED');assert.equal(a.drain,'CONFIRMED');
      assert.strictEqual(await runtime.ready,ready);assert.equal(end.ownerStopRequested,false);
      assert.equal(a.listenerFacts,'COHERENT');assert.equal(a.listenerFault,'RECORDED');assert.equal(a.listenerFailure.sealed,true);
      assert.deepEqual(a.listenerFailure,end.runtime.listenerFailure);assert.equal(a.listenerFailure.report.source,'TRUSTED_HOST_REPORT');
      assert.ok(Object.isFrozen(a.listenerFailure));assert.ok(Object.isFrozen(a.listenerFailure.report));
      assert.equal(runtime.control.reportListenerFailure({runtimeId:runtime.runtimeId,reason:'HOST_LISTENER_FAILURE'}),null);
      assert.strictEqual(runtime.control.getStatus().closureAssessment,a);
      evidence.faultReady=ready;evidence.faultStatus=end;
    });
    await scenario('an unrelated runtime registry callback exception after real SQL stays explicit without changing historical readiness',async()=>{
      runtime=await createController(2000,2000);const ready=await runtime.ready;assert.equal(ready.outcome,'STARTED');
      let failedRuntimePid;
      registryHook=async(c,context)=>{
        assert.equal(context.purpose,'RUNTIME_ISSUER_CHECK');failedRuntimePid=(await c.query('SELECT pg_backend_pid() AS pid')).rows[0].pid;
        throw Error('SYNTHETIC_PRIVATE_RUNTIME_REGISTRY_FAIL');
      };
      try{
        const response=await send();assert.ok(response.status>=400&&response.status<=599);
        assert.equal(response.authorized,true);assert.equal(response.protocol,'TLSv1.3');
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[failedRuntimePid])).rowCount,0);
        const end=await runtime.control.close(),a=end.closureAssessment;
        assert.equal(a.issuerReadFacts,'COHERENT');assert.equal(a.issuerReads.runtimeCallbackFailed,true);
        assert.equal(a.issuerReads.initialCallbackFailed,false);assert.equal(a.issuerReads.runtimeAbortAcknowledged,false);
        assert.equal(a.runtimeStartup.outcome,'STARTED');assert.equal(end.state,'CLOSED');assert.equal(a.drain,'CONFIRMED');
        assert.strictEqual(await runtime.ready,ready);assert.equal(JSON.stringify(end).includes('SYNTHETIC_PRIVATE'),false);
        evidence.runtimeCallbackFailurePreserved=true;evidence.unrelatedFailureNotAcknowledgedAsAbort=true;
        evidence.runtimeFailureResponseStatus=response.status;evidence.runtimeFailureReady=ready;evidence.runtimeFailureStatus=end;
      }finally{registryHook=undefined;}
    });
    await scenario('runtime abort signalling keeps actual registry cleanup pending and publishes complete issuer facts only after settlement',async()=>{
      runtime=await createController(2000,2000);const ready=await runtime.ready;assert.equal(ready.outcome,'STARTED');
      const gate=holdRegistry(false);registryHook=gate.hook;
      const request=send().then(response=>({response}),()=>({transportClosed:true}));
      try{
        await Promise.race([gate.entered.promise,request.then(()=>{throw Error('RUNTIME_REQUEST_FINISHED_BEFORE_GATE');})]);
        assert.equal(gate.context.purpose,'RUNTIME_ISSUER_CHECK');
        const closed=runtime.control.close();await gate.aborted.promise;
        const pending=runtime.control.getStatus(),reads=pending.runtime.issuerReads;
        assert.equal(pending.closeCompletionConfirmed,false);assert.equal(pending.closureAssessment,null);
        assert.equal(reads.stopRequested,true);assert.equal(reads.readsInFlight,1);assert.equal(reads.runtimeReadsInFlight,1);
        assert.equal(reads.initialReadsInFlight,0);assert.equal(reads.runtimeAbortAcknowledged,false);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,1);
        assert.equal(records[7].releaseCalls,0);evidence.runtimeAbortPendingStatus=pending;
        gate.cleanup.resolve();const end=await closed,a=end.closureAssessment,reply=await request;
        assert.equal(a.issuerReadFacts,'COHERENT');assert.equal(a.issuerReads.runtimeAbortAcknowledged,true);
        assert.equal(a.issuerReads.runtimeCallbackFailed,false);assert.equal(a.issuerReads.initialCancellationSettled,false);
        assert.equal(a.issuerReads.readsInFlight,0);assert.equal(a.runtimeStartup.outcome,'STARTED');
        assert.equal(end.state,'CLOSED');assert.equal(a.drain,'CONFIRMED');assert.strictEqual(await runtime.ready,ready);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,0);
        assert.ok(reply.transportClosed===true||(reply.response.status>=400&&reply.response.status<=599));
        evidence.runtimeAbortAcknowledgedAfterCleanup=true;evidence.actualRuntimeCleanupAwaited=true;evidence.noPrematureIssuerAssessment=true;
        evidence.runtimeAbortReady=ready;evidence.runtimeAbortStatus=end;
      }finally{registryHook=undefined;gate.cleanup.resolve();}
    });
    for(const unexpected of [false,true]){
    await scenario(unexpected?'startup timeout cannot disguise an unrelated initial callback failure after actual cleanup':
      'startup timeout retains TIMED_OUT only after acknowledged initial callback cleanup actually settles',async()=>{
      const gate=holdRegistry(unexpected);registryHook=gate.hook;runtime=await createController(250,2000);
      try{
        await enterGate(gate);await gate.aborted.promise;
        const pending=runtime.control.getStatus(),key=unexpected?'deadlineFailure':'deadlineCancellation';
        assert.equal(pending.deadline.state,'EXCEEDED');assert.equal(pending.deadline.exceeded,true);
        assert.ok(pending.deadline.observedElapsedMs>=250);assert.equal(pending.deadlineObservedPhase,'ASSESSING_HOST');
        assert.equal(pending.readyResultAvailable,false);assert.equal(pending.closeCompletionConfirmed,false);
        assert.equal(pending.closureAssessment,null);assert.equal(pending.ownerStopRequested,false);
        assert.equal(pending.runtime.issuerReads.initialReadsInFlight,1);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,1);
        evidence[key+'PendingStatus']=pending;gate.cleanup.resolve();
        const ready=await runtime.ready;await waitUntil(()=>runtime.control.getStatus().closeCompletionConfirmed===true);
        const end=runtime.control.getStatus(),a=end.closureAssessment,index=unexpected?9:8;
        assert.equal(ready.outcome,unexpected?'FAILED':'TIMED_OUT');assert.equal(ready.underlyingOutcome,unexpected?'FAILED':'CANCELLED');
        assert.equal(end.state,'HELD');assert.equal(end.ownerStopRequested,false);assert.equal(a.drain,'NOT_ASSEMBLED');
        assert.equal(a.startupBudgetFacts,'COHERENT');assert.deepEqual(a.startupBudget,end.deadline);assert.deepEqual(a.startupBudget,ready.deadline);
        assert.equal(a.startupBudget.state,'EXCEEDED');assert.equal(a.startupBudget.issue,'HTTPS_STARTUP_BUDGET_EXCEEDED');
        assert.equal(a.issuerReads.initialCallbackFailed,unexpected);assert.equal(a.issuerReads.initialCancellationSettled,!unexpected);
        assert.equal(a.runtimeStartup.outcome,unexpected?'FAILED':'CANCELLED');assert.equal(a.stopBudget.state,'SETTLED_WITHIN_BUDGET');
        assert.equal(records[index].releaseCalls,0);assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[gate.pid])).rowCount,0);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[index].pid])).rowCount,1);
        await manualDispose(records[index]);assert.strictEqual(runtime.control.getStatus().closureAssessment,a);
        evidence[key+'Ready']=ready;evidence[key+'Status']=end;
        evidence[unexpected?'deadlineFailurePriorityPreserved':'deadlineCancellationAfterActualCleanup']=true;
      }finally{registryHook=undefined;gate.cleanup.resolve();}
    });
    }
    await scenario('an earlier native bind failure remains the first cause when startup deadline expires during held resource cleanup',async()=>{
      const releaseGate=deferred();pendingCleanup.push(releaseGate);reservation=createPortReservation();
      await new Promise((resolve,reject)=>{
        const failed=()=>reject(Error('FIXTURE_PORT_NOT_RESERVED'));reservation.once('error',failed);
        reservation.listen({host:'127.0.0.1',port:listenerPort,exclusive:true},()=>{reservation.removeListener('error',failed);resolve();});
      });
      try{
        runtime=await createController(500,2000);records[10].releaseGate=releaseGate;
        await waitUntil(()=>records[10].releaseCalls===1);
        const first=runtime.control.getStatus();
        assert.equal(first.stopInitiation.source,'STARTUP_FAILURE');assert.equal(first.stopInitiation.phase,'BINDING_LISTENER');
        assert.equal(first.deadline.state,'ARMED');assert.equal(first.runtime.binding.issue,'HTTPS_ADDRESS_IN_USE');
        await waitUntil(()=>runtime.control.getStatus().deadline.state==='EXCEEDED');
        const pending=runtime.control.getStatus();assert.equal(pending.deadlineObservedPhase,'SETTLING');
        assert.deepEqual(pending.stopInitiation,first.stopInitiation);assert.equal(pending.ownerStopRequested,false);
        assert.equal(pending.readyResultAvailable,false);assert.equal(pending.closeCompletionConfirmed,false);assert.equal(pending.closureAssessment,null);
        assert.equal(pending.runtime.host.host.hostResourceRelease,'PENDING');
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[10].pid])).rowCount,1);
        evidence.priorBindFailurePendingStatus=pending;releaseGate.resolve();const ready=await runtime.ready;
        await waitUntil(()=>runtime.control.getStatus().closeCompletionConfirmed===true);
        const end=runtime.control.getStatus(),a=end.closureAssessment,c=a.shutdownContext;
        assert.equal(ready.outcome,'FAILED');assert.equal(ready.underlyingOutcome,'FAILED');assert.equal(end.state,'HELD');
        assert.equal(a.drain,'CONFIRMED');assert.equal(a.startupBudget.state,'EXCEEDED');assert.equal(end.ownerStopRequested,false);
        assert.equal(c.firstStopSource,'STARTUP_FAILURE');assert.equal(c.firstStopPhase,'BINDING_LISTENER');
        assert.equal(c.deadlineObservedPhase,'SETTLING');assert.deepEqual(a.stopInitiation,first.stopInitiation);
        assert.deepEqual(c.deadlineIssues,['HTTPS_STARTUP_BUDGET_EXCEEDED']);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[records[10].pid])).rowCount,0);
        evidence.earlierFailureCausePreservedAcrossDeadline=true;evidence.deadlineObservedDuringExistingCleanup=true;evidence.noDeadlineCauseRewrite=true;
        evidence.priorBindFailureReady=ready;evidence.priorBindFailureStatus=end;
      }finally{releaseGate.resolve();if(reservation.listening)await new Promise(resolve=>reservation.close(resolve));}
      assert.equal(new Set(runtimeIds).size,11);assert.equal(records.filter(r=>r.disposed).length,6);
      assert.equal(records.filter(r=>r.manualDisposal).length,5);assert.equal(releases,7);assert.equal(records.filter(r=>r.callbackFailed).length,1);
      const expectedBindingStates=['BOUND','BOUND','NOT_ATTEMPTED','NOT_ATTEMPTED','FAILED','BOUND','BOUND','BOUND','NOT_ATTEMPTED','NOT_ATTEMPTED','FAILED'];
      const capturedStatuses=[evidence.normalStatus,evidence.heldStatus,evidence.failedStatus,evidence.cancelledStatus,
        evidence.bindStatus,evidence.faultStatus,evidence.runtimeFailureStatus,evidence.runtimeAbortStatus,
        evidence.deadlineCancellationStatus,evidence.deadlineFailureStatus,evidence.priorBindFailureStatus];
      for(const record of records){
        const s=record.runtime.control.getStatus(),q=s.closureAssessment;assert.equal(s.closeCompletionConfirmed,true);
        const index=records.indexOf(record);
        const context=q.shutdownContext;assert.equal(q.shutdownContextFacts,'COHERENT');assert.ok(Object.isFrozen(context));
        assert.ok(Object.isFrozen(context.deadlineIssues));assert.equal(context.runtimeId,s.runtimeId);
        assert.equal(context.ownerStopRequested,capturedStatuses[index].ownerStopRequested);
        if(s.ownerStopRequested!==context.ownerStopRequested){assert.equal(s.ownerStopRequested,true);assert.equal(context.ownerStopRequested,false);}
        assert.deepEqual(context,capturedStatuses[index].closureAssessment.shutdownContext);
        assert.equal(context.firstStopSource,s.stopInitiation.source);
        assert.equal(context.firstStopPhase,s.stopInitiation.phase);assert.equal(context.deadlineObservedPhase,s.deadlineObservedPhase);
        assert.deepEqual(context.deadlineIssues,s.deadlineIssues);
        assert.equal(q.startupBudgetFacts,'COHERENT');assert.deepEqual(q.startupBudget,s.deadline);
        assert.deepEqual(q.startupBudget,(await record.runtime.ready).deadline);assert.ok(Object.isFrozen(q.startupBudget));
        assert.equal(q.startupBudget.state,index>=8?'EXCEEDED':index===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET');
        assert.equal(q.issuerReadFacts,'COHERENT');assert.deepEqual(q.issuerReads,s.runtime.issuerReads);assert.ok(Object.isFrozen(q.issuerReads));
        assert.equal(q.issuerReads.stopRequested,true);assert.equal(q.issuerReads.readsInFlight,0);
        assert.equal(q.issuerReads.initialReadsInFlight,0);assert.equal(q.issuerReads.runtimeReadsInFlight,0);
        assert.equal(q.issuerReads.initialCallbackFailed,index===2||index===9);assert.equal(q.issuerReads.initialCancellationSettled,index===3||index===8);
        assert.equal(q.issuerReads.initialCancellationDisposition,[3,8].includes(index)?'ABORT_ACKNOWLEDGED':null);
        assert.equal(q.issuerReads.runtimeCallbackFailed,index===6);assert.equal(q.issuerReads.runtimeAbortAcknowledged,index===7);
        assert.equal(q.bindingFacts,'COHERENT');assert.deepEqual(q.binding,s.runtime.binding);assert.ok(Object.isFrozen(q.binding));
        assert.equal(q.binding.state,expectedBindingStates[records.indexOf(record)]);
        assert.equal(q.bindingOrigin,s.origin);assert.equal(q.bindingOrigin,s.runtime.origin);
        assert.equal(q.bindingOrigin,new URL('https://127.0.0.1:'+q.binding.port).origin);
        assert.equal(q.binding.runtimeId,s.runtimeId);assert.equal(q.binding.address,'127.0.0.1');
        assert.equal(q.binding.port,s.runtime.listener.port);assert.equal(s.runtime.listener.binding,'LOOPBACK_ONLY');
        assert.equal(s.runtime.listener.everListened,q.binding.state==='BOUND');
        assert.equal(q.binding.issue,[records[4],records[10]].includes(record)?'HTTPS_ADDRESS_IN_USE':null);
        assert.equal(q.binding.closeRequestedAtOutcome,['BOUND','FAILED'].includes(q.binding.state)?false:null);
        assert.equal(q.listenerFacts,'COHERENT');assert.deepEqual(q.listenerFailure,s.runtime.listenerFailure);
        assert.equal(q.listenerFailure.sealed,true);assert.ok(Object.isFrozen(q.listenerFailure));
        assert.equal(q.listenerFault,record===records[5]?'RECORDED':'NOT_RECORDED');
        assert.equal(s.runtime.listener.errorObserved,q.listenerFailure.report!==null);
        assert.equal(q.cleanupFacts,'COHERENT');assert.equal(q.runtimeId,record.runtime.runtimeId);assert.deepEqual(q.runtimeStartup,s.runtime.startup);
        assert.ok(Object.isFrozen(q.runtimeStartup));assert.equal(q.stopBudgetFacts,'COHERENT');assert.deepEqual(q.stopBudget,s.stopBudget);
        assert.equal(q.stopContextBinding,'ROOT_AND_RUNTIME_MATCH');assert.deepEqual(q.stopInitiation,s.stopInitiation);
        assert.equal(q.physicalResourceVerification,'NOT_PROVIDED');assert.equal(s.runtime.startup.inFlight,0);
        assert.equal(s.runtime.issuerReads.readsInFlight,0);assert.equal(s.runtime.listener.activeNetworkConnections,0);assert.equal(s.runtime.listener.state,'STOPPED');
        assert.equal(JSON.stringify(s).includes(fixtureToken),false);assert.equal(JSON.stringify(s).includes(tokenSha256),false);assert.equal(JSON.stringify(s).includes('SYNTHETIC_PRIVATE'),false);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[record.pid])).rowCount,0);
      }
      const row=(await admin.query('SELECT revocation_state,session_epoch,revocation_revision FROM palaco_session_v99.session_security_epochs')).rows[0];
      const key=(await admin.query('SELECT status,revision FROM rio_staging_host.issuer_state')).rows[0];
      const projection=(await admin.query('SELECT state,record_revision FROM rio_host_session_v313.existing_sessions')).rows[0];
      assert.equal(row.revocation_state,'ACTIVE');assert.equal(Number(row.session_epoch),3);assert.equal(Number(row.revocation_revision),4);
      assert.equal(key.status,'ACTIVE');assert.equal(key.revision,1);assert.equal(projection.state,'ACTIVE');assert.equal(projection.record_revision,'1');
      await rioReader.end();evidence.listenerFaultSealedAndCaptured=true;evidence.lateFaultReportRefused=true;evidence.allListenerFactsCoherent=true;
      evidence.recordedListenerFaults=records.filter(r=>r.runtime.control.getStatus().closureAssessment.listenerFault==='RECORDED').length;
      evidence.allBindingFactsCoherent=true;evidence.canonicalOriginsBound=true;evidence.boundHistoryNotCurrentHealth=true;
      evidence.bindingStateCounts={BOUND:5,NOT_ATTEMPTED:4,FAILED:2};evidence.allIssuerFactsCoherent=true;
      assert.equal(evidence.faultStatus.closureAssessment.binding.state,'BOUND');assert.equal(evidence.faultStatus.runtime.listener.state,'STOPPED');assert.equal(evidence.faultStatus.state,'HELD');
      evidence.allStartupBudgetFactsCoherent=true;evidence.startupBudgetStateCounts={SETTLED_WITHIN_BUDGET:7,OWNER_STOPPED:1,EXCEEDED:3,CLOCK_FAILED:0};
      evidence.allShutdownContextFactsCoherent=true;evidence.historicalOwnerObservationPreserved=true;
      evidence.listenerHoldPreserved=true;evidence.allCleanupFactsCoherent=true;
      evidence.authorityUnaffectedObserved=true;evidence.projectionRecordUnchanged=true;evidence.noCredentialOrDiagnosticInStatus=true;
      evidence.resourceOwnershipObserved=true;evidence.runtimeIds=runtimeIds;
      evidence.disposedHostResourcePids=records.filter(r=>r.disposed).map(r=>r.pid);
      evidence.fixtureDisposedResourcePids=records.filter(r=>r.manualDisposal).map(r=>r.pid);
      evidence.resourceReleaseCalls=records.map(r=>r.releaseCalls);evidence.callbackFailures=records.filter(r=>r.callbackFailed).length;
    });
    await scenario('all captured closure records replay against retained pins while mutations and forged claims are refused',async()=>{
      const statuses=[evidence.normalStatus,evidence.heldStatus,evidence.failedStatus,evidence.cancelledStatus,
        evidence.bindStatus,evidence.faultStatus,evidence.runtimeFailureStatus,evidence.runtimeAbortStatus,
        evidence.deadlineCancellationStatus,evidence.deadlineFailureStatus,evidence.priorBindFailureStatus];
      const records=[];let replayed=0,mutated=0,forged=0;
      for(const snapshot of statuses){
        const exported=createRioClosureEvidenceV334({snapshot,assessment:snapshot.closureAssessment});assert.ok(exported);
        const pin=exported.sha256,verified=verifyRioClosureEvidenceV334({recordJson:exported.recordJson,expectedSha256:pin});
        assert.equal(verified.result,'PASS');assert.equal(verified.recomputed,true);assert.equal(verified.pinMatch,true);
        assert.deepEqual(verified.assessment,snapshot.closureAssessment);assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');
        assert.equal(verified.authorization,'NONE');assert.equal(verified.productionReady,false);replayed++;
        const changed=exported.recordJson.replace('"authorization":"NONE"','"authorization":"ADMIN"');
        assert.notEqual(changed,exported.recordJson);
        assert.equal(verifyRioClosureEvidenceV334({recordJson:changed,expectedSha256:pin}).issue,'PIN_MISMATCH');mutated++;
        const changedPin=createHash('sha256').update(changed).digest('hex');
        assert.equal(verifyRioClosureEvidenceV334({recordJson:changed,expectedSha256:changedPin}).issue,'ASSESSMENT_MISMATCH');forged++;
        assert.equal(exported.recordJson.includes(fixtureToken),false);assert.equal(exported.recordJson.includes(tokenSha256),false);
        records.push(exported);
      }
      const historical=evidence.priorBindFailureStatus,old=historical.closureAssessment;
      assert.equal(historical.ownerStopRequested,false);await runtime.control.close();const live=runtime.control.getStatus();
      assert.equal(live.ownerStopRequested,true);assert.strictEqual(live.closureAssessment,old);
      assert.equal(createRioClosureEvidenceV334({snapshot:live,assessment:old}),null);
      assert.equal(records.length,11);assert.equal(replayed,11);assert.equal(mutated,11);assert.equal(forged,11);
      evidence.closureEvidenceRecords=records;evidence.exportedRecordCount=records.length;evidence.replayedRecordCount=replayed;
      evidence.mutationRejectedCount=mutated;evidence.forgedAssessmentRejectedCount=forged;
      evidence.lateOwnerSnapshotRejected=true;evidence.allExportsMinimized=true;evidence.callerPinBoundaryExplicit=true;
      evidence.sourceAuthenticationProvided=false;
    });
    await scenario('separately retained references bind all eleven records to caller contexts and exact expected dispositions',async()=>{
      const exports=evidence.closureEvidenceRecords,references=[],contexts=[];let matched=0,wrongContext=0,foreign=0,forgedScope=0,changedDisposition=0;
      for(let i=0;i<exports.length;i++){
        const e=exports[i],contextId=randomBytes(32).toString('base64url'),otherContext=randomBytes(32).toString('base64url');
        assert.notEqual(contextId,otherContext);const reference=createRioClosureReferenceV335({recordJson:e.recordJson,expectedSha256:e.sha256,contextId});
        assert.ok(reference);assert.ok(Object.isFrozen(reference));const input={recordJson:e.recordJson,reference,expectedContextId:contextId};
        const verified=verifyRioClosureReferenceV335(input);assert.equal(verified.result,'PASS');
        assert.equal(verified.contextMatched,true);assert.equal(verified.referenceMatched,true);
        assert.deepEqual(verified.evidence.assessment,JSON.parse(e.recordJson).assessment);
        assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');assert.equal(verified.authorization,'NONE');matched++;
        assert.equal(verifyRioClosureReferenceV335({...input,expectedContextId:otherContext}).issue,'CONTEXT_MISMATCH');wrongContext++;
        const other=exports[(i+1)%exports.length];assert.notEqual(other.runtimeId,e.runtimeId);
        const foreignResult=verifyRioClosureReferenceV335({...input,recordJson:other.recordJson});
        assert.equal(foreignResult.issue,'EVIDENCE_REFUSED');assert.equal(foreignResult.evidenceIssue,'PIN_MISMATCH');foreign++;
        assert.equal(verifyRioClosureReferenceV335({...input,recordJson:other.recordJson,reference:{...reference,recordSha256:other.sha256}}).issue,'SCOPE_MISMATCH');forgedScope++;
        const drain=reference.expectedDrain==='CONFIRMED'?'NOT_CONFIRMED':'CONFIRMED';
        assert.equal(verifyRioClosureReferenceV335({...input,reference:{...reference,expectedDrain:drain}}).issue,'SCOPE_MISMATCH');changedDisposition++;
        assert.equal(verifyRioClosureReferenceV335(input).result,'PASS');
        references.push(reference);contexts.push(contextId);
      }
      assert.equal(new Set(contexts).size,11);assert.equal(matched,11);assert.equal(wrongContext,11);
      assert.equal(foreign,11);assert.equal(forgedScope,11);assert.equal(changedDisposition,11);
      evidence.closureReferences=references;evidence.closureReferenceContexts=contexts;
      evidence.contextMatchedRecordCount=matched;evidence.wrongContextRejectedCount=wrongContext;evidence.foreignRecordRejectedCount=foreign;
      evidence.forgedReferenceScopeRejectedCount=forgedScope;evidence.changedDispositionRejectedCount=changedDisposition;
      evidence.referenceBoundaryExplicit=true;evidence.referenceReplayReadOnly=true;
    });
    await scenario('pinned reference envelopes bind eleven original references and refuse coherent replacement bundles',async()=>{
      const exports=evidence.closureEvidenceRecords,references=evidence.closureReferences,contexts=evidence.closureReferenceContexts,envelopes=[];
      let matched=0,replaced=0,wrongRecord=0,wrongContext=0,noncanonical=0;
      for(let i=0;i<exports.length;i++){
        const e=exports[i],contextId=contexts[i],reference=references[i];
        const envelope=createRioClosureReferenceEnvelopeV336({recordJson:e.recordJson,reference,expectedContextId:contextId});assert.ok(envelope);
        const input={recordJson:e.recordJson,referenceJson:envelope.referenceJson,expectedReferenceSha256:envelope.referenceSha256,expectedContextId:contextId};
        const verified=verifyRioClosureReferenceEnvelopeV336(input);assert.equal(verified.result,'PASS');
        assert.equal(verified.referencePinMatched,true);assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');
        assert.deepEqual(verified.referenceVerification.evidence.assessment,JSON.parse(e.recordJson).assessment);matched++;
        const j=(i+1)%exports.length,other=exports[j],replacementReference={...references[j],contextId};
        assert.equal(verifyRioClosureReferenceV335({recordJson:other.recordJson,reference:replacementReference,expectedContextId:contextId}).result,'PASS');
        const replacement=createRioClosureReferenceEnvelopeV336({recordJson:other.recordJson,reference:replacementReference,expectedContextId:contextId});assert.ok(replacement);
        assert.equal(verifyRioClosureReferenceEnvelopeV336({...input,recordJson:other.recordJson,referenceJson:replacement.referenceJson}).issue,'REFERENCE_PIN_MISMATCH');replaced++;
        const swapped=verifyRioClosureReferenceEnvelopeV336({...input,recordJson:other.recordJson});
        assert.equal(swapped.issue,'REFERENCE_REFUSED');assert.equal(swapped.referenceIssue,'EVIDENCE_REFUSED');assert.equal(swapped.evidenceIssue,'PIN_MISMATCH');wrongRecord++;
        const context=verifyRioClosureReferenceEnvelopeV336({...input,expectedContextId:contexts[j]});
        assert.equal(context.issue,'REFERENCE_REFUSED');assert.equal(context.referenceIssue,'CONTEXT_MISMATCH');wrongContext++;
        const text=' '+envelope.referenceJson,pin=createHash('sha256').update(text).digest('hex');
        assert.equal(verifyRioClosureReferenceEnvelopeV336({...input,referenceJson:text,expectedReferenceSha256:pin}).issue,'ENVELOPE_INVALID');noncanonical++;
        assert.equal(verifyRioClosureReferenceEnvelopeV336(input).result,'PASS');envelopes.push(envelope);
      }
      assert.equal(envelopes.length,11);assert.equal(matched,11);assert.equal(replaced,11);assert.equal(wrongRecord,11);
      assert.equal(wrongContext,11);assert.equal(noncanonical,11);
      evidence.closureReferenceEnvelopes=envelopes;evidence.referenceEnvelopeMatchedCount=matched;evidence.coherentBundleReplacementRejectedCount=replaced;
      evidence.referenceEnvelopeWrongRecordRejectedCount=wrongRecord;evidence.referenceEnvelopeWrongContextRejectedCount=wrongContext;
      evidence.noncanonicalEnvelopeRejectedCount=noncanonical;evidence.referenceEnvelopeReplayReadOnly=true;evidence.referencePinBoundaryExplicit=true;
    });
    await scenario('one pinned ordered set verifies every original closure and refuses partial duplicate reordered or replaced membership',async()=>{
      const exports=evidence.closureEvidenceRecords,envelopes=evidence.closureReferenceEnvelopes,contexts=evidence.closureReferenceContexts;
      const entries=exports.map((e,i)=>({recordJson:e.recordJson,referenceJson:envelopes[i].referenceJson,
        expectedReferenceSha256:envelopes[i].referenceSha256,expectedContextId:contexts[i]}));
      const setId=randomBytes(32).toString('base64url'),otherSetId=randomBytes(32).toString('base64url');assert.notEqual(setId,otherSetId);
      const exported=createRioClosureSetV337({setId,entries});assert.ok(exported);
      const input={entries,manifestJson:exported.manifestJson,expectedManifestSha256:exported.manifestSha256,expectedSetId:setId};
      const verified=verifyRioClosureSetV337(input);assert.equal(verified.result,'PASS');assert.equal(verified.count,11);
      assert.equal(verified.membershipMatched,true);assert.ok(Object.isFrozen(verified.members));
      assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');assert.equal(verified.authorization,'NONE');assert.equal(verified.productionReady,false);
      for(let i=0;i<11;i++)assert.deepEqual(verified.members[i].referenceVerification.evidence.assessment,JSON.parse(exports[i].recordJson).assessment);
      const issues=[],reject=(result,issue)=>{assert.equal(result.result,'REFUSED');assert.equal(result.issue,issue);assert.equal(Object.hasOwn(result,'members'),false);issues.push(issue);};
      reject(verifyRioClosureSetV337({...input,entries:entries.slice(0,-1)}),'MEMBERSHIP_MISMATCH');
      const duplicate=entries.slice();duplicate[10]=entries[0];reject(verifyRioClosureSetV337({...input,entries:duplicate}),'DUPLICATE_MEMBER');
      const swapped=entries.slice();[swapped[0],swapped[1]]=[swapped[1],swapped[0]];
      reject(verifyRioClosureSetV337({...input,entries:swapped}),'MEMBERSHIP_MISMATCH');
      const replacement=createRioClosureSetV337({setId,entries:entries.slice().reverse()});assert.ok(replacement);
      reject(verifyRioClosureSetV337({...input,entries:entries.slice().reverse(),manifestJson:replacement.manifestJson}),'MANIFEST_PIN_MISMATCH');
      const changed=entries.slice();changed[0]={...changed[0],recordJson:entries[1].recordJson};
      const failed=verifyRioClosureSetV337({...input,entries:changed});reject(failed,'MEMBER_REFUSED');assert.equal(failed.memberIndex,0);
      reject(verifyRioClosureSetV337({...input,expectedSetId:otherSetId}),'SET_MISMATCH');
      const text=' '+exported.manifestJson,pin=createHash('sha256').update(text).digest('hex');
      reject(verifyRioClosureSetV337({...input,manifestJson:text,expectedManifestSha256:pin}),'MANIFEST_INVALID');
      assert.equal(verifyRioClosureSetV337(input).result,'PASS');
      evidence.closureSetExport=exported;evidence.closureSetExpectedId=setId;evidence.closureSetVerifiedCount=verified.count;
      evidence.closureSetVerifiedRuntimeIds=verified.members.map(x=>x.runtimeId);evidence.closureSetRefusalIssues=issues;
      evidence.closureSetNoPartialSuccess=true;evidence.closureSetReplayReadOnly=true;evidence.closureSetAuthorityUnchanged=true;
    });
    await scenario('portable complete bundle replays all eleven originals and refuses ten altered inputs without partial success',async()=>{
      const entries=evidence.closureEvidenceRecords.map((e,i)=>({recordJson:e.recordJson,
        referenceJson:evidence.closureReferenceEnvelopes[i].referenceJson,
        expectedReferenceSha256:evidence.closureReferenceEnvelopes[i].referenceSha256,expectedContextId:evidence.closureReferenceContexts[i]}));
      const setId=evidence.closureSetExpectedId,otherSetId=randomBytes(32).toString('base64url');assert.notEqual(setId,otherSetId);
      const exported=createRioClosureBundleV338({setId,entries});assert.ok(exported);
      assert.equal(JSON.parse(exported.bundleJson).manifestJson,evidence.closureSetExport.manifestJson);
      const input={bundleJson:exported.bundleJson,expectedBundleSha256:exported.bundleSha256,expectedSetId:setId};
      const verified=verifyRioClosureBundleV338(input);assert.equal(verified.result,'PASS');assert.equal(verified.count,11);
      assert.ok(Object.isFrozen(verified));assert.ok(Object.isFrozen(verified.setVerification.members));
      for(let i=0;i<11;i++)assert.deepEqual(verified.setVerification.members[i].referenceVerification.evidence.assessment,
        JSON.parse(entries[i].recordJson).assessment);
      const issues=[],setIssues=[],reject=(result,issue,setIssue=null)=>{
        assert.equal(result.result,'REFUSED');assert.equal(result.issue,issue);assert.equal(result.setIssue,setIssue);
        assert.equal(Object.hasOwn(result,'members'),false);assert.equal(Object.hasOwn(result,'setVerification'),false);
        issues.push(issue);setIssues.push(setIssue);
      };
      const change=fn=>{const parsed=JSON.parse(exported.bundleJson);fn(parsed);const bundleJson=JSON.stringify(parsed);
        return {...input,bundleJson,expectedBundleSha256:createHash('sha256').update(bundleJson).digest('hex')};};
      reject(verifyRioClosureBundleV338({...input,bundleJson:exported.bundleJson.slice(0,-1)}),'BUNDLE_PIN_MISMATCH');
      const replacement=createRioClosureBundleV338({setId,entries:entries.slice().reverse()});assert.ok(replacement);
      reject(verifyRioClosureBundleV338({...input,bundleJson:replacement.bundleJson}),'BUNDLE_PIN_MISMATCH');
      reject(verifyRioClosureBundleV338(change(b=>b.entries.pop())),'BUNDLE_INVALID');
      reject(verifyRioClosureBundleV338(change(b=>b.entries[10]=b.entries[0])),'SET_REFUSED','MEMBER_REFUSED');
      reject(verifyRioClosureBundleV338(change(b=>[b.entries[0],b.entries[1]]=[b.entries[1],b.entries[0]])),'SET_REFUSED','MEMBER_REFUSED');
      const later=verifyRioClosureBundleV338(change(b=>b.entries[10].recordJson=b.entries[0].recordJson));
      reject(later,'SET_REFUSED','MEMBER_REFUSED');assert.equal(later.memberIndex,10);
      reject(verifyRioClosureBundleV338({...input,expectedSetId:otherSetId}),'SET_REFUSED','SET_MISMATCH');
      const whitespace=' '+exported.bundleJson;
      reject(verifyRioClosureBundleV338({...input,bundleJson:whitespace,expectedBundleSha256:createHash('sha256').update(whitespace).digest('hex')}),'BUNDLE_INVALID');
      reject(verifyRioClosureBundleV338(change(b=>b.manifestJson=' '+b.manifestJson)),'SET_REFUSED','MANIFEST_INVALID');
      reject(verifyRioClosureBundleV338(change(b=>b.unexpected=true)),'BUNDLE_INVALID');
      assert.equal(verifyRioClosureBundleV338(input).result,'PASS');assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');
      assert.equal(verified.acceptance,'HOLD');assert.equal(verified.authorization,'NONE');assert.equal(verified.productionReady,false);
      evidence.closureBundleExport=exported;evidence.closureBundleExpectedId=setId;evidence.closureBundleVerifiedCount=11;
      evidence.closureBundleVerifiedRuntimeIds=verified.setVerification.members.map(m=>m.runtimeId);
      evidence.closureBundleRefusalIssues=issues;evidence.closureBundleSetIssues=setIssues;
      evidence.closureBundleNoPartialSuccess=true;evidence.closureBundleReplayReadOnly=true;evidence.closureBundleAuthorityUnchanged=true;
    });
    await scenario('detached domain-separated Ed25519 statement verifies eleven originals and refuses ten invalid attestations without partial success',async()=>{
      const exported=evidence.closureBundleExport,attestationPair=generateKeyPairSync('ed25519');
      const publicDer=attestationPair.publicKey.export({format:'der',type:'spki'}),fingerprint=createHash('sha256').update(publicDer).digest('hex');
      assert.equal(publicDer.equals(pair.publicKey.export({format:'der',type:'spki'})),false);
      const claims={bundleSha256:exported.bundleSha256,setId:evidence.closureBundleExpectedId,signerSpkiSha256:fingerprint};
      const statement=createRioClosureAttestationStatementV339(claims);assert.ok(statement);
      const signed=(text,domain=RIO_CLOSURE_ATTESTATION_DOMAIN_V339)=>sign(null,Buffer.from(domain+text,'utf8'),attestationPair.privateKey).toString('base64url');
      const input={bundleJson:exported.bundleJson,expectedBundleSha256:exported.bundleSha256,expectedSetId:claims.setId,
        attestationJson:statement.attestationJson,signatureBase64url:signed(statement.attestationJson),
        publicKeySpkiBase64url:publicDer.toString('base64url'),expectedSignerSpkiSha256:fingerprint};
      const verified=verifyRioClosureAttestationV339(input);assert.equal(verified.result,'PASS');assert.equal(verified.signatureVerification,'VALID');
      assert.equal(verified.keyTrust,'CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED');assert.equal(verified.count,11);
      assert.ok(Object.isFrozen(verified));assert.ok(Object.isFrozen(verified.bundleVerification.setVerification.members));
      for(let i=0;i<11;i++)assert.deepEqual(verified.bundleVerification.setVerification.members[i].referenceVerification.evidence.assessment,
        JSON.parse(evidence.closureEvidenceRecords[i].recordJson).assessment);
      const issues=[],bundleIssues=[],setIssues=[],reject=(result,issue,bundleIssue=null,setIssue=null)=>{
        assert.equal(result.result,'REFUSED');assert.equal(result.issue,issue);assert.equal(result.bundleIssue,bundleIssue);assert.equal(result.setIssue,setIssue);
        assert.equal(result.signatureVerification,'NOT_ESTABLISHED');assert.equal(Object.hasOwn(result,'bundleVerification'),false);
        assert.equal(Object.hasOwn(result,'members'),false);issues.push(issue);bundleIssues.push(bundleIssue);setIssues.push(setIssue);
      };
      const otherPair=generateKeyPairSync('ed25519'),otherDer=otherPair.publicKey.export({format:'der',type:'spki'}),otherPin=createHash('sha256').update(otherDer).digest('hex');
      assert.notEqual(fingerprint,otherPin);
      reject(verifyRioClosureAttestationV339({...input,expectedSignerSpkiSha256:otherPin}),'SIGNER_PIN_MISMATCH');
      const replacement=createRioClosureAttestationStatementV339({...claims,signerSpkiSha256:otherPin});
      reject(verifyRioClosureAttestationV339({...input,publicKeySpkiBase64url:otherDer.toString('base64url'),attestationJson:replacement.attestationJson,
        signatureBase64url:sign(null,Buffer.from(RIO_CLOSURE_ATTESTATION_DOMAIN_V339+replacement.attestationJson),otherPair.privateKey).toString('base64url')}),'SIGNER_PIN_MISMATCH');
      const corrupted=Buffer.from(input.signatureBase64url,'base64url');corrupted[0]^=1;
      reject(verifyRioClosureAttestationV339({...input,signatureBase64url:corrupted.toString('base64url')}),'SIGNATURE_INVALID');
      reject(verifyRioClosureAttestationV339({...input,signatureBase64url:signed(input.attestationJson,'')}),'SIGNATURE_INVALID');
      const otherSetId=randomBytes(32).toString('base64url');assert.notEqual(otherSetId,claims.setId);
      const otherStatement=createRioClosureAttestationStatementV339({...claims,setId:otherSetId});
      reject(verifyRioClosureAttestationV339({...input,attestationJson:otherStatement.attestationJson,signatureBase64url:signed(otherStatement.attestationJson)}),'STATEMENT_MISMATCH');
      const whitespace=' '+input.attestationJson;
      reject(verifyRioClosureAttestationV339({...input,attestationJson:whitespace,signatureBase64url:signed(whitespace)}),'STATEMENT_INVALID');
      reject(verifyRioClosureAttestationV339({...input,signatureBase64url:input.signatureBase64url+'='}),'SIGNATURE_ENCODING_INVALID');
      reject(verifyRioClosureAttestationV339({...input,bundleJson:exported.bundleJson+' '}),'BUNDLE_REFUSED','BUNDLE_PIN_MISMATCH');
      const b=JSON.parse(exported.bundleJson);b.entries[10].recordJson=b.entries[0].recordJson;const bundleJson=JSON.stringify(b),bundleSha256=createHash('sha256').update(bundleJson).digest('hex');
      const badStatement=createRioClosureAttestationStatementV339({...claims,bundleSha256});
      const later=verifyRioClosureAttestationV339({...input,bundleJson,expectedBundleSha256:bundleSha256,attestationJson:badStatement.attestationJson,signatureBase64url:signed(badStatement.attestationJson)});
      reject(later,'BUNDLE_REFUSED','SET_REFUSED','MEMBER_REFUSED');assert.equal(later.memberIndex,10);
      const badDer=Buffer.alloc(44,0),badPin=createHash('sha256').update(badDer).digest('hex');
      reject(verifyRioClosureAttestationV339({...input,publicKeySpkiBase64url:badDer.toString('base64url'),expectedSignerSpkiSha256:badPin}),'PUBLIC_KEY_INVALID');
      assert.equal(verifyRioClosureAttestationV339(input).result,'PASS');assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');
      assert.equal(verified.acceptance,'HOLD');assert.equal(verified.authorization,'NONE');assert.equal(verified.productionReady,false);
      evidence.closureAttestationStatementJson=input.attestationJson;evidence.closureAttestationSignatureBase64url=input.signatureBase64url;
      evidence.closureAttestationPublicKeySpkiBase64url=input.publicKeySpkiBase64url;evidence.closureAttestationExpectedSignerSpkiSha256=fingerprint;
      evidence.closureAttestationVerifiedCount=verified.count;evidence.closureAttestationVerifiedRuntimeIds=verified.bundleVerification.setVerification.members.map(m=>m.runtimeId);
      evidence.closureAttestationRefusalIssues=issues;evidence.closureAttestationBundleIssues=bundleIssues;evidence.closureAttestationSetIssues=setIssues;
      evidence.closureAttestationNoPartialSuccess=true;evidence.closureAttestationReplayReadOnly=true;evidence.closureAttestationAuthorityUnchanged=true;
      evidence.closureAttestationDomainSeparated=true;evidence.closureAttestationDistinctFromReceiptKey=true;
      evidence.closureAttestationKeyTrust=verified.keyTrust;
    });
    await scenario('pinned signer policy checks eleven originals and ten negative policies or attestations without partial success',async()=>{
      const exported=evidence.closureBundleExport,policyId=randomBytes(32).toString('base64url'),otherPolicyId=randomBytes(32).toString('base64url');
      assert.notEqual(policyId,otherPolicyId);
      const original={bundleJson:exported.bundleJson,expectedBundleSha256:exported.bundleSha256,expectedSetId:evidence.closureBundleExpectedId,
        attestationJson:evidence.closureAttestationStatementJson,signatureBase64url:evidence.closureAttestationSignatureBase64url,
        publicKeySpkiBase64url:evidence.closureAttestationPublicKeySpkiBase64url,expectedSignerSpkiSha256:evidence.closureAttestationExpectedSignerSpkiSha256};
      assert.equal(verifyRioClosureAttestationV339(original).result,'PASS');
      const negativePair=generateKeyPairSync('ed25519'),negativeDer=negativePair.publicKey.export({format:'der',type:'spki'}),negativePin=createHash('sha256').update(negativeDer).digest('hex');
      assert.notEqual(negativePin,original.expectedSignerSpkiSha256);
      const signers=[{signerSpkiSha256:original.expectedSignerSpkiSha256,state:'ACTIVE'},{signerSpkiSha256:negativePin,state:'ACTIVE'}];
      const make=(revision=4,scope=original.expectedSetId,rows=signers)=>createRioClosureSignerPolicyV340({policyId,revision,setId:scope,signers:rows});
      const policy=make();assert.ok(policy);
      const input={attestation:original,policyJson:policy.policyJson,expectedPolicySha256:policy.policySha256,expectedPolicyId:policyId,minimumPolicyRevision:4};
      const verified=verifyRioClosureSignerPolicyV340(input);assert.equal(verified.result,'PASS');assert.equal(verified.count,11);
      assert.equal(verified.policyDecision,'ALLOWED_BY_CALLER_SNAPSHOT');assert.equal(verified.policyAuthenticity,'NOT_VERIFIED');
      assert.ok(Object.isFrozen(verified));assert.ok(Object.isFrozen(verified.attestationVerification.bundleVerification.setVerification.members));
      for(let i=0;i<11;i++)assert.deepEqual(verified.attestationVerification.bundleVerification.setVerification.members[i].referenceVerification.evidence.assessment,
        JSON.parse(evidence.closureEvidenceRecords[i].recordJson).assessment);
      const issues=[],attestationIssues=[],bundleIssues=[],setIssues=[],reject=(result,issue,attestationIssue=null,bundleIssue=null,setIssue=null)=>{
        assert.equal(result.result,'REFUSED');assert.equal(result.issue,issue);assert.equal(result.attestationIssue,attestationIssue);
        assert.equal(result.bundleIssue,bundleIssue);assert.equal(result.setIssue,setIssue);assert.equal(result.signatureVerification,'NOT_ESTABLISHED');
        assert.equal(Object.hasOwn(result,'attestationVerification'),false);assert.equal(Object.hasOwn(result,'members'),false);
        issues.push(issue);attestationIssues.push(attestationIssue);bundleIssues.push(bundleIssue);setIssues.push(setIssue);
      };
      const revoked=make(4,original.expectedSetId,signers.map(s=>({...s,state:s.signerSpkiSha256===original.expectedSignerSpkiSha256?'REVOKED':s.state})));
      reject(verifyRioClosureSignerPolicyV340({...input,policyJson:revoked.policyJson}),'POLICY_PIN_MISMATCH');
      reject(verifyRioClosureSignerPolicyV340({...input,policyJson:revoked.policyJson,expectedPolicySha256:revoked.policySha256}),'SIGNER_REVOKED');
      const missing=make(4,original.expectedSetId,signers.filter(s=>s.signerSpkiSha256!==original.expectedSignerSpkiSha256));
      reject(verifyRioClosureSignerPolicyV340({...input,policyJson:missing.policyJson,expectedPolicySha256:missing.policySha256}),'SIGNER_NOT_LISTED');
      const stale=make(3);reject(verifyRioClosureSignerPolicyV340({...input,policyJson:stale.policyJson,expectedPolicySha256:stale.policySha256}),'POLICY_ROLLBACK');
      reject(verifyRioClosureSignerPolicyV340({...input,expectedPolicyId:otherPolicyId}),'POLICY_ID_MISMATCH');
      const otherSetId=randomBytes(32).toString('base64url');assert.notEqual(otherSetId,original.expectedSetId);
      const scope=make(4,otherSetId);reject(verifyRioClosureSignerPolicyV340({...input,policyJson:scope.policyJson,expectedPolicySha256:scope.policySha256}),'POLICY_SCOPE_MISMATCH');
      const whitespace=' '+policy.policyJson;
      reject(verifyRioClosureSignerPolicyV340({...input,policyJson:whitespace,expectedPolicySha256:createHash('sha256').update(whitespace).digest('hex')}),'POLICY_INVALID');
      const parsed=JSON.parse(policy.policyJson);parsed.signers.push({signerSpkiSha256:original.expectedSignerSpkiSha256,state:'REVOKED'});
      const duplicate=JSON.stringify(parsed);reject(verifyRioClosureSignerPolicyV340({...input,policyJson:duplicate,expectedPolicySha256:createHash('sha256').update(duplicate).digest('hex')}),'POLICY_INVALID');
      const sig=Buffer.from(original.signatureBase64url,'base64url');sig[0]^=1;
      reject(verifyRioClosureSignerPolicyV340({...input,attestation:{...original,signatureBase64url:sig.toString('base64url')}}),'ATTESTATION_REFUSED','SIGNATURE_INVALID');
      const b=JSON.parse(exported.bundleJson);b.entries[10].recordJson=b.entries[0].recordJson;const bundleJson=JSON.stringify(b),bundleSha256=createHash('sha256').update(bundleJson).digest('hex');
      const badStatement=createRioClosureAttestationStatementV339({bundleSha256,setId:original.expectedSetId,signerSpkiSha256:negativePin});
      const badSignature=sign(null,Buffer.from(RIO_CLOSURE_ATTESTATION_DOMAIN_V339+badStatement.attestationJson),negativePair.privateKey).toString('base64url');
      const later=verifyRioClosureSignerPolicyV340({...input,attestation:{...original,bundleJson,expectedBundleSha256:bundleSha256,
        attestationJson:badStatement.attestationJson,signatureBase64url:badSignature,publicKeySpkiBase64url:negativeDer.toString('base64url'),expectedSignerSpkiSha256:negativePin}});
      reject(later,'ATTESTATION_REFUSED','BUNDLE_REFUSED','SET_REFUSED','MEMBER_REFUSED');assert.equal(later.memberIndex,10);
      assert.equal(verifyRioClosureSignerPolicyV340(input).result,'PASS');assert.equal(verified.sourceAuthenticity,'NOT_VERIFIED');
      assert.equal(verified.acceptance,'HOLD');assert.equal(verified.authorization,'NONE');assert.equal(verified.productionReady,false);
      evidence.closureSignerPolicyExport=policy;evidence.closureSignerPolicyExpectedId=policyId;evidence.closureSignerPolicyMinimumRevision=4;
      evidence.closureSignerPolicyVerifiedCount=verified.count;evidence.closureSignerPolicyVerifiedRuntimeIds=verified.attestationVerification.bundleVerification.setVerification.members.map(m=>m.runtimeId);
      evidence.closureSignerPolicyRefusalIssues=issues;evidence.closureSignerPolicyAttestationIssues=attestationIssues;
      evidence.closureSignerPolicyBundleIssues=bundleIssues;evidence.closureSignerPolicySetIssues=setIssues;
      evidence.closureSignerPolicyNoPartialSuccess=true;evidence.closureSignerPolicyReplayReadOnly=true;evidence.closureSignerPolicyAuthorityUnchanged=true;
      evidence.closureSignerPolicySnapshotAuthenticity=verified.policyAuthenticity;
    });
    evidence.scenarioCount=evidence.scenarios.length;assert.equal(JSON.stringify(evidence).includes(fixtureToken),false);
    assert.equal(JSON.stringify(evidence).includes(tokenSha256),false);
    writeFileSync(new URL('../CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json',import.meta.url),JSON.stringify(evidence,null,2)+'\n');
  }finally{
    for(const cleanup of pendingCleanup)cleanup.resolve();
    if(runtime)await runtime.control.close();
    if(reservation?.listening)await new Promise(resolve=>reservation.close(resolve));
    await cluster.close();if(certDir)rmSync(certDir,{recursive:true,force:true});
  }
});
