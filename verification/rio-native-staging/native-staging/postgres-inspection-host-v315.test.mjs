import {createRioPostgresInspectionHostV315} from '../rio-postgres-inspection-host-v315.mjs';
import {RIO_ONE_SESSION_COOKIE_V312 as COOKIE} from '../rio-one-existing-session-lookup-v312.mjs';
import {RIO_SESSION_SECURITY_QUERY_V313 as GUARD,RIO_SESSION_RECORD_QUERY_V313 as RECORD} from '../rio-one-postgres-session-source-v313.mjs';
import {createRioManagedInspectionServiceV309} from '../rio-managed-inspection-service-v309.mjs';
import {createRioInspectionHostLifecycleV310} from '../rio-inspection-host-lifecycle-v310.mjs';
import {createServer,request as httpsRequest} from 'node:https';
import {execFileSync} from 'node:child_process';
import {checkServerIdentity} from 'node:tls';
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

test('v315 fixed PostgreSQL inspection host composition through actual TLS',{timeout:60000},async t=>{
  const cluster=await startLocalClusterV279();let server,host,certDir,cert;
  const fixtureToken=randomBytes(32).toString('base64url');
  const evidence={format:'rio-postgres-inspection-host-native-result-v315',syntheticDataOnly:true,
    sourceAuthority:'SYNTHETIC_SESSION_PROJECTION_NOT_A_REAL_ONE_IDP',
    loopbackHttpsTransport:true,localTlsVerified:false,syntheticSessionSource:true,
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
    server=createServer({key:readFileSync(keyPath),cert,minVersion:'TLSv1.3'},(incoming,outgoing)=>{
      if(host)void host.transport.handleIncoming(incoming,outgoing);
      else{outgoing.writeHead(503);outgoing.end();}
    });
    server.requestTimeout=5000;server.headersTimeout=5000;server.timeout=5000;
    server.on('tlsClientError',()=>{});
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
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
    const tenantRef='STAGING_TENANT_001',origin='https://127.0.0.1:'+server.address().port;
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
    let registryReads=0;
    const readIssuerKeyState=async()=>{registryReads++;
      const c=await cluster.connect('rio_v276_reader');
      try{
        const row=(await c.query('SELECT * FROM rio_staging_host.issuer_state WHERE issuer_id=$1 AND key_id=$2',
          [issuerKey.issuerId,issuerKey.keyId])).rows[0];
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





    const events=[];let releases=0;
    const hostConfig={tenantRef,allowedOrigin:origin,issuerKey,privateSigningKey:cryptoPair.privateKey,readIssuerKeyState,
      acquireSessionReadConnection,acquireOneReadConnection,receiptServices,now:()=>new Date(),
      limits:{requestTimeoutMs:500,maxConcurrentInspections:1,maxConcurrentSignatures:1,
        maxConcurrentSessionLookups:1,maxConcurrentTransportRequests:2},
      stopHttpAdmission:async()=>{
        events.push('STOP_BEGIN');await new Promise((resolve,reject)=>server.close(error=>error?reject(error):resolve()));
        events.push('STOP_COMPLETED');
      },
      releaseHostResources:async()=>{
        releases++;events.push('RELEASE_BEGIN');const s=host.control.getStatus();
        assert.equal(s.source.state,'CLOSED');assert.equal(s.source.activeDatabaseReads,0);
        assert.equal(s.transport.state,'CLOSED');assert.equal(s.service.state,'CLOSED');
        await rioReader.end();events.push('RELEASE_COMPLETED');
      }};
    host=await createRioPostgresInspectionHostV315(hostConfig);const mainHost=host;
    const address=server.address(),cookie=COOKIE+'='+fixtureToken;
    const send=(options={})=>new Promise((resolve,reject)=>{
      const headers={Host:new URL(origin).host,Origin:origin,'X-RIO-Inspection':'1','Content-Type':'application/json',
        'Content-Length':Buffer.byteLength(body),Cookie:cookie,Connection:'close',...options.headers};
      for(const key of Object.keys(headers))if(headers[key]===null)delete headers[key];
      const req=httpsRequest({hostname:'127.0.0.1',port:address.port,path:PATH,method:'POST',agent:false,
        ca:cert,rejectUnauthorized:true,checkServerIdentity:(_name,peer)=>checkServerIdentity('127.0.0.1',peer),
        minVersion:'TLSv1.3',maxVersion:'TLSv1.3',headers},res=>{
          const authorized=res.socket.authorized,protocol=res.socket.getProtocol(),chunks=[];
          res.on('data',x=>chunks.push(x));res.on('error',reject);res.on('end',()=>resolve({
            status:res.statusCode,authorized,protocol,body:Buffer.concat(chunks).toString('utf8')}));
        });
      req.on('error',reject);req.setTimeout(3000,()=>req.destroy(Error('SYNTHETIC_TRANSPORT_TIMEOUT')));req.end(body);
    });
    const waitUntil=async check=>{const until=performance.now()+3000;while(!check()&&performance.now()<until)
      await new Promise(r=>setTimeout(r,5));assert.equal(check(),true);};
    await scenario('one factory assembles actual TLS scoped PostgreSQL One and Ed25519 receipt chain',async()=>{
      const before={acquisitions,guardQueries,dataQueries},response=await send();
      assert.equal(response.status,200);assert.equal(response.authorized,true);assert.equal(response.protocol,'TLSv1.3');
      assert.equal(acquisitions-before.acquisitions,4);assert.equal(guardQueries-before.guardQueries,8);
      assert.equal(dataQueries-before.dataQueries,4);assert.equal(new Set(sessionPids.slice(0,4)).size,4);
      assert.equal(JSON.parse(response.body).authorization,'NONE');assert.equal(JSON.parse(response.body).acceptance,'HOLD');
      assert.equal(host.control.getStatus().state,'RUNNING');assert.equal(host.control.getStatus().source.state,'OPEN');
      for(const name of ['context','source','inspection','readAuthenticatedOneSession','signSessionStatement'])
        assert.equal(Object.hasOwn(host,name),false);
      evidence.localTlsVerified=true;evidence.postgresInspectionHostFactoryExecuted=true;evidence.completeSqlCryptoChain=true;
      evidence.privateContextAndSourceObserved=true;evidence.distinctSessionReaderBackendPids=sessionPids.slice(0,4);
    });
    await scenario('assembled transport and session guards refuse unsafe input before projection access',async()=>{
      const before=acquisitions;
      assert.equal((await send({headers:{Cookie:null}})).status,403);
      assert.equal((await send({headers:{Cookie:cookie+'; '+cookie}})).status,403);
      assert.equal((await send({headers:{Forwarded:'proto=https'}})).status,400);
      assert.equal(acquisitions,before);assert.equal(await host.transport.handleIncoming({},{}),false);
      evidence.transportSessionGuardsPreserved=true;evidence.refusedBeforeProjectionAcquisition=true;
    });
    await scenario('selected signer management preserves shared actual SQL registry and stable transport',async()=>{
      const s=host.signerControl.getStatus();
      await host.signerControl.retireGeneration({controllerId:s.controllerId,expectedGeneration:s.generation});
      const before=registryReads;
      await host.signerControl.installReplacement({controllerId:s.controllerId,expectedGeneration:s.generation,
        expectedLastCompletedAttemptId:host.signerControl.getStatus().lastCompletedAttemptId,privateSigningKey:cryptoPair.privateKey});
      assert.equal(registryReads-before,2);assert.equal(host.signerControl.getStatus().generation,2);
      assert.equal(host.signerControl.getLastAttemptResult().outcome,'INSTALLED');assert.equal((await send()).status,200);
      evidence.actualSharedRegistryReplacementObserved=true;evidence.installedGeneration=2;evidence.sameTransportAfterReplacement=true;
    });
    let failedHost;
    await scenario('external stop failure still waits actual retained source and service work before HELD',async()=>{
      let stops=0,disposals=0;
      failedHost=await createRioPostgresInspectionHostV315({...hostConfig,
        stopHttpAdmission:()=>{stops++;throw Error('SYNTHETIC_PRIVATE_STOP_FAILURE');},
        releaseHostResources:()=>{disposals++;}});
      host=failedHost;const entered=deferred(),release=deferred();sessionReleaseGate={entered,release};
      try{
        const response=send();await entered.promise;const heldPid=lastSessionPid;assert.equal((await response).status,504);
        const done=failedHost.control.close();let completed=false;void done.then(()=>{completed=true;});await flush();
        assert.equal(completed,false);assert.equal(disposals,0);assert.equal(failedHost.control.getStatus().source.activeDatabaseReads,1);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[heldPid])).rowCount,1);
        const before=acquisitions;assert.equal((await send()).status,503);assert.equal(acquisitions,before);
        release.resolve();const held=await done;assert.equal(held.state,'HELD');assert.equal(held.source.state,'CLOSED');
        assert.equal(held.service.state,'CLOSED');assert.equal(held.transport.state,'CLOSED');
        assert.equal(held.host.hostResourceRelease,'NOT_STARTED');assert.equal(disposals,0);assert.equal(stops,1);
        assert.deepEqual(held.host.issues,['HTTP_ADMISSION_STOP_NOT_CONFIRMED']);
        assert.strictEqual(failedHost.control.close(),done);assert.equal(JSON.stringify(held).includes('SYNTHETIC_PRIVATE'),false);
        assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[heldPid])).rowCount,0);
        evidence.stopFailureWaitedActualDrain=true;evidence.failedStopSkippedResourceDisposal=true;
        evidence.ownedAdmissionStoppedAfterExternalFailure=true;evidence.stopFailureStatus=held;
      }finally{release.resolve();host=mainHost;}
    });
    await scenario('aggregate close waits real source after HTTP timeout before disposing host resources',async()=>{
      const entered=deferred(),release=deferred();sessionReleaseGate={entered,release};
      const response=send();await entered.promise;const heldPid=lastSessionPid;
      assert.equal((await response).status,504);await waitUntil(()=>host.control.getStatus().transport.inFlightTransport===0);
      assert.equal(host.control.getStatus().source.activeDatabaseReads,1);
      const done=host.control.close();assert.strictEqual(host.control.close(),done);await flush();
      assert.equal(releases,0);assert.equal(host.control.getStatus().source.state,'DRAINING');
      assert.equal(host.control.getStatus().service.state,'DRAINING');
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[heldPid])).rowCount,1);
      let getters=0;assert.equal(host.signerControl.retireGeneration({get controllerId(){getters++;throw Error('NO');}}),null);
      assert.equal(getters,0);release.resolve();const closed=await done;assert.equal(closed.state,'CLOSED');assert.equal(releases,1);
      assert.equal((await admin.query('SELECT pid FROM pg_stat_activity WHERE pid=$1',[heldPid])).rowCount,0);
      assert.deepEqual(events,['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']);
      evidence.realReaderRetainedAfterTimeout=true;evidence.aggregateCloseExecuted=true;
      evidence.sourceAndServiceClosedBeforeDisposal=true;evidence.shutdownOrder=events;
    });
    await scenario('aggregate status is private fully drained and preserves existing One and projection authority',async()=>{
      const status=host.control.getStatus();assert.equal(status.state,'CLOSED');
      assert.equal(status.source.inFlightAuthentications,0);assert.equal(status.source.inFlightLookups,0);assert.equal(status.source.activeDatabaseReads,0);
      assert.equal(status.transport.state,'CLOSED');assert.equal(status.transport.inFlightTransport,0);
      assert.equal(status.service.state,'CLOSED');assert.equal(status.service.inFlightInspections,0);
      assert.equal(status.service.signer.backendState,'STOPPED');assert.equal(status.service.signer.generation,2);
      assert.equal(JSON.stringify(status).includes(fixtureToken),false);assert.equal(JSON.stringify(status).includes(tokenSha256),false);
      const row=(await admin.query('SELECT revocation_state,session_epoch,revocation_revision FROM palaco_session_v99.session_security_epochs')).rows[0];
      const key=(await admin.query('SELECT status,revision FROM rio_staging_host.issuer_state')).rows[0];
      const projection=(await admin.query('SELECT state,record_revision FROM rio_host_session_v313.existing_sessions')).rows[0];
      assert.equal(row.revocation_state,'ACTIVE');assert.equal(Number(row.session_epoch),3);assert.equal(Number(row.revocation_revision),4);
      assert.equal(key.status,'ACTIVE');assert.equal(key.revision,1);assert.equal(projection.state,'ACTIVE');assert.equal(projection.record_revision,'1');
      evidence.authorityUnaffectedObserved=true;evidence.projectionRecordUnchanged=true;evidence.noCredentialOrDigestInStatus=true;
      evidence.closedStatus=status;evidence.portSurface={transport:Object.keys(host.transport),control:Object.keys(host.control),
        signerControl:Object.keys(host.signerControl)};
    });
    evidence.scenarioCount=evidence.scenarios.length;assert.equal(JSON.stringify(evidence).includes(fixtureToken),false);
    assert.equal(JSON.stringify(evidence).includes(tokenSha256),false);
    writeFileSync(new URL('../POSTGRES-INSPECTION-HOST-NATIVE-RESULT-v315.json',import.meta.url),JSON.stringify(evidence,null,2)+'\n');
  }finally{
    if(server?.listening){server.closeAllConnections();await new Promise(resolve=>server.close(()=>resolve()));}
    await cluster.close();if(certDir)rmSync(certDir,{recursive:true,force:true});
  }
});
