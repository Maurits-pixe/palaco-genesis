/** Read-only PostgreSQL session projection, composed with v312. DRAFT; no enrollment or DDL. */
import {createRioOneExistingSessionLookupV312} from './rio-one-existing-session-lookup-v312.mjs';
export const RIO_SESSION_SECURITY_QUERY_V313=`SELECT current_user AS principal,session_user AS login_principal,
 pg_catalog.current_setting('transaction_read_only') AS read_only,
 pg_catalog.current_setting('transaction_isolation') AS isolation,
 r.rolcanlogin,r.rolsuper,r.rolbypassrls,r.rolcreatedb,r.rolcreaterole,r.rolreplication,
 c.oid::text AS projection_oid,c.relowner::text AS owner_oid,c.relkind::text AS table_kind,
 c.relrowsecurity AS rls_enabled,c.relforcerowsecurity AS rls_forced,c.relowner<>r.oid AS owner_differs,
 pg_catalog.has_schema_privilege(current_user,n.oid,'CREATE') AS schema_create,
 pg_catalog.has_database_privilege(current_user,pg_catalog.current_database(),'CREATE') AS database_create,
 pg_catalog.has_table_privilege(current_user,c.oid,'SELECT') AS can_select,
 pg_catalog.has_table_privilege(current_user,c.oid,'INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN') AS can_mutate,
 EXISTS(SELECT 1 FROM pg_catalog.aclexplode(COALESCE(c.relacl,pg_catalog.acldefault('r',c.relowner))) a
   WHERE a.grantee=0) AS public_table_grant,
 EXISTS(SELECT 1 FROM pg_catalog.pg_roles exposed WHERE exposed.rolname IN ('anon','authenticated')
   AND pg_catalog.has_table_privilege(exposed.oid,c.oid,'SELECT,INSERT,UPDATE,DELETE,TRUNCATE,REFERENCES,TRIGGER,MAINTAIN')) AS exposed_app_role
 FROM pg_catalog.pg_roles r JOIN pg_catalog.pg_class c
 ON c.oid=pg_catalog.to_regclass('rio_host_session_v313.existing_sessions')
 JOIN pg_catalog.pg_namespace n ON n.oid=c.relnamespace
 WHERE r.rolname=current_user AND n.nspname='rio_host_session_v313' AND c.relname='existing_sessions'`;
export const RIO_SESSION_RECORD_QUERY_V313=`SELECT tenant_ref,origin,token_sha256,state,record_revision::text,
 CASE WHEN pg_catalog.octet_length(session_data::text)<=8192 THEN session_data ELSE NULL END AS session_data,
 pg_catalog.clock_timestamp() AS observed_at,tableoid::text AS projection_oid
 FROM ONLY rio_host_session_v313.existing_sessions
 WHERE tenant_ref=$1 AND origin=$2 AND token_sha256=$3 LIMIT 2`;
const SECURITY=['principal','login_principal','read_only','isolation','rolcanlogin','rolsuper','rolbypassrls',
 'rolcreatedb','rolcreaterole','rolreplication','projection_oid','owner_oid','table_kind','rls_enabled','rls_forced',
 'owner_differs','schema_create','database_create','can_select','can_mutate','public_table_grant','exposed_app_role'];
const DATA=['format','state','assurance','tenantRef','subjectId','sessionRef','credentialId','ppReference',
 'deviceBindingSha256','subjectEpoch','sessionEpoch','revocationRevision','ppRegistryRevision','issuedAt','expiresAt'];
const NUMBERS=['subjectEpoch','sessionEpoch','revocationRevision','ppRegistryRevision'];
function snapshot(v,keys){
 try{if(v===null||typeof v!=='object'||Array.isArray(v))return null;
 const d=Object.getOwnPropertyDescriptors(v);
 if(Reflect.ownKeys(d).length!==keys.length||keys.some(k=>!d[k]||!Object.hasOwn(d[k],'value')||!d[k].enumerable))return null;
 return Object.fromEntries(keys.map(k=>[k,d[k].value]));}catch{return null;}
}
function one(result){return result?.rowCount===1&&Array.isArray(result.rows)&&result.rows.length===1?result.rows[0]:null;}
function security(result){
 const s=snapshot(one(result),SECURITY);
 return s&&typeof s.principal==='string'&&s.principal.length>0&&s.principal.length<=128&&s.principal===s.login_principal&&
 s.read_only==='on'&&s.isolation==='read committed'&&s.rolcanlogin===true&&
 ['rolsuper','rolbypassrls','rolcreatedb','rolcreaterole','rolreplication','schema_create','database_create',
 'can_mutate','public_table_grant','exposed_app_role'].every(k=>s[k]===false)&&
 ['rls_enabled','rls_forced','owner_differs','can_select'].every(k=>s[k]===true)&&s.table_kind==='r'&&
 ['projection_oid','owner_oid'].every(k=>typeof s[k]==='string'&&/^[1-9][0-9]*$/.test(s[k]))?Object.freeze(s):null;
}
function record(result,lookup,expectedOid){
 const r=snapshot(one(result),['tenant_ref','origin','token_sha256','state','record_revision','session_data','observed_at','projection_oid']);
 if(!r||r.tenant_ref!==lookup.tenantRef||r.origin!==lookup.origin||r.token_sha256!==lookup.tokenSha256||
 r.state!=='ACTIVE'||r.projection_oid!==expectedOid||typeof r.record_revision!=='string'||
 !/^[1-9][0-9]*$/.test(r.record_revision))return null;
 const revision=Number(r.record_revision),data=snapshot(r.session_data,DATA);
 if(!Number.isSafeInteger(revision)||revision<1||!data||
 DATA.some(k=>NUMBERS.includes(k)?!Number.isSafeInteger(data[k])||data[k]<1:typeof data[k]!=='string')||
 Buffer.byteLength(JSON.stringify(data))>8192)return null;
 let observedAt;try{observedAt=Date.prototype.toISOString.call(r.observed_at);}catch{return null;}
 return Object.freeze({format:'rio-one-existing-http-session-record-v312',state:'ACTIVE',tenantRef:r.tenant_ref,
 origin:r.origin,tokenSha256:r.token_sha256,recordRevision:revision,
 session:Object.freeze({...data,observedAt})});
}
export function createRioOnePostgresSessionSourceV313(configuration){
 const c=snapshot(configuration,['tenantRef','allowedOrigin','readRequestContext','acquireSessionReadConnection','now','maxConcurrentLookups']);
 if(!c||typeof c.acquireSessionReadConnection!=='function')throw TypeError('EXACT_TRUSTED_POSTGRES_SESSION_SOURCE_REQUIRED');
 configuration=undefined;
 const acquire=c.acquireSessionReadConnection;let active=0;
 async function readExistingServerSession(lookup){
  let connection,open=false,discard=false,clean=true,value=null;active++;
  try{
   connection=await acquire();
   if(typeof connection?.query!=='function'||typeof connection?.release!=='function')throw Error('EXCLUSIVE_IDLE_READER_REQUIRED');
   await connection.query('BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY');open=true;
   await connection.query('SET LOCAL search_path=pg_catalog');
   const before=security(await connection.query(RIO_SESSION_SECURITY_QUERY_V313));
   if(!before)throw Error('SESSION_PROJECTION_SECURITY_REQUIRED');
   value=record(await connection.query(RIO_SESSION_RECORD_QUERY_V313,[lookup.tenantRef,lookup.origin,lookup.tokenSha256]),lookup,before.projection_oid);
   const after=security(await connection.query(RIO_SESSION_SECURITY_QUERY_V313));
   if(!after||SECURITY.some(k=>before[k]!==after[k]))throw Error('SESSION_PROJECTION_CHANGED');
   await connection.query('ROLLBACK');open=false;
  }catch{discard=true;value=null;}
  finally{
   if(open){try{await connection.query('ROLLBACK');}catch{discard=true;clean=false;}}
   if(connection){try{await connection.release(discard?new Error('DISCARD_SESSION_READER'):undefined);}catch{clean=false;}}
   active--;
  }
  return clean&&!discard?value:null;
 }
 const source=createRioOneExistingSessionLookupV312({tenantRef:c.tenantRef,allowedOrigin:c.allowedOrigin,
 readRequestContext:c.readRequestContext,readExistingServerSession,now:c.now,maxConcurrentLookups:c.maxConcurrentLookups});
 function getStatus(){const s=source.getStatus();return Object.freeze({format:'rio-one-postgres-session-source-status-v313',
 inFlightLookups:s.inFlightLookups,activeDatabaseReads:active,capacity:s.capacity,readMode:'READ_COMMITTED_READ_ONLY',
 sessionIssuance:false,realIdpVerified:false,acceptance:'HOLD',authorization:'NONE',productionReady:false});}
 return Object.freeze({format:'rio-one-postgres-session-source-v313',readAuthenticatedOneSession:source.readAuthenticatedOneSession,
 getStatus,sessionIssuance:false,realIdpVerified:false,acceptance:'HOLD',authorization:'NONE',productionReady:false});
}
