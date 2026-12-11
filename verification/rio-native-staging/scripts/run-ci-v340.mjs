import {verifyRioClosureSignerPolicyV340} from '../rio-closure-signer-policy-v340.mjs';
import {verifyRioClosureAttestationV339} from '../rio-closure-attestation-v339.mjs';
import {verifyRioClosureBundleV338} from '../rio-closure-bundle-v338.mjs';
import {isDeepStrictEqual} from 'node:util';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {readFileSync,writeFileSync,mkdirSync,readdirSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {join,relative} from 'node:path';

const root=fileURLToPath(new URL('../',import.meta.url));
const output=join(root,'evidence');
mkdirSync(output,{recursive:true});
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const sources={};
function inventory(dir){
  for(const item of readdirSync(dir,{withFileTypes:true})){
    if(['node_modules','evidence'].includes(item.name)||item.name.endsWith('-RESULT-v279.json')||
      item.name.endsWith('-RESULT-v276.json')||['NATIVE-STAGING-RESULT-v281.json','ONE-NATIVE-RESULT-v295.json','ONE-SIGNED-NATIVE-RESULT-v296.json','SIGNED-ONE-COMPOSITION-NATIVE-RESULT-v297.json','ONE-STATEMENT-ISSUER-NATIVE-RESULT-v298.json','SOFTWARE-SIGNER-NATIVE-RESULT-v299.json','DRAINABLE-SIGNER-NATIVE-RESULT-v300.json','SIGNER-HANDOVER-NATIVE-RESULT-v301.json','KEY-CHECKED-HANDOVER-NATIVE-RESULT-v302.json','REGISTRY-CHECKED-HANDOVER-NATIVE-RESULT-v303.json','CANCELLABLE-HANDOVER-NATIVE-RESULT-v304.json','REPORTING-HANDOVER-NATIVE-RESULT-v305.json','SCOPED-HANDOVER-NATIVE-RESULT-v306.json','HISTORY-BOUND-HANDOVER-NATIVE-RESULT-v307.json','INSPECTION-SERVICE-NATIVE-RESULT-v308.json','MANAGED-INSPECTION-NATIVE-RESULT-v309.json','HOST-LIFECYCLE-NATIVE-RESULT-v310.json','DIRECT-HTTPS-NATIVE-RESULT-v311.json','EXISTING-SESSION-LOOKUP-NATIVE-RESULT-v312.json','POSTGRES-SESSION-SOURCE-NATIVE-RESULT-v313.json','DRAINABLE-POSTGRES-SOURCE-NATIVE-RESULT-v314.json','POSTGRES-INSPECTION-HOST-NATIVE-RESULT-v315.json','LOOPBACK-HTTPS-SERVER-NATIVE-RESULT-v316.json','LISTENER-FAILURE-NATIVE-RESULT-v317.json','LOOPBACK-STARTUP-NATIVE-RESULT-v318.json','COOPERATIVE-ISSUER-STOP-NATIVE-RESULT-v319.json','LISTENER-BIND-OUTCOME-NATIVE-RESULT-v320.json','STARTUP-DEADLINE-NATIVE-RESULT-v321.json','STOP-BUDGET-NATIVE-RESULT-v322.json','STOP-OBSERVATION-NATIVE-RESULT-v323.json','CLOSURE-ASSESSMENT-NATIVE-RESULT-v324.json','OVERDUE-CLOSURE-NATIVE-RESULT-v325.json','CONTEXT-BOUND-CLOSURE-NATIVE-RESULT-v326.json','BUDGET-CONSISTENT-CLOSURE-NATIVE-RESULT-v327.json','CLEANUP-COHERENT-CLOSURE-NATIVE-RESULT-v328.json','LISTENER-COHERENT-CLOSURE-NATIVE-RESULT-v329.json','BINDING-COHERENT-CLOSURE-NATIVE-RESULT-v330.json','ISSUER-COHERENT-CLOSURE-NATIVE-RESULT-v331.json','STARTUP-BUDGET-COHERENT-CLOSURE-NATIVE-RESULT-v332.json','SHUTDOWN-CONTEXT-COHERENT-CLOSURE-NATIVE-RESULT-v333.json','CLOSURE-EVIDENCE-NATIVE-RESULT-v334.json','CLOSURE-REFERENCE-NATIVE-RESULT-v335.json','CLOSURE-REFERENCE-ENVELOPE-NATIVE-RESULT-v336.json','CLOSURE-SET-NATIVE-RESULT-v337.json','CLOSURE-BUNDLE-NATIVE-RESULT-v338.json','CLOSURE-ATTESTATION-NATIVE-RESULT-v339.json','CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json','native-standalone-transcript-v279.txt'].includes(item.name))continue;
    const path=join(dir,item.name);
    if(item.isDirectory())inventory(path);
    else if(item.isFile())sources[relative(root,path)]=hash(readFileSync(path));
  }
}
inventory(root);
const report={format:'rio-closure-signer-policy-ci-result-v340',startedAt:new Date().toISOString(),
  sourceHeadSha:process.env.RIO_CI_HEAD_SHA??'LOCAL_UNBOUND',
  workflowRunId:process.env.GITHUB_RUN_ID??null,workflowRunAttempt:process.env.GITHUB_RUN_ATTEMPT??null,
  nodeVersion:process.version,platform:process.platform,arch:process.arch,
  syntheticDataOnly:true,realIdpVerified:false,remoteTlsVerified:false,
  authorization:'NONE',acceptance:'HOLD',productionReady:false,sources,phases:[]};
function run(name,args){
  const result=spawnSync(process.execPath,args,{cwd:root,encoding:'utf8',timeout:120000,maxBuffer:8*1024*1024});
  const transcript=(result.stdout??'')+(result.stderr??'');
  const filename=name+'.log';
  writeFileSync(join(output,filename),transcript);
  report.phases.push({name,result:result.status===0&&!result.error?'PASS':'FAIL',
    exitCode:result.status,signal:result.signal,errorCode:result.error?.code??null,
    transcript:filename,transcriptSha256:hash(transcript)});
  process.stdout.write(transcript);
}
const tests=readdirSync(join(root,'tests')).filter(x=>x.endsWith('.test.mjs')).sort().map(x=>'tests/'+x);
run('regressions',['--test',...tests,'staging/isolated-postgres-v276.test.mjs','staging/outcome-atomicity-v279.test.mjs']);
run('native-standalone',['native-staging/standalone-schema-v279.mjs']);
run('native-parallel',['--test','native-staging/native-postgres-v281.test.mjs']);
run('one-native-reader',['--test','native-staging/one-session-reader-v295.test.mjs']);
run('one-signed-source',['--test','native-staging/one-signed-source-v296.test.mjs']);
run('signed-one-entry',['--test','native-staging/signed-one-composition-v297.test.mjs']);
run('one-statement-issuer',['--test','native-staging/one-statement-issuer-v298.test.mjs']);
run('software-signer',['--test','native-staging/restricted-software-signer-v299.test.mjs']);
run('drainable-signer',['--test','native-staging/drainable-software-signer-v300.test.mjs']);
run('signer-handover',['--test','native-staging/signer-handover-v301.test.mjs']);
run('key-checked-handover',['--test','native-staging/key-checked-handover-v302.test.mjs']);
run('registry-checked-handover',['--test','native-staging/registry-checked-handover-v303.test.mjs']);
run('cancellable-handover',['--test','native-staging/cancellable-handover-v304.test.mjs']);
run('reporting-handover',['--test','native-staging/reporting-handover-v305.test.mjs']);
run('scoped-handover',['--test','native-staging/scoped-handover-v306.test.mjs']);
run('history-bound-handover',['--test','native-staging/history-bound-handover-v307.test.mjs']);
run('inspection-service',['--test','native-staging/inspection-service-v308.test.mjs']);
run('managed-inspection-service',['--test','native-staging/managed-inspection-service-v309.test.mjs']);
run('inspection-host-lifecycle',['--test','native-staging/inspection-host-lifecycle-v310.test.mjs']);
run('direct-https-bridge',['--test','native-staging/direct-https-inspection-bridge-v311.test.mjs']);
run('existing-session-lookup',['--test','native-staging/existing-session-lookup-v312.test.mjs']);
run('postgres-session-source',['--test','native-staging/postgres-session-source-v313.test.mjs']);
run('drainable-postgres-source',['--test','native-staging/drainable-postgres-session-source-v314.test.mjs']);
run('postgres-inspection-host',['--test','native-staging/postgres-inspection-host-v315.test.mjs']);
run('loopback-https-server',['--test','native-staging/loopback-https-server-v316.test.mjs']);
run('listener-failure',['--test','native-staging/listener-failure-v317.test.mjs']);
run('loopback-startup',['--test','native-staging/loopback-startup-v318.test.mjs']);
run('cooperative-issuer-stop',['--test','native-staging/cooperative-issuer-stop-v319.test.mjs']);
run('listener-bind-outcome',['--test','native-staging/listener-bind-outcome-v320.test.mjs']);
run('startup-deadline',['--test','native-staging/startup-deadline-v321.test.mjs']);
run('stop-budget',['--test','native-staging/stop-budget-v322.test.mjs']);
run('stop-observation',['--test','native-staging/stop-observation-v323.test.mjs']);
run('closure-assessment',['--test','native-staging/closure-assessment-v324.test.mjs']);
run('overdue-closure',['--test','native-staging/overdue-closure-v325.test.mjs']);
run('context-bound-closure',['--test','native-staging/context-bound-closure-v326.test.mjs']);
run('budget-consistent-closure',['--test','native-staging/budget-consistent-closure-v327.test.mjs']);
run('cleanup-coherent-closure',['--test','native-staging/cleanup-coherent-closure-v328.test.mjs']);
run('listener-coherent-closure',['--test','native-staging/listener-coherent-closure-v329.test.mjs']);
run('binding-coherent-closure',['--test','native-staging/binding-coherent-closure-v330.test.mjs']);
run('issuer-coherent-closure',['--test','native-staging/issuer-coherent-closure-v331.test.mjs']);
run('startup-budget-coherent-closure',['--test','native-staging/startup-budget-coherent-closure-v332.test.mjs']);
run('shutdown-context-coherent-closure',['--test','native-staging/shutdown-context-coherent-closure-v333.test.mjs']);
run('closure-evidence',['--test','native-staging/closure-evidence-v334.test.mjs']);
run('closure-reference',['--test','native-staging/closure-reference-v335.test.mjs']);
run('closure-reference-envelope',['--test','native-staging/closure-reference-envelope-v336.test.mjs']);
run('closure-set',['--test','native-staging/closure-set-v337.test.mjs']);
run('closure-bundle',['--test','native-staging/closure-bundle-v338.test.mjs']);
run('closure-attestation',['--test','native-staging/closure-attestation-v339.test.mjs']);
run('closure-signer-policy',['--test','native-staging/closure-signer-policy-v340.test.mjs']);
const evidenceFiles=['STAGING-RESULT-v276.json','TRANSACTION-OUTCOME-RESULT-v279.json',
  'NATIVE-STANDALONE-RESULT-v279.json','NATIVE-STAGING-RESULT-v281.json','ONE-NATIVE-RESULT-v295.json','ONE-SIGNED-NATIVE-RESULT-v296.json','SIGNED-ONE-COMPOSITION-NATIVE-RESULT-v297.json','ONE-STATEMENT-ISSUER-NATIVE-RESULT-v298.json','SOFTWARE-SIGNER-NATIVE-RESULT-v299.json','DRAINABLE-SIGNER-NATIVE-RESULT-v300.json','SIGNER-HANDOVER-NATIVE-RESULT-v301.json','KEY-CHECKED-HANDOVER-NATIVE-RESULT-v302.json','REGISTRY-CHECKED-HANDOVER-NATIVE-RESULT-v303.json','CANCELLABLE-HANDOVER-NATIVE-RESULT-v304.json','REPORTING-HANDOVER-NATIVE-RESULT-v305.json','SCOPED-HANDOVER-NATIVE-RESULT-v306.json','HISTORY-BOUND-HANDOVER-NATIVE-RESULT-v307.json','INSPECTION-SERVICE-NATIVE-RESULT-v308.json','MANAGED-INSPECTION-NATIVE-RESULT-v309.json','HOST-LIFECYCLE-NATIVE-RESULT-v310.json','DIRECT-HTTPS-NATIVE-RESULT-v311.json','EXISTING-SESSION-LOOKUP-NATIVE-RESULT-v312.json','POSTGRES-SESSION-SOURCE-NATIVE-RESULT-v313.json','DRAINABLE-POSTGRES-SOURCE-NATIVE-RESULT-v314.json','POSTGRES-INSPECTION-HOST-NATIVE-RESULT-v315.json','LOOPBACK-HTTPS-SERVER-NATIVE-RESULT-v316.json','LISTENER-FAILURE-NATIVE-RESULT-v317.json','LOOPBACK-STARTUP-NATIVE-RESULT-v318.json','COOPERATIVE-ISSUER-STOP-NATIVE-RESULT-v319.json','LISTENER-BIND-OUTCOME-NATIVE-RESULT-v320.json','STARTUP-DEADLINE-NATIVE-RESULT-v321.json','STOP-BUDGET-NATIVE-RESULT-v322.json','STOP-OBSERVATION-NATIVE-RESULT-v323.json','CLOSURE-ASSESSMENT-NATIVE-RESULT-v324.json','OVERDUE-CLOSURE-NATIVE-RESULT-v325.json','CONTEXT-BOUND-CLOSURE-NATIVE-RESULT-v326.json','BUDGET-CONSISTENT-CLOSURE-NATIVE-RESULT-v327.json','CLEANUP-COHERENT-CLOSURE-NATIVE-RESULT-v328.json','LISTENER-COHERENT-CLOSURE-NATIVE-RESULT-v329.json','BINDING-COHERENT-CLOSURE-NATIVE-RESULT-v330.json','ISSUER-COHERENT-CLOSURE-NATIVE-RESULT-v331.json','STARTUP-BUDGET-COHERENT-CLOSURE-NATIVE-RESULT-v332.json','SHUTDOWN-CONTEXT-COHERENT-CLOSURE-NATIVE-RESULT-v333.json','CLOSURE-EVIDENCE-NATIVE-RESULT-v334.json','CLOSURE-REFERENCE-NATIVE-RESULT-v335.json','CLOSURE-REFERENCE-ENVELOPE-NATIVE-RESULT-v336.json','CLOSURE-SET-NATIVE-RESULT-v337.json','CLOSURE-BUNDLE-NATIVE-RESULT-v338.json','CLOSURE-ATTESTATION-NATIVE-RESULT-v339.json','CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json'];
for(const name of evidenceFiles){
  try{
    const bytes=readFileSync(join(root,name));
    JSON.parse(bytes);writeFileSync(join(output,name),bytes);
  }catch{report.phases.push({name:'required-evidence:'+name,result:'FAIL'});}
}
try{
  const native=JSON.parse(readFileSync(join(output,'NATIVE-STAGING-RESULT-v281.json')));
  if(native.nativeScenarioCount!==11||native.scenarios.length!==11||native.scenarios.some(x=>x.result!=='PASS'))
    report.phases.push({name:'native-scenario-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const one=JSON.parse(readFileSync(join(output,'ONE-NATIVE-RESULT-v295.json')));
  if(one.scenarioCount!==6||one.scenarios.length!==6||one.scenarios.some(x=>x.result!=='PASS'))
    report.phases.push({name:'one-native-scenario-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const signed=JSON.parse(readFileSync(join(output,'ONE-SIGNED-NATIVE-RESULT-v296.json')));
  if(signed.scenarioCount!==7||signed.scenarios.length!==7||signed.scenarios.some(x=>x.result!=='PASS')||signed.originalRioRouteExecuted!==true)
    report.phases.push({name:'one-signed-source-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const entry=JSON.parse(readFileSync(join(output,'SIGNED-ONE-COMPOSITION-NATIVE-RESULT-v297.json')));
  if(entry.scenarioCount!==2||entry.scenarios.length!==2||entry.scenarios.some(x=>x.result!=='PASS')||entry.centralFactoryRouteExecuted!==true)
    report.phases.push({name:'central-entry-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const issuer=JSON.parse(readFileSync(join(output,'ONE-STATEMENT-ISSUER-NATIVE-RESULT-v298.json')));
  if(issuer.scenarioCount!==4||issuer.scenarios.length!==4||issuer.scenarios.some(x=>x.result!=='PASS')||issuer.statementIssuerExecuted!==true)
    report.phases.push({name:'statement-issuer-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const signer=JSON.parse(readFileSync(join(output,'SOFTWARE-SIGNER-NATIVE-RESULT-v299.json')));
  if(signer.scenarioCount!==6||signer.scenarios.length!==6||signer.scenarios.some(x=>x.result!=='PASS')||signer.restrictedSoftwareSignerExecuted!==true||signer.runtimeKeyProtection?.webCryptoPrivateExportBlocked!==true)
    report.phases.push({name:'software-signer-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const lifecycle=JSON.parse(readFileSync(join(output,'DRAINABLE-SIGNER-NATIVE-RESULT-v300.json')));
  if(lifecycle.scenarioCount!==3||lifecycle.scenarios.length!==3||lifecycle.scenarios.some(x=>x.result!=='PASS')||lifecycle.drainableSoftwareSignerExecuted!==true||lifecycle.stoppedState!=='STOPPED'||lifecycle.authorityUnaffectedObserved!==true)
    report.phases.push({name:'draining-lifecycle-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const handover=JSON.parse(readFileSync(join(output,'SIGNER-HANDOVER-NATIVE-RESULT-v301.json')));
  if(handover.scenarioCount!==4||handover.scenarios.length!==4||handover.scenarios.some(x=>x.result!=='PASS')||
    handover.handoverControllerExecuted!==true||handover.retiredBeforeReplacementObserved!==true||
    handover.installedGeneration!==2||handover.stableRouteReused!==true||handover.closedState!=='CLOSED'||
    handover.authorityUnaffectedObserved!==true)
    report.phases.push({name:'signer-handover-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const checked=JSON.parse(readFileSync(join(output,'KEY-CHECKED-HANDOVER-NATIVE-RESULT-v302.json')));
  if(checked.scenarioCount!==5||checked.scenarios.length!==5||checked.scenarios.some(x=>x.result!=='PASS')||
    checked.keyCheckedHandoverExecuted!==true||checked.initialKeyCorrespondence!=='VERIFIED_AT_INSTALL'||
    checked.mismatchedReplacementRefused!==true||checked.registryReadiness!=='NOT_CHECKED'||
    checked.installedGeneration!==2||checked.stableRouteReused!==true||checked.closedState!=='CLOSED'||
    checked.closedDuringKeyProof!==true||checked.authorityUnaffectedObserved!==true)
    report.phases.push({name:'key-checked-handover-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const registry=JSON.parse(readFileSync(join(output,'REGISTRY-CHECKED-HANDOVER-NATIVE-RESULT-v303.json')));
  if(registry.scenarioCount!==6||registry.scenarios.length!==6||registry.scenarios.some(x=>x.result!=='PASS')||
    registry.registryCheckedHandoverExecuted!==true||registry.initialRegistryRevision!==1||
    registry.revokedCandidateRefused!==true||registry.changedRegistryCandidateRefused!==true||
    registry.registryReadiness!=='VERIFIED_AT_INSTALL'||registry.installedRegistryRevision!==5||
    registry.installedGeneration!==2||registry.stableRouteReused!==true||registry.closedState!=='CLOSED'||
    registry.closedDuringRegistryLookup!==true||registry.sessionAuthorityUnaffectedObserved!==true||
    registry.keyRegistryRevisionAtEnd!==5)
    report.phases.push({name:'registry-checked-handover-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const cancellation=JSON.parse(readFileSync(join(output,'CANCELLABLE-HANDOVER-NATIVE-RESULT-v304.json')));
  if(cancellation.scenarioCount!==6||cancellation.scenarios.length!==6||cancellation.scenarios.some(x=>x.result!=='PASS')||
    cancellation.cancellableHandoverExecuted!==true||cancellation.cancelledBeforeProof!==true||
    cancellation.cancelledAfterProof!==true||cancellation.staleCancellationRefused!==true||cancellation.attemptIdsDistinct!==true||
    !Number.isSafeInteger(cancellation.firstCancellationAttemptId)||cancellation.firstCancellationAttemptId<1||
    !(cancellation.secondCancellationAttemptId>cancellation.firstCancellationAttemptId)||
    !(cancellation.installedAttemptId>cancellation.secondCancellationAttemptId)||
    cancellation.installedGeneration!==2||cancellation.stableRouteReused!==true||cancellation.closedState!=='CLOSED'||
    cancellation.authorityUnaffectedObserved!==true)
    report.phases.push({name:'cancellable-handover-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const reporting=JSON.parse(readFileSync(join(output,'REPORTING-HANDOVER-NATIVE-RESULT-v305.json')));
  if(reporting.scenarioCount!==6||reporting.scenarios.length!==6||reporting.scenarios.some(x=>x.result!=='PASS')||
    reporting.reportingHandoverExecuted!==true||reporting.noPrematureResultObserved!==true||
    reporting.databaseErrorCodeObserved!=='42P01'||reporting.cancelledResult?.outcome!=='WITHHELD_AFTER_CANCELLATION'||
    reporting.failedResult?.outcome!=='CHECK_FAILED'||reporting.installedResult?.outcome!=='INSTALLED'||
    reporting.closedResult?.outcome!=='WITHHELD_AFTER_CLOSE'||
    [reporting.cancelledResult,reporting.failedResult,reporting.installedResult,reporting.closedResult].some(x=>x?.completion!=='COMPLETED')||
    reporting.installedResult?.resultingGeneration!==2||reporting.closedResult?.attemptId!==reporting.closedStatus?.lastCompletedAttemptId||
    reporting.closedStatus?.candidateChecksInFlight!==0||reporting.closedStatus?.state!=='CLOSED'||
    reporting.stableRouteReused!==true||reporting.authorityUnaffectedObserved!==true)
    report.phases.push({name:'reporting-handover-completeness',result:'FAIL'});
}catch{/* Missing evidence already marks this run failed. */}
try{
  const scoped=JSON.parse(readFileSync(join(output,'SCOPED-HANDOVER-NATIVE-RESULT-v306.json')));
  if(scoped.scenarioCount!==6||scoped.scenarios.length!==6||scoped.scenarios.some(x=>x.result!=='PASS')||
    scoped.scopedHandoverExecuted!==true||scoped.foreignRetirementRefused!==true||scoped.foreignInstallationRefused!==true||
    scoped.foreignCancellationRefused!==true||scoped.matchingLocalNumbersObserved!==true||scoped.completedScopesMatch!==true||
    scoped.newLifetimeRefusalObserved!==true||scoped.controllerIds?.length!==3||new Set(scoped.controllerIds).size!==3||
    scoped.cancelledResults?.length!==2||scoped.cancelledResults.some(x=>x.completion!=='COMPLETED'||x.outcome!=='WITHHELD_AFTER_CANCELLATION')||
    scoped.cancelledResults[0]?.controllerId!==scoped.controllerIds[0]||scoped.cancelledResults[1]?.controllerId!==scoped.controllerIds[1]||
    scoped.installedResult?.controllerId!==scoped.controllerIds[0]||scoped.installedResult?.resultingGeneration!==2||
    scoped.closedResult?.controllerId!==scoped.controllerIds[2]||scoped.closedStatus?.controllerId!==scoped.controllerIds[2]||
    scoped.closedResult?.attemptId!==scoped.closedStatus?.lastCompletedAttemptId||scoped.closedStatus?.candidateChecksInFlight!==0||
    scoped.stableRouteReused!==true||scoped.authorityUnaffectedObserved!==true)
    report.phases.push({name:'scoped-handover-completeness',result:'FAIL'});
}catch{report.phases.push({name:'scoped-handover-evidence-invalid',result:'FAIL'});}
try{
  const history=JSON.parse(readFileSync(join(output,'HISTORY-BOUND-HANDOVER-NATIVE-RESULT-v307.json')));
  if(history.scenarioCount!==6||history.scenarios.length!==6||history.scenarios.some(x=>x.result!=='PASS')||
    history.historyBoundHandoverExecuted!==true||history.cancelledStaleCommandRefused!==true||history.failedStaleCommandRefused!==true||
    history.sameGenerationStateObserved!==true||history.noStaleRegistryWorkObserved!==true||history.databaseErrorCodeObserved!=='42P01'||
    history.cancelledResult?.previousCompletedAttemptId!==null||history.failedResult?.previousCompletedAttemptId!==history.cancelledResult?.attemptId||
    history.installedResult?.previousCompletedAttemptId!==history.failedResult?.attemptId||history.closedResult?.previousCompletedAttemptId!==history.installedResult?.attemptId||
    history.cancelledResult?.outcome!=='WITHHELD_AFTER_CANCELLATION'||history.failedResult?.outcome!=='CHECK_FAILED'||
    history.installedResult?.outcome!=='INSTALLED'||history.installedResult?.resultingGeneration!==2||history.closedResult?.outcome!=='WITHHELD_AFTER_CLOSE'||
    [history.cancelledResult,history.failedResult,history.installedResult,history.closedResult].some(x=>x?.completion!=='COMPLETED')||
    history.closedResult?.attemptId!==history.closedStatus?.lastCompletedAttemptId||history.closedStatus?.candidateChecksInFlight!==0||
    history.stableRouteReused!==true||history.authorityUnaffectedObserved!==true)
    report.phases.push({name:'history-bound-handover-completeness',result:'FAIL'});
}catch{report.phases.push({name:'history-bound-handover-evidence-invalid',result:'FAIL'});}
try{
  const service=JSON.parse(readFileSync(join(output,'INSPECTION-SERVICE-NATIVE-RESULT-v308.json')));
  if(service.scenarioCount!==6||service.scenarios.length!==6||service.scenarios.some(x=>x.result!=='PASS')||
    service.singleServiceFactoryExecuted!==true||service.completedChainObserved!==true||service.initialRegistryReads!==2||
    service.missingAuthenticatedSessionRefused!==true||service.signerControlCancellationObserved!==true||
    service.staleContextRefused!==true||service.alternateRegistryRejected!==true||service.singleRegistryUsedForReplacement!==true||
    service.sameInspectionPortReused!==true||service.closeRemainsSignerScoped!==true||service.authorityUnaffectedObserved!==true||
    service.cancelledResult?.outcome!=='WITHHELD_AFTER_CANCELLATION'||service.installedResult?.outcome!=='INSTALLED'||
    service.installedResult?.previousCompletedAttemptId!==service.cancelledResult?.attemptId||service.installedResult?.resultingGeneration!==2||
    service.serviceSurface?.inspection?.includes('signSessionStatement')||service.serviceSurface?.signerControl?.includes('signSessionStatement'))
    report.phases.push({name:'inspection-service-completeness',result:'FAIL'});
}catch{report.phases.push({name:'inspection-service-evidence-invalid',result:'FAIL'});}
try{
  const managed=JSON.parse(readFileSync(join(output,'MANAGED-INSPECTION-NATIVE-RESULT-v309.json')));
  const flags=['managedFactoryExecuted','completedChainObserved','sameInspectionPortReused',
    'actualConnectionHeldAfterDeadline','deadlineDidNotDrain','closeWaitedForConnectionRelease',
    'postCloseProviderWorkRefused','actualConnectionReleasedBeforeCompletion',
    'closeWaitedForReplacementAssessment','authorityUnaffectedObserved','terminalCompletionObserved'];
  if(managed.scenarioCount!==6||managed.scenarios.length!==6||managed.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>managed[k]!==true)||managed.installedGeneration!==2||
    managed.closedReplacementResult?.outcome!=='WITHHELD_AFTER_CLOSE'||
    managed.closedReplacementResult?.resultingGeneration!==1||
    [managed.closedStatus,managed.candidateClosedStatus].some(x=>x?.state!=='CLOSED'||
      x.inFlightInspections!==0||x.readerCancellationsInFlight!==0||x.signer?.backendState!=='STOPPED'||
      x.signer?.candidateChecksInFlight!==0||x.signer?.inFlight!==0)||
    managed.serviceSurface?.inspection?.includes('close')||
    managed.serviceSurface?.control?.includes('signSessionStatement'))
    report.phases.push({name:'managed-inspection-service-completeness',result:'FAIL'});
}catch{report.phases.push({name:'managed-inspection-service-evidence-invalid',result:'FAIL'});}
try{
  const host=JSON.parse(readFileSync(join(output,'HOST-LIFECYCLE-NATIVE-RESULT-v310.json')));
  const flags=['hostFactoryExecuted','httpToSqlChainExecuted','httpDeadlineBeforeActualRelease',
    'newWorkRefusedBeforeProviders','actualHttpListenerStopped','resourceReleaseWithheldWhileDrainPending',
    'serviceClosedBeforeResourceRelease','actualResourceConnectionReleased','singleReleaseObserved',
    'stopFailureHeld','disposalSkippedAfterStopFailure','releaseFailureHeld','partialResourceEffectObserved',
    'noAutomaticRetryObserved','authorityUnaffectedObserved'];
  if(host.scenarioCount!==6||host.scenarios.length!==6||host.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>host[k]!==true)||host.loopbackHttpTransport!==true||host.productionHostBridgeImplemented!==false||
    host.transportTlsVerified!==false||host.closedStatus?.state!=='CLOSED'||
    ['httpAdmissionStop','serviceDrain','hostResourceRelease'].some(k=>host.closedStatus?.[k]!=='COMPLETED')||
    host.stopFailureStatus?.state!=='HELD'||host.stopFailureStatus?.hostResourceRelease!=='NOT_STARTED'||
    host.releaseFailureStatus?.state!=='HELD'||host.releaseFailureStatus?.hostResourceRelease!=='NOT_CONFIRMED'||
    host.serviceClosedStatus?.state!=='CLOSED'||host.serviceClosedStatus?.inFlightInspections!==0||
    host.serviceClosedStatus?.readerCancellationsInFlight!==0||host.serviceClosedStatus?.signer?.inFlight!==0||
    host.serviceClosedStatus?.signer?.candidateChecksInFlight!==0||host.serviceClosedStatus?.signer?.backendState!=='STOPPED'||
    host.hostSurface?.inspection?.includes('close')||host.hostSurface?.control?.includes('signSessionStatement')||
    JSON.stringify(host.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'inspection-host-lifecycle-completeness',result:'FAIL'});
}catch{report.phases.push({name:'inspection-host-lifecycle-evidence-invalid',result:'FAIL'});}
try{
  const https=JSON.parse(readFileSync(join(output,'DIRECT-HTTPS-NATIVE-RESULT-v311.json')));
  const flags=['localTlsVerified','directHttpsBridgeExecuted','completedSqlCryptoChain','contextHasNoAuthenticationClaim',
    'noContextAndMissingSessionRefused','ambiguousTransportRefusedBeforeAuthentication','legacyTlsRejected',
    'peerAbortPropagated','pendingContextRetainedAfterPeerClose','realProviderSettlementObserved',
    'httpDeadlineBeforeActualRelease','contextRetainedAfterHttpTimeout','composedShutdownExecuted',
    'releaseAfterServiceDrain','authorityUnaffectedObserved','noCredentialInStatus'];
  if(https.scenarioCount!==6||https.scenarios.length!==6||https.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>https[k]!==true)||https.loopbackHttpsTransport!==true||https.syntheticSessionSource!==true||
    https.realIdpVerified!==false||https.remoteTlsVerified!==false||https.closedBridgeStatus?.state!=='CLOSED'||
    https.closedBridgeStatus?.inFlightTransport!==0||https.closedServiceStatus?.inFlightInspections!==0||
    https.closedServiceStatus?.readerCancellationsInFlight!==0||https.closedServiceStatus?.signer?.backendState!=='STOPPED'||
    https.closedServiceStatus?.signer?.inFlight!==0||https.closedServiceStatus?.signer?.candidateChecksInFlight!==0||
    JSON.stringify(https.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'direct-https-bridge-completeness',result:'FAIL'});
}catch{report.phases.push({name:'direct-https-bridge-evidence-invalid',result:'FAIL'});}
try{
  const lookup=JSON.parse(readFileSync(join(output,'EXISTING-SESSION-LOOKUP-NATIVE-RESULT-v312.json')));
  const flags=['localTlsVerified','existingSessionAdapterExecuted','completeSqlCryptoChain','scopedDigestOnly',
    'invalidContextCookieRefusedBeforeStore','unknownAndRevokedSessionRefused','changedRevisionRefused',
    'freshRequestAcceptedCurrentRecord','realLookupRetainedAfterTimeout','actualLookupDrainObserved',
    'composedShutdownExecuted','authorityUnaffectedObserved','noRawCredentialOrDigestInStatus'];
  if(lookup.scenarioCount!==6||lookup.scenarios.length!==6||lookup.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>lookup[k]!==true)||lookup.lookupStatus?.inFlightLookups!==0||
    lookup.lookupStatus?.sessionIssuance!==false||lookup.lookupStatus?.realIdpVerified!==false||
    lookup.realIdpVerified!==false||lookup.remoteTlsVerified!==false||
    lookup.closedServiceStatus?.state!=='CLOSED'||lookup.closedServiceStatus?.inFlightInspections!==0||
    lookup.closedServiceStatus?.readerCancellationsInFlight!==0||lookup.closedServiceStatus?.signer?.backendState!=='STOPPED'||
    lookup.closedServiceStatus?.signer?.inFlight!==0||lookup.closedServiceStatus?.signer?.candidateChecksInFlight!==0||
    lookup.closedBridgeStatus?.state!=='CLOSED'||lookup.closedBridgeStatus?.inFlightTransport!==0||
    JSON.stringify(lookup.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'existing-session-lookup-completeness',result:'FAIL'});
}catch{report.phases.push({name:'existing-session-lookup-evidence-invalid',result:'FAIL'});}
try{
  const source=JSON.parse(readFileSync(join(output,'POSTGRES-SESSION-SOURCE-NATIVE-RESULT-v313.json')));
  const flags=['localTlsVerified','postgresSessionSourceExecuted','completeSqlCryptoChain',
    'beforeAndAfterSecurityQueriesObserved','scopedDigestOnly','actualUnsafeReaderRefused','disabledRlsRefused',
    'publicGrantRefused','unsafeSourceRefusedBeforeData','environmentChangeAfterReadRefused','freshSafeReaderRecovered',
    'releaseFailureWithheld','noProviderDiagnosticInResponse','realReaderRetainedAfterTimeout',
    'actualReaderReleaseObserved','composedShutdownExecuted','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noRawCredentialOrDigestInStatus'];
  if(source.scenarioCount!==6||source.scenarios.length!==6||source.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>source[k]!==true)||source.distinctSessionReaderBackendPids?.length!==4||
    new Set(source.distinctSessionReaderBackendPids).size!==4||source.sourceStatus?.inFlightLookups!==0||
    source.sourceStatus?.activeDatabaseReads!==0||source.sourceStatus?.readMode!=='READ_COMMITTED_READ_ONLY'||
    source.sourceStatus?.sessionIssuance!==false||source.sourceStatus?.realIdpVerified!==false||
    source.realIdpVerified!==false||source.remoteTlsVerified!==false||source.authorization!=='NONE'||source.acceptance!=='HOLD'||
    source.productionReady!==false||source.closedServiceStatus?.state!=='CLOSED'||
    source.closedServiceStatus?.inFlightInspections!==0||source.closedServiceStatus?.readerCancellationsInFlight!==0||
    source.closedServiceStatus?.signer?.backendState!=='STOPPED'||source.closedServiceStatus?.signer?.inFlight!==0||
    source.closedServiceStatus?.signer?.candidateChecksInFlight!==0||
    source.closedBridgeStatus?.state!=='CLOSED'||source.closedBridgeStatus?.inFlightTransport!==0||
    JSON.stringify(source.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'postgres-session-source-completeness',result:'FAIL'});
}catch{report.phases.push({name:'postgres-session-source-evidence-invalid',result:'FAIL'});}
try{
  const drain=JSON.parse(readFileSync(join(output,'DRAINABLE-POSTGRES-SOURCE-NATIVE-RESULT-v314.json')));
  const flags=['localTlsVerified','drainablePostgresSourceExecuted','completeSqlCryptoChain','scopedDigestOnly',
    'idleCloseTerminal','closedSourceRefusedBeforeProviders','separateLifetimeUnaffected','pendingAcquisitionDrainObserved',
    'pendingSessionWithheldAfterClose','releaseErrorDrainObserved','realBackendReleaseObserved',
    'realReaderRetainedAfterTimeout','composedSourceShutdownExecuted','sourceClosedBeforeResourceDisposal',
    'authorityUnaffectedObserved','projectionRecordUnchanged','noCredentialOrDigestInStatus'];
  const terminal=s=>s?.format==='rio-drainable-postgres-source-status-v314'&&s.state==='CLOSED'&&
    s.inFlightAuthentications===0&&s.inFlightLookups===0&&s.activeDatabaseReads===0&&
    s.readMode==='READ_COMMITTED_READ_ONLY'&&s.sessionIssuance===false&&s.realIdpVerified===false&&
    s.authorization==='NONE'&&s.acceptance==='HOLD'&&s.productionReady===false;
  if(drain.scenarioCount!==6||drain.scenarios.length!==6||drain.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>drain[k]!==true)||drain.retiredSourceStatuses?.length!==3||
    ![drain.sourceStatus,drain.acquisitionClosedStatus,drain.releaseErrorClosedStatus,...(drain.retiredSourceStatuses??[])].every(terminal)||
    drain.distinctSessionReaderBackendPids?.length!==4||new Set(drain.distinctSessionReaderBackendPids).size!==4||
    drain.realIdpVerified!==false||drain.remoteTlsVerified!==false||drain.authorization!=='NONE'||drain.acceptance!=='HOLD'||
    drain.productionReady!==false||drain.closedServiceStatus?.state!=='CLOSED'||
    drain.closedServiceStatus?.inFlightInspections!==0||drain.closedServiceStatus?.readerCancellationsInFlight!==0||
    drain.closedServiceStatus?.signer?.backendState!=='STOPPED'||drain.closedServiceStatus?.signer?.inFlight!==0||
    drain.closedServiceStatus?.signer?.candidateChecksInFlight!==0||
    drain.closedBridgeStatus?.state!=='CLOSED'||drain.closedBridgeStatus?.inFlightTransport!==0||
    JSON.stringify(drain.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'drainable-postgres-source-completeness',result:'FAIL'});
}catch{report.phases.push({name:'drainable-postgres-source-evidence-invalid',result:'FAIL'});}
try{
  const host=JSON.parse(readFileSync(join(output,'POSTGRES-INSPECTION-HOST-NATIVE-RESULT-v315.json')));
  const flags=['localTlsVerified','postgresInspectionHostFactoryExecuted','completeSqlCryptoChain',
    'privateContextAndSourceObserved','transportSessionGuardsPreserved','refusedBeforeProjectionAcquisition',
    'actualSharedRegistryReplacementObserved','sameTransportAfterReplacement','stopFailureWaitedActualDrain',
    'failedStopSkippedResourceDisposal','ownedAdmissionStoppedAfterExternalFailure','realReaderRetainedAfterTimeout',
    'aggregateCloseExecuted','sourceAndServiceClosedBeforeDisposal','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDigestInStatus'];
  const drained=s=>s?.source?.state==='CLOSED'&&s.source.inFlightAuthentications===0&&s.source.inFlightLookups===0&&
    s.source.activeDatabaseReads===0&&s.source.authorization==='NONE'&&s.source.acceptance==='HOLD'&&
    s.transport?.state==='CLOSED'&&s.transport.inFlightTransport===0&&s.service?.state==='CLOSED'&&
    s.service.inFlightInspections===0&&s.service.readerCancellationsInFlight===0&&s.service.signer?.backendState==='STOPPED'&&
    s.service.signer.inFlight===0&&s.service.signer.candidateChecksInFlight===0;
  if(host.scenarioCount!==6||host.scenarios.length!==6||host.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>host[k]!==true)||host.installedGeneration!==2||
    host.distinctSessionReaderBackendPids?.length!==4||new Set(host.distinctSessionReaderBackendPids).size!==4||
    host.realIdpVerified!==false||host.remoteTlsVerified!==false||host.authorization!=='NONE'||host.acceptance!=='HOLD'||
    host.productionReady!==false||!drained(host.closedStatus)||host.closedStatus?.state!=='CLOSED'||
    host.closedStatus?.host?.hostResourceRelease!=='COMPLETED'||host.closedStatus?.service?.signer?.generation!==2||
    !drained(host.stopFailureStatus)||host.stopFailureStatus?.state!=='HELD'||
    host.stopFailureStatus?.host?.hostResourceRelease!=='NOT_STARTED'||
    JSON.stringify(host.stopFailureStatus?.host?.issues)!==JSON.stringify(['HTTP_ADMISSION_STOP_NOT_CONFIRMED'])||
    JSON.stringify(host.portSurface?.transport)!==JSON.stringify(['handleIncoming'])||
    host.portSurface?.signerControl?.includes('close')||host.portSurface?.control?.includes('signSessionStatement')||
    JSON.stringify(host.shutdownOrder)!==JSON.stringify(['STOP_BEGIN','STOP_COMPLETED','RELEASE_BEGIN','RELEASE_COMPLETED']))
    report.phases.push({name:'postgres-inspection-host-completeness',result:'FAIL'});
}catch{report.phases.push({name:'postgres-inspection-host-evidence-invalid',result:'FAIL'});}
try{
  const server=JSON.parse(readFileSync(join(output,'LOOPBACK-HTTPS-SERVER-NATIVE-RESULT-v316.json')));
  const flags=['configurationSnapshotObserved','localTlsVerified','ownedLoopbackListenerExecuted','completeSqlCryptoChain',
    'literalLoopbackBindingObserved','legacyTlsRefused','connectAndUpgradeRefused','unsafeInputRefusedBeforeProjection',
    'occupiedPortRefused','failedStartupCleanupObserved','existingListenerUnaffected','rawAndIdleTlsTracked',
    'actualListenerStopObserved','nativeSocketCloseObserved','actualProviderHeldAfterSocketStop','realReaderReleaseObserved',
    'listenerClosedBeforeResourceDisposal','authorityUnaffectedObserved','projectionRecordUnchanged','noCredentialOrKeyInStatus'];
  const s=server.closedStatus,h=s?.host;
  if(server.scenarioCount!==6||server.scenarios.length!==6||server.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>server[k]!==true)||server.distinctSessionReaderBackendPids?.length!==4||
    new Set(server.distinctSessionReaderBackendPids).size!==4||server.realIdpVerified!==false||server.remoteTlsVerified!==false||
    server.authorization!=='NONE'||server.acceptance!=='HOLD'||server.productionReady!==false||
    s?.state!=='CLOSED'||s.listener?.state!=='STOPPED'||s.listener?.binding!=='LOOPBACK_ONLY'||
    s.listener?.address!=='127.0.0.1'||s.listener?.activeNetworkConnections!==0||s.listener?.errorObserved!==false||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.state!=='CLOSED'||
    h.source?.inFlightAuthentications!==0||h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||
    h.transport?.state!=='CLOSED'||h.transport?.inFlightTransport!==0||h.service?.state!=='CLOSED'||
    h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    server.portSurface?.control?.includes('handleIncoming')||server.portSurface?.signerControl?.includes('close'))
    report.phases.push({name:'loopback-https-server-completeness',result:'FAIL'});
}catch{report.phases.push({name:'loopback-https-server-evidence-invalid',result:'FAIL'});}
try{
  const fault=JSON.parse(readFileSync(join(output,'LISTENER-FAILURE-NATIVE-RESULT-v317.json')));
  const flags=['localTlsVerified','faultAwareRuntimeExecuted','completeSqlCryptoChain','invalidSignalsRefused',
    'refusedBeforeProviderWork','automaticCloseFromHostReportObserved','firstReportRetained',
    'realProviderHeldAfterAutomaticSocketStop','listenerAndSocketDrainObserved','freshRuntimeScopeObserved',
    'staleRuntimeReportRefused','closedLifetimeRejectsReports','lateReportDuringCloseRetained',
    'actualHostResourceReleaseObserved','authorityUnaffectedObserved','projectionRecordUnchanged','noCredentialOrDiagnosticInStatus'];
  const terminal=(s,id,phase)=>{
    const l=s?.listenerFailure,h=s?.host;
    return s?.state==='HELD'&&s.runtimeId===id&&s.listener?.state==='STOPPED'&&s.listener.activeNetworkConnections===0&&
      s.listener.errorObserved===true&&l?.sealed===true&&l.closeRequestThrew===false&&l.report?.runtimeId===id&&
      l.report.source==='TRUSTED_HOST_REPORT'&&l.report.phase===phase&&
      JSON.stringify(s.listenerIssues)===JSON.stringify(['HTTPS_LISTENER_ERROR_OBSERVED'])&&h?.state==='CLOSED'&&
      h.host?.hostResourceRelease==='COMPLETED'&&h.source?.state==='CLOSED'&&h.source.inFlightAuthentications===0&&
      h.source.inFlightLookups===0&&h.source.activeDatabaseReads===0&&h.transport?.state==='CLOSED'&&
      h.transport.inFlightTransport===0&&h.service?.state==='CLOSED'&&h.service.inFlightInspections===0&&
      h.service.readerCancellationsInFlight===0&&h.service.signer?.backendState==='STOPPED'&&
      h.service.signer.inFlight===0&&h.service.signer.candidateChecksInFlight===0;
  };
  if(fault.scenarioCount!==6||fault.scenarios.length!==6||fault.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>fault[k]!==true)||fault.trustedHostFaultSignalUsed!==true||fault.nativeOsListenerFaultInduced!==false||
    fault.runtimeIds?.length!==2||new Set(fault.runtimeIds).size!==2||
    fault.disposedHostResourcePids?.length!==2||new Set(fault.disposedHostResourcePids).size!==2||
    !terminal(fault.firstClosedStatus,fault.runtimeIds?.[0],'LISTENING')||
    !terminal(fault.secondClosedStatus,fault.runtimeIds?.[1],'STOPPED')||
    fault.distinctSessionReaderBackendPids?.length!==4||new Set(fault.distinctSessionReaderBackendPids).size!==4||
    fault.realIdpVerified!==false||fault.remoteTlsVerified!==false||fault.authorization!=='NONE'||fault.acceptance!=='HOLD'||
    fault.productionReady!==false||!fault.portSurface?.control?.includes('reportListenerFailure')||
    fault.portSurface?.signerControl?.includes('close'))
    report.phases.push({name:'listener-failure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'listener-failure-evidence-invalid',result:'FAIL'});}
try{
  const start=JSON.parse(readFileSync(join(output,'LOOPBACK-STARTUP-NATIVE-RESULT-v318.json')));
  const flags=['controllerAvailableDuringAssessment','actualRegistryBackendHeld','noListenerBeforeAssessment',
    'managementRefusedBeforeReady','cancellationBeforeBindObserved','closeWaitedActualAssessment',
    'cancelledHostDisposedAfterDrain','failedReadyResolved','failedStartupNeverBound','unassembledCallerResourcesNotDisposed',
    'fixedFailureWithoutDiagnostic','successfulReadyObserved','localTlsVerified','completeSqlCryptoChain',
    'readyResultRemainsStartedAfterRuntimeFault','runtimeFaultDrainPreserved','actualProviderHeldAfterSocketStop',
    'authorityUnaffectedObserved','projectionRecordUnchanged','noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const c=start.cancelledStatus,f=start.failedStatus,s=start.startedClosedStatus,h=s?.host;
  if(start.scenarioCount!==6||start.scenarios.length!==6||start.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>start[k]!==true)||start.runtimeIds?.length!==3||new Set(start.runtimeIds).size!==3||
    start.cancelledReady?.outcome!=='CANCELLED'||start.cancelledReady?.cleanupState!=='CLOSED'||
    c?.state!=='CLOSED'||c.startup?.inFlight!==0||c.listener?.everListened!==false||c.listener?.state!=='STOPPED'||
    c.host?.state!=='CLOSED'||c.host?.service?.signer?.backendState!=='STOPPED'||
    start.failedReady?.outcome!=='FAILED'||start.failedReady?.cleanupState!=='NOT_ASSEMBLED'||
    f?.state!=='HELD'||f.startup?.failureObserved!==true||f.startup?.inFlight!==0||f.listener?.everListened!==false||f.host!==null||
    start.startedReady?.outcome!=='STARTED'||start.startedReady?.cleanupState!=='NOT_REQUESTED'||
    s?.state!=='HELD'||s.startup?.outcome!=='STARTED'||s.startup?.inFlight!==0||s.startup?.failureObserved!==false||
    s.listener?.state!=='STOPPED'||s.listener?.everListened!==true||s.listener?.activeNetworkConnections!==0||
    s.listenerFailure?.sealed!==true||s.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.state!=='CLOSED'||
    h.source?.inFlightAuthentications!==0||h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||
    h.transport?.inFlightTransport!==0||h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    start.disposedHostResourcePids?.length!==2||new Set(start.disposedHostResourcePids).size!==2||
    start.distinctSessionReaderBackendPids?.length!==4||new Set(start.distinctSessionReaderBackendPids).size!==4||
    start.realIdpVerified!==false||start.remoteTlsVerified!==false||start.authorization!=='NONE'||start.acceptance!=='HOLD'||
    start.productionReady!==false||start.nativeOsListenerFaultInduced!==false||
    !start.portSurface?.control?.includes('close')||start.portSurface?.signerControl?.includes('close'))
    report.phases.push({name:'loopback-startup-completeness',result:'FAIL'});
}catch{report.phases.push({name:'loopback-startup-evidence-invalid',result:'FAIL'});}
try{
  const stop=JSON.parse(readFileSync(join(output,'COOPERATIVE-ISSUER-STOP-NATIVE-RESULT-v319.json')));
  const flags=['scopedInitialSignalObserved','actualInitialRegistryBackendHeld','noListenerDuringAssessment',
    'abortDeliveredBeforeCleanup','stopWaitedActualInitialCleanup','cooperativeCancellationObserved',
    'unrelatedErrorNotMasked','ignoredAbortLateFactsWithheld','localTlsVerified','completeSqlCryptoChain',
    'runtimePurposeObserved','oneSignalPerLifetimeObserved','runtimeAbortDelivered','runtimeStopWaitedActualCallback',
    'readyRemainsHistorical','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cancelled=(s,disposition)=>s?.state==='CLOSED'&&s.host===null&&s.listener?.everListened===false&&
    s.listener.state==='STOPPED'&&s.startup?.inFlight===0&&s.startup.failureObserved===false&&
    s.issuerReads?.stopRequested===true&&s.issuerReads.readsInFlight===0&&
    s.issuerReads.initialCancellationDisposition===disposition&&s.issuerReads.initialCallbackFailed===false;
  const e=stop.errorStatus,s=stop.startedClosedStatus,h=s?.host;
  if(stop.scenarioCount!==6||stop.scenarios.length!==6||stop.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>stop[k]!==true)||!cancelled(stop.cooperativeStatus,'ABORT_ACKNOWLEDGED')||
    !cancelled(stop.ignoredStatus,'RESULT_WITHHELD_AFTER_STOP')||
    stop.cooperativeReady?.outcome!=='CANCELLED'||stop.ignoredReady?.outcome!=='CANCELLED'||
    stop.cooperativeReady?.cleanupState!=='NOT_ASSEMBLED'||stop.ignoredReady?.cleanupState!=='NOT_ASSEMBLED'||
    stop.errorReady?.outcome!=='FAILED'||e?.state!=='HELD'||e.startup?.failureObserved!==true||
    e.issuerReads?.initialCallbackFailed!==true||e.issuerReads?.initialCancellationSettled!==false||
    stop.startedReady?.outcome!=='STARTED'||s?.state!=='HELD'||s.startup?.outcome!=='STARTED'||
    s.startup?.inFlight!==0||s.issuerReads?.readsInFlight!==0||s.issuerReads?.runtimeAbortAcknowledged!==true||
    s.issuerReads?.runtimeCallbackFailed!==false||s.listener?.state!=='STOPPED'||s.listener?.activeNetworkConnections!==0||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.inFlightAuthentications!==0||
    h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||h.transport?.inFlightTransport!==0||
    h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    stop.runtimeIds?.length!==4||new Set(stop.runtimeIds).size!==4||stop.disposedHostResourcePids?.length!==1||
    stop.fixtureDisposedUnassembledResourcePids?.length!==3||
    stop.distinctSessionReaderBackendPids?.length!==4||new Set(stop.distinctSessionReaderBackendPids).size!==4||
    stop.realIdpVerified!==false||stop.remoteTlsVerified!==false||stop.nativeOsListenerFaultInduced!==false||
    stop.authorization!=='NONE'||stop.acceptance!=='HOLD'||stop.productionReady!==false)
    report.phases.push({name:'cooperative-issuer-stop-completeness',result:'FAIL'});
}catch{report.phases.push({name:'cooperative-issuer-stop-evidence-invalid',result:'FAIL'});}
try{
  const bind=JSON.parse(readFileSync(join(output,'LISTENER-BIND-OUTCOME-NATIVE-RESULT-v320.json')));
  const flags=['realPortConflictObserved','fixedAddressInUseIssueObserved','failedBindWaitedResourceDisposal',
    'closeDidNotMaskBindFailure','failedReadyAfterActualCleanup','localTlsVerified','completeSqlCryptoChain',
    'boundReadyObserved','freshBindScopeObserved','boundHistorySeparateFromListenerState','closeWaitedActualSqlRelease',
    'healthyClosePreserved','preBindCancellationNotAttempted','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const f=bind.failedStatus,s=bind.startedClosedStatus,c=bind.cancelledStatus,h=s?.host;
  if(bind.scenarioCount!==6||bind.scenarios.length!==6||bind.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>bind[k]!==true)||bind.nativePortConflictInduced!==true||
    bind.failedReady?.outcome!=='FAILED'||bind.failedReady?.cleanupState!=='CLOSED'||
    bind.failedReady?.binding?.state!=='FAILED'||bind.failedReady?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||
    f?.state!=='HELD'||f.binding?.state!=='FAILED'||f.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||
    f.binding?.closeRequestedAtOutcome!==false||f.listener?.everListened!==false||f.host?.state!=='CLOSED'||
    f.startup?.inFlight!==0||f.host?.host?.hostResourceRelease!=='COMPLETED'||
    bind.startedReady?.outcome!=='STARTED'||bind.startedReady?.binding?.state!=='BOUND'||
    s?.state!=='CLOSED'||s.binding?.state!=='BOUND'||s.binding?.issue!==null||s.binding?.closeRequestedAtOutcome!==false||
    s.listener?.state!=='STOPPED'||s.listener?.everListened!==true||s.listener?.activeNetworkConnections!==0||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.inFlightAuthentications!==0||
    h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||h.transport?.inFlightTransport!==0||
    h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    bind.cancelledReady?.outcome!=='CANCELLED'||bind.cancelledReady?.cleanupState!=='NOT_ASSEMBLED'||
    c?.state!=='CLOSED'||c.binding?.state!=='NOT_ATTEMPTED'||c.binding?.issue!==null||c.host!==null||
    c.listener?.everListened!==false||c.startup?.inFlight!==0||
    bind.runtimeIds?.length!==3||new Set(bind.runtimeIds).size!==3||bind.disposedHostResourcePids?.length!==2||
    bind.fixtureDisposedUnassembledResourcePids?.length!==1||
    bind.distinctSessionReaderBackendPids?.length!==4||new Set(bind.distinctSessionReaderBackendPids).size!==4||
    bind.realIdpVerified!==false||bind.remoteTlsVerified!==false||bind.nativeOsListenerFaultInduced!==false||
    bind.authorization!=='NONE'||bind.acceptance!=='HOLD'||bind.productionReady!==false)
    report.phases.push({name:'listener-bind-outcome-completeness',result:'FAIL'});
}catch{report.phases.push({name:'listener-bind-outcome-evidence-invalid',result:'FAIL'});}
try{
  const deadline=JSON.parse(readFileSync(join(output,'STARTUP-DEADLINE-NATIVE-RESULT-v321.json')));
  const flags=['realDeadlineObserved','deadlineVisibleBeforeProviderSettlement','actualRegistryBackendHeldAfterDeadline',
    'noPrematureReadiness','timeoutWaitedActualCleanup','failureNotMaskedByDeadline','ownerStopDisarmedBudget',
    'ownerStopStillWaitedCleanup','localTlsVerified','completeSqlCryptoChain','timelyReadyDisarmedBudget',
    'runtimeDrainUnaffectedByStartupBudget','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const t=deadline.timeoutStatus,f=deadline.failedStatus,o=deadline.ownerStatus,s=deadline.startedClosedStatus,h=s?.runtime?.host;
  if(deadline.scenarioCount!==6||deadline.scenarios.length!==6||deadline.scenarios.some(x=>x.result!=='PASS')||
    flags.some(k=>deadline[k]!==true)||deadline.timeoutReady?.outcome!=='TIMED_OUT'||
    deadline.timeoutReady?.underlyingOutcome!=='CANCELLED'||deadline.timeoutReady?.cleanupState!=='NOT_ASSEMBLED'||
    t?.state!=='HELD'||t.deadline?.state!=='EXCEEDED'||t.deadline?.observedElapsedMs<t.deadline?.timeoutMs||
    t.runtime?.startup?.inFlight!==0||t.runtime?.issuerReads?.readsInFlight!==0||t.runtime?.listener?.everListened!==false||
    deadline.failedReady?.outcome!=='FAILED'||deadline.failedReady?.underlyingOutcome!=='FAILED'||
    f?.state!=='HELD'||f.deadline?.exceeded!==true||f.runtime?.startup?.failureObserved!==true||
    deadline.ownerReady?.outcome!=='CANCELLED'||o?.state!=='CLOSED'||o.deadline?.state!=='OWNER_STOPPED'||o.deadline?.exceeded!==false||
    deadline.startedReady?.outcome!=='STARTED'||deadline.startedReady?.deadline?.state!=='SETTLED_WITHIN_BUDGET'||
    s?.state!=='CLOSED'||s.deadline?.state!=='SETTLED_WITHIN_BUDGET'||s.deadline?.exceeded!==false||
    s.runtime?.listener?.state!=='STOPPED'||s.runtime?.listener?.activeNetworkConnections!==0||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.inFlightAuthentications!==0||
    h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||h.transport?.inFlightTransport!==0||
    h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    [t,f,o,s].some(x=>x?.readyResultAvailable!==true||x.closeCompletionConfirmed!==true)||
    deadline.runtimeIds?.length!==4||new Set(deadline.runtimeIds).size!==4||deadline.disposedHostResourcePids?.length!==1||
    deadline.fixtureDisposedUnassembledResourcePids?.length!==3||
    deadline.distinctSessionReaderBackendPids?.length!==4||new Set(deadline.distinctSessionReaderBackendPids).size!==4||
    deadline.realIdpVerified!==false||deadline.remoteTlsVerified!==false||deadline.nativeOsListenerFaultInduced!==false||
    deadline.authorization!=='NONE'||deadline.acceptance!=='HOLD'||deadline.productionReady!==false)
    report.phases.push({name:'startup-deadline-completeness',result:'FAIL'});
}catch{report.phases.push({name:'startup-deadline-evidence-invalid',result:'FAIL'});}
try{
  const stop=JSON.parse(readFileSync(join(output,'STOP-BUDGET-NATIVE-RESULT-v322.json')));
  const flags=['autoStopBudgetArmedBeforeAbort','providerOverdueRetainedBackend','overdueDidNotComplete',
    'actualProviderSettlementRequired','failurePriorityPreserved','unassembledOwnershipPreserved','localTlsVerified',
    'completeSqlCryptoChain','sqlAndResourceReleaseBothAwaited','budgetNotResetAcrossStages','historicalReadyPreserved',
    'timelyStopSettled','authorityUnaffectedObserved','projectionRecordUnchanged','noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const p=stop.providerOverdueStatus,q=stop.sqlOverdueStatus,u=stop.resourceOverdueStatus;
  const t=stop.timeoutStatus,f=stop.failedStatus,s=stop.startedClosedStatus,v=stop.timelyStatus,h=s?.runtime?.host;
  const pending=x=>x?.state==='STOPPING'&&x.closeCompletionConfirmed===false&&x.stopBudget?.state==='OVERDUE'&&
    x.stopBudget?.exceeded===true&&x.stopBudget?.settlementObserved===false&&x.stopBudget?.overdueAtElapsedMs>=100;
  const settled=x=>x?.state==='HELD'&&x.readyResultAvailable===true&&x.closeCompletionConfirmed===true&&
    x.stopBudget?.state==='SETTLED_OVERDUE'&&x.stopBudget?.settlementObserved===true&&x.stopBudget?.exceeded===true&&
    x.stopBudget?.issue==='HTTPS_STOP_BUDGET_EXCEEDED'&&x.stopBudget?.settledAtElapsedMs>=x.stopBudget?.overdueAtElapsedMs;
  if(stop.scenarioCount!==6||stop.scenarios.length!==6||stop.scenarios.some(x=>x.result!=='PASS')||flags.some(k=>stop[k]!==true)||
    ![p,q,u].every(pending)||p.readyResultAvailable!==false||p.runtime?.issuerReads?.initialReadsInFlight!==1||
    q.runtime?.host?.source?.activeDatabaseReads!==1||q.runtime?.host?.host?.hostResourceRelease!=='NOT_STARTED'||
    u.runtime?.host?.host?.hostResourceRelease!=='PENDING'||q.stopBudget.overdueAtElapsedMs!==u.stopBudget.overdueAtElapsedMs||
    ![t,f,s].every(settled)||stop.timeoutReady?.outcome!=='TIMED_OUT'||stop.timeoutReady?.underlyingOutcome!=='CANCELLED'||
    stop.failedReady?.outcome!=='FAILED'||stop.failedReady?.underlyingOutcome!=='FAILED'||
    f.runtime?.issuerReads?.initialCallbackFailed!==true||f.deadline?.state!=='OWNER_STOPPED'||
    stop.startedReady?.outcome!=='STARTED'||s.deadline?.state!=='SETTLED_WITHIN_BUDGET'||
    stop.timelyReady?.outcome!=='STARTED'||v?.state!=='CLOSED'||v.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
    v.stopBudget?.exceeded!==false||v.stopBudget?.issue!==null||v.stopBudget?.settlementObserved!==true||
    v.closeCompletionConfirmed!==true||[t,f,s,v].some(x=>x.runtime?.startup?.inFlight!==0||
      x.runtime?.issuerReads?.readsInFlight!==0||x.runtime?.listener?.activeNetworkConnections!==0||
      x.runtime?.listener?.state!=='STOPPED'||x.stopBudget?.runtimeId!==x.runtimeId)||
    h?.state!=='CLOSED'||h.host?.hostResourceRelease!=='COMPLETED'||h.source?.inFlightAuthentications!==0||
    h.source?.inFlightLookups!==0||h.source?.activeDatabaseReads!==0||h.transport?.inFlightTransport!==0||
    h.service?.inFlightInspections!==0||h.service?.readerCancellationsInFlight!==0||
    h.service?.signer?.backendState!=='STOPPED'||h.service?.signer?.inFlight!==0||h.service?.signer?.candidateChecksInFlight!==0||
    stop.runtimeIds?.length!==4||new Set(stop.runtimeIds).size!==4||stop.disposedHostResourcePids?.length!==2||
    stop.fixtureDisposedUnassembledResourcePids?.length!==2||stop.distinctSessionReaderBackendPids?.length!==4||
    new Set(stop.distinctSessionReaderBackendPids).size!==4||stop.realIdpVerified!==false||stop.remoteTlsVerified!==false||
    stop.nativeOsListenerFaultInduced!==false||stop.nativePortConflictInduced!==false||
    stop.authorization!=='NONE'||stop.acceptance!=='HOLD'||stop.productionReady!==false)
    report.phases.push({name:'stop-budget-completeness',result:'FAIL'});
}catch{report.phases.push({name:'stop-budget-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'STOP-OBSERVATION-NATIVE-RESULT-v323.json')));
  const flags=['autoBindFailureObservedBeforeOwner','actualOccupiedPortObserved','pendingResourceKeptReadyPending',
    'internalCauseRetainedAfterOwner','bindCleanupActuallySettled','localTlsVerified','completeSqlCryptoChain',
    'trustedFaultObservedBeforeOwner','actualSqlHeldAfterFault','faultHistoryRetained','sqlAndResourceActuallySettled',
    'historicalReadyPreserved','normalOwnerCauseObserved','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const b=x.bindPendingStatus,f=x.faultSqlPendingStatus,u=x.faultResourcePendingStatus;
  const e=x.bindClosedStatus,g=x.faultClosedStatus,t=x.timelyStatus;
  const scoped=(s,source)=>s?.stopInitiation?.runtimeId===s?.runtimeId&&s?.stopInitiation?.source===source&&
    s.runtime?.stopInitiation?.source===source&&s.runtime?.stopInitiation?.observedAtMonotonicMs===s.stopInitiation.observedAtMonotonicMs;
  const pending=s=>s?.state==='STOPPING'&&s.closeCompletionConfirmed===false&&s.stopBudget?.state==='OVERDUE'&&
    s.stopBudget?.settlementObserved===false&&s.stopBudget?.overdueAtElapsedMs>=100;
  const terminal=s=>s?.readyResultAvailable===true&&s.closeCompletionConfirmed===true&&s.stopBudget?.settlementObserved===true&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0&&
    s.runtime?.host?.host?.hostResourceRelease==='COMPLETED';
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    ![b,f,u].every(pending)||b.ownerStopRequested!==false||f.ownerStopRequested!==false||b.readyResultAvailable!==false||
    !scoped(b,'STARTUP_FAILURE')||!scoped(e,'STARTUP_FAILURE')||b.stopInitiation.phase!=='BINDING_LISTENER'||
    b.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||b.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.bindReady?.outcome!=='FAILED'||x.bindReady?.underlyingOutcome!=='FAILED'||e?.state!=='HELD'||
    !scoped(f,'LISTENER_FAILURE')||!scoped(u,'LISTENER_FAILURE')||!scoped(g,'LISTENER_FAILURE')||
    f.stopInitiation.phase!=='SETTLED'||f.runtime?.host?.source?.activeDatabaseReads!==1||
    f.runtime?.host?.host?.hostResourceRelease!=='NOT_STARTED'||u.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    f.stopBudget.overdueAtElapsedMs!==u.stopBudget.overdueAtElapsedMs||
    x.startedReady?.outcome!=='STARTED'||g?.state!=='HELD'||g.runtime?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    !scoped(t,'OWNER_CLOSE')||x.timelyReady?.outcome!=='STARTED'||t?.state!=='CLOSED'||
    t.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||t.stopBudget?.exceeded!==false||
    ![e,g,t].every(terminal)||[e,g].some(s=>s.stopBudget?.state!=='SETTLED_OVERDUE'||s.stopBudget?.exceeded!==true)||
    x.runtimeIds?.length!==3||new Set(x.runtimeIds).size!==3||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedUnassembledResourcePids?.length!==0||x.distinctSessionReaderBackendPids?.length!==4||
    new Set(x.distinctSessionReaderBackendPids).size!==4||x.trustedHostFaultSignalUsed!==true||
    x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'stop-observation-completeness',result:'FAIL'});
}catch{report.phases.push({name:'stop-observation-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-ASSESSMENT-NATIVE-RESULT-v324.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','cleanClosureConfirmed','beforeReleaseFailureVisible',
    'failedBackendStillLive','noAutomaticDisposalRetry','fixtureCleanupDidNotRewriteAssessment','afterReleaseFailureConservative',
    'physicalDisconnectNotPromoted','unassembledCallerResourcesExcluded','providerCleanupActuallyAwaited',
    'operationalHoldSeparatedFromDrain','autoFaultAssessmentAvailable','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const c=x.cleanStatus,b=x.beforeFailureStatus,a=x.afterFailureStatus,n=x.cancelledStatus,f=x.faultStatus;
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.runtimeId===s.runtimeId&&s.closureAssessment?.barriersSettled===true&&
    s.closureAssessment?.physicalResourceVerification==='NOT_PROVIDED'&&
    s.closureAssessment?.resourceScope==='REGISTERED_HOST_RESOURCES_ONLY'&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    ![c,b,a,n,f].every(bound)||c?.state!=='CLOSED'||c.closureAssessment?.drain!=='CONFIRMED'||
    c.closureAssessment?.registeredResourceRelease!=='CALLBACK_CONFIRMED'||
    [b,a].some(s=>s?.state!=='HELD'||s.closureAssessment?.drain!=='NOT_CONFIRMED'||
      s.closureAssessment?.registeredResourceRelease!=='NOT_CONFIRMED'||
      !s.closureAssessment?.issues?.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED')||
      s.runtime?.host?.host?.hostResourceRelease!=='NOT_CONFIRMED')||
    x.cleanReady?.outcome!=='STARTED'||x.beforeFailureReady?.outcome!=='STARTED'||x.afterFailureReady?.outcome!=='STARTED'||
    x.cancelledReady?.outcome!=='CANCELLED'||n?.runtime?.host!==null||n.closureAssessment?.drain!=='NOT_ASSEMBLED'||
    n.closureAssessment?.registeredResourceRelease!=='NOT_ASSEMBLED'||
    n.closureAssessment?.issues?.length!==1||n.closureAssessment?.issues?.[0]!=='UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE'||
    x.faultReady?.outcome!=='STARTED'||f?.state!=='HELD'||f.ownerStopRequested!==false||
    f.closureAssessment?.drain!=='CONFIRMED'||f.closureAssessment?.operationalState!=='HELD'||
    f.closureAssessment?.stopSource!=='LISTENER_FAILURE'||f.closureAssessment?.registeredResourceRelease!=='CALLBACK_CONFIRMED'||
    x.runtimeIds?.length!==5||new Set(x.runtimeIds).size!==5||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedResourcePids?.length!==2||x.callbackFailures!==2||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,1,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativeOsListenerFaultInduced!==false||x.nativePortConflictInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-assessment-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-assessment-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'OVERDUE-CLOSURE-NATIVE-RESULT-v325.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','liveResourcePendingAfterDeadline','noPrematureAssessment',
    'overdueFailureNotPromoted','noAutomaticDisposalRetry','manualCleanupDidNotRewrite','disconnectedBackendDidNotSettleCallback',
    'afterDisconnectFailureConservative','successfulLateDrainSeparatedFromHold','overdueUnassembledStillScoped',
    'providerCleanupActuallyAwaited','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const pending=[x.beforePendingStatus,x.afterPendingStatus,x.confirmedPendingStatus,x.unassembledPendingStatus];
  const ends=[x.beforeClosedStatus,x.afterClosedStatus,x.confirmedClosedStatus,x.cancelledClosedStatus];
  const waiting=s=>s?.state==='STOPPING'&&s.closeCompletionConfirmed===false&&s.closureAssessment===null&&
    s.stopBudget?.state==='OVERDUE'&&s.stopBudget?.settlementObserved===false&&s.stopBudget?.overdueAtElapsedMs>=100;
  const settled=(s,i)=>s?.state==='HELD'&&s.closeCompletionConfirmed===true&&s.stopBudget?.state==='SETTLED_OVERDUE'&&
    s.stopBudget?.exceeded===true&&s.stopBudget?.settlementObserved===true&&
    s.stopBudget?.overdueAtElapsedMs===pending[i]?.stopBudget?.overdueAtElapsedMs&&
    s.closureAssessment?.runtimeId===s.runtimeId&&s.closureAssessment?.barriersSettled===true&&
    s.closureAssessment?.stopBudgetState==='SETTLED_OVERDUE'&&s.closureAssessment?.operationalState==='HELD'&&
    s.closureAssessment?.physicalResourceVerification==='NOT_PROVIDED'&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !pending.every(waiting)||!ends.every(settled)||
    pending.slice(0,3).some(s=>s.runtime?.host?.host?.hostResourceRelease!=='PENDING')||
    pending[3].runtime?.host!==null||pending[3].runtime?.issuerReads?.initialReadsInFlight!==1||
    ends.slice(0,2).some(s=>s.closureAssessment?.drain!=='NOT_CONFIRMED'||
      s.closureAssessment?.registeredResourceRelease!=='NOT_CONFIRMED'||
      !s.closureAssessment?.issues?.includes('HOST_RESOURCE_RELEASE_NOT_CONFIRMED')||
      s.runtime?.host?.host?.hostResourceRelease!=='NOT_CONFIRMED')||
    ends[2].closureAssessment?.drain!=='CONFIRMED'||ends[2].closureAssessment?.registeredResourceRelease!=='CALLBACK_CONFIRMED'||
    ends[2].runtime?.state!=='CLOSED'||ends[2].runtime?.listenerFailure?.report!==null||
    ends[3].closureAssessment?.drain!=='NOT_ASSEMBLED'||ends[3].closureAssessment?.registeredResourceRelease!=='NOT_ASSEMBLED'||
    ends[3].closureAssessment?.issues?.[0]!=='UNASSEMBLED_CALLER_RESOURCES_OUTSIDE_SCOPE'||
    x.beforeReady?.outcome!=='STARTED'||x.afterReady?.outcome!=='STARTED'||x.confirmedReady?.outcome!=='STARTED'||
    x.cancelledReady?.outcome!=='CANCELLED'||x.runtimeIds?.length!==4||new Set(x.runtimeIds).size!==4||
    x.disposedHostResourcePids?.length!==2||x.fixtureDisposedResourcePids?.length!==2||x.callbackFailures!==2||
    JSON.stringify(x.resourceReleaseCalls)!=='[1,1,1,0]'||x.distinctSessionReaderBackendPids?.length!==4||
    new Set(x.distinctSessionReaderBackendPids).size!==4||x.trustedHostFaultSignalUsed!==false||
    x.nativeOsListenerFaultInduced!==false||x.nativePortConflictInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'overdue-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'overdue-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CONTEXT-BOUND-CLOSURE-NATIVE-RESULT-v326.json')));
  const flags=['autoBindFailureObservedBeforeOwner','actualOccupiedPortObserved','pendingResourceKeptReadyPending',
    'internalCauseRetainedAfterOwner','bindCleanupActuallySettled','localTlsVerified','completeSqlCryptoChain',
    'trustedFaultObservedBeforeOwner','actualSqlHeldAfterFault','faultHistoryRetained','sqlAndResourceActuallySettled',
    'historicalReadyPreserved','normalOwnerCauseObserved','bindStopContextBound','faultStopContextBound',
    'ownerStopContextBound','unassembledStopContextBound','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const b=x.bindClosedStatus,f=x.faultClosedStatus,t=x.timelyStatus,c=x.cancelledClosedStatus;
  const bound=s=>s?.readyResultAvailable===true&&s.closeCompletionConfirmed===true&&
    s.closureAssessment?.format==='rio-context-bound-closure-assessment-v326'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    JSON.stringify(s.stopInitiation)===JSON.stringify(s.runtime?.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    ![b,f,t,c].every(bound)||x.bindPendingStatus?.closureAssessment!==null||x.faultSqlPendingStatus?.closureAssessment!==null||
    b.stopInitiation?.source!=='STARTUP_FAILURE'||b.stopInitiation?.phase!=='BINDING_LISTENER'||
    f.stopInitiation?.source!=='LISTENER_FAILURE'||f.stopInitiation?.phase!=='SETTLED'||
    t.stopInitiation?.source!=='OWNER_CLOSE'||t.stopInitiation?.phase!=='SETTLED'||
    c.stopInitiation?.source!=='OWNER_CLOSE'||c.stopInitiation?.phase!=='ASSESSING_HOST'||
    [b,f,t].some(s=>s.closureAssessment?.drain!=='CONFIRMED'||s.closureAssessment?.registeredResourceRelease!=='CALLBACK_CONFIRMED')||
    x.bindReady?.outcome!=='FAILED'||b?.state!=='HELD'||x.startedReady?.outcome!=='STARTED'||f?.state!=='HELD'||
    x.timelyReady?.outcome!=='STARTED'||t?.state!=='CLOSED'||x.cancelledReady?.outcome!=='CANCELLED'||
    c?.state!=='CLOSED'||c.runtime?.host!==null||c.closureAssessment?.drain!=='NOT_ASSEMBLED'||
    c.closureAssessment?.registeredResourceRelease!=='NOT_ASSEMBLED'||
    x.runtimeIds?.length!==4||new Set(x.runtimeIds).size!==4||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedUnassembledResourcePids?.length!==1||x.distinctSessionReaderBackendPids?.length!==4||
    new Set(x.distinctSessionReaderBackendPids).size!==4||x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||
    x.nativeOsListenerFaultInduced!==false||x.realIdpVerified!==false||x.remoteTlsVerified!==false||
    x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'context-bound-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'context-bound-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'BUDGET-CONSISTENT-CLOSURE-NATIVE-RESULT-v327.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','liveResourcePendingAfterDeadline','noPrematureAssessment',
    'overdueFailureNotPromoted','noAutomaticDisposalRetry','manualCleanupDidNotRewrite','disconnectedBackendDidNotSettleCallback',
    'afterDisconnectFailureConservative','successfulLateDrainSeparatedFromHold','overdueUnassembledStillScoped',
    'providerCleanupActuallyAwaited','timelyBudgetFactsCoherent','allBudgetFactsCoherent','authorityUnaffectedObserved',
    'projectionRecordUnchanged','noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const pending=[x.beforePendingStatus,x.afterPendingStatus,x.confirmedPendingStatus,x.unassembledPendingStatus];
  const ends=[x.beforeClosedStatus,x.afterClosedStatus,x.confirmedClosedStatus,x.cancelledClosedStatus],t=x.timelyClosedStatus;
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-budget-consistent-closure-assessment-v327'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&s.closureAssessment?.barriersSettled===true&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    ![...ends,t].every(bound)||pending.some(s=>s.closureAssessment!==null||s.closeCompletionConfirmed!==false)||
    ends.some((s,i)=>s.state!=='HELD'||s.stopBudget?.state!=='SETTLED_OVERDUE'||s.stopBudget?.exceeded!==true||
      s.stopBudget?.issue!=='HTTPS_STOP_BUDGET_EXCEEDED'||s.stopBudget?.overdueAtElapsedMs<pending[i].stopBudget.timeoutMs||
      s.stopBudget?.settledAtElapsedMs<s.stopBudget?.overdueAtElapsedMs)||
    ends.slice(0,2).some(s=>s.closureAssessment?.drain!=='NOT_CONFIRMED'||
      s.closureAssessment?.registeredResourceRelease!=='NOT_CONFIRMED')||
    ends[2].closureAssessment?.drain!=='CONFIRMED'||ends[2].runtime?.state!=='CLOSED'||
    ends[3].closureAssessment?.drain!=='NOT_ASSEMBLED'||ends[3].runtime?.host!==null||
    t?.state!=='CLOSED'||t.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||t.stopBudget?.exceeded!==false||
    t.stopBudget?.overdueAtElapsedMs!==null||t.stopBudget?.issue!==null||
    t.stopBudget?.settledAtElapsedMs>=t.stopBudget?.timeoutMs||t.closureAssessment?.drain!=='CONFIRMED'||
    x.beforeReady?.outcome!=='STARTED'||x.afterReady?.outcome!=='STARTED'||x.confirmedReady?.outcome!=='STARTED'||
    x.cancelledReady?.outcome!=='CANCELLED'||x.timelyReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==5||new Set(x.runtimeIds).size!==5||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedResourcePids?.length!==2||x.callbackFailures!==2||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,1,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==false||x.nativeOsListenerFaultInduced!==false||x.nativePortConflictInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'budget-consistent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'budget-consistent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLEANUP-COHERENT-CLOSURE-NATIVE-RESULT-v328.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const n=x.normalStatus,h=x.heldStatus,f=x.failedStatus,c=x.cancelledStatus,b=x.bindStatus,l=x.faultStatus;
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-cleanup-coherent-closure-assessment-v328'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    ![n,h,f,c,b,l].every(bound)||x.normalReady?.outcome!=='STARTED'||n?.state!=='CLOSED'||
    x.heldReady?.outcome!=='STARTED'||h?.state!=='HELD'||h.closureAssessment?.drain!=='NOT_CONFIRMED'||
    h.closureAssessment?.runtimeStartup?.cleanupState!=='HELD'||
    x.failedReady?.outcome!=='FAILED'||f?.state!=='HELD'||f.closureAssessment?.runtimeStartup?.outcome!=='FAILED'||
    f.closureAssessment?.runtimeStartup?.failureObserved!==true||f.runtime?.host!==null||
    x.cancelledReady?.outcome!=='CANCELLED'||c?.state!=='CLOSED'||c.closureAssessment?.runtimeStartup?.outcome!=='CANCELLED'||
    c.closureAssessment?.runtimeStartup?.failureObserved!==false||c.closureAssessment?.runtimeStartup?.closeRequestedBeforeReady!==true||
    [f,c].some(s=>s.closureAssessment?.hostAssembly!=='NOT_ASSEMBLED'||s.closureAssessment?.drain!=='NOT_ASSEMBLED'||
      s.closureAssessment?.runtimeStartup?.cleanupState!=='NOT_ASSEMBLED')||
    x.bindReady?.outcome!=='FAILED'||b?.state!=='HELD'||b.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||
    b.closureAssessment?.runtimeStartup?.outcome!=='FAILED'||b.closureAssessment?.runtimeStartup?.failureObserved!==true||
    x.faultReady?.outcome!=='STARTED'||l?.state!=='HELD'||l.closureAssessment?.runtimeStartup?.outcome!=='STARTED'||
    l.closureAssessment?.runtimeStartup?.failureObserved!==false||
    [n,b,l].some(s=>s.closureAssessment?.drain!=='CONFIRMED'||s.closureAssessment?.hostAssembly!=='ASSEMBLED'||
      s.closureAssessment?.runtimeStartup?.cleanupState!=='CLOSED')||
    x.runtimeIds?.length!==6||new Set(x.runtimeIds).size!==6||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedResourcePids?.length!==3||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'cleanup-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'cleanup-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'LISTENER-COHERENT-CLOSURE-NATIVE-RESULT-v329.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-listener-coherent-closure-assessment-v329'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||cases.slice(0,5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==6||new Set(x.runtimeIds).size!==6||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedResourcePids?.length!==3||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'listener-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'listener-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'BINDING-COHERENT-CLOSURE-NATIVE-RESULT-v330.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-binding-coherent-closure-assessment-v330'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==6||x.scenarios.length!==6||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":3,"NOT_ATTEMPTED":2,"FAILED":1}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==(i===4?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding))||
    cases.slice(0,5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==6||new Set(x.runtimeIds).size!==6||x.disposedHostResourcePids?.length!==3||
    x.fixtureDisposedResourcePids?.length!==3||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'binding-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'binding-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'ISSUER-COHERENT-CLOSURE-NATIVE-RESULT-v331.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-issuer-coherent-closure-assessment-v331'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==8||x.scenarios.length!==8||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":2,"FAILED":1}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==(i===4?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==8||new Set(x.runtimeIds).size!==8||x.disposedHostResourcePids?.length!==5||
    x.fixtureDisposedResourcePids?.length!==3||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==(i===2)||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==(i===3)||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==(i===3?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'issuer-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'issuer-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'STARTUP-BUDGET-COHERENT-CLOSURE-NATIVE-RESULT-v332.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-startup-budget-coherent-closure-assessment-v332'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==10||x.scenarios.length!==10||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":1}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==(i===4?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==10||new Set(x.runtimeIds).size!==10||x.disposedHostResourcePids?.length!==5||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":2,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'startup-budget-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'startup-budget-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'SHUTDOWN-CONTEXT-COHERENT-CLOSURE-NATIVE-RESULT-v333.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==11||x.scenarios.length!==11||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'shutdown-context-coherent-closure-completeness',result:'FAIL'});
}catch{report.phases.push({name:'shutdown-context-coherent-closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-EVIDENCE-NATIVE-RESULT-v334.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==12||x.scenarios.length!==12||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-evidence-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-evidence-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-REFERENCE-NATIVE-RESULT-v335.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==13||x.scenarios.length!==13||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-reference-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-reference-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-REFERENCE-ENVELOPE-NATIVE-RESULT-v336.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==14||x.scenarios.length!==14||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.referenceEnvelopeMatchedCount!==11||x.coherentBundleReplacementRejectedCount!==11||
    x.referenceEnvelopeWrongRecordRejectedCount!==11||x.referenceEnvelopeWrongContextRejectedCount!==11||x.noncanonicalEnvelopeRejectedCount!==11||
    x.referenceEnvelopeReplayReadOnly!==true||x.referencePinBoundaryExplicit!==true||x.closureReferenceEnvelopes?.length!==11||
    x.closureReferenceEnvelopes.some((e,i)=>{
      try{const parsed=JSON.parse(e.referenceJson);
        return e.format!=='rio-closure-reference-envelope-export-v336'||e.contextId!==x.closureReferenceContexts[i]||
          e.runtimeId!==cases[i].runtimeId||e.referenceSha256!==hash(e.referenceJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          parsed.format!=='rio-closure-reference-envelope-v336'||!isDeepStrictEqual(parsed.reference,x.closureReferences[i]);
      }catch{return true;}
    })||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-reference-envelope-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-reference-envelope-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-SET-NATIVE-RESULT-v337.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==15||x.scenarios.length!==15||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.referenceEnvelopeMatchedCount!==11||x.coherentBundleReplacementRejectedCount!==11||
    x.referenceEnvelopeWrongRecordRejectedCount!==11||x.referenceEnvelopeWrongContextRejectedCount!==11||x.noncanonicalEnvelopeRejectedCount!==11||
    x.referenceEnvelopeReplayReadOnly!==true||x.referencePinBoundaryExplicit!==true||x.closureReferenceEnvelopes?.length!==11||
    x.closureReferenceEnvelopes.some((e,i)=>{
      try{const parsed=JSON.parse(e.referenceJson);
        return e.format!=='rio-closure-reference-envelope-export-v336'||e.contextId!==x.closureReferenceContexts[i]||
          e.runtimeId!==cases[i].runtimeId||e.referenceSha256!==hash(e.referenceJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          parsed.format!=='rio-closure-reference-envelope-v336'||!isDeepStrictEqual(parsed.reference,x.closureReferences[i]);
      }catch{return true;}
    })||
    x.closureSetVerifiedCount!==11||x.closureSetNoPartialSuccess!==true||x.closureSetReplayReadOnly!==true||x.closureSetAuthorityUnchanged!==true||
    JSON.stringify(x.closureSetVerifiedRuntimeIds)!==JSON.stringify(cases.map(s=>s.runtimeId))||
    JSON.stringify(x.closureSetRefusalIssues)!=='["MEMBERSHIP_MISMATCH","DUPLICATE_MEMBER","MEMBERSHIP_MISMATCH","MANIFEST_PIN_MISMATCH","MEMBER_REFUSED","SET_MISMATCH","MANIFEST_INVALID"]'||
    (()=>{try{const e=x.closureSetExport,m=JSON.parse(e.manifestJson);
      return e.format!=='rio-closure-set-export-v337'||e.setId!==x.closureSetExpectedId||e.count!==11||e.manifestSha256!==hash(e.manifestJson)||
        e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
        m.format!=='rio-closure-set-manifest-v337'||m.setId!==e.setId||m.count!==11||m.entries?.length!==11||
        m.entries.some((r,i)=>r.contextId!==x.closureReferenceContexts[i]||r.runtimeId!==cases[i].runtimeId||
          r.recordSha256!==x.closureEvidenceRecords[i].sha256||r.referenceSha256!==x.closureReferenceEnvelopes[i].referenceSha256);
    }catch{return true;}})()||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-set-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-set-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-BUNDLE-NATIVE-RESULT-v338.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==16||x.scenarios.length!==16||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.referenceEnvelopeMatchedCount!==11||x.coherentBundleReplacementRejectedCount!==11||
    x.referenceEnvelopeWrongRecordRejectedCount!==11||x.referenceEnvelopeWrongContextRejectedCount!==11||x.noncanonicalEnvelopeRejectedCount!==11||
    x.referenceEnvelopeReplayReadOnly!==true||x.referencePinBoundaryExplicit!==true||x.closureReferenceEnvelopes?.length!==11||
    x.closureReferenceEnvelopes.some((e,i)=>{
      try{const parsed=JSON.parse(e.referenceJson);
        return e.format!=='rio-closure-reference-envelope-export-v336'||e.contextId!==x.closureReferenceContexts[i]||
          e.runtimeId!==cases[i].runtimeId||e.referenceSha256!==hash(e.referenceJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          parsed.format!=='rio-closure-reference-envelope-v336'||!isDeepStrictEqual(parsed.reference,x.closureReferences[i]);
      }catch{return true;}
    })||
    x.closureSetVerifiedCount!==11||x.closureSetNoPartialSuccess!==true||x.closureSetReplayReadOnly!==true||x.closureSetAuthorityUnchanged!==true||
    JSON.stringify(x.closureSetVerifiedRuntimeIds)!==JSON.stringify(cases.map(s=>s.runtimeId))||
    JSON.stringify(x.closureSetRefusalIssues)!=='["MEMBERSHIP_MISMATCH","DUPLICATE_MEMBER","MEMBERSHIP_MISMATCH","MANIFEST_PIN_MISMATCH","MEMBER_REFUSED","SET_MISMATCH","MANIFEST_INVALID"]'||
    (()=>{try{const e=x.closureSetExport,m=JSON.parse(e.manifestJson);
      return e.format!=='rio-closure-set-export-v337'||e.setId!==x.closureSetExpectedId||e.count!==11||e.manifestSha256!==hash(e.manifestJson)||
        e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
        m.format!=='rio-closure-set-manifest-v337'||m.setId!==e.setId||m.count!==11||m.entries?.length!==11||
        m.entries.some((r,i)=>r.contextId!==x.closureReferenceContexts[i]||r.runtimeId!==cases[i].runtimeId||
          r.recordSha256!==x.closureEvidenceRecords[i].sha256||r.referenceSha256!==x.closureReferenceEnvelopes[i].referenceSha256);
    }catch{return true;}})()||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-bundle-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-bundle-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-BUNDLE-NATIVE-RESULT-v338.json'))),e=x.closureBundleExport;
  const v=verifyRioClosureBundleV338({bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId});
  const b=JSON.parse(e.bundleJson);
  const issues=['BUNDLE_PIN_MISMATCH','BUNDLE_PIN_MISMATCH','BUNDLE_INVALID','SET_REFUSED','SET_REFUSED','SET_REFUSED','SET_REFUSED','BUNDLE_INVALID','SET_REFUSED','BUNDLE_INVALID'];
  const setIssues=[null,null,null,'MEMBER_REFUSED','MEMBER_REFUSED','MEMBER_REFUSED','SET_MISMATCH',null,'MANIFEST_INVALID',null];
  if(x.format!=='rio-closure-bundle-native-result-v338'||x.closureBundleVerifiedCount!==11||
    x.closureBundleNoPartialSuccess!==true||x.closureBundleReplayReadOnly!==true||x.closureBundleAuthorityUnchanged!==true||
    !isDeepStrictEqual(x.closureBundleRefusalIssues,issues)||!isDeepStrictEqual(x.closureBundleSetIssues,setIssues)||
    e.format!=='rio-closure-bundle-export-v338'||e.count!==11||e.setId!==x.closureSetExpectedId||e.setId!==x.closureBundleExpectedId||
    e.bundleSha256!==hash(e.bundleJson)||Buffer.byteLength(e.bundleJson,'utf8')>2097152||
    e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
    b.manifestJson!==x.closureSetExport.manifestJson||b.entries.length!==11||
    b.entries.some((m,i)=>m.recordJson!==x.closureEvidenceRecords[i].recordJson||m.referenceJson!==x.closureReferenceEnvelopes[i].referenceJson)||
    v.result!=='PASS'||v.count!==11||v.sourceAuthenticity!=='NOT_VERIFIED'||v.authorization!=='NONE'||v.acceptance!=='HOLD'||v.productionReady!==false||
    !isDeepStrictEqual(x.closureBundleVerifiedRuntimeIds,x.runtimeIds)||
    !isDeepStrictEqual(v.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-bundle-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-bundle-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-ATTESTATION-NATIVE-RESULT-v339.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==17||x.scenarios.length!==17||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.referenceEnvelopeMatchedCount!==11||x.coherentBundleReplacementRejectedCount!==11||
    x.referenceEnvelopeWrongRecordRejectedCount!==11||x.referenceEnvelopeWrongContextRejectedCount!==11||x.noncanonicalEnvelopeRejectedCount!==11||
    x.referenceEnvelopeReplayReadOnly!==true||x.referencePinBoundaryExplicit!==true||x.closureReferenceEnvelopes?.length!==11||
    x.closureReferenceEnvelopes.some((e,i)=>{
      try{const parsed=JSON.parse(e.referenceJson);
        return e.format!=='rio-closure-reference-envelope-export-v336'||e.contextId!==x.closureReferenceContexts[i]||
          e.runtimeId!==cases[i].runtimeId||e.referenceSha256!==hash(e.referenceJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          parsed.format!=='rio-closure-reference-envelope-v336'||!isDeepStrictEqual(parsed.reference,x.closureReferences[i]);
      }catch{return true;}
    })||
    x.closureSetVerifiedCount!==11||x.closureSetNoPartialSuccess!==true||x.closureSetReplayReadOnly!==true||x.closureSetAuthorityUnchanged!==true||
    JSON.stringify(x.closureSetVerifiedRuntimeIds)!==JSON.stringify(cases.map(s=>s.runtimeId))||
    JSON.stringify(x.closureSetRefusalIssues)!=='["MEMBERSHIP_MISMATCH","DUPLICATE_MEMBER","MEMBERSHIP_MISMATCH","MANIFEST_PIN_MISMATCH","MEMBER_REFUSED","SET_MISMATCH","MANIFEST_INVALID"]'||
    (()=>{try{const e=x.closureSetExport,m=JSON.parse(e.manifestJson);
      return e.format!=='rio-closure-set-export-v337'||e.setId!==x.closureSetExpectedId||e.count!==11||e.manifestSha256!==hash(e.manifestJson)||
        e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
        m.format!=='rio-closure-set-manifest-v337'||m.setId!==e.setId||m.count!==11||m.entries?.length!==11||
        m.entries.some((r,i)=>r.contextId!==x.closureReferenceContexts[i]||r.runtimeId!==cases[i].runtimeId||
          r.recordSha256!==x.closureEvidenceRecords[i].sha256||r.referenceSha256!==x.closureReferenceEnvelopes[i].referenceSha256);
    }catch{return true;}})()||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-attestation-inherited-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-attestation-inherited-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-ATTESTATION-NATIVE-RESULT-v339.json'))),e=x.closureBundleExport;
  const v=verifyRioClosureBundleV338({bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId});
  const b=JSON.parse(e.bundleJson);
  const issues=['BUNDLE_PIN_MISMATCH','BUNDLE_PIN_MISMATCH','BUNDLE_INVALID','SET_REFUSED','SET_REFUSED','SET_REFUSED','SET_REFUSED','BUNDLE_INVALID','SET_REFUSED','BUNDLE_INVALID'];
  const setIssues=[null,null,null,'MEMBER_REFUSED','MEMBER_REFUSED','MEMBER_REFUSED','SET_MISMATCH',null,'MANIFEST_INVALID',null];
  if(x.format!=='rio-closure-attestation-native-result-v339'||x.closureBundleVerifiedCount!==11||
    x.closureBundleNoPartialSuccess!==true||x.closureBundleReplayReadOnly!==true||x.closureBundleAuthorityUnchanged!==true||
    !isDeepStrictEqual(x.closureBundleRefusalIssues,issues)||!isDeepStrictEqual(x.closureBundleSetIssues,setIssues)||
    e.format!=='rio-closure-bundle-export-v338'||e.count!==11||e.setId!==x.closureSetExpectedId||e.setId!==x.closureBundleExpectedId||
    e.bundleSha256!==hash(e.bundleJson)||Buffer.byteLength(e.bundleJson,'utf8')>2097152||
    e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
    b.manifestJson!==x.closureSetExport.manifestJson||b.entries.length!==11||
    b.entries.some((m,i)=>m.recordJson!==x.closureEvidenceRecords[i].recordJson||m.referenceJson!==x.closureReferenceEnvelopes[i].referenceJson)||
    v.result!=='PASS'||v.count!==11||v.sourceAuthenticity!=='NOT_VERIFIED'||v.authorization!=='NONE'||v.acceptance!=='HOLD'||v.productionReady!==false||
    !isDeepStrictEqual(x.closureBundleVerifiedRuntimeIds,x.runtimeIds)||
    !isDeepStrictEqual(v.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-attestation-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-attestation-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-ATTESTATION-NATIVE-RESULT-v339.json'))),e=x.closureBundleExport;
  const v=verifyRioClosureAttestationV339({bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId,
    attestationJson:x.closureAttestationStatementJson,signatureBase64url:x.closureAttestationSignatureBase64url,
    publicKeySpkiBase64url:x.closureAttestationPublicKeySpkiBase64url,expectedSignerSpkiSha256:x.closureAttestationExpectedSignerSpkiSha256});
  const issues=['SIGNER_PIN_MISMATCH','SIGNER_PIN_MISMATCH','SIGNATURE_INVALID','SIGNATURE_INVALID','STATEMENT_MISMATCH','STATEMENT_INVALID','SIGNATURE_ENCODING_INVALID','BUNDLE_REFUSED','BUNDLE_REFUSED','PUBLIC_KEY_INVALID'];
  const bundleIssues=[null,null,null,null,null,null,null,'BUNDLE_PIN_MISMATCH','SET_REFUSED',null];
  const setIssues=[null,null,null,null,null,null,null,null,'MEMBER_REFUSED',null];
  if(x.closureAttestationVerifiedCount!==11||x.closureAttestationNoPartialSuccess!==true||x.closureAttestationReplayReadOnly!==true||
    x.closureAttestationAuthorityUnchanged!==true||x.closureAttestationDomainSeparated!==true||x.closureAttestationDistinctFromReceiptKey!==true||
    x.closureAttestationKeyTrust!=='CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED'||
    !isDeepStrictEqual(x.closureAttestationVerifiedRuntimeIds,x.runtimeIds)||!isDeepStrictEqual(x.closureAttestationRefusalIssues,issues)||
    !isDeepStrictEqual(x.closureAttestationBundleIssues,bundleIssues)||!isDeepStrictEqual(x.closureAttestationSetIssues,setIssues)||
    v.result!=='PASS'||v.signatureVerification!=='VALID'||v.count!==11||v.keyTrust!==x.closureAttestationKeyTrust||
    v.signerSpkiSha256!==x.closureAttestationExpectedSignerSpkiSha256||v.sourceAuthenticity!=='NOT_VERIFIED'||
    v.acceptance!=='HOLD'||v.authorization!=='NONE'||v.productionReady!==false||
    !isDeepStrictEqual(v.bundleVerification.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.bundleVerification.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-attestation-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-attestation-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json')));
  const flags=['localTlsVerified','completeSqlCryptoChain','normalCleanupFactsCoherent','heldResourceFailurePreserved',
    'noAutomaticDisposalRetry','historicalStartupPreserved','initialProviderFailurePreserved','unassembledFailureNotCancelled',
    'ownerCancellationPreserved','providerCleanupActuallyAwaited','bindFailureCleanupPreserved','nativeOccupiedPortObserved',
    'bindFailureNotMisclassifiedAsListenerFault','listenerFaultSealedAndCaptured','lateFaultReportRefused','allListenerFactsCoherent',
    'listenerHoldPreserved','allCleanupFactsCoherent','authorityUnaffectedObserved','projectionRecordUnchanged',
    'noCredentialOrDiagnosticInStatus','resourceOwnershipObserved'];
  const cases=[x.normalStatus,x.heldStatus,x.failedStatus,x.cancelledStatus,x.bindStatus,x.faultStatus,x.runtimeFailureStatus,x.runtimeAbortStatus,x.deadlineCancellationStatus,x.deadlineFailureStatus,x.priorBindFailureStatus];
  const bound=s=>s?.closeCompletionConfirmed===true&&s.readyResultAvailable===true&&
    s.closureAssessment?.format==='rio-shutdown-context-coherent-closure-assessment-v333'&&s.closureAssessment?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContextFacts==='COHERENT'&&
    s.closureAssessment?.shutdownContext?.runtimeId===s.runtimeId&&
    s.closureAssessment?.shutdownContext?.ownerStopRequested===s.ownerStopRequested&&
    s.closureAssessment?.shutdownContext?.firstStopSource===s.stopInitiation?.source&&
    s.closureAssessment?.shutdownContext?.firstStopPhase===s.stopInitiation?.phase&&
    s.closureAssessment?.shutdownContext?.deadlineObservedPhase===s.deadlineObservedPhase&&
    JSON.stringify(s.closureAssessment?.shutdownContext?.deadlineIssues)===JSON.stringify(s.deadlineIssues)&&
    s.closureAssessment?.startupBudgetFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.startupBudget)===JSON.stringify(s.deadline)&&
    s.closureAssessment?.issuerReadFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.issuerReads)===JSON.stringify(s.runtime?.issuerReads)&&
    s.runtime?.issuerReads?.stopRequested===true&&s.runtime?.issuerReads?.initialReadsInFlight===0&&s.runtime?.issuerReads?.runtimeReadsInFlight===0&&
    s.closureAssessment?.bindingFacts==='COHERENT'&&
    JSON.stringify(s.closureAssessment?.binding)===JSON.stringify(s.runtime?.binding)&&
    s.closureAssessment?.bindingOrigin===s.origin&&s.origin===s.runtime?.origin&&
    s.origin===new URL('https://127.0.0.1:'+s.runtime?.binding?.port).origin&&
    s.runtime?.binding?.runtimeId===s.runtimeId&&s.runtime?.binding?.address==='127.0.0.1'&&
    s.runtime?.listener?.address==='127.0.0.1'&&s.runtime?.listener?.port===s.runtime?.binding?.port&&
    s.runtime?.listener?.binding==='LOOPBACK_ONLY'&&s.runtime?.listener?.everListened===(s.runtime?.binding?.state==='BOUND')&&
    s.closureAssessment?.listenerFacts==='COHERENT'&&s.closureAssessment?.listenerFailure?.sealed===true&&
    JSON.stringify(s.closureAssessment?.listenerFailure)===JSON.stringify(s.runtime?.listenerFailure)&&
    s.runtime?.listener?.errorObserved===(s.closureAssessment?.listenerFault==='RECORDED')&&
    s.closureAssessment?.cleanupFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.runtimeStartup)===JSON.stringify(s.runtime?.startup)&&
    s.closureAssessment?.stopBudgetFacts==='COHERENT'&&JSON.stringify(s.closureAssessment?.stopBudget)===JSON.stringify(s.stopBudget)&&
    s.closureAssessment?.stopContextBinding==='ROOT_AND_RUNTIME_MATCH'&&
    JSON.stringify(s.closureAssessment?.stopInitiation)===JSON.stringify(s.stopInitiation)&&
    s.runtime?.startup?.inFlight===0&&s.runtime?.issuerReads?.readsInFlight===0&&
    s.runtime?.listener?.state==='STOPPED'&&s.runtime?.listener?.activeNetworkConnections===0;
  if(x.scenarioCount!==18||x.scenarios.length!==18||x.scenarios.some(s=>s.result!=='PASS')||flags.some(k=>x[k]!==true)||
    !cases.every(bound)||x.allBindingFactsCoherent!==true||x.canonicalOriginsBound!==true||x.boundHistoryNotCurrentHealth!==true||
    JSON.stringify(x.bindingStateCounts)!=='{"BOUND":5,"NOT_ATTEMPTED":4,"FAILED":2}'||
    JSON.stringify(cases.map(s=>s?.closureAssessment?.binding?.state))!=='["BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED","BOUND","BOUND","BOUND","NOT_ATTEMPTED","NOT_ATTEMPTED","FAILED"]'||
    cases.some((s,i)=>s.closureAssessment?.binding?.issue!==([4,10].includes(i)?'HTTPS_ADDRESS_IN_USE':null)||
      s.closureAssessment?.binding?.closeRequestedAtOutcome!==([0,1,4,5,6,7,10].includes(i)?false:null))||
    [x.normalReady,x.heldReady,x.failedReady,x.cancelledReady,x.bindReady,x.faultReady,x.runtimeFailureReady,x.runtimeAbortReady,x.deadlineCancellationReady,x.deadlineFailureReady,x.priorBindFailureReady].some((r,i)=>
      JSON.stringify(r?.binding)!==JSON.stringify(cases[i]?.closureAssessment?.binding)||JSON.stringify(r?.deadline)!==JSON.stringify(cases[i]?.closureAssessment?.startupBudget))||
    cases.filter((_,i)=>i!==5).some(s=>s.closureAssessment?.listenerFault!=='NOT_RECORDED'||
      s.closureAssessment?.listenerFailure?.report!==null)||
    x.recordedListenerFaults!==1||x.faultStatus?.state!=='HELD'||x.faultStatus?.runtime?.state!=='HELD'||
    x.faultStatus?.closureAssessment?.listenerFault!=='RECORDED'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.source!=='TRUSTED_HOST_REPORT'||
    x.faultStatus?.closureAssessment?.listenerFailure?.report?.issue!=='HTTPS_LISTENER_ERROR_OBSERVED'||
    x.normalStatus?.state!=='CLOSED'||x.heldStatus?.closureAssessment?.drain!=='NOT_CONFIRMED'||
    x.failedReady?.outcome!=='FAILED'||x.cancelledReady?.outcome!=='CANCELLED'||x.bindReady?.outcome!=='FAILED'||
    x.bindStatus?.runtime?.binding?.issue!=='HTTPS_ADDRESS_IN_USE'||x.faultReady?.outcome!=='STARTED'||
    x.runtimeIds?.length!==11||new Set(x.runtimeIds).size!==11||x.disposedHostResourcePids?.length!==6||
    x.fixtureDisposedResourcePids?.length!==5||x.callbackFailures!==1||JSON.stringify(x.resourceReleaseCalls)!=='[1,1,0,0,1,1,1,1,0,0,1]'||
    x.distinctSessionReaderBackendPids?.length!==4||new Set(x.distinctSessionReaderBackendPids).size!==4||
    x.trustedHostFaultSignalUsed!==true||x.nativePortConflictInduced!==true||x.nativeOsListenerFaultInduced!==false||
    x.allIssuerFactsCoherent!==true||x.runtimeCallbackFailurePreserved!==true||x.unrelatedFailureNotAcknowledgedAsAbort!==true||
    x.runtimeAbortAcknowledgedAfterCleanup!==true||x.actualRuntimeCleanupAwaited!==true||x.noPrematureIssuerAssessment!==true||
    !Number.isSafeInteger(x.runtimeFailureResponseStatus)||x.runtimeFailureResponseStatus<400||x.runtimeFailureResponseStatus>599||
    cases.some((s,i)=>s.closureAssessment?.issuerReads?.initialCallbackFailed!==([2,9].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationSettled!==([3,8].includes(i))||
      s.closureAssessment?.issuerReads?.initialCancellationDisposition!==([3,8].includes(i)?'ABORT_ACKNOWLEDGED':null)||
      s.closureAssessment?.issuerReads?.runtimeCallbackFailed!==(i===6)||
      s.closureAssessment?.issuerReads?.runtimeAbortAcknowledged!==(i===7))||
    [x.runtimeFailureReady,x.runtimeAbortReady].some(r=>r?.outcome!=='STARTED')||
    [x.runtimeFailureStatus,x.runtimeAbortStatus].some(s=>s?.state!=='CLOSED'||s.closureAssessment?.drain!=='CONFIRMED'||
      s.closureAssessment?.runtimeStartup?.outcome!=='STARTED')||
    x.runtimeAbortPendingStatus?.closeCompletionConfirmed!==false||x.runtimeAbortPendingStatus?.closureAssessment!==null||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.stopRequested!==true||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeReadsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.initialReadsInFlight!==0||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.readsInFlight!==1||
    x.runtimeAbortPendingStatus?.runtime?.issuerReads?.runtimeAbortAcknowledged!==false||
    x.allStartupBudgetFactsCoherent!==true||x.deadlineCancellationAfterActualCleanup!==true||x.deadlineFailurePriorityPreserved!==true||
    JSON.stringify(x.startupBudgetStateCounts)!=='{"SETTLED_WITHIN_BUDGET":7,"OWNER_STOPPED":1,"EXCEEDED":3,"CLOCK_FAILED":0}'||
    cases.some((s,i)=>s.closureAssessment?.startupBudget?.state!==(i>=8?'EXCEEDED':i===3?'OWNER_STOPPED':'SETTLED_WITHIN_BUDGET'))||
    [x.deadlineCancellationPendingStatus,x.deadlineFailurePendingStatus].some(s=>s?.readyResultAvailable!==false||
      s.closeCompletionConfirmed!==false||s.closureAssessment!==null||s.ownerStopRequested!==false||
      s.deadline?.state!=='EXCEEDED'||s.deadline?.observedElapsedMs<250||s.runtime?.issuerReads?.initialReadsInFlight!==1)||
    x.deadlineCancellationReady?.outcome!=='TIMED_OUT'||x.deadlineCancellationReady?.underlyingOutcome!=='CANCELLED'||
    x.deadlineFailureReady?.outcome!=='FAILED'||x.deadlineFailureReady?.underlyingOutcome!=='FAILED'||
    [x.deadlineCancellationStatus,x.deadlineFailureStatus].some(s=>s?.state!=='HELD'||s.ownerStopRequested!==false||
      s.closureAssessment?.drain!=='NOT_ASSEMBLED'||s.closureAssessment?.stopBudget?.state!=='SETTLED_WITHIN_BUDGET'||
      s.closureAssessment?.startupBudget?.issue!=='HTTPS_STARTUP_BUDGET_EXCEEDED')||
    x.allShutdownContextFactsCoherent!==true||x.earlierFailureCausePreservedAcrossDeadline!==true||
    x.deadlineObservedDuringExistingCleanup!==true||x.noDeadlineCauseRewrite!==true||
    x.priorBindFailurePendingStatus?.stopInitiation?.source!=='STARTUP_FAILURE'||
    x.priorBindFailurePendingStatus?.stopInitiation?.phase!=='BINDING_LISTENER'||
    x.priorBindFailurePendingStatus?.deadlineObservedPhase!=='SETTLING'||x.priorBindFailurePendingStatus?.deadline?.state!=='EXCEEDED'||
    x.priorBindFailurePendingStatus?.closeCompletionConfirmed!==false||x.priorBindFailurePendingStatus?.closureAssessment!==null||
    x.priorBindFailurePendingStatus?.runtime?.host?.host?.hostResourceRelease!=='PENDING'||
    x.priorBindFailureReady?.outcome!=='FAILED'||x.priorBindFailureReady?.underlyingOutcome!=='FAILED'||
    x.priorBindFailureStatus?.state!=='HELD'||x.priorBindFailureStatus?.ownerStopRequested!==false||
    x.priorBindFailureStatus?.closureAssessment?.drain!=='CONFIRMED'||
    x.priorBindFailureStatus?.closureAssessment?.startupBudget?.state!=='EXCEEDED'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopSource!=='STARTUP_FAILURE'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.firstStopPhase!=='BINDING_LISTENER'||
    x.priorBindFailureStatus?.closureAssessment?.shutdownContext?.deadlineObservedPhase!=='SETTLING'||
    JSON.stringify(x.priorBindFailureStatus?.stopInitiation)!==JSON.stringify(x.priorBindFailurePendingStatus?.stopInitiation)||
    x.exportedRecordCount!==11||x.replayedRecordCount!==11||x.mutationRejectedCount!==11||x.forgedAssessmentRejectedCount!==11||
    x.lateOwnerSnapshotRejected!==true||x.allExportsMinimized!==true||x.callerPinBoundaryExplicit!==true||
    x.sourceAuthenticationProvided!==false||x.closureEvidenceRecords?.length!==11||
    x.closureEvidenceRecords.some((e,i)=>{
      try{const r=JSON.parse(e.recordJson);
        return e.format!=='rio-closure-evidence-export-v334'||e.runtimeId!==cases[i].runtimeId||e.sha256!==hash(e.recordJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          r.format!=='rio-closure-evidence-record-v334'||r.runtimeId!==cases[i].runtimeId||
          !isDeepStrictEqual(r.assessment,cases[i].closureAssessment)||
          r.assessment?.shutdownContext?.ownerStopRequested!==cases[i].ownerStopRequested||
          r.snapshot?.ownerStopRequested!==cases[i].ownerStopRequested;
      }catch{return true;}
    })||
    x.contextMatchedRecordCount!==11||x.wrongContextRejectedCount!==11||x.foreignRecordRejectedCount!==11||
    x.forgedReferenceScopeRejectedCount!==11||x.changedDispositionRejectedCount!==11||
    x.referenceBoundaryExplicit!==true||x.referenceReplayReadOnly!==true||
    x.closureReferences?.length!==11||x.closureReferenceContexts?.length!==11||new Set(x.closureReferenceContexts).size!==11||
    x.closureReferences.some((r,i)=>r.format!=='rio-closure-reference-v335'||r.contextId!==x.closureReferenceContexts[i]||
      r.runtimeId!==cases[i].runtimeId||r.origin!==cases[i].origin||r.recordSha256!==x.closureEvidenceRecords[i].sha256||
      r.assessmentFormat!==cases[i].closureAssessment?.format||r.expectedOperationalState!==cases[i].closureAssessment?.operationalState||
      r.expectedStartupOutcome!==cases[i].closureAssessment?.startupOutcome||r.expectedDrain!==cases[i].closureAssessment?.drain||
      r.sourceAuthenticity!=='NOT_VERIFIED'||r.acceptance!=='HOLD'||r.authorization!=='NONE'||r.productionReady!==false)||
    x.referenceEnvelopeMatchedCount!==11||x.coherentBundleReplacementRejectedCount!==11||
    x.referenceEnvelopeWrongRecordRejectedCount!==11||x.referenceEnvelopeWrongContextRejectedCount!==11||x.noncanonicalEnvelopeRejectedCount!==11||
    x.referenceEnvelopeReplayReadOnly!==true||x.referencePinBoundaryExplicit!==true||x.closureReferenceEnvelopes?.length!==11||
    x.closureReferenceEnvelopes.some((e,i)=>{
      try{const parsed=JSON.parse(e.referenceJson);
        return e.format!=='rio-closure-reference-envelope-export-v336'||e.contextId!==x.closureReferenceContexts[i]||
          e.runtimeId!==cases[i].runtimeId||e.referenceSha256!==hash(e.referenceJson)||
          e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
          parsed.format!=='rio-closure-reference-envelope-v336'||!isDeepStrictEqual(parsed.reference,x.closureReferences[i]);
      }catch{return true;}
    })||
    x.closureSetVerifiedCount!==11||x.closureSetNoPartialSuccess!==true||x.closureSetReplayReadOnly!==true||x.closureSetAuthorityUnchanged!==true||
    JSON.stringify(x.closureSetVerifiedRuntimeIds)!==JSON.stringify(cases.map(s=>s.runtimeId))||
    JSON.stringify(x.closureSetRefusalIssues)!=='["MEMBERSHIP_MISMATCH","DUPLICATE_MEMBER","MEMBERSHIP_MISMATCH","MANIFEST_PIN_MISMATCH","MEMBER_REFUSED","SET_MISMATCH","MANIFEST_INVALID"]'||
    (()=>{try{const e=x.closureSetExport,m=JSON.parse(e.manifestJson);
      return e.format!=='rio-closure-set-export-v337'||e.setId!==x.closureSetExpectedId||e.count!==11||e.manifestSha256!==hash(e.manifestJson)||
        e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
        m.format!=='rio-closure-set-manifest-v337'||m.setId!==e.setId||m.count!==11||m.entries?.length!==11||
        m.entries.some((r,i)=>r.contextId!==x.closureReferenceContexts[i]||r.runtimeId!==cases[i].runtimeId||
          r.recordSha256!==x.closureEvidenceRecords[i].sha256||r.referenceSha256!==x.closureReferenceEnvelopes[i].referenceSha256);
    }catch{return true;}})()||
    x.realIdpVerified!==false||x.remoteTlsVerified!==false||x.acceptance!=='HOLD'||x.authorization!=='NONE'||x.productionReady!==false)
    report.phases.push({name:'closure-signer-policy-inherited-inherited-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-signer-policy-inherited-inherited-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json'))),e=x.closureBundleExport;
  const v=verifyRioClosureBundleV338({bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId});
  const b=JSON.parse(e.bundleJson);
  const issues=['BUNDLE_PIN_MISMATCH','BUNDLE_PIN_MISMATCH','BUNDLE_INVALID','SET_REFUSED','SET_REFUSED','SET_REFUSED','SET_REFUSED','BUNDLE_INVALID','SET_REFUSED','BUNDLE_INVALID'];
  const setIssues=[null,null,null,'MEMBER_REFUSED','MEMBER_REFUSED','MEMBER_REFUSED','SET_MISMATCH',null,'MANIFEST_INVALID',null];
  if(x.format!=='rio-closure-signer-policy-native-result-v340'||x.closureBundleVerifiedCount!==11||
    x.closureBundleNoPartialSuccess!==true||x.closureBundleReplayReadOnly!==true||x.closureBundleAuthorityUnchanged!==true||
    !isDeepStrictEqual(x.closureBundleRefusalIssues,issues)||!isDeepStrictEqual(x.closureBundleSetIssues,setIssues)||
    e.format!=='rio-closure-bundle-export-v338'||e.count!==11||e.setId!==x.closureSetExpectedId||e.setId!==x.closureBundleExpectedId||
    e.bundleSha256!==hash(e.bundleJson)||Buffer.byteLength(e.bundleJson,'utf8')>2097152||
    e.sourceAuthenticity!=='NOT_VERIFIED'||e.acceptance!=='HOLD'||e.authorization!=='NONE'||e.productionReady!==false||
    b.manifestJson!==x.closureSetExport.manifestJson||b.entries.length!==11||
    b.entries.some((m,i)=>m.recordJson!==x.closureEvidenceRecords[i].recordJson||m.referenceJson!==x.closureReferenceEnvelopes[i].referenceJson)||
    v.result!=='PASS'||v.count!==11||v.sourceAuthenticity!=='NOT_VERIFIED'||v.authorization!=='NONE'||v.acceptance!=='HOLD'||v.productionReady!==false||
    !isDeepStrictEqual(x.closureBundleVerifiedRuntimeIds,x.runtimeIds)||
    !isDeepStrictEqual(v.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-signer-policy-inherited-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-signer-policy-inherited-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json'))),e=x.closureBundleExport;
  const v=verifyRioClosureAttestationV339({bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId,
    attestationJson:x.closureAttestationStatementJson,signatureBase64url:x.closureAttestationSignatureBase64url,
    publicKeySpkiBase64url:x.closureAttestationPublicKeySpkiBase64url,expectedSignerSpkiSha256:x.closureAttestationExpectedSignerSpkiSha256});
  const issues=['SIGNER_PIN_MISMATCH','SIGNER_PIN_MISMATCH','SIGNATURE_INVALID','SIGNATURE_INVALID','STATEMENT_MISMATCH','STATEMENT_INVALID','SIGNATURE_ENCODING_INVALID','BUNDLE_REFUSED','BUNDLE_REFUSED','PUBLIC_KEY_INVALID'];
  const bundleIssues=[null,null,null,null,null,null,null,'BUNDLE_PIN_MISMATCH','SET_REFUSED',null];
  const setIssues=[null,null,null,null,null,null,null,null,'MEMBER_REFUSED',null];
  if(x.closureAttestationVerifiedCount!==11||x.closureAttestationNoPartialSuccess!==true||x.closureAttestationReplayReadOnly!==true||
    x.closureAttestationAuthorityUnchanged!==true||x.closureAttestationDomainSeparated!==true||x.closureAttestationDistinctFromReceiptKey!==true||
    x.closureAttestationKeyTrust!=='CALLER_PINNED_NOT_INDEPENDENTLY_AUTHENTICATED'||
    !isDeepStrictEqual(x.closureAttestationVerifiedRuntimeIds,x.runtimeIds)||!isDeepStrictEqual(x.closureAttestationRefusalIssues,issues)||
    !isDeepStrictEqual(x.closureAttestationBundleIssues,bundleIssues)||!isDeepStrictEqual(x.closureAttestationSetIssues,setIssues)||
    v.result!=='PASS'||v.signatureVerification!=='VALID'||v.count!==11||v.keyTrust!==x.closureAttestationKeyTrust||
    v.signerSpkiSha256!==x.closureAttestationExpectedSignerSpkiSha256||v.sourceAuthenticity!=='NOT_VERIFIED'||
    v.acceptance!=='HOLD'||v.authorization!=='NONE'||v.productionReady!==false||
    !isDeepStrictEqual(v.bundleVerification.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.bundleVerification.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-signer-policy-inherited-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-signer-policy-inherited-invalid',result:'FAIL'});}
try{
  const x=JSON.parse(readFileSync(join(output,'CLOSURE-SIGNER-POLICY-NATIVE-RESULT-v340.json'))),e=x.closureBundleExport,p=x.closureSignerPolicyExport;
  const v=verifyRioClosureSignerPolicyV340({attestation:{bundleJson:e.bundleJson,expectedBundleSha256:e.bundleSha256,expectedSetId:x.closureBundleExpectedId,
    attestationJson:x.closureAttestationStatementJson,signatureBase64url:x.closureAttestationSignatureBase64url,
    publicKeySpkiBase64url:x.closureAttestationPublicKeySpkiBase64url,expectedSignerSpkiSha256:x.closureAttestationExpectedSignerSpkiSha256},
    policyJson:p.policyJson,expectedPolicySha256:p.policySha256,expectedPolicyId:x.closureSignerPolicyExpectedId,minimumPolicyRevision:x.closureSignerPolicyMinimumRevision});
  const issues=['POLICY_PIN_MISMATCH','SIGNER_REVOKED','SIGNER_NOT_LISTED','POLICY_ROLLBACK','POLICY_ID_MISMATCH','POLICY_SCOPE_MISMATCH','POLICY_INVALID','POLICY_INVALID','ATTESTATION_REFUSED','ATTESTATION_REFUSED'];
  const attestationIssues=[null,null,null,null,null,null,null,null,'SIGNATURE_INVALID','BUNDLE_REFUSED'];
  const bundleIssues=[null,null,null,null,null,null,null,null,null,'SET_REFUSED'];
  const setIssues=[null,null,null,null,null,null,null,null,null,'MEMBER_REFUSED'];
  if(x.format!=='rio-closure-signer-policy-native-result-v340'||x.closureSignerPolicyVerifiedCount!==11||
    x.closureSignerPolicyNoPartialSuccess!==true||x.closureSignerPolicyReplayReadOnly!==true||x.closureSignerPolicyAuthorityUnchanged!==true||
    x.closureSignerPolicySnapshotAuthenticity!=='NOT_VERIFIED'||x.closureSignerPolicyMinimumRevision!==4||
    !isDeepStrictEqual(x.closureSignerPolicyVerifiedRuntimeIds,x.runtimeIds)||!isDeepStrictEqual(x.closureSignerPolicyRefusalIssues,issues)||
    !isDeepStrictEqual(x.closureSignerPolicyAttestationIssues,attestationIssues)||!isDeepStrictEqual(x.closureSignerPolicyBundleIssues,bundleIssues)||!isDeepStrictEqual(x.closureSignerPolicySetIssues,setIssues)||
    p.format!=='rio-closure-signer-policy-export-v340'||p.policySha256!==hash(p.policyJson)||p.policyId!==x.closureSignerPolicyExpectedId||
    p.setId!==x.closureBundleExpectedId||p.revision!==4||p.signerCount!==2||p.policyAuthenticity!=='NOT_VERIFIED'||p.sourceAuthenticity!=='NOT_VERIFIED'||p.acceptance!=='HOLD'||p.authorization!=='NONE'||p.productionReady!==false||
    v.result!=='PASS'||v.count!==11||v.policyDecision!=='ALLOWED_BY_CALLER_SNAPSHOT'||v.policyRevision!==4||
    v.policyAuthenticity!=='NOT_VERIFIED'||v.signatureVerification!=='VALID'||v.sourceAuthenticity!=='NOT_VERIFIED'||v.acceptance!=='HOLD'||v.authorization!=='NONE'||v.productionReady!==false||
    !isDeepStrictEqual(v.attestationVerification.bundleVerification.setVerification.members.map(m=>m.runtimeId),x.runtimeIds)||
    v.attestationVerification.bundleVerification.setVerification.members.some((m,i)=>!isDeepStrictEqual(m.referenceVerification.evidence.assessment,JSON.parse(x.closureEvidenceRecords[i].recordJson).assessment)))
    report.phases.push({name:'closure-signer-policy-completeness',result:'FAIL'});
}catch{report.phases.push({name:'closure-signer-policy-invalid',result:'FAIL'});}
report.finishedAt=new Date().toISOString();
report.result=report.phases.every(x=>x.result==='PASS')?'PASS':'FAIL';
writeFileSync(join(output,'CI-RESULT-v340.json'),JSON.stringify(report,null,2)+'\n');
process.stdout.write(JSON.stringify(report,null,2)+'\n');
if(report.result!=='PASS')process.exitCode=1;

