// PALACO GENESIS v368 — review-only POSIX process-crash regression; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtempSync, openSync, closeSync, writeFileSync, readFileSync,
  fsyncSync, renameSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
const root='aff8f9f2978abcb903a4f530027e59813b4d232389d288bf7b629952150693dd';
function frame(log) {
  let head=root;
  for(let i=0;i<log.length;i++) head=createHash('sha256')
    .update('PALACO-SCHEDULE-BUDGET-LEDGER-v365\0')
    .update(JSON.stringify([head,i,log[i]])).digest('hex');
  return {head,bytes:Buffer.from(JSON.stringify([log.length,head,log]))};
}
const old=frame(['reserve:0']);
const successors=[frame(['reserve:0','commit:0']),frame(['reserve:0','abort'])];
assert.equal(old.head,'b3ddb17483baf7a16822cc2b26ec782cd1cc5cbb5416741ba015e52c0384208c');
assert.equal(successors[0].head,'462b2c070fe5e0062312d145212ab8212dbf523efa9df509e6ee543cc64fd1ee');
assert.equal(successors[1].head,'8d152da42b9b06f23a9751c50fbdd09c8159218c4a2be1f0e1802c81a78c7504');
const self=fileURLToPath(import.meta.url);
const points=['lock-synced','stage-partial','stage-synced','renamed','directory-synced'];
function syncDir(dir){const fd=openSync(dir,'r');try{fsyncSync(fd);}finally{closeSync(fd);}}
function syncFile(path,bytes){const fd=openSync(path,'wx',0o600);try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}}
function intent(next){return Buffer.from(JSON.stringify([old.head,next.head]));}
function crashWorker(dir,choice,point){
  const next=successors[choice];assert.ok(next&&points.includes(point));
  const stop=at=>{if(point===at)process.kill(process.pid,'SIGKILL');};
  syncFile(join(dir,'writer.lock'),intent(next));syncDir(dir);stop('lock-synced');
  assert.deepEqual(readFileSync(join(dir,'live')),old.bytes);
  const stage=join(dir,'stage');const fd=openSync(stage,'wx',0o600);
  try{
    const middle=Math.floor(next.bytes.length/2);
    writeFileSync(fd,next.bytes.subarray(0,middle));fsyncSync(fd);stop('stage-partial');
    writeFileSync(fd,next.bytes.subarray(middle));fsyncSync(fd);
  }finally{closeSync(fd);}
  stop('stage-synced');renameSync(stage,join(dir,'live'));stop('renamed');
  syncDir(dir);stop('directory-synced');throw Error('crash point not reached');
}
function probe(dir){
  let fd;try{fd=openSync(join(dir,'writer.lock'),'wx',0o600);}
  catch(e){if(e.code==='EEXIST'){console.log('BUSY');return;}throw e;}
  closeSync(fd);throw Error('unexpected writer admission');
}
function child(args){return new Promise((resolve,reject)=>{
  const p=spawn(process.execPath,[self,...args],{stdio:['ignore','pipe','pipe']});
  let out='',err='',timedOut=false;
  // Distinguish a deliberate SIGKILL from a watchdog kill.
  const watchdog=setTimeout(()=>{timedOut=true;p.kill('SIGKILL');},10000);
  p.stdout.on('data',b=>{out+=b;});p.stderr.on('data',b=>{err+=b;});
  p.on('error',e=>{clearTimeout(watchdog);reject(e);});
  p.on('close',(code,signal)=>{clearTimeout(watchdog);if(timedOut)reject(Error('worker timeout'));else resolve({code,signal,out:out.trim(),err});});
});}
// Read-only reconciliation against an independently selected fixture anchor.
// A matching anchor never grants permission to remove the crash fence.
function reconcile(dir,expected,next){
  const lock=readFileSync(join(dir,'writer.lock'));
  if(!lock.equals(intent(next)))throw Error('intent mismatch');
  const live=readFileSync(join(dir,'live'));
  if(!live.equals(expected.bytes))throw Error('anchor mismatch');
  const stagePath=join(dir,'stage');
  let stage='ABSENT';
  if(existsSync(stagePath)){
    const bytes=readFileSync(stagePath);
    stage=bytes.equals(next.bytes)?'COMPLETE':'INCOMPLETE';
  }
  return Object.freeze({head:expected.head,stage,decision:'QUARANTINE'});
}
export async function runCheckpointCrash368(){
  let crashes=0,fenced=0,anchors=0,wrong=0,partial=0,complete=0,absent=0;
  for(let choice=0;choice<2;choice++)for(const point of points){
    const dir=mkdtempSync(join(tmpdir(),'palaco-crash-v368-'));
    try{
      const next=successors[choice];syncFile(join(dir,'live'),old.bytes);syncDir(dir);
      const result=await child(['--crash',dir,String(choice),point]);
      assert.equal(result.code,null);assert.equal(result.signal,'SIGKILL');assert.equal(result.err,'');crashes++;
      const afterRename=points.indexOf(point)>=3;
      const expected=afterRename?next:old;
      const alternative=afterRename?old:next;
      const before=readFileSync(join(dir,'live'));
      const evidence=reconcile(dir,expected,next);anchors++;
      assert.equal(evidence.decision,'QUARANTINE');assert.equal(evidence.head,expected.head);
      const stageExpected=point==='stage-partial'?'INCOMPLETE':point==='stage-synced'?'COMPLETE':'ABSENT';
      assert.equal(evidence.stage,stageExpected);
      if(evidence.stage==='INCOMPLETE')partial++;else if(evidence.stage==='COMPLETE')complete++;else absent++;
      assert.throws(()=>reconcile(dir,alternative,next),/anchor mismatch/);wrong++;
      assert.throws(()=>reconcile(dir,expected,successors[1-choice]),/intent mismatch/);wrong++;
      for(let attempt=0;attempt<2;attempt++){
        const denied=await child(['--probe',dir]);
        assert.equal(denied.code,0);assert.equal(denied.out,'BUSY');fenced++;
      }
      assert.deepEqual(readFileSync(join(dir,'live')),before);
      assert.deepEqual(readFileSync(join(dir,'writer.lock')),intent(next));
      assert.deepEqual(reconcile(dir,expected,next),evidence);
    }finally{rmSync(dir,{recursive:true,force:true});}
  }
  assert.deepEqual([crashes,fenced,anchors,wrong,partial,complete,absent],[10,20,10,20,2,2,6]);
  console.log('RESOURCE-REPLAY-CHECKPOINT-CRASH v368 crashes=10 fenced=20 anchors=10 wrong=20 partial=2 complete=2 absent=6');
}
if(process.argv[1]===self){
  if(process.argv[2]==='--crash')crashWorker(process.argv[3],Number(process.argv[4]),process.argv[5]);
  else if(process.argv[2]==='--probe')probe(process.argv[3]);
  else await runCheckpointCrash368();
}
