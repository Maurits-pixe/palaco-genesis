// PALACO GENESIS v367 — review-only local POSIX CAS regression; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { constants, mkdtempSync, openSync, closeSync, fstatSync, readSync,
  writeFileSync, fsyncSync, renameSync, unlinkSync, rmSync, existsSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { spawn } from 'node:child_process';
const root = 'aff8f9f2978abcb903a4f530027e59813b4d232389d288bf7b629952150693dd';
const domain = 'PALACO-SCHEDULE-BUDGET-LEDGER-v365\0';
const events = ['reserve:0','commit:0','reserve:1','commit:1','reserve:2','commit:2',
  'reserve:3','commit:3','hash:reserve','hash:commit'];
const frames = new Map();
function frame(log) {
  let head = root;
  for (let i=0;i<log.length;i++) head=createHash('sha256').update(domain)
    .update(JSON.stringify([head,i,log[i]])).digest('hex');
  const bytes=Buffer.from(JSON.stringify([log.length,head,log]));
  return {head,count:log.length,bytes};
}
const normal=Array.from({length:11},(_,i)=>frame(events.slice(0,i)));
const aborts=[1,3,5,7,9].map(i=>frame([...events.slice(0,i),'abort']));
for(const f of [...normal,...aborts]) frames.set(f.head,f);
assert.equal(normal[10].head,'b31cd0262c74c933745d911d319d5e07e43b53ccbb597e873641a8b6af0dc2f8');
assert.equal(aborts[4].head,'2bcf44930227014f5518a33658c18f1424aac6f6fa3f108d6e8f35f60dbb4d99');
function syncDir(dir) { const fd=openSync(dir,'r');try{fsyncSync(fd);}finally{closeSync(fd);} }
function read(dir) {
  const fd=openSync(join(dir,'live'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);if(!st.isFile()||st.size<1||st.size>1024)throw Error('size');
    const bytes=Buffer.alloc(st.size);let at=0;
    while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,null);if(!n)throw Error('truncated');at+=n;}
    if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('growth');
    const data=JSON.parse(bytes.toString('utf8'));const known=Array.isArray(data)&&frames.get(data[1]);
    if(!known||!bytes.equals(known.bytes))throw Error('unknown checkpoint');
    return known;
  } finally {closeSync(fd);}
}
function publish(dir,f) {
  const fd=openSync(join(dir,'stage'),'wx',0o600);
  try{writeFileSync(fd,f.bytes);fsyncSync(fd);}finally{closeSync(fd);}
  renameSync(join(dir,'stage'),join(dir,'live'));syncDir(dir);
}
function cas(dir,expected,next) {
  const lock=join(dir,'writer.lock');let fd;
  try{fd=openSync(lock,'wx',0o600);}catch(e){if(e.code==='EEXIST')return 'BUSY';throw e;}
  let safe=false;
  try {
    fsyncSync(fd);syncDir(dir);
    // Never silently remove a stage left by an interrupted transaction.
    if(existsSync(join(dir,'stage')))return 'UNCERTAIN';
    const current=read(dir);
    if(current.head!==expected){safe=true;return 'STALE';}
    const candidate=frames.get(next);const index=normal.findIndex(f=>f.head===current.head);
    if(index<0||index>=10||!candidate||candidate.count!==index+1||
       (candidate!==normal[index+1]&&!(index%2===1&&candidate===aborts[(index-1)/2]))) {
      safe=true;return 'INVALID';
    }
    publish(dir,candidate);safe=true;return 'COMMITTED';
  } finally {
    closeSync(fd);
    // Uncertain writes remain fenced; no automatic lock stealing.
    if(safe){unlinkSync(lock);syncDir(dir);}
  }
}
const self=fileURLToPath(import.meta.url);
function worker(dir,expected,next) {
  return new Promise((resolve,reject)=>{
    const child=spawn(process.execPath,[self,'--cas-worker-v367',dir,expected,next],{stdio:['ignore','pipe','pipe']});
    let out='',err='';child.stdout.on('data',b=>{out+=b;});child.stderr.on('data',b=>{err+=b;});
    child.on('error',reject);child.on('close',code=>code===0?resolve(out.trim()):reject(Error(err||String(code))));
  });
}
export async function runCheckpointCas367() {
  const dir=mkdtempSync(join(tmpdir(),'palaco-cas-v367-'));
  let races=0,stale=0,busy=0,invalid=0,fenced=0;
  try {
    // Competing commit vs abort on every pending position; one winner only.
    for(let i=1;i<10;i+=2){
      publish(dir,normal[i]);
      const a=normal[i+1],b=aborts[(i-1)/2];
      const results=await Promise.all([worker(dir,normal[i].head,a.head),worker(dir,normal[i].head,b.head)]);
      assert.equal(results.filter(x=>x==='COMMITTED').length,1);
      assert.ok(results.every(x=>['COMMITTED','BUSY','STALE'].includes(x)));
      const winner=results[0]==='COMMITTED'?a:b;
      assert.equal(read(dir).head,winner.head);races++;
      assert.equal(await worker(dir,normal[i].head,winner.head),'STALE');stale++;
    }
    publish(dir,normal[0]);
    assert.equal(await worker(dir,normal[0].head,normal[2].head),'INVALID');invalid++;
    assert.equal(await worker(dir,normal[0].head,normal[0].head),'INVALID');invalid++;
    const lock=join(dir,'writer.lock');const fd=openSync(lock,'wx',0o600);
    try{assert.equal(await worker(dir,normal[0].head,normal[1].head),'BUSY');busy++;}
    finally{closeSync(fd);unlinkSync(lock);}
    writeFileSync(join(dir,'stage'),normal[1].bytes,{flag:'wx',mode:0o600});
    assert.equal(await worker(dir,normal[0].head,normal[1].head),'UNCERTAIN');fenced++;
    assert.equal(await worker(dir,normal[0].head,normal[1].head),'BUSY');busy++;
    assert.equal(read(dir).head,normal[0].head);
    assert.ok(existsSync(lock));assert.ok(existsSync(join(dir,'stage')));
  }finally{rmSync(dir,{recursive:true,force:true});}
  assert.deepEqual([races,stale,busy,invalid,fenced],[5,5,2,2,1]);
  console.log('RESOURCE-REPLAY-CHECKPOINT-CAS v367 races=5 stale=5 busy=2 invalid=2 fenced=1');
}
if(process.argv[1]===self){
  if(process.argv[2]==='--cas-worker-v367')console.log(cas(...process.argv.slice(3)));
  else await runCheckpointCas367();
}
