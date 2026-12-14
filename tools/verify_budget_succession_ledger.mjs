// PALACO GENESIS v370 — review-only durable succession ledger; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { constants, mkdtempSync, openSync, closeSync, fstatSync, readSync,
  writeFileSync, fsyncSync, renameSync, unlinkSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
const id=key=>sha(key.export({type:'spki',format:'der'}));
const hex=(v,n)=>typeof v==='string'&&v.length===n&&/^[0-9a-f]+$/.test(v);
const encode=(domain,value)=>Buffer.from(domain+'\0'+JSON.stringify(value),'utf8');
const entryDomain='PALACO-SUCCESSION-LEDGER-v370';
const checkpointDomain='PALACO-SUCCESSION-CHECKPOINT-v370';
const limit=16384,maxEpoch=8;
const proof=(key,bytes)=>sign(null,bytes,key).toString('hex');
const valid=(key,bytes,sig)=>hex(sig,128)&&verify(null,bytes,key,Buffer.from(sig,'hex'));
function gate(keys,checkpointKey,session,first,evidence){
  const ids=keys.map(id),checkpointId=id(checkpointKey);
  if(keys.length!==2||new Set([...ids,checkpointId,first]).size!==4)throw Error('key separation');
  const initial=Object.freeze({epoch:0,writer:first,revoked:Object.freeze([]),
    head:sha(encode(entryDomain,['root',session,first,evidence,ids,checkpointId]))});
  const body=(s,next)=>encode(entryDomain,[session,evidence,s.epoch,s.head,s.writer,next,s.revoked,ids,checkpointId]);
  function advance(s,record){
    if(!Array.isArray(record)||record.length!==3)throw Error('entry shape');
    const [next,a,b]=record;
    if(s.epoch>=maxEpoch||!hex(next,64)||[s.writer,...s.revoked,...ids,checkpointId].includes(next))throw Error('writer policy');
    const bytes=body(s,next);
    if(!valid(keys[0],bytes,a)||!valid(keys[1],bytes,b))throw Error('witness proof');
    return Object.freeze({epoch:s.epoch+1,writer:next,revoked:Object.freeze([...s.revoked,s.writer]),
      head:sha(encode(entryDomain,[s.head,record]))});
  }
  const checkpointBody=s=>encode(checkpointDomain,[session,evidence,s.epoch,s.head,s.writer,s.revoked,ids,checkpointId]);
  function recover(bytes,checkpoint,floor){
    if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>limit)throw Error('ledger size');
    let log;try{log=JSON.parse(bytes.toString('utf8'));}catch{throw Error('ledger syntax');}
    if(!Array.isArray(log)||log.length>maxEpoch)throw Error('ledger shape');
    if(!bytes.equals(Buffer.from(JSON.stringify(log))))throw Error('ledger canonical');
    let state=initial;for(const record of log)state=advance(state,record);
    if(state.epoch!==floor.epoch||state.head!==floor.head)throw Error('independent floor');
    if(!valid(checkpointKey,checkpointBody(state),checkpoint))throw Error('checkpoint proof');
    return Object.freeze({...state,phase:'FENCED',authorization:'DENY'});
  }
  return {initial,body,advance,checkpointBody,recover};
}
function syncDir(dir){const fd=openSync(dir,'r');try{fsyncSync(fd);}finally{closeSync(fd);}}
function persist(dir,bytes,interrupt=false){
  const stage=join(dir,'stage');const fd=openSync(stage,'wx',0o600);
  try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
  if(interrupt)return;
  renameSync(stage,join(dir,'live'));syncDir(dir);
}
function read(dir){
  if(existsSync(join(dir,'stage')))throw Error('uncertain stage');
  const fd=openSync(join(dir,'live'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const st=fstatSync(fd);if(!st.isFile()||st.size<1||st.size>limit)throw Error('ledger size');
    const bytes=Buffer.alloc(st.size);let at=0;
    while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,null);if(!n)throw Error('ledger truncated');at+=n;}
    if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('ledger growth');return bytes;
  }finally{closeSync(fd);}
}
export function runSuccessionLedger370(){
  const witnesses=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const anchorKey=generateKeyPairSync('ed25519');
  const writers=Array.from({length:4},()=>id(generateKeyPairSync('ed25519').publicKey));
  const keys=witnesses.map(w=>w.publicKey),session='PALACO-v370-fixture';
  const evidence=sha(Buffer.from('v368-fenced-recovery-fixture'));
  const g=gate(keys,anchorKey.publicKey,session,writers[0],evidence);
  const record=(s,next)=>[next,...witnesses.map(w=>proof(w.privateKey,g.body(s,next)))];
  const checkpoint=s=>proof(anchorKey.privateKey,g.checkpointBody(s));
  const floor=s=>Object.freeze({epoch:s.epoch,head:s.head});
  const log=[],states=[g.initial],snapshots=[Buffer.from('[]')];
  for(const next of writers.slice(1,3)){
    const r=record(states.at(-1),next);log.push(r);states.push(g.advance(states.at(-1),r));
    snapshots.push(Buffer.from(JSON.stringify(log)));
  }
  const checkpoints=states.map(checkpoint),floors=states.map(floor);
  const dir=mkdtempSync(join(tmpdir(),'palaco-ledger-v370-'));
  let accepted=0,denied=0,interrupted=0;
  const reject=(fn,reason)=>{assert.throws(fn,reason);denied++;};
  try{
    for(let i=0;i<3;i++){
      if(i){persist(dir,snapshots[i],true);reject(()=>read(dir),/uncertain stage/);interrupted++;
        assert.deepEqual(g.recover(snapshots[i-1],checkpoints[i-1],floors[i-1]).revoked,states[i-1].revoked);
        unlinkSync(join(dir,'stage'));syncDir(dir);}
      persist(dir,snapshots[i]);
      const recovered=g.recover(read(dir),checkpoints[i],floors[i]);
      assert.deepEqual(recovered.revoked,writers.slice(0,i));assert.equal(recovered.writer,writers[i]);
      assert.equal(recovered.phase,'FENCED');assert.equal(recovered.authorization,'DENY');accepted++;
    }
    for(let i=0;i<2;i++)reject(()=>g.recover(snapshots[i],checkpoints[i],floors[2]),/independent floor/);
    const fork=[log[0],record(states[1],writers[3])];
    const forkState=g.advance(states[1],fork[1]);
    reject(()=>g.recover(Buffer.from(JSON.stringify(fork)),checkpoint(forkState),floors[2]),/independent floor/);
    reject(()=>g.recover(snapshots[2],checkpoints[1],floors[2]),/checkpoint proof/);
    reject(()=>g.recover(snapshots[2],proof(witnesses[0].privateKey,g.checkpointBody(states[2])),floors[2]),/checkpoint proof/);
    reject(()=>g.advance(states[2],record(states[2],writers[0])),/writer policy/);
    reject(()=>g.advance(states[2],record(states[2],writers[1])),/writer policy/);
    reject(()=>g.advance(states[2],record(states[2],id(anchorKey.publicKey))),/writer policy/);
    reject(()=>g.advance(states[0],[log[0][0],log[0][1],log[0][1]]),/witness proof/);
    reject(()=>g.advance(states[1],log[0]),/writer policy/);
    reject(()=>g.advance(states[0],[log[0][0],'00'.repeat(64),log[0][2]]),/witness proof/);
    reject(()=>gate(keys,anchorKey.publicKey,'other-session',writers[0],evidence).recover(snapshots[2],checkpoints[2],floors[2]),/witness proof/);
    reject(()=>gate(keys,witnesses[0].publicKey,session,writers[0],evidence),/key separation/);
    reject(()=>g.recover(Buffer.concat([snapshots[2],Buffer.from(' ')]),checkpoints[2],floors[2]),/ledger canonical/);
    reject(()=>g.recover(snapshots[2].subarray(0,-1),checkpoints[2],floors[2]),/ledger syntax/);
    reject(()=>g.recover(Buffer.alloc(limit+1),checkpoints[2],floors[2]),/ledger size/);
    assert.deepEqual(read(dir),snapshots[2]);assert.equal(g.recover(read(dir),checkpoints[2],floors[2]).authorization,'DENY');
  }finally{rmSync(dir,{recursive:true,force:true});}
  assert.deepEqual([accepted,denied,interrupted],[3,18,2]);
  console.log('RESOURCE-REPLAY-SUCCESSION-LEDGER v370 accepted=3 denied=18 interrupted=2 revoked=2 authorization=DENY');
}
if(process.argv[1]===fileURLToPath(import.meta.url))runSuccessionLedger370();
