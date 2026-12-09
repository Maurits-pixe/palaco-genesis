// PALACO GENESIS v371 — review-only witness rotation; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const sha=b=>createHash('sha256').update(b).digest('hex');
const enc=(kind,value)=>Buffer.from('PALACO-WITNESS-ROTATION-v371\0'+kind+'\0'+JSON.stringify(value));
const der=k=>k.export({type:'spki',format:'der'}).toString('hex');
const fp=k=>sha(Buffer.from(k,'hex'));
const hex=(s,n)=>typeof s==='string'&&s.length===n&&/^[0-9a-f]+$/.test(s);
function key(s){
  if(!hex(s,88))throw Error('key encoding');
  const k=createPublicKey({key:Buffer.from(s,'hex'),format:'der',type:'spki'});
  if(k.asymmetricKeyType!=='ed25519'||der(k)!==s)throw Error('key encoding');
  return k;
}
const sig=(k,b)=>sign(null,b,k).toString('hex');
const ok=(k,b,s)=>hex(s,128)&&verify(null,b,key(k),Buffer.from(s,'hex'));
function gate(session,initial,checkpoint){
  [...initial,checkpoint].forEach(key);
  if(initial.length!==2||new Set([...initial,checkpoint]).size!==3)throw Error('key separation');
  const start={epoch:0,roster:[...initial],revoked:[],head:sha(enc('root',[session,initial,checkpoint]))};
  const body=(s,next)=>[session,checkpoint,s.epoch,s.head,s.roster,s.revoked,next];
  function advance(s,r){
    if(!Array.isArray(r)||r.length!==3||!Array.isArray(r[0])||r[0].length!==2)throw Error('rotation shape');
    const [next,outgoing,incoming]=r;next.forEach(key);
    if(s.epoch>=8||new Set(next).size!==2||next.some(k=>[...s.roster,...s.revoked,checkpoint].includes(k)))throw Error('rotation policy');
    const b=body(s,next);
    for(const [role,roster,proofs] of [['outgoing',s.roster,outgoing],['incoming',next,incoming]]){
      if(!Array.isArray(proofs)||proofs.length!==2||!roster.every((k,i)=>ok(k,enc(role,b),proofs[i])))throw Error('rotation proof');
    }
    return {epoch:s.epoch+1,roster:next.slice(),revoked:[...s.revoked,...s.roster],head:sha(enc('entry',[s.head,r]))};
  }
  const cp=s=>enc('checkpoint',[session,checkpoint,s.epoch,s.head,s.roster,s.revoked]);
  const audit=(s,digest)=>enc('historical',[session,s.epoch,s.head,digest]);
  function recover(bytes,floor,signature){
    if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>32768)throw Error('ledger size');
    let log;try{log=JSON.parse(bytes.toString('utf8'));}catch{throw Error('ledger syntax');}
    if(!Array.isArray(log)||log.length>8)throw Error('ledger shape');
    if(!bytes.equals(Buffer.from(JSON.stringify(log))))throw Error('ledger canonical');
    const states=[start];for(const r of log)states.push(advance(states.at(-1),r));
    const s=states.at(-1);
    if(s.epoch!==floor.epoch||s.head!==floor.head)throw Error('independent floor');
    if(!ok(checkpoint,cp(s),signature))throw Error('checkpoint proof');
    return Object.freeze({epoch:s.epoch,head:s.head,roster:Object.freeze(s.roster.map(fp)),revoked:Object.freeze(s.revoked.map(fp)),authorization:'DENY',
      historical(epoch,digest,proofs){
        if(!Number.isInteger(epoch)||epoch<0||epoch> s.epoch||!hex(digest,64)||!Array.isArray(proofs)||proofs.length!==2)throw Error('historical shape');
        const h=states[epoch];if(!h.roster.every((k,i)=>ok(k,audit(h,digest),proofs[i])))throw Error('historical proof');
        return 'HISTORICAL_ONLY';
      }});
  }
  return {start,body,advance,cp,audit,recover};
}
export function runWitnessRotation371(){
  const pairs=Array.from({length:5},()=>Array.from({length:2},()=>generateKeyPairSync('ed25519')));
  const rosters=pairs.map(p=>p.map(k=>der(k.publicKey)));
  const anchor=generateKeyPairSync('ed25519'),checkpoint=der(anchor.publicKey),session='PALACO-v371-fixture';
  const g=gate(session,rosters[0],checkpoint);
  const make=(s,next,oldKeys,newKeys)=>{const b=g.body(s,next);return [next,oldKeys.map(k=>sig(k.privateKey,enc('outgoing',b))),newKeys.map(k=>sig(k.privateKey,enc('incoming',b)))];};
  const states=[g.start],log=[],snapshots=[Buffer.from('[]')];
  for(let i=0;i<3;i++){const r=make(states[i],rosters[i+1],pairs[i],pairs[i+1]);log.push(r);states.push(g.advance(states[i],r));snapshots.push(Buffer.from(JSON.stringify(log)));}
  const floor=s=>({epoch:s.epoch,head:s.head}),cp=s=>sig(anchor.privateKey,g.cp(s));
  let accepted=0,denied=0,historical=0;
  const reject=(f,r)=>{assert.throws(f,r);denied++;};
  const digest=sha(Buffer.from('v370-revocation-checkpoint-fixture'));
  const proofs=states.map((s,i)=>pairs[i].map(k=>sig(k.privateKey,g.audit(s,digest))));
  for(let i=0;i<4;i++){
    const r=g.recover(snapshots[i],floor(states[i]),cp(states[i]));
    assert.deepEqual(r.revoked,rosters.slice(0,i).flat().map(fp));assert.equal(r.authorization,'DENY');accepted++;
    for(let j=0;j<=i;j++){assert.equal(r.historical(j,digest,proofs[j]),'HISTORICAL_ONLY');historical++;}
  }
  const last=states[3],current=g.recover(snapshots[3],floor(last),cp(last));
  for(let i=0;i<3;i++)reject(()=>g.recover(snapshots[i],floor(last),cp(states[i])),/independent floor/);
  for(let i=0;i<3;i++)reject(()=>g.advance(last,make(last,rosters[i],pairs[3],pairs[i])),/rotation policy/);
  const fork=[...log.slice(0,2),make(states[2],rosters[4],pairs[2],pairs[4])],forkState=g.advance(states[2],fork[2]);
  reject(()=>g.recover(Buffer.from(JSON.stringify(fork)),floor(last),cp(forkState)),/independent floor/);
  reject(()=>g.recover(snapshots[3],floor(last),cp(states[2])),/checkpoint proof/);
  reject(()=>g.advance(states[0],[log[0][0],log[0][1].slice(0,1),log[0][2]]),/rotation proof/);
  reject(()=>g.advance(states[0],[log[0][0],log[0][1],[log[0][2][0],log[0][2][0]]]),/rotation proof/);
  reject(()=>g.advance(states[0],[log[0][0],log[0][2],log[0][1]]),/rotation proof/);
  reject(()=>g.advance(states[1],make(states[1],rosters[2],pairs[0],pairs[2])),/rotation proof/);
  reject(()=>g.advance(states[0],[[checkpoint,rosters[1][1]],[],[]]),/rotation policy/);
  reject(()=>g.advance(states[0],[[rosters[1][0],rosters[1][0]],[],[]]),/rotation policy/);
  reject(()=>g.advance(states[0],[['00',rosters[1][1]],[],[]]),/key encoding/);
  reject(()=>gate('other',rosters[0],checkpoint).recover(snapshots[3],floor(last),cp(last)),/rotation proof/);
  reject(()=>current.historical(3,digest,proofs[0]),/historical proof/);
  reject(()=>current.historical(0,'00'.repeat(32),proofs[0]),/historical proof/);
  reject(()=>current.historical(4,digest,proofs[0]),/historical shape/);
  reject(()=>g.recover(Buffer.concat([snapshots[3],Buffer.from(' ')]),floor(last),cp(last)),/ledger canonical/);
  reject(()=>g.recover(Buffer.alloc(32769),floor(last),cp(last)),/ledger size/);
  reject(()=>g.recover(snapshots[3].subarray(0,-1),floor(last),cp(last)),/ledger syntax/);
  reject(()=>gate(session,rosters[0],rosters[0][0]),/key separation/);
  assert.deepEqual([accepted,denied,historical,current.revoked.length],[4,23,10,6]);
  console.log('RESOURCE-REPLAY-WITNESS-ROTATION v371 accepted=4 denied=23 historical=10 revoked=6 authorization=DENY');
}
// v372: signed logical chronology; exact signature bytes must be committed
// before the corresponding witness rotation. No claim of trusted UTC time.
export function runHistoricalChronology372(){
  const pairs=Array.from({length:4},()=>Array.from({length:2},()=>generateKeyPairSync('ed25519')));
  const rosters=pairs.map(p=>p.map(k=>der(k.publicKey)));
  const checkpoint=generateKeyPairSync('ed25519'),clock=generateKeyPairSync('ed25519');
  const session='PALACO-v372-fixture',clockKey=der(clock.publicKey),cpKey=der(checkpoint.publicKey);
  assert.equal(new Set([...rosters.flat(),clockKey,cpKey]).size,10);
  const g=gate(session,rosters[0],cpKey),states=[g.start],rotations=[];
  for(let i=0;i<3;i++){
    const b=g.body(states[i],rosters[i+1]);
    const r=[rosters[i+1],pairs[i].map(k=>sig(k.privateKey,enc('outgoing',b))),pairs[i+1].map(k=>sig(k.privateKey,enc('incoming',b)))];
    rotations.push(r);states.push(g.advance(states[i],r));
  }
  const last=states[3],verified=g.recover(Buffer.from(JSON.stringify(rotations)),{epoch:3,head:last.head},sig(checkpoint.privateKey,g.cp(last)));
  const encode=(kind,v)=>Buffer.from('PALACO-HISTORICAL-CHRONOLOGY-v372\0'+kind+'\0'+JSON.stringify(v));
  const root=sha(encode('root',[session,clockKey,cpKey,states[0].head]));
  const digest=sha(Buffer.from('v372-historical-evidence'));
  const proofs=states.map((s,i)=>pairs[i].map(k=>sig(k.privateKey,g.audit(s,digest))));
  const commitment=(e,d,p)=>sha(encode('proof',[session,e,states[e].head,d,p]));
  const issue=(head,index,tick,kind,epoch,value)=>{
    const body=[session,head,index,tick,kind,epoch,states[epoch].head,value];
    return [body,sig(clock.privateKey,encode('event',body))];
  };
  const eventHead=r=>sha(encode('chain',r));
  const log=[];let head=root;
  for(let epoch=0;epoch<4;epoch++){
    const r=issue(head,log.length,100+log.length,'proof',epoch,commitment(epoch,digest,proofs[epoch]));
    log.push(r);head=eventHead(r);
    if(epoch<3){const t=issue(head,log.length,100+log.length,'rotation',epoch,states[epoch+1].head);log.push(t);head=eventHead(t);}
  }
  // Distinct, independently supplied exact journal checkpoint. The fixture
  // authority is local; both the anchor and trust roots must be external in production.
  const floor=Object.freeze({count:log.length,head,epoch:3,registry:last.head});
  const floorBody=f=>encode('checkpoint',[session,f.count,f.head,f.epoch,f.registry,clockKey]);
  const floorSig=sig(checkpoint.privateKey,floorBody(floor));
  function recover(bytes,f,signature){
    if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>32768)throw Error('chronology size');
    let records;try{records=JSON.parse(bytes.toString('utf8'));}catch{throw Error('chronology syntax');}
    if(!Array.isArray(records)||records.length>32||!bytes.equals(Buffer.from(JSON.stringify(records))))throw Error('chronology canonical');
    if(!ok(cpKey,floorBody(f),signature)||f.epoch!==verified.epoch||f.registry!==verified.head)throw Error('chronology checkpoint');
    if(records.length!==f.count)throw Error('chronology count');
    let previous=root,tick=-1,epoch=0;const admitted=new Set();
    for(let i=0;i<records.length;i++){
      const r=records[i];if(!Array.isArray(r)||r.length!==2||!Array.isArray(r[0])||r[0].length!==8)throw Error('chronology shape');
      const [b,s]=r,[scope,prior,index,time,kind,e,registry,value]=b;
      if(!ok(clockKey,encode('event',b),s))throw Error('chronology witness');
      if(scope!==session||prior!==previous||index!==i||!Number.isSafeInteger(time)||time<=tick)throw Error('chronology order');
      if(e!==epoch||registry!==states[epoch].head)throw Error('chronology epoch');
      if(kind==='rotation'){
        if(epoch>=3||value!==states[epoch+1].head)throw Error('chronology rotation');
        epoch++;
      }else if(kind==='proof'){
        if(!hex(value,64)||admitted.has(value))throw Error('chronology proof');
        admitted.add(value);
      }else throw Error('chronology kind');
      previous=eventHead(r);tick=time;
    }
    if(previous!==f.head||epoch!==f.epoch)throw Error('chronology anchor');
    return Object.freeze({authorization:'DENY',historical(e,d,p){
      const result=verified.historical(e,d,p);
      if(!admitted.has(commitment(e,d,p)))throw Error('uncommitted historical proof');
      return result;
    }});
  }
  const bytes=Buffer.from(JSON.stringify(log)),r=recover(bytes,floor,floorSig);
  let accepted=0,denied=0;const reject=(fn,reason)=>{assert.throws(fn,reason);denied++;};
  for(let e=0;e<4;e++){assert.equal(r.historical(e,digest,proofs[e]),'HISTORICAL_ONLY');accepted++;}
  const late=sha(Buffer.from('created after rotation'));
  const lateProof=pairs[0].map(k=>sig(k.privateKey,g.audit(states[0],late)));
  assert.equal(verified.historical(0,late,lateProof),'HISTORICAL_ONLY');
  reject(()=>r.historical(0,late,lateProof),/uncommitted historical proof/);
  reject(()=>r.historical(1,digest,proofs[0]),/historical proof/);
  reject(()=>recover(Buffer.from(JSON.stringify(log.slice(0,-1))),floor,floorSig),/chronology count/);
  reject(()=>recover(bytes,{...floor,head:root},floorSig),/chronology checkpoint/);
  reject(()=>recover(bytes,floor,sig(clock.privateKey,floorBody(floor))),/chronology checkpoint/);
  const rewrite=(index,change)=>{const copy=structuredClone(log);let prev=root;for(let i=0;i<copy.length;i++){const b=copy[i][0];b[1]=prev;if(i===index)change(b);copy[i]=[b,sig(clock.privateKey,encode('event',b))];prev=eventHead(copy[i]);}return Buffer.from(JSON.stringify(copy));};
  reject(()=>recover(rewrite(0,b=>{b[7]=commitment(0,late,lateProof);}),floor,floorSig),/chronology anchor/);
  reject(()=>recover(rewrite(2,b=>{b[3]=100;}),floor,floorSig),/chronology order/);
  reject(()=>recover(rewrite(2,b=>{b[5]=0;b[6]=states[0].head;}),floor,floorSig),/chronology epoch/);
  reject(()=>recover(rewrite(1,b=>{b[7]=states[3].head;}),floor,floorSig),/chronology rotation/);
  reject(()=>recover(rewrite(0,b=>{b[0]='other';}),floor,floorSig),/chronology order/);
  const forged=structuredClone(log);forged[0][1]='00'.repeat(64);
  reject(()=>recover(Buffer.from(JSON.stringify(forged)),floor,floorSig),/chronology witness/);
  reject(()=>recover(Buffer.concat([bytes,Buffer.from(' ')]),floor,floorSig),/chronology canonical/);
  reject(()=>recover(Buffer.alloc(32769),floor,floorSig),/chronology size/);
  assert.equal(r.authorization,'DENY');assert.deepEqual([accepted,denied,log.length],[4,13,7]);
  console.log('RESOURCE-REPLAY-HISTORICAL-CHRONOLOGY v372 accepted=4 denied=13 events=7 lateProofDenied=1 authorization=DENY');
}
if(process.argv[1]===fileURLToPath(import.meta.url)){runWitnessRotation371();runHistoricalChronology372();}
