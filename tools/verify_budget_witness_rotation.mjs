// PALACO GENESIS v371 — review-only witness rotation; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { constants, mkdtempSync, openSync, closeSync, fstatSync, readSync, writeFileSync, fsyncSync, renameSync, unlinkSync, existsSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { readFileSync, lstatSync } from 'node:fs';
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
// v373: independently signed logical journals and exact, separately pinned
// checkpoint heads. Agreement is about event order, not UTC or clock accuracy.
export function runDualTimeWitness373(){
  const pairs=Array.from({length:3},()=>Array.from({length:2},()=>generateKeyPairSync('ed25519')));
  const rosters=pairs.map(p=>p.map(k=>der(k.publicKey)));
  const registryKey=generateKeyPairSync('ed25519');
  const clocks=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const anchors=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const clockIds=clocks.map(k=>der(k.publicKey)),anchorIds=anchors.map(k=>der(k.publicKey));
  const registryId=der(registryKey.publicKey),session='PALACO-v373-fixture';
  assert.equal(new Set([...rosters.flat(),...clockIds,...anchorIds,registryId]).size,11);
  const g=gate(session,rosters[0],registryId),states=[g.start],rotations=[];
  for(let i=0;i<2;i++){
    const b=g.body(states[i],rosters[i+1]);
    const r=[rosters[i+1],pairs[i].map(k=>sig(k.privateKey,enc('outgoing',b))),pairs[i+1].map(k=>sig(k.privateKey,enc('incoming',b)))];
    rotations.push(r);states.push(g.advance(states[i],r));
  }
  const last=states[2],registry=g.recover(Buffer.from(JSON.stringify(rotations)),{epoch:2,head:last.head},sig(registryKey.privateKey,g.cp(last)));
  const E=(kind,v)=>Buffer.from('PALACO-DUAL-TIME-v373\0'+kind+'\0'+JSON.stringify(v));
  const digest=sha(Buffer.from('v373-evidence'));
  const proofs=states.map((s,i)=>pairs[i].map(k=>sig(k.privateKey,g.audit(s,digest))));
  const commit=(e,d,p)=>sha(E('proof',[session,e,states[e].head,d,p]));
  const semantic=[];
  for(let e=0;e<3;e++){
    semantic.push(['proof',e,states[e].head,commit(e,digest,proofs[e])]);
    if(e<2)semantic.push(['rotation',e,states[e].head,states[e+1].head]);
  }
  const root=c=>sha(E('root',[session,c,clockIds[c],anchorIds[c],registryId,states[0].head]));
  const recordHead=r=>sha(E('chain',r));
  const checkpointBody=(c,f)=>E('checkpoint',[session,c,clockIds[c],anchorIds[c],f.count,f.head,f.registry]);
  function build(c,events,ticks=events.map((_,i)=>100+c*1000+i*3)){
    let prior=root(c);const records=events.map((event,i)=>{
      const b=[session,c,prior,i,ticks[i],event],r=[b,sig(clocks[c].privateKey,E('event',b))];prior=recordHead(r);return r;
    });
    const floor=Object.freeze({count:records.length,head:prior,registry:last.head});
    return {bytes:Buffer.from(JSON.stringify(records)),floor,proof:sig(anchors[c].privateKey,checkpointBody(c,floor))};
  }
  const bundles=[0,1].map(c=>build(c,semantic));
  const trusted=Object.freeze(bundles.map(b=>b.floor));
  function recover(c,b,f){
    if(!Buffer.isBuffer(b.bytes)||b.bytes.length<1||b.bytes.length>32768)throw Error('journal size');
    let records;try{records=JSON.parse(b.bytes.toString('utf8'));}catch{throw Error('journal syntax');}
    if(!Array.isArray(records)||records.length>32||!b.bytes.equals(Buffer.from(JSON.stringify(records))))throw Error('journal canonical');
    if(!ok(anchorIds[c],checkpointBody(c,b.floor),b.proof))throw Error('checkpoint proof');
    if(b.floor.count!==f.count||b.floor.head!==f.head||b.floor.registry!==f.registry||f.registry!==registry.head)throw Error('independent floor');
    if(records.length!==f.count)throw Error('journal count');
    let prior=root(c),tick=-1,epoch=0;const out=[],seen=new Set();
    for(let i=0;i<records.length;i++){
      const r=records[i];if(!Array.isArray(r)||r.length!==2||!Array.isArray(r[0])||r[0].length!==6)throw Error('journal shape');
      const [b,s]=r,[scope,channel,previous,index,time,event]=b;
      if(!ok(clockIds[c],E('event',b),s))throw Error('time proof');
      if(scope!==session||channel!==c||previous!==prior||index!==i||!Number.isSafeInteger(time)||time<=tick)throw Error('journal order');
      if(!Array.isArray(event)||event.length!==4)throw Error('event shape');
      const [kind,e,registryHead,value]=event;
      if(e!==epoch||registryHead!==states[epoch].head)throw Error('event epoch');
      if(kind==='rotation'){
        if(epoch>=2||value!==states[epoch+1].head)throw Error('rotation binding');epoch++;
      }else if(kind==='proof'){
        if(!hex(value,64)||seen.has(value))throw Error('proof commitment');seen.add(value);
      }else throw Error('event kind');
      out.push(event);prior=recordHead(r);tick=time;
    }
    if(prior!==f.head||epoch!==2)throw Error('journal anchor');
    return out;
  }
  function reconcile(a,b,floors){
    const x=recover(0,a,floors[0]),y=recover(1,b,floors[1]);
    if(JSON.stringify(x)!==JSON.stringify(y))throw Error('temporal split view');
    const admitted=new Set(x.filter(e=>e[0]==='proof').map(e=>e[3]));
    return Object.freeze({authorization:'DENY',historical(e,d,p){
      const result=registry.historical(e,d,p);if(!admitted.has(commit(e,d,p)))throw Error('uncommitted proof');return result;
    }});
  }
  let accepted=0,denied=0;const reject=(f,r)=>{assert.throws(f,r);denied++;};
  const result=reconcile(...bundles,trusted);
  for(let e=0;e<3;e++){assert.equal(result.historical(e,digest,proofs[e]),'HISTORICAL_ONLY');accepted++;}
  const late=sha(Buffer.from('late v373 proof')),lateProof=pairs[0].map(k=>sig(k.privateKey,g.audit(states[0],late)));
  reject(()=>result.historical(0,late,lateProof),/uncommitted proof/);
  const fork=structuredClone(semantic);fork[0][3]=commit(0,late,lateProof);
  const forkBundles=[0,1].map(c=>build(c,fork));
  // Even individually valid signed views fail when their event orders disagree.
  reject(()=>reconcile(bundles[0],forkBundles[1],[trusted[0],forkBundles[1].floor]),/temporal split view/);
  reject(()=>reconcile(forkBundles[0],forkBundles[1],trusted),/independent floor/);
  reject(()=>reconcile(bundles[1],bundles[0],trusted),/checkpoint proof/);
  reject(()=>reconcile(bundles[0],{...bundles[1],proof:bundles[0].proof},trusted),/checkpoint proof/);
  const badTick=build(1,semantic,[100,103,103,109,112]);
  reject(()=>reconcile(bundles[0],badTick,[trusted[0],badTick.floor]),/journal order/);
  const badEpoch=structuredClone(semantic);badEpoch[2][1]=0;
  const wrongEpoch=build(1,badEpoch);
  reject(()=>reconcile(bundles[0],wrongEpoch,[trusted[0],wrongEpoch.floor]),/event epoch/);
  const wrongRotation=structuredClone(semantic);wrongRotation[1][3]=last.head;
  const wrong=build(1,wrongRotation);
  reject(()=>reconcile(bundles[0],wrong,[trusted[0],wrong.floor]),/rotation binding/);
  const broken=JSON.parse(bundles[1].bytes);broken[0][1]='00'.repeat(64);
  reject(()=>reconcile(bundles[0],{...bundles[1],bytes:Buffer.from(JSON.stringify(broken))},trusted),/time proof/);
  reject(()=>reconcile(bundles[0],{...bundles[1],bytes:Buffer.from('[]')},trusted),/journal count/);
  reject(()=>reconcile(bundles[0],{...bundles[1],bytes:Buffer.concat([bundles[1].bytes,Buffer.from(' ')])},trusted),/journal canonical/);
  reject(()=>reconcile(bundles[0],{...bundles[1],bytes:Buffer.alloc(32769)},trusted),/journal size/);
  assert.equal(result.authorization,'DENY');assert.deepEqual([accepted,denied,semantic.length],[3,12,5]);
  console.log('RESOURCE-REPLAY-DUAL-TIME v373 accepted=3 denied=12 events=5 channels=2 authorization=DENY');
  // v374: cross-signed publication of actual v373 journals, with two distinct
  // local custody directories and a separately supplied exact publication pin.
  const custodians=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const custodyIds=custodians.map(k=>der(k.publicKey));
  assert.equal(new Set([...rosters.flat(),...clockIds,...anchorIds,registryId,...custodyIds]).size,13);
  const P=(kind,v)=>Buffer.from('PALACO-TEMPORAL-CUSTODY-v374\0'+kind+'\0'+JSON.stringify(v));
  const genesis=sha(P('root',[session,registryId,clockIds,anchorIds,custodyIds]));
  const describe=(generation,previous,bs)=>[session,generation,previous,last.head,
    bs.map(b=>[b.floor.count,b.floor.head,b.floor.registry,sha(b.bytes),b.proof]),clockIds,anchorIds,custodyIds];
  const publication=(generation,previous,bs)=>{
    const body=describe(generation,previous,bs);
    const proofs=anchors.map(k=>sig(k.privateKey,P('publication',body)));
    const head=sha(P('head',[body,proofs]));
    const receipts=custodians.map((k,c)=>Buffer.from(JSON.stringify([body,proofs,c,sig(k.privateKey,P('receipt',[head,c,custodyIds[c]]))])));
    return {head,receipts};
  };
  const first=publication(0,genesis,bundles);
  const extra=sha(Buffer.from('v374 additional historical evidence'));
  const extraProof=pairs[2].map(k=>sig(k.privateKey,g.audit(last,extra)));
  const extended=[...semantic,['proof',2,last.head,commit(2,extra,extraProof)]];
  const nextBundles=[0,1].map(c=>build(c,extended));
  for(let c=0;c<2;c++)assert.deepEqual(JSON.parse(nextBundles[c].bytes).slice(0,5),JSON.parse(bundles[c].bytes));
  const second=publication(1,first.head,nextBundles);
  const pins=[Object.freeze({generation:0,previous:genesis,head:first.head}),Object.freeze({generation:1,previous:first.head,head:second.head})];
  function readReceipt(bytes,c){
    if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>16384)throw Error('custody size');
    let r;try{r=JSON.parse(bytes.toString('utf8'));}catch{throw Error('custody syntax');}
    if(!Array.isArray(r)||r.length!==4||!bytes.equals(Buffer.from(JSON.stringify(r))))throw Error('custody canonical');
    const [body,proofs,channel,receipt]=r;
    if(!Array.isArray(body)||body.length!==8||!Array.isArray(proofs)||proofs.length!==2||channel!==c)throw Error('custody shape');
    if(!anchors.every((_,i)=>ok(anchorIds[i],P('publication',body),proofs[i])))throw Error('publication proof');
    const head=sha(P('head',[body,proofs]));
    if(!ok(custodyIds[c],P('receipt',[head,c,custodyIds[c]]),receipt))throw Error('custody proof');
    return {body,head};
  }
  function restore(receipts,bs,pin){
    const a=readReceipt(receipts[0],0),b=readReceipt(receipts[1],1);
    if(a.head!==b.head)throw Error('custody split view');
    if(a.head!==pin.head||a.body[1]!==pin.generation||a.body[2]!==pin.previous)throw Error('publication floor');
    if(JSON.stringify(a.body)!==JSON.stringify(describe(pin.generation,pin.previous,bs)))throw Error('publication binding');
    return reconcile(...bs,bs.map(x=>x.floor));
  }
  const dirs=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-temporal-v374-')));
  function syncDir(dir){const fd=openSync(dir,'r');try{fsyncSync(fd);}finally{closeSync(fd);}}
  function save(c,bytes,interrupt=false){const dir=dirs[c],stage=join(dir,'stage');const fd=openSync(stage,'wx',0o600);
    try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
    if(!interrupt){renameSync(stage,join(dir,'receipt'));syncDir(dir);}}
  function load(c){const dir=dirs[c];if(existsSync(join(dir,'stage')))throw Error('uncertain custody');
    const fd=openSync(join(dir,'receipt'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{const st=fstatSync(fd);if(!st.isFile()||st.size<1||st.size>16384)throw Error('custody size');
      const bytes=Buffer.alloc(st.size);let at=0;while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,null);if(!n)throw Error('custody truncated');at+=n;}
      if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('custody growth');return bytes;
    }finally{closeSync(fd);}}
  let published=0,custodyDenied=0,interrupted=0;
  const refuse=(fn,reason)=>{assert.throws(fn,reason);custodyDenied++;};
  try{
    for(let c=0;c<2;c++)save(c,first.receipts[c]);
    assert.equal(restore(dirs.map((_,c)=>load(c)),bundles,pins[0]).historical(0,digest,proofs[0]),'HISTORICAL_ONLY');published++;
    save(0,second.receipts[0]);
    refuse(()=>restore([load(0),load(1)],nextBundles,pins[1]),/custody split view/);
    save(1,second.receipts[1],true);refuse(()=>load(1),/uncertain custody/);interrupted++;
    unlinkSync(join(dirs[1],'stage'));syncDir(dirs[1]);save(1,second.receipts[1]);
    const stored=[load(0),load(1)],recovered=restore(stored,nextBundles,pins[1]);
    assert.equal(recovered.historical(2,extra,extraProof),'HISTORICAL_ONLY');assert.equal(recovered.authorization,'DENY');published++;
    refuse(()=>restore(first.receipts,bundles,pins[1]),/publication floor/);
    refuse(()=>restore(second.receipts,nextBundles,pins[0]),/publication floor/);
    refuse(()=>restore(stored,bundles,pins[1]),/publication binding/);
    refuse(()=>restore(stored.slice().reverse(),nextBundles,pins[1]),/custody shape/);
    const damaged=JSON.parse(stored[1]);damaged[3]='00'.repeat(64);
    refuse(()=>restore([stored[0],Buffer.from(JSON.stringify(damaged))],nextBundles,pins[1]),/custody proof/);
    const altered=JSON.parse(stored[1]);altered[1][0]='00'.repeat(64);
    refuse(()=>restore([stored[0],Buffer.from(JSON.stringify(altered))],nextBundles,pins[1]),/publication proof/);
    const forkPub=publication(1,first.head,[0,1].map(c=>build(c,[...fork,extended.at(-1)])));
    refuse(()=>restore(forkPub.receipts,nextBundles,pins[1]),/publication floor/);
    refuse(()=>restore([stored[0],Buffer.concat([stored[1],Buffer.from(' ')])],nextBundles,pins[1]),/custody canonical/);
    refuse(()=>restore([stored[0],Buffer.alloc(16385)],nextBundles,pins[1]),/custody size/);
    refuse(()=>restore([stored[0],stored[1].subarray(0,-1)],nextBundles,pins[1]),/custody syntax/);
    assert.deepEqual([load(0),load(1)],stored);
  }finally{for(const dir of dirs)rmSync(dir,{recursive:true,force:true});}
  assert.deepEqual([published,custodyDenied,interrupted],[2,12,1]);
  console.log('RESOURCE-REPLAY-TEMPORAL-CUSTODY v374 published=2 denied=12 interrupted=1 custodians=2 authorization=DENY');
  // v375: custody succession is tied to actual v374 receipts and v373 journals.
  // Historical receipts are replayed under the roster that originally issued them.
  const S=(kind,v)=>Buffer.from('PALACO-TEMPORAL-CUSTODIAN-SUCCESSION-v375\0'+kind+'\0'+JSON.stringify(v));
  const successorPairs=Array.from({length:3},()=>[0,1].map(()=>generateKeyPairSync('ed25519')));
  const floorKey=generateKeyPairSync('ed25519'),floorId=der(floorKey.publicKey);
  const reserved=[...rosters.flat(),...clockIds,...anchorIds,registryId,floorId];
  const allIds=[...reserved,...custodyIds,...successorPairs.flat().map(k=>der(k.publicKey))];
  assert.equal(new Set(allIds).size,20);
  const receiptHashes=rs=>rs.map(b=>sha(b));
  const initial375={epoch:0,generation:1,head:second.head,roster:custodyIds.slice(),revoked:[],
    rotation:sha(S('root',[session,second.head,receiptHashes(second.receipts),custodyIds,floorId])),
    receipts:receiptHashes(second.receipts),bundles:nextBundles};
  const rotationBody=(s,next)=>[session,s.epoch,s.generation,s.head,s.rotation,s.receipts,s.roster,s.revoked,next,floorId];
  const publicationBody=(s,next,rotation,bs)=>[session,s.generation+1,s.head,rotation,last.head,next,
    bs.map(b=>[b.floor.count,b.floor.head,b.floor.registry,sha(b.bytes),b.proof])];
  const receiptBody=(head,rotation,c,k)=>S('receipt',[session,head,rotation,c,k]);
  function propose375(s,oldKeys,newKeys,bs){
    const next=newKeys.map(k=>der(k.publicKey)),body=rotationBody(s,next);
    const out=oldKeys.map(k=>sig(k.privateKey,S('outgoing',body))),inc=newKeys.map(k=>sig(k.privateKey,S('incoming',body)));
    const rotation=sha(S('rotation',[body,out,inc]));
    const pub=publicationBody(s,next,rotation,bs),att=anchors.map(k=>sig(k.privateKey,S('publication',pub)));
    const head=sha(S('head',[pub,att]));
    return [next,out,inc,pub,att,newKeys.map((k,c)=>sig(k.privateKey,receiptBody(head,rotation,c,next[c])))];
  }
  function advance375(s,r,bs){
    if(!Array.isArray(r)||r.length!==6||!Array.isArray(r[0])||r[0].length!==2)throw Error('succession shape');
    const [next,out,inc,pub,att,receipts]=r;next.forEach(key);
    if(s.epoch>=8||new Set(next).size!==2||next.some(k=>[...reserved,...s.roster,...s.revoked].includes(k)))throw Error('custodian policy');
    const body=rotationBody(s,next);
    for(const [role,keys,proofs] of [['outgoing',s.roster,out],['incoming',next,inc]]){
      if(!Array.isArray(proofs)||proofs.length!==2||!keys.every((k,c)=>ok(k,S(role,body),proofs[c])))throw Error('succession proof');
    }
    const rotation=sha(S('rotation',[body,out,inc]));
    if(JSON.stringify(pub)!==JSON.stringify(publicationBody(s,next,rotation,bs)))throw Error('publication continuity');
    if(!Array.isArray(att)||att.length!==2||!anchorIds.every((k,c)=>ok(k,S('publication',pub),att[c])))throw Error('publication attestation');
    const head=sha(S('head',[pub,att]));
    if(!Array.isArray(receipts)||receipts.length!==2||!next.every((k,c)=>ok(k,receiptBody(head,rotation,c,k),receipts[c])))throw Error('successor receipt');
    const result=reconcile(...bs,bs.map(b=>b.floor));
    for(let c=0;c<2;c++){
      const before=JSON.parse(s.bundles[c].bytes),after=JSON.parse(bs[c].bytes);
      if(after.length<=before.length||JSON.stringify(after.slice(0,before.length))!==JSON.stringify(before))throw Error('journal continuity');
    }
    return {epoch:s.epoch+1,generation:s.generation+1,head,rotation,roster:next.slice(),revoked:[...s.revoked,...s.roster],
      receipts:receipts.map((proof,c)=>sha(S('receipt-record',[head,rotation,c,next[c],proof]))),bundles:bs,result};
  }
  const states375=[initial375],records375=[],bundleHistory375=[];
  let events375=extended.slice(),priorKeys375=custodians;
  for(let i=0;i<2;i++){
    const d=sha(Buffer.from('v375 additional evidence '+i)),p=pairs[2].map(k=>sig(k.privateKey,g.audit(last,d)));
    events375.push(['proof',2,last.head,commit(2,d,p)]);
    const bs=[0,1].map(c=>build(c,events375)),r=propose375(states375.at(-1),priorKeys375,successorPairs[i],bs);
    records375.push(r);bundleHistory375.push(bs);states375.push(advance375(states375.at(-1),r,bs));priorKeys375=successorPairs[i];
    assert.equal(states375.at(-1).result.historical(2,d,p),'HISTORICAL_ONLY');
  }
  const checkpoint375=s=>S('checkpoint',[session,s.epoch,s.generation,s.head,s.rotation,s.roster,s.revoked,s.receipts,floorId]);
  const pin375=s=>Object.freeze({epoch:s.epoch,head:s.head,rotation:s.rotation});
  const floor375=states375.map(pin375),signed375=states375.map(s=>sig(floorKey.privateKey,checkpoint375(s)));
  const archive375=states375.map((_,i)=>Buffer.from(JSON.stringify(records375.slice(0,i))));
  function replay375(bytes,history,pin,proof,baseline=second.receipts){
    if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>65536)throw Error('succession archive size');
    let records;try{records=JSON.parse(bytes.toString('utf8'));}catch{throw Error('succession archive syntax');}
    if(!Array.isArray(records)||records.length>8||!bytes.equals(Buffer.from(JSON.stringify(records))))throw Error('succession archive canonical');
    if(records.length!==history.length)throw Error('succession archive count');
    // Reverify original receipts against the separately fixed v374 publication.
    restore(baseline,nextBundles,pins[1]);
    if(JSON.stringify(receiptHashes(baseline))!==JSON.stringify(initial375.receipts))throw Error('historical receipt binding');
    let s=initial375;for(let i=0;i<records.length;i++)s=advance375(s,records[i],history[i]);
    if(s.epoch!==pin.epoch||s.head!==pin.head||s.rotation!==pin.rotation)throw Error('succession floor');
    if(!ok(floorId,checkpoint375(s),proof))throw Error('succession checkpoint');
    return Object.freeze({epoch:s.epoch,head:s.head,revoked:Object.freeze(s.revoked.map(fp)),authorization:'DENY'});
  }
  let accepted375=0,denied375=0;
  const reject375=(fn,reason)=>{assert.throws(fn,reason);denied375++;};
  for(let i=0;i<3;i++){
    const recovered=replay375(archive375[i],bundleHistory375.slice(0,i),floor375[i],signed375[i]);
    assert.equal(recovered.authorization,'DENY');assert.equal(recovered.epoch,i);
    assert.deepEqual(recovered.revoked,states375[i].revoked.map(fp));accepted375++;
  }
  const s=states375[2],bs=bundleHistory375[1],r=records375[1];
  for(let i=0;i<2;i++)reject375(()=>replay375(archive375[i],bundleHistory375.slice(0,i),floor375[2],signed375[i]),/succession floor/);
  reject375(()=>replay375(archive375[2],bundleHistory375,floor375[2],signed375[1]),/succession checkpoint/);
  reject375(()=>replay375(archive375[2],bundleHistory375,floor375[2],signed375[2],first.receipts),/publication floor/);
  reject375(()=>replay375(archive375[2],bundleHistory375,floor375[2],signed375[2],second.receipts.slice().reverse()),/custody shape/);
  reject375(()=>advance375(states375[1],records375[0],bundleHistory375[0]),/custodian policy/);
  reject375(()=>advance375(s,propose375(s,successorPairs[1],custodians,bs),bs),/custodian policy/);
  reject375(()=>advance375(s,propose375(s,successorPairs[1],successorPairs[0],bs),bs),/custodian policy/);
  const wrongOut=propose375(states375[1],custodians,successorPairs[1],bs);
  reject375(()=>advance375(states375[1],wrongOut,bs),/succession proof/);
  const wrongIn=structuredClone(r);wrongIn[2][1]=wrongIn[2][0];
  reject375(()=>advance375(states375[1],wrongIn,bs),/succession proof/);
  const wrongReceipt=structuredClone(r);wrongReceipt[5][0]=sig(custodians[0].privateKey,receiptBody(s.head,s.rotation,0,s.roster[0]));
  reject375(()=>advance375(states375[1],wrongReceipt,bs),/successor receipt/);
  const wrongPub=structuredClone(r);wrongPub[4][1]='00'.repeat(64);
  reject375(()=>advance375(states375[1],wrongPub,bs),/publication attestation/);
  reject375(()=>advance375(states375[1],r,bundleHistory375[0]),/publication continuity/);
  const forkEvents=structuredClone(events375);forkEvents[0][3]=fork[0][3];
  const forkBs=[0,1].map(c=>build(c,forkEvents));
  reject375(()=>advance375(states375[1],propose375(states375[1],successorPairs[0],successorPairs[1],forkBs),forkBs),/journal continuity/);
  reject375(()=>replay375(Buffer.concat([archive375[2],Buffer.from(' ')]),bundleHistory375,floor375[2],signed375[2]),/succession archive canonical/);
  reject375(()=>replay375(Buffer.alloc(65537),bundleHistory375,floor375[2],signed375[2]),/succession archive size/);
  reject375(()=>replay375(archive375[2].subarray(0,-1),bundleHistory375,floor375[2],signed375[2]),/succession archive syntax/);
  reject375(()=>replay375(archive375[2],bundleHistory375.slice(0,1),floor375[2],signed375[2]),/succession archive count/);
  assert.deepEqual([accepted375,denied375,s.revoked.length],[3,18,4]);
  console.log('RESOURCE-REPLAY-CUSTODIAN-SUCCESSION v375 accepted=3 denied=18 rotations=2 revoked=4 authorization=DENY');
  // v376: complete byte archive, dual local custody and separate recovery quorum.
  const Q=(kind,v)=>Buffer.from('PALACO-CUSTODY-RECOVERY-v376\0'+kind+'\0'+JSON.stringify(v));
  const recoveryKeys=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const recoveryIds=recoveryKeys.map(k=>der(k.publicKey));
  assert.equal(new Set([...allIds,...recoveryIds]).size,22);
  const maxArchive376=262144;
  const packBundle376=b=>[b.bytes.toString('hex'),b.floor.count,b.floor.head,b.floor.registry,b.proof];
  function unpackBundle376(b){
    if(!Array.isArray(b)||b.length!==5||typeof b[0]!=='string'||b[0].length<2||b[0].length>65536||b[0].length%2||!hex(b[0],b[0].length)||!Number.isSafeInteger(b[1])||b[1]<1||b[1]>32||!hex(b[2],64)||!hex(b[3],64)||!hex(b[4],128))throw Error('recovery bundle');
    return {bytes:Buffer.from(b[0],'hex'),floor:{count:b[1],head:b[2],registry:b[3]},proof:b[4]};
  }
  function archiveBytes376(i){return Buffer.from(JSON.stringify([session,i,second.receipts.map(b=>b.toString('hex')),
    JSON.parse(archive375[i]),bundleHistory375.slice(0,i).map(bs=>bs.map(packBundle376)),signed375[i]]));}
  const archives376=[0,1,2].map(archiveBytes376);
  const pins376=archives376.map((bytes,i)=>Object.freeze({epoch:i,head:floor375[i].head,rotation:floor375[i].rotation,digest:sha(bytes)}));
  const attestBody376=(pin,c)=>Q('recovery',[session,c,recoveryIds[c],pin.epoch,pin.head,pin.rotation,pin.digest]);
  const proofs376=pins376.map(pin=>recoveryKeys.map((k,c)=>sig(k.privateKey,attestBody376(pin,c))));
  function recover376(copies,pin,proofs){
    if(!Array.isArray(copies)||copies.length!==2||copies.some(b=>!Buffer.isBuffer(b)||b.length<1||b.length>maxArchive376))throw Error('recovery copies');
    if(!copies[0].equals(copies[1]))throw Error('recovery split view');
    if(!pin||sha(copies[0])!==pin.digest)throw Error('recovery floor');
    if(!Array.isArray(proofs)||proofs.length!==2||!recoveryIds.every((k,c)=>ok(k,attestBody376(pin,c),proofs[c])))throw Error('recovery quorum');
    let a;try{a=JSON.parse(copies[0].toString('utf8'));}catch{throw Error('recovery syntax');}
    if(!Array.isArray(a)||a.length!==6||!copies[0].equals(Buffer.from(JSON.stringify(a))))throw Error('recovery canonical');
    const [scope,epoch,baseline,records,history,checkpoint]=a;
    if(scope!==session||epoch!==pin.epoch||!Array.isArray(baseline)||baseline.length!==2||!Array.isArray(records)||records.length!==epoch||!Array.isArray(history)||history.length!==epoch||!hex(checkpoint,128))throw Error('recovery shape');
    const receipts=baseline.map(b=>{if(typeof b!=='string'||b.length<2||b.length>32768||b.length%2||!hex(b,b.length))throw Error('recovery receipt');return Buffer.from(b,'hex');});
    const bs=history.map(row=>{if(!Array.isArray(row)||row.length!==2)throw Error('recovery bundle');return row.map(unpackBundle376);});
    const recovered=replay375(Buffer.from(JSON.stringify(records)),bs,pin,checkpoint,receipts);
    return Object.freeze({...recovered,archiveDigest:pin.digest,decision:'QUARANTINE'});
  }
  const locations376=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-archive-v376-')));
  function store376(c,bytes,interrupt=false){const dir=locations376[c],stage=join(dir,'stage');const fd=openSync(stage,'wx',0o600);
    try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
    if(!interrupt){renameSync(stage,join(dir,'archive'));syncDir(dir);}}
  function load376(c){const dir=locations376[c];if(existsSync(join(dir,'stage')))throw Error('recovery uncertain');
    const fd=openSync(join(dir,'archive'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{const st=fstatSync(fd);if(!st.isFile()||st.size<1||st.size>maxArchive376)throw Error('recovery copies');
      const bytes=Buffer.alloc(st.size);let at=0;while(at<bytes.length){const n=readSync(fd,bytes,at,bytes.length-at,null);if(!n)throw Error('recovery truncated');at+=n;}
      if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('recovery growth');return bytes;
    }finally{closeSync(fd);}}
  let recovered376=0,denied376=0,interrupted376=0;
  const deny376=(fn,reason)=>{assert.throws(fn,reason);denied376++;};
  const copies376=()=>[load376(0),load376(1)];
  try{
    for(let i=0;i<3;i++){
      store376(0,archives376[i]);
      if(i){deny376(()=>recover376(copies376(),pins376[i],proofs376[i]),/recovery split view/);
        store376(1,archives376[i],true);deny376(()=>load376(1),/recovery uncertain/);interrupted376++;
        unlinkSync(join(locations376[1],'stage'));syncDir(locations376[1]);}
      store376(1,archives376[i]);
      const recovered=recover376(copies376(),pins376[i],proofs376[i]);
      assert.deepEqual(recovered.revoked,states375[i].revoked.map(fp));assert.equal(recovered.authorization,'DENY');assert.equal(recovered.decision,'QUARANTINE');recovered376++;
    }
    const pin=pins376[2],proofs=proofs376[2],bytes=archives376[2];
    for(let i=0;i<2;i++)deny376(()=>recover376([archives376[i],archives376[i]],pin,proofs),/recovery floor/);
    deny376(()=>recover376([bytes,bytes],pin,proofs376[1]),/recovery quorum/);
    deny376(()=>recover376([bytes,bytes],pin,[proofs[0],proofs[0]]),/recovery quorum/);
    deny376(()=>recover376([bytes,bytes],pin,proofs.slice().reverse()),/recovery quorum/);
    deny376(()=>recover376([bytes,bytes],pin,[proofs[0]]),/recovery quorum/);
    deny376(()=>recover376([bytes,bytes],null,proofs),/recovery floor/);
    deny376(()=>recover376([bytes,Buffer.alloc(0)],pin,proofs),/recovery copies/);
    const corrupted=Buffer.from(bytes);corrupted[10]^=1;
    deny376(()=>recover376([bytes,corrupted],pin,proofs),/recovery split view/);
    deny376(()=>recover376([corrupted,corrupted],pin,proofs),/recovery floor/);
    unlinkSync(join(locations376[1],'archive'));syncDir(locations376[1]);
    deny376(()=>copies376(),/ENOENT/);store376(1,bytes);
    // Freshly signed fixture pins cannot excuse omitted historical receipts or journals.
    const resign=(b)=>{const f={...pin,digest:sha(b)};return [f,recoveryKeys.map((k,c)=>sig(k.privateKey,attestBody376(f,c)))];};
    for(const [mutate,reason] of [[a=>a[2].pop(),/recovery shape/],[a=>a[4].pop(),/recovery shape/],[a=>a[4][1].pop(),/recovery bundle/],[a=>{a[2][0]=first.receipts[0].toString('hex');},/custody split view/]]){
      const a=JSON.parse(bytes);mutate(a);const b=Buffer.from(JSON.stringify(a));const [f,p]=resign(b);deny376(()=>recover376([b,b],f,p),reason);
    }
    assert.deepEqual(copies376(),[bytes,bytes]);
  }finally{for(const dir of locations376)rmSync(dir,{recursive:true,force:true});}
  assert.deepEqual([recovered376,denied376,interrupted376],[3,19,2]);
  console.log('RESOURCE-REPLAY-CUSTODIAN-ARCHIVE v376 recovered=3 denied=19 interrupted=2 copies=2 witnesses=2 authorization=DENY');
  // v377: cold verification of the full capsule in a fresh Node process.
  const capsule377=Buffer.from(JSON.stringify([rotations,sig(registryKey.privateKey,g.cp(last)),[first.receipts,second.receipts].map(rs=>rs.map(b=>b.toString('hex'))),[bundles,nextBundles].map(bs=>bs.map(packBundle376)),records375,bundleHistory375.map(bs=>bs.map(packBundle376)),signed375[2]]));
  const trust377={session,initial:rosters[0],registryId,clockIds,anchorIds,custodyIds,floorId,registry:last.head,baseline:second.head,epoch:2,head:s.head,rotation:s.rotation,digest:sha(capsule377),recoveryIds};
  const sign377=t=>({...t,recoveryProofs:recoveryKeys.map(k=>sig(k.privateKey,capsulePin377(t)))});
  Object.assign(trust377,sign377(trust377));
  const cold377=(bytes,trust)=>{const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v377'],{input:JSON.stringify([bytes.toString('hex'),trust]),encoding:'utf8',timeout:10000,maxBuffer:1048576});if(child.error)throw child.error;if(child.status!==0)throw Error(child.stderr);return JSON.parse(child.stdout);};
  const expected377={epoch:2,head:s.head,revoked:s.revoked.map(fp),registry:last.head,authorization:'DENY',decision:'QUARANTINE'};
  assert.deepEqual(cold377(capsule377,trust377),expected377);
  let denied377=0;const reject377=(bytes,trust,reason)=>{assert.throws(()=>cold377(bytes,trust),reason);denied377++;};
  reject377(capsule377,{...trust377,digest:'00'.repeat(32)},/v377 pin/);
  reject377(capsule377,sign377({...trust377,baseline:'00'.repeat(32)}),/v377 baseline pin/);
  reject377(capsule377,sign377({...trust377,head:'00'.repeat(32)}),/v377 final checkpoint/);
  reject377(capsule377,sign377({...trust377,epoch:1}),/v377 archive count/);
  for(const [mutate,reason] of [[a=>a[3].pop(),/v377 baseline/],[a=>a[2][1].reverse(),/v377 baseline publication/],[a=>a[5][1].pop(),/v377 journal pair/],[a=>{a[6]='00'.repeat(64);},/v377 final checkpoint/],[a=>{a[4][1][5][0]='00'.repeat(64);},/v377 successor receipt/]]){
    const a=JSON.parse(capsule377);mutate(a);const b=Buffer.from(JSON.stringify(a));reject377(b,sign377({...trust377,digest:sha(b)}),reason);
  }
  reject377(capsule377,{...trust377,recoveryProofs:[trust377.recoveryProofs[0]]},/v377 recovery quorum/);
  reject377(capsule377,{...trust377,recoveryProofs:trust377.recoveryProofs.slice().reverse()},/v377 recovery quorum/);
  assert.deepEqual(cold377(capsule377,trust377),expected377);assert.equal(denied377,11);
  console.log('RESOURCE-REPLAY-COLD-CAPSULE v377 recovered=2 denied=11 authorization=DENY');
  // v378: rotate recovery roots without rewriting the historical capsule.
  const R=(kind,value)=>Buffer.from('PALACO-RECOVERY-ROOT-v378\0'+kind+'\0'+JSON.stringify(value));
  const rootScope=sha(capsulePin377(trust377));
  const root0=sha(R('root',[rootScope,recoveryIds]));
  const newPairs=Array.from({length:3},()=>[0,1].map(()=>generateKeyPairSync('ed25519')));
  const ids378=[recoveryIds,...newPairs.map(ps=>ps.map(k=>der(k.publicKey)))];
  const pairs378=[recoveryKeys,...newPairs];
  const chain378=[],heads378=[root0];let revoked378=[];
  for(let i=0;i<2;i++){
    const body=[rootScope,i,heads378[i],ids378[i],revoked378,ids378[i+1]];
    const r=[ids378[i+1],pairs378[i].map(k=>sig(k.privateKey,R('outgoing',body))),pairs378[i+1].map(k=>sig(k.privateKey,R('incoming',body)))];
    chain378.push(r);heads378.push(sha(R('entry',[body,r])));revoked378=[...revoked378,...ids378[i]];
  }
  const pin378={generation:2,head:heads378[2]};
  const attest378=(pin,keys)=>keys.map(k=>sig(k.privateKey,R('active',[rootScope,pin.generation,pin.head,trust377.digest])));
  const proofs378=attest378(pin378,pairs378[2]);
  const cold378=(chain,pin,proofs)=>{const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v378'],{input:JSON.stringify([capsule377.toString('hex'),trust377,chain,pin,proofs]),encoding:'utf8',timeout:10000,maxBuffer:1048576});if(child.error)throw child.error;if(child.status!==0)throw Error(child.stderr);return JSON.parse(child.stdout);};
  let positive378=0,negative378=0;
  const deny378=(chain,pin,proofs,reason)=>{assert.throws(()=>cold378(chain,pin,proofs),reason);negative378++;};
  for(let i=0;i<3;i++){const pin={generation:i,head:heads378[i]},r=cold378(chain378.slice(0,i),pin,attest378(pin,pairs378[i]));assert.deepEqual(r,{...expected377,generation:i,retiredRecovery:ids378.slice(0,i).flat().map(fp)});positive378++;}
  deny378(chain378.slice(0,1),pin378,proofs378,/v378 floor/);
  deny378(chain378,{...pin378,head:root0},proofs378,/v378 floor/);
  deny378(chain378,pin378,attest378(pin378,recoveryKeys),/v378 active quorum/);
  deny378(chain378,pin378,attest378(pin378,pairs378[1]),/v378 active quorum/);
  deny378(chain378,pin378,[proofs378[0]],/v378 active quorum/);
  deny378(chain378,pin378,[proofs378[0],proofs378[0]],/v378 active quorum/);
  const bad378=structuredClone(chain378);bad378[1][1][0]='00'.repeat(64);deny378(bad378,pin378,proofs378,/v378 rotation proof/);
  for(const next of [recoveryIds,[ids378[3][0],ids378[3][0]],[custodyIds[0],ids378[3][1]]]){const bad=structuredClone(chain378);bad[1][0]=next;deny378(bad,pin378,proofs378,/v378 rotation policy/);}
  deny378([...chain378,chain378[0]],pin378,proofs378,/v378 floor/);
  assert.deepEqual([positive378,negative378],[3,11]);
  console.log('RESOURCE-REPLAY-RECOVERY-ROOT v378 recovered=3 denied=11 rotations=2 retired=4 authorization=DENY');
  // v379: separate receipt custody and mandatory external checkpoint admission.
  const custody379=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const keys379=custody379.map(k=>der(k.publicKey));
  const scope379=sha(capsulePin377(trust377));
  const logs379=[[],[]],pins379=[],snapshots379=[];
  let previous379=[null,null];
  for(let i=0;i<3;i++){
    const body=[scope379,i,heads378[i],previous379];
    const entries=custody379.map((k,c)=>[body,sig(k.privateKey,custodyMessage379(c,body))]);
    for(let c=0;c<2;c++)logs379[c].push(entries[c]);
    previous379=entries.map(custodyHead379);
    pins379.push({scope:scope379,generation:i,head:heads378[i],receipts:previous379,keys:keys379});
    snapshots379.push(logs379.map(log=>Buffer.from(JSON.stringify(log))));
  }
  const dirs379=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-root-custody-v379-')));
  function store379(c,bytes,interrupt=false){const dir=dirs379[c],stage=join(dir,'stage');const fd=openSync(stage,'wx',0o600);
    try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
    if(!interrupt){renameSync(stage,join(dir,'receipts'));syncDir(dir);}}
  const cold379=(chain,pin,proofs)=>{const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v379'],{input:JSON.stringify([capsule377.toString('hex'),trust377,chain,pin,proofs,dirs379]),encoding:'utf8',timeout:10000,maxBuffer:1048576});if(child.error)throw child.error;if(child.status!==0)throw Error(child.stderr);return JSON.parse(child.stdout);};
  let accepted379=0,denied379=0,interrupted379=0;
  const reject379=(fn,reason)=>{assert.throws(fn,reason);denied379++;};
  try{
    for(let i=0;i<3;i++){
      const p=pins379[i],proofs=attest378({generation:i,head:p.head},pairs378[i]);
      store379(0,snapshots379[i][0]);
      if(i){reject379(()=>cold379(chain378.slice(0,i),p,proofs),/v379 receipt count/);
        store379(1,snapshots379[i][1],true);reject379(()=>cold379(chain378.slice(0,i),p,proofs),/v379 uncertain custody/);interrupted379++;
        unlinkSync(join(dirs379[1],'stage'));syncDir(dirs379[1]);}
      store379(1,snapshots379[i][1]);
      const restored=cold379(chain378.slice(0,i),p,proofs);
      assert.deepEqual(restored,{...expected377,generation:i,retiredRecovery:ids378.slice(0,i).flat().map(fp),custody:'VERIFIED'});accepted379++;
    }
    const p=pins379[2],proofs=proofs378;
    reject379(()=>cold379(chain378.slice(0,1),p,proofs),/v379 floor/);
    reject379(()=>cold379(chain378,{...p,scope:'00'.repeat(32)},proofs),/v379 scope/);
    reject379(()=>cold379(chain378,{...p,keys:[keys379[0],keys379[0]]},proofs),/v379 key separation/);
    reject379(()=>cold379(chain378,{...p,keys:[keys379[0],ids378[2][0]]},proofs),/v379 key separation/);
    reject379(()=>cold379(chain378,p,attest378(pin378,recoveryKeys)),/v378 active quorum/);
    for(let c=0;c<2;c++)store379(c,snapshots379[1][c]);
    reject379(()=>cold379(chain378,p,proofs),/v379 receipt count/);
    for(let c=0;c<2;c++)store379(c,snapshots379[2][c]);
    store379(1,snapshots379[2][0]);reject379(()=>cold379(chain378,p,proofs),/v379 receipt proof/);
    const bad=JSON.parse(snapshots379[2][1]);bad[2][1]='00'.repeat(64);
    store379(1,Buffer.from(JSON.stringify(bad)));reject379(()=>cold379(chain378,p,proofs),/v379 receipt proof/);
    store379(1,Buffer.concat([snapshots379[2][1],Buffer.from(' ')]));reject379(()=>cold379(chain378,p,proofs),/v379 receipt canonical/);
    store379(1,snapshots379[2][1]);reject379(()=>cold379(chain378,{...p,receipts:['00'.repeat(32),p.receipts[1]]},proofs),/v379 receipt floor/);
    unlinkSync(join(dirs379[1],'receipts'));syncDir(dirs379[1]);reject379(()=>cold379(chain378,p,proofs),/ENOENT/);
    store379(1,snapshots379[2][1]);
    const fork=logs379.map(log=>structuredClone(log));const body=[scope379,2,'00'.repeat(32),pins379[1].receipts];
    for(let c=0;c<2;c++){fork[c][2]=[body,sig(custody379[c].privateKey,custodyMessage379(c,body))];store379(c,Buffer.from(JSON.stringify(fork[c])));}
    reject379(()=>cold379(chain378,p,proofs),/v379 receipt binding/);
    for(let c=0;c<2;c++)store379(c,snapshots379[2][c]);
    assert.deepEqual(cold379(chain378,p,proofs),{...expected377,generation:2,retiredRecovery:ids378.slice(0,2).flat().map(fp),custody:'VERIFIED'});accepted379++;
  }finally{for(const dir of dirs379)rmSync(dir,{recursive:true,force:true});}
  assert.deepEqual([accepted379,denied379,interrupted379],[4,16,2]);
  console.log('RESOURCE-REPLAY-ROOT-CUSTODY v379 accepted=4 denied=16 interrupted=2 authorization=DENY');
  // v380: preserve v379 genesis receipts while rotating both custody keys.
  const D380=(kind,v)=>Buffer.from('PALACO-CHECKPOINT-CUSTODIAN-v380\0'+kind+'\0'+JSON.stringify(v));
  const pairs380=[custody379,...Array.from({length:3},()=>[0,1].map(()=>generateKeyPairSync('ed25519')))];
  const ids380=pairs380.map(ps=>ps.map(k=>der(k.publicKey)));
  const base380=snapshots379[0].map(b=>JSON.parse(b)[0]);
  let state380={head:sha(D380('root',[scope379,keys379,base380.map(custodyHead379)])),receipts:base380.map(custodyHead379),retired:[]};
  const records380=[],pins380=[{...pins379[0],custodyHead:state380.head}];
  for(let i=1;i<=2;i++){
    const body=[scope379,i,state380.head,state380.receipts,heads378[i],ids380[i-1],state380.retired,ids380[i]];
    const out=pairs380[i-1].map(k=>sig(k.privateKey,D380('outgoing',body))),inc=pairs380[i].map(k=>sig(k.privateKey,D380('incoming',body)));
    const head=sha(D380('rotation',[body,out,inc]));
    const receipts=pairs380[i].map((k,c)=>sig(k.privateKey,D380('receipt',[scope379,i,head,c,ids380[i][c],heads378[i],state380.receipts])));
    records380.push([ids380[i],out,inc,receipts]);
    state380={head,receipts:receipts.map((p,c)=>sha(D380('receipt-head',[head,c,p]))),retired:[...state380.retired,...ids380[i-1]]};
    pins380.push({scope:scope379,generation:i,head:heads378[i],keys:keys379,receipts:state380.receipts,custodyHead:head});
  }
  const cold380=(chain,records,base,pin,proofs)=>{const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v380'],{input:JSON.stringify([capsule377.toString('hex'),trust377,chain,records,base,pin,proofs]),encoding:'utf8',timeout:10000,maxBuffer:1048576});if(child.error)throw child.error;if(child.status!==0)throw Error(child.stderr);return JSON.parse(child.stdout);};
  let accepted380=0,denied380=0;
  const deny380=(fn,reason)=>{assert.throws(fn,reason);denied380++;};
  for(let i=0;i<3;i++){
    const pin=pins380[i],r=cold380(chain378.slice(0,i),records380.slice(0,i),base380,pin,attest378(pin,pairs378[i]));
    assert.deepEqual(r,{...expected377,generation:i,retiredRecovery:ids378.slice(0,i).flat().map(fp),custody:'VERIFIED',retiredCustody:ids380.slice(0,i).flat().map(fp)});accepted380++;
  }
  const final380=pins380[2],verify380=(records=records380,base=base380,pin=final380,proofs=proofs378)=>cold380(chain378,records,base,pin,proofs);
  deny380(()=>verify380(records380.slice(0,1)),/v380 count/);
  deny380(()=>verify380(records380,base380,pins380[1]),/v380 count/);
  deny380(()=>verify380(records380,base380,{...final380,custodyHead:'00'.repeat(32)}),/v380 floor/);
  deny380(()=>verify380(records380,base380,{...final380,receipts:['00'.repeat(32),final380.receipts[1]]}),/v380 floor/);
  deny380(()=>verify380(records380,base380.slice().reverse()),/v380 genesis proof/);
  deny380(()=>verify380(records380,base380.slice(0,1)),/v380 genesis/);
  deny380(()=>verify380(records380,base380,final380,attest378(pin378,recoveryKeys)),/v378 active quorum/);
  for(const [mutate,reason] of [[r=>{r[1][0]=ids380[0];},/v380 rotation policy/],[r=>{r[1][0]=[ids380[3][0],ids380[3][0]];},/v380 rotation policy/],[r=>{r[1][0]=[ids378[2][0],ids380[3][1]];},/v380 rotation policy/],[r=>{r[1][1][0]='00'.repeat(64);},/v380 rotation proof/],[r=>{r[1][2].reverse();},/v380 rotation proof/],[r=>{r[1][3][0]=sig(pairs380[0][0].privateKey,D380('receipt',[scope379,2,state380.head,0,ids380[2][0],heads378[2],pins380[1].receipts]));},/v380 receipt proof/],[r=>{r[1][3].reverse();},/v380 receipt proof/],[r=>{r.reverse();},/v380 rotation proof/]]){
    const copy=structuredClone(records380);mutate(copy);deny380(()=>verify380(copy),reason);
  }
  assert.deepEqual([accepted380,denied380],[3,15]);
  console.log('RESOURCE-REPLAY-CHECKPOINT-CUSTODIAN v380 accepted=3 denied=15 rotations=2 retired=4 authorization=DENY');
  // v381: single-writer atomic succession ledger, with actual SIGKILL tests.
  const frames381=pins380.map((p,i)=>Buffer.from(JSON.stringify([scope379,i,chain378.slice(0,i),records380.slice(0,i),base380,attest378(p,pairs378[i])])));
  const pins381=pins380.map((p,i)=>({...p,archiveDigest:sha(frames381[i])}));
  const dir381=mkdtempSync(join(tmpdir(),'palaco-ledger-v381-'));
  const live381=join(dir381,'receipts'),stage381=join(dir381,'stage');
  const write381=(i,point='none')=>spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--write-v381'],{input:JSON.stringify([dir381,frames381[i].toString('hex'),point]),encoding:'utf8',timeout:10000,maxBuffer:1048576});
  const load381=p=>admitLedger381(capsule377,trust377,p,dir381);
  const expected381=i=>({...expected377,generation:i,retiredRecovery:ids378.slice(0,i).flat().map(fp),custody:'VERIFIED',retiredCustody:ids380.slice(0,i).flat().map(fp),ledger:'VERIFIED'});
  let accepted381=0,denied381=0,crashes381=0;
  const deny381=(fn,reason)=>{assert.throws(fn,reason);denied381++;};
  const save381=i=>{const c=write381(i);if(c.error)throw c.error;assert.equal(c.status,0,c.stderr);};
  const accept381=i=>{assert.deepEqual(load381(pins381[i]),expected381(i));accepted381++;};
  try{
    for(let i=0;i<3;i++){save381(i);accept381(i);}
    for(let i=0;i<2;i++)deny381(()=>load381(pins381[i]),/v381 archive pin/);
    for(const point of ['partial','stage-synced','renamed','directory-synced']){
      save381(1);const c=write381(2,point);if(c.error)throw c.error;assert.equal(c.signal,'SIGKILL',c.stderr);crashes381++;
      if(point==='partial'||point==='stage-synced'){
        assert.deepEqual(readFileSync(live381),frames381[1]);
        deny381(()=>load381(pins381[1]),/v379 uncertain custody/);
        deny381(()=>load381(pins381[2]),/v379 uncertain custody/);
        // Explicit fixture-only cleanup, never automatic recovery of ambiguous staging.
        unlinkSync(stage381);syncDir(dir381);accept381(1);save381(2);accept381(2);
      }else{
        deny381(()=>load381(pins381[1]),/v381 archive pin/);accept381(2);
      }
    }
    deny381(()=>load381({...pins381[2],archiveDigest:'00'.repeat(32)}),/v381 archive pin/);
    const invalid=JSON.parse(frames381[2]);invalid[3][1][3][0]='00'.repeat(64);
    const bad=Buffer.from(JSON.stringify(invalid));writeFileSync(live381,bad);
    deny381(()=>load381({...pins381[2],archiveDigest:sha(bad)}),/v380 receipt proof/);
    save381(2);unlinkSync(live381);syncDir(dir381);deny381(()=>load381(pins381[2]),/ENOENT/);
    save381(2);accept381(2);
  }finally{rmSync(dir381,{recursive:true,force:true});}
  assert.deepEqual([accepted381,denied381,crashes381],[10,11,4]);
  console.log('RESOURCE-REPLAY-ATOMIC-CUSTODIAN-LEDGER v381 accepted=10 denied=11 crashes=4 authorization=DENY');
  // v382: concurrent CAS over the actual v381 succession frames.
  const dir382=mkdtempSync(join(tmpdir(),'palaco-ledger-cas-v382-'));
  const input382=(from,to,point='none',candidate=frames381[to])=>[dir382,capsule377.toString('hex'),trust377,pins381[from],pins381[to],candidate.toString('hex'),point];
  const child382=(mode,input)=>{const c=spawnSync(process.execPath,[fileURLToPath(import.meta.url),mode],{input:JSON.stringify(input),encoding:'utf8',timeout:15000,maxBuffer:1048576});if(c.error)throw c.error;return c;};
  const run382=(...args)=>{const c=child382('--cas-v382',input382(...args));if(c.status!==0)throw Error(c.stderr);return JSON.parse(c.stdout);};
  let races382=0,committed382=0,denied382=0,crashes382=0;
  const deny382=(fn,reason)=>{assert.throws(fn,reason);denied382++;};
  try{
    writeLedger381(dir382,frames381[0],'none');
    for(let i=0;i<2;i++){
      const c=child382('--race-v382',input382(i,i+1));assert.equal(c.status,0,c.stderr);
      const results=JSON.parse(c.stdout);assert.equal(results.filter(x=>x==='COMMITTED').length,1);assert.equal(results.filter(x=>['BUSY','STALE'].includes(x)).length,1);
      races382++;committed382++;denied382++;
      assert.equal(run382(i,i+1),'STALE');denied382++;
      assert.equal(admitLedger382(capsule377,trust377,pins381[i+1],dir382).authorization,'DENY');
    }
    assert.equal(run382(2,1),'INVALID');denied382++;
    writeLedger381(dir382,frames381[0],'none'); // fixture reset only
    assert.equal(run382(0,2),'INVALID');denied382++;
    const bad=Buffer.from(frames381[1]);bad[10]^=1;
    assert.equal(run382(0,1,'none',bad),'INVALID');denied382++;
    assert.deepEqual(readFileSync(join(dir382,'receipts')),frames381[0]);
    const c=child382('--cas-v382',input382(0,1,'stage-synced'));assert.equal(c.signal,'SIGKILL',c.stderr);crashes382++;
    assert.equal(run382(0,1),'BUSY');denied382++;
    deny382(()=>admitLedger382(capsule377,trust377,pins381[0],dir382),/v382 locked/);
    assert.deepEqual(readFileSync(join(dir382,'receipts')),frames381[0]);
    // Explicit test-only cleanup, never an automatic lock release.
    unlinkSync(join(dir382,'stage'));unlinkSync(join(dir382,'writer.lock'));syncDir(dir382);
    assert.equal(run382(0,1),'COMMITTED');committed382++;
    assert.equal(admitLedger382(capsule377,trust377,pins381[1],dir382).authorization,'DENY');
  }finally{rmSync(dir382,{recursive:true,force:true});}
  assert.deepEqual([races382,committed382,denied382,crashes382],[2,3,9,1]);
  console.log('RESOURCE-REPLAY-CUSTODIAN-CAS v382 races=2 committed=3 denied=9 crashes=1 authorization=DENY');
  // v383: signed writer identity and read-only recovery of actual succession bytes.
  const W=(kind,v)=>Buffer.from('PALACO-WRITER-FENCE-v383\0'+kind+'\0'+JSON.stringify(v));
  const writers383=[0,1,2].map(()=>generateKeyPairSync('ed25519'));
  const witnesses383=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const writerIds383=writers383.map(k=>der(k.publicKey)),witnessIds383=witnesses383.map(k=>der(k.publicKey));
  const reserved383=[...allIds,...recoveryIds,...ids378.slice(1).flat(),...ids380.flat()];
  assert.equal(new Set([...reserved383,...writerIds383,...witnessIds383]).size,new Set(reserved383).size+5);
  const root383=Object.freeze({epoch:0,writer:writerIds383[0],revoked:Object.freeze([]),head:sha(W('root',[scope379,writerIds383[0],witnessIds383,pins381[0].archiveDigest]))});
  const tokenBody383=(state,from,to)=>[scope379,state.epoch,state.head,state.writer,from.archiveDigest,to.archiveDigest];
  const token383=(state,from,to,k)=>{const b=tokenBody383(state,from,to);return Buffer.from(JSON.stringify([b,sig(k.privateKey,W('token',b))]));};
  const verifyToken383=(state,from,to,bytes)=>{
    const r=JSON.parse(bytes);if(!Array.isArray(r)||r.length!==2||!bytes.equals(Buffer.from(JSON.stringify(r)))||JSON.stringify(r[0])!==JSON.stringify(tokenBody383(state,from,to))||!ok(state.writer,W('token',r[0]),r[1]))throw Error('v383 writer token');
  };
  const dir383=mkdtempSync(join(tmpdir(),'palaco-writer-v383-'));
  const lock383=join(dir383,'writer.lock'),stage383=join(dir383,'stage'),live383=join(dir383,'receipts');
  const durable383=(path,bytes)=>{const fd=openSync(path,'wx',0o600);try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}syncDir(dir383);};
  const snapshot383=()=>[live383,stage383,lock383].map(p=>readFileSync(p));
  const evidence383=parts=>sha(W('evidence',parts.map(sha)));
  const recoveryBody383=(state,next,parts)=>[scope379,state.epoch,state.head,state.writer,state.revoked,next,evidence383(parts),witnessIds383];
  const attest383=(state,next,parts)=>witnesses383.map(k=>sig(k.privateKey,W('recovery',recoveryBody383(state,next,parts))));
  const transitions383=[];
  let current383=root383,accepted383=0,denied383=0;
  const reject383=(fn,reason)=>{assert.throws(fn,reason);denied383++;};
  function recover383(expected,next,proofs,from,to){
    if(expected!==current383)throw Error('v383 stale state');
    key(next);if([expected.writer,...expected.revoked,...reserved383,...witnessIds383].includes(next))throw Error('v383 writer policy');
    const parts=snapshot383();verifyToken383(expected,from,to,parts[2]);
    if(sha(parts[0])!==from.archiveDigest||sha(parts[1])!==to.archiveDigest)throw Error('v383 archive evidence');
    const a=JSON.parse(parts[1]);admitRotation380(capsule377,trust377,a[2],a[3],a[4],to,a[5]);
    const body=recoveryBody383(expected,next,parts);
    if(!Array.isArray(proofs)||proofs.length!==2||!witnessIds383.every((k,c)=>ok(k,W('recovery',body),proofs[c])))throw Error('v383 recovery quorum');
    current383=Object.freeze({epoch:expected.epoch+1,writer:next,revoked:Object.freeze([...expected.revoked,expected.writer]),head:sha(W('transition',[body,proofs]))});
    return Object.freeze({state:current383,decision:'QUARANTINE',authorization:'DENY'});
  }
  try{
    for(let i=0;i<2;i++){
      const state=current383,from=pins381[i],to=pins381[i+1],next=writerIds383[i+1];
      durable383(live383,frames381[i]);durable383(stage383,frames381[i+1]);durable383(lock383,token383(state,from,to,writers383[i]));
      const parts=snapshot383(),proofs=attest383(state,next,parts);
      reject383(()=>recover383(state,next,[proofs[0]],from,to),/v383 recovery quorum/);
      reject383(()=>recover383(state,next,[proofs[0],proofs[0]],from,to),/v383 recovery quorum/);
      reject383(()=>recover383(state,next,proofs.slice().reverse(),from,to),/v383 recovery quorum/);
      reject383(()=>recover383(state,state.writer,proofs,from,to),/v383 writer policy/);
      reject383(()=>recover383(state,witnessIds383[0],proofs,from,to),/v383 writer policy/);
      const wrong=token383(state,from,to,writers383[(i+1)%3]);writeFileSync(lock383,wrong);
      reject383(()=>recover383(state,next,proofs,from,to),/v383 writer token/);writeFileSync(lock383,parts[2]);
      const bad=Buffer.from(parts[1]);bad[10]^=1;writeFileSync(stage383,bad);
      reject383(()=>recover383(state,next,proofs,from,to),/v383 archive evidence/);writeFileSync(stage383,parts[1]);
      const result=recover383(state,next,proofs,from,to);transitions383.push([recoveryBody383(state,next,parts),proofs]);assert.equal(result.authorization,'DENY');assert.equal(result.decision,'QUARANTINE');accepted383++;
      assert.deepEqual(snapshot383(),parts);assert.equal(present382(lock383),true);
      reject383(()=>recover383(state,next,proofs,from,to),/v383 stale state/);
      reject383(()=>recover383(current383,state.writer,proofs,from,to),/v383 writer policy/);
      // Explicit fixture teardown; the recovery function never releases the lock.
      for(const path of [lock383,stage383,live383])unlinkSync(path);syncDir(dir383);
    }
    assert.deepEqual(current383.revoked,writerIds383.slice(0,2));
  }finally{rmSync(dir383,{recursive:true,force:true});}
  assert.deepEqual([accepted383,denied383,current383.revoked.length],[2,18,2]);
  console.log('RESOURCE-REPLAY-WRITER-FENCE v383 accepted=2 denied=18 revoked=2 authorization=DENY');
  // v384: durable v383 revocations and mandatory signed admission inside the CAS lock.
  const dir384=mkdtempSync(join(tmpdir(),'palaco-writer-ledger-v384-'));
  const config384={scope:scope379,first:writerIds383[0],witnesses:witnessIds383,reserved:reserved383,archive:pins381[0].archiveDigest};
  const logs384=[0,1,2].map(i=>Buffer.from(JSON.stringify(transitions383.slice(0,i))));
  const floors384=logs384.map((b,i)=>({epoch:i,head:i?sha(W('transition',transitions383[i-1])):root383.head,digest:sha(b)}));
  const token384=(i,from,to,k)=>sig(k.privateKey,writerMessage384(config384,floors384[i],pins381[from],pins381[to]));
  const cas384=(i,from,to,proof,config=config384,floor=floors384[i])=>casSigned384(dir384,capsule377,trust377,pins381[from],pins381[to],frames381[to],config,floor,proof);
  let committed384=0,denied384=0,replayed384=0;
  const deny384=fn=>{assert.equal(fn(),'INVALID');denied384++;};
  try{
    writeLedger381(dir384,frames381[0],'none');
    for(let i=0;i<3;i++){
      storeWriter384(dir384,logs384[i]);
      const restored=replayWriter384(dir384,config384,floors384[i]);
      assert.equal(restored.writer,writerIds383[i]);assert.deepEqual(restored.revoked,writerIds383.slice(0,i));replayed384++;
      if(i===2)break;
      const good=token384(i,i,i+1,writers383[i]);
      deny384(()=>cas384(i,i,i+1,null));
      deny384(()=>cas384(i,i,i+1,token384(i,i,i+1,writers383[(i+2)%3])));
      deny384(()=>cas384(i,i,i+1,good,config384,{...floors384[i],head:'00'.repeat(32)}));
      if(i){
        deny384(()=>cas384(i,i,i+1,token384(i,i,i+1,writers383[0])));
        deny384(()=>cas384(i,i,i+1,token384(0,0,1,writers383[0])));
        storeWriter384(dir384,logs384[0]);deny384(()=>cas384(i,i,i+1,good));storeWriter384(dir384,logs384[i]);
      }
      assert.deepEqual(readFileSync(join(dir384,'receipts')),frames381[i]);
      assert.equal(cas384(i,i,i+1,good),'COMMITTED');committed384++;
      assert.equal(admitLedger382(capsule377,trust377,pins381[i+1],dir384).authorization,'DENY');
    }
    const corrupted=JSON.parse(logs384[2]);corrupted[1][1][0]='00'.repeat(64);
    const bad=Buffer.from(JSON.stringify(corrupted));storeWriter384(dir384,bad);
    assert.throws(()=>replayWriter384(dir384,config384,{...floors384[2],digest:sha(bad)}),/v384 quorum/);denied384++;
    storeWriter384(dir384,logs384[2]);unlinkSync(join(dir384,'writer-ledger'));syncDir(dir384);
    assert.throws(()=>replayWriter384(dir384,config384,floors384[2]),/ENOENT/);denied384++;
    storeWriter384(dir384,logs384[2]);
    const fd=openSync(join(dir384,'writer-ledger.stage'),'wx',0o600);closeSync(fd);
    assert.throws(()=>replayWriter384(dir384,config384,floors384[2]),/v384 uncertain/);denied384++;
  }finally{rmSync(dir384,{recursive:true,force:true});}
  assert.deepEqual([committed384,denied384,replayed384],[2,12,3]);
  console.log('RESOURCE-REPLAY-SIGNED-CAS v384 committed=2 denied=12 replayed=3 authorization=DENY');
  // v385: archive succession and writer revocation share one durable frame.
  const dir385=mkdtempSync(join(tmpdir(),'palaco-unified-v385-'));
  const frames385=frames381.map((b,i)=>Buffer.from(JSON.stringify([scope379,i,JSON.parse(b),JSON.parse(logs384[i])])));
  const pins385=frames385.map((b,i)=>({digest:sha(b),archive:pins381[i],writer:floors384[i]}));
  const token385=(i,k)=>sig(k.privateKey,unifiedMessage385(config384,pins385[i],pins385[i+1]));
  const invoke385=(i,proof,candidate=frames385[i+1],next=pins385[i+1])=>casUnified385(dir385,capsule377,trust377,config384,pins385[i],next,candidate,proof,'none');
  let committed385=0,denied385=0,crashes385=0,recovered385=0;
  const deny385=(fn,status)=>{assert.equal(fn(),status);denied385++;};
  const read385=i=>{const r=admitUnified385(dir385,capsule377,trust377,config384,pins385[i]);assert.equal(r.writer,writerIds383[i]);assert.deepEqual(r.revoked,writerIds383.slice(0,i));assert.equal(r.authorization,'DENY');recovered385++;};
  try{
    writeLedger381(dir385,frames385[0],'none');read385(0);
    for(let i=0;i<2;i++){
      const proof=token385(i,writers383[i]);
      deny385(()=>invoke385(i,null),'INVALID');
      deny385(()=>invoke385(i,token385(i,writers383[(i+2)%3])),'INVALID');
      const mixed=JSON.parse(frames385[i+1]);mixed[3]=JSON.parse(logs384[i]);const bad=Buffer.from(JSON.stringify(mixed)),badPin={...pins385[i+1],digest:sha(bad)};
      deny385(()=>invoke385(i,sig(writers383[i].privateKey,unifiedMessage385(config384,pins385[i],badPin)),bad,badPin),'INVALID');
      for(const point of ['partial','stage-synced','renamed','directory-synced']){
        writeLedger381(dir385,frames385[i],'none');
        const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cas-v385'],{input:JSON.stringify([dir385,capsule377.toString('hex'),trust377,config384,pins385[i],pins385[i+1],frames385[i+1].toString('hex'),proof,point]),encoding:'utf8',timeout:15000,maxBuffer:1048576});
        if(child.error)throw child.error;assert.equal(child.signal,'SIGKILL',child.stderr);crashes385++;
        deny385(()=>invoke385(i,proof),'BUSY');
        assert.throws(()=>admitUnified385(dir385,capsule377,trust377,config384,pins385[i]),/v385 locked/);denied385++;
        const before=point==='partial'||point==='stage-synced';
        assert.deepEqual(readFileSync(join(dir385,'receipts')),frames385[before?i:i+1]);
        // Explicit fixture reset only; no automatic recovery or lock removal.
        if(before)unlinkSync(join(dir385,'stage'));unlinkSync(join(dir385,'writer.lock'));syncDir(dir385);read385(before?i:i+1);
      }
      writeLedger381(dir385,frames385[i],'none');assert.equal(invoke385(i,proof),'COMMITTED');committed385++;read385(i+1);
      deny385(()=>invoke385(i,proof),'STALE');
    }
  }finally{rmSync(dir385,{recursive:true,force:true});}
  assert.deepEqual([committed385,denied385,crashes385,recovered385],[2,24,8,11]);
  console.log('RESOURCE-REPLAY-UNIFIED-CAS v385 committed=2 denied=24 crashes=8 recovered=11 authorization=DENY');
  // v386: two publication journals and a separately pinned, signed checkpoint.
  const publishers386=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const anchor386=generateKeyPairSync('ed25519');
  const keys386=publishers386.map(k=>der(k.publicKey)),anchorId386=der(anchor386.publicKey);
  const cfg386={scope:scope379,keys:keys386,anchor:anchorId386};
  const roots386=[...reserved383,...writerIds383,...witnessIds383];
  assert.equal(new Set([...roots386,...keys386,anchorId386]).size,new Set(roots386).size+3);
  const D386=(kind,v)=>Buffer.from('PALACO-UNIFIED-PUBLICATION-v386\0'+kind+'\0'+JSON.stringify(v));
  const entryHead386=r=>sha(D386('entry',r));
  const body386=(i,p,previous,token)=>[cfg386.scope,i,p.digest,p.archive.archiveDigest,p.writer.head,p.writer.digest,previous,token];
  const journals386=[[],[]],snapshots386=[],anchors386=[];let previous386=[null,null];
  for(let i=0;i<3;i++){
    const token=i?token385(i-1,writers383[i-1]):null;
    const body=body386(i,pins385[i],previous386,token);
    const entries=publishers386.map((k,c)=>[body,sig(k.privateKey,D386('receipt',[c,body]))]);
    for(let c=0;c<2;c++)journals386[c].push(entries[c]);
    previous386=entries.map(entryHead386);
    const checkpoint=[cfg386.scope,i,pins385[i].digest,previous386,keys386,anchorId386];
    anchors386.push(Buffer.from(JSON.stringify([checkpoint,sig(anchor386.privateKey,D386('checkpoint',checkpoint))])));
    snapshots386.push(journals386.map(j=>Buffer.from(JSON.stringify(j))));
  }
  const dirs386=[0,1,2,3].map(()=>mkdtempSync(join(tmpdir(),'palaco-publication-v386-')));
  const put386=(c,b)=>writeLedger381(dirs386[c],b,'none');
  function admit386(i,expected=sha(anchors386[i]),config=cfg386){
    if(config.scope!==scope379||!Array.isArray(config.keys)||config.keys.length!==2||new Set([...config.keys,config.anchor]).size!==3||[...config.keys,config.anchor].some(k=>roots386.includes(k)))throw Error('v386 roles');
    [...config.keys,config.anchor].forEach(key);
    const raw=readCustody379(dirs386[2]);if(sha(raw)!==expected)throw Error('v386 external floor');
    const cp=JSON.parse(raw);if(!Array.isArray(cp)||cp.length!==2||!raw.equals(Buffer.from(JSON.stringify(cp)))||!ok(config.anchor,D386('checkpoint',cp[0]),cp[1]))throw Error('v386 checkpoint proof');
    const p=pins385[i],head=cp[0];
    if(!Array.isArray(head)||head.length!==6||JSON.stringify(head.slice(0,3))!==JSON.stringify([config.scope,i,p.digest])||JSON.stringify(head.slice(4))!==JSON.stringify([config.keys,config.anchor]))throw Error('v386 checkpoint binding');
    const logs=dirs386.slice(0,2).map(d=>{const b=readCustody379(d),l=JSON.parse(b);if(!Array.isArray(l)||l.length!==i+1||!b.equals(Buffer.from(JSON.stringify(l))))throw Error('v386 journal shape');return l;});
    const live=readCustody379(dirs386[3]);if(sha(live)!==p.digest)throw Error('v386 live floor');
    let previous=[null,null],state;
    for(let n=0;n<=i;n++){
      const entries=logs.map(l=>l[n]),token=entries[0]?.[0]?.[7];
      const body=body386(n,pins385[n],previous,token);
      if(!entries.every((r,c)=>Array.isArray(r)&&r.length===2&&JSON.stringify(r[0])===JSON.stringify(body)&&ok(config.keys[c],D386('receipt',[c,body]),r[1])))throw Error('v386 receipt proof');
      const next=verifyUnified385(n===i?live:frames385[n],capsule377,trust377,config384,pins385[n]);
      if(n===0?token!==null:!ok(state.writer,unifiedMessage385(config384,pins385[n-1],pins385[n]),token))throw Error('v386 writer proof');
      state=next;previous=entries.map(entryHead386);
    }
    if(JSON.stringify(previous)!==JSON.stringify(head[3]))throw Error('v386 receipt floor');
    return Object.freeze({...state,publication:'VERIFIED',decision:'QUARANTINE'});
  }
  let accepted386=0,denied386=0,interrupted386=0;
  const reject386=(f,r)=>{assert.throws(f,r);denied386++;};
  try{
    for(let i=0;i<3;i++){
      put386(0,snapshots386[i][0]);
      if(i){reject386(()=>admit386(i),/v386 external floor/);put386(2,anchors386[i]);reject386(()=>admit386(i),/v386 journal shape/);
        const fd=openSync(join(dirs386[1],'stage'),'wx',0o600);try{writeFileSync(fd,snapshots386[i][1]);fsyncSync(fd);}finally{closeSync(fd);}syncDir(dirs386[1]);
        reject386(()=>admit386(i),/v379 uncertain custody/);interrupted386++;unlinkSync(join(dirs386[1],'stage'));syncDir(dirs386[1]);}
      put386(1,snapshots386[i][1]);put386(2,anchors386[i]);put386(3,frames385[i]);
      const r=admit386(i);assert.equal(r.writer,writerIds383[i]);assert.deepEqual(r.revoked,writerIds383.slice(0,i));assert.equal(r.authorization,'DENY');accepted386++;
    }
    for(let c=0;c<2;c++)put386(c,snapshots386[1][c]);put386(2,anchors386[1]);put386(3,frames385[1]);
    reject386(()=>admit386(2),/v386 external floor/);
    reject386(()=>admit386(2,sha(anchors386[1])),/v386 checkpoint binding/);
    for(let c=0;c<2;c++)put386(c,snapshots386[2][c]);put386(2,anchors386[2]);
    reject386(()=>admit386(2),/v386 live floor/);put386(3,frames385[2]);
    put386(1,snapshots386[2][0]);reject386(()=>admit386(2),/v386 receipt proof/);put386(1,snapshots386[2][1]);
    const bad=JSON.parse(anchors386[2]);bad[1]='00'.repeat(64);const badBytes=Buffer.from(JSON.stringify(bad));put386(2,badBytes);reject386(()=>admit386(2,sha(badBytes)),/v386 checkpoint proof/);put386(2,anchors386[2]);
    reject386(()=>admit386(2,sha(anchors386[2]),{...cfg386,keys:[keys386[0],keys386[0]]}),/v386 roles/);
    reject386(()=>admit386(2,sha(anchors386[2]),{...cfg386,anchor:writerIds383[0]}),/v386 roles/);
    // Even fresh publication signatures and a fresh anchor cannot validate a wrong writer token.
    const fork=journals386.map(j=>structuredClone(j)),wrong=body386(2,pins385[2],fork.map(j=>entryHead386(j[1])),sig(writers383[0].privateKey,unifiedMessage385(config384,pins385[1],pins385[2])));
    for(let c=0;c<2;c++){fork[c][2]=[wrong,sig(publishers386[c].privateKey,D386('receipt',[c,wrong]))];put386(c,Buffer.from(JSON.stringify(fork[c])));}
    const forkCp=[scope379,2,pins385[2].digest,fork.map(j=>entryHead386(j[2])),keys386,anchorId386];
    const forkAnchor=Buffer.from(JSON.stringify([forkCp,sig(anchor386.privateKey,D386('checkpoint',forkCp))]));put386(2,forkAnchor);
    reject386(()=>admit386(2,sha(forkAnchor)),/v386 writer proof/);
    for(let c=0;c<2;c++)put386(c,snapshots386[2][c]);put386(2,anchors386[2]);
    unlinkSync(join(dirs386[1],'receipts'));syncDir(dirs386[1]);reject386(()=>admit386(2),/ENOENT/);put386(1,snapshots386[2][1]);
    const badLive=Buffer.from(frames385[2]);badLive[10]^=1;put386(3,badLive);reject386(()=>admit386(2),/v386 live floor/);put386(3,frames385[2]);
    assert.equal(admit386(2).publication,'VERIFIED');accepted386++;
  }finally{for(const d of dirs386)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted386,denied386,interrupted386],[4,16,2]);
  console.log('RESOURCE-REPLAY-UNIFIED-PUBLICATION v386 accepted=4 denied=16 interrupted=2 publishers=2 authorization=DENY');
  // v387: historical v386 publications stay immutable across publisher succession.
  const U387=(kind,v)=>Buffer.from('PALACO-PUBLICATION-SUCCESSION-v387\0'+kind+'\0'+JSON.stringify(v));
  const groups387=[publishers386,...Array.from({length:2},()=>[0,1].map(()=>generateKeyPairSync('ed25519')))];
  const roster387=groups387.map(g=>g.map(k=>der(k.publicKey)));
  const checkpoint387=generateKeyPairSync('ed25519'),cpId387=der(checkpoint387.publicKey);
  const reserved387=[...roots386,anchorId386,cpId387];
  assert.equal(new Set([...reserved387,...roster387.flat()]).size,new Set(roots386).size+8);
  const history387=Buffer.from(JSON.stringify([snapshots386[2].map(b=>b.toString('hex')),anchors386.map(b=>b.toString('hex'))]));
  const historyPin387=sha(history387);
  const eq387=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const quorum387=(ks,body,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,body,ps[c]));
  function historical387(raw){
    if(!Buffer.isBuffer(raw)||raw.length>65536||sha(raw)!==historyPin387)throw Error('v387 historical floor');
    const a=JSON.parse(raw);if(!Array.isArray(a)||a.length!==2||!raw.equals(Buffer.from(JSON.stringify(a)))||a[0].length!==2||a[1].length!==3)throw Error('v387 historical shape');
    const logs=a[0].map(h=>JSON.parse(Buffer.from(h,'hex')));let prior=[null,null];
    for(let i=0;i<3;i++){
      const entries=logs.map(l=>l[i]),token=entries[0][0][7],body=body386(i,pins385[i],prior,token);
      if(!entries.every((r,c)=>eq387(r[0],body)&&ok(keys386[c],D386('receipt',[c,body]),r[1])))throw Error('v387 historical receipt');
      if(i===0?token!==null:!ok(writerIds383[i-1],unifiedMessage385(config384,pins385[i-1],pins385[i]),token))throw Error('v387 historical writer');
      prior=entries.map(entryHead386);
      const cp=JSON.parse(Buffer.from(a[1][i],'hex'));
      if(!eq387(cp[0],[scope379,i,pins385[i].digest,prior,keys386,anchorId386])||!ok(anchorId386,D386('checkpoint',cp[0]),cp[1]))throw Error('v387 historical checkpoint');
    }
    if(!logs.every(l=>l.length===3))throw Error('v387 historical count');return prior;
  }
  const root387={generation:0,head:sha(U387('root',[scope379,historyPin387,keys386,anchorId386,cpId387])),active:keys386,revoked:[]};
  const body387=(s,next)=>[scope379,s.generation,s.head,historyPin387,s.active,s.revoked,next,cpId387];
  const receipt387=(s,h,next,c)=>U387('receipt',[scope379,s.generation+1,h,historyPin387,c,next[c]]);
  function propose387(s,outgoing,incoming){
    const next=incoming.map(k=>der(k.publicKey)),body=body387(s,next),out=outgoing.map(k=>sig(k.privateKey,U387('outgoing',body))),inc=incoming.map(k=>sig(k.privateKey,U387('incoming',body)));
    const h=sha(U387('rotation',[body,out,inc]));return [next,out,inc,incoming.map((k,c)=>sig(k.privateKey,receipt387(s,h,next,c)))];
  }
  function advance387(s,r){
    if(!Array.isArray(r)||r.length!==4||!Array.isArray(r[0])||r[0].length!==2)throw Error('v387 shape');
    const [next,out,inc,receipts]=r;next.forEach(key);
    if(new Set(next).size!==2||next.some(k=>[...reserved387,...s.active,...s.revoked].includes(k)))throw Error('v387 policy');
    const body=body387(s,next);
    if(!quorum387(s.active,U387('outgoing',body),out)||!quorum387(next,U387('incoming',body),inc))throw Error('v387 succession proof');
    const h=sha(U387('rotation',[body,out,inc]));
    if(!Array.isArray(receipts)||receipts.length!==2||!next.every((k,c)=>ok(k,receipt387(s,h,next,c),receipts[c])))throw Error('v387 receipt proof');
    return {generation:s.generation+1,head:sha(U387('entry',[h,receipts])),active:next.slice(),revoked:[...s.revoked,...s.active]};
  }
  const states387=[root387],records387=[];
  for(let i=0;i<2;i++){const r=propose387(states387[i],groups387[i],groups387[i+1]);records387.push(r);states387.push(advance387(states387[i],r));}
  const cpBody387=s=>U387('checkpoint',[scope379,s.generation,s.head,historyPin387,s.active,s.revoked,cpId387]);
  const pins387=states387.map(s=>Object.freeze({generation:s.generation,head:s.head,history:historyPin387}));
  const proofs387=states387.map(s=>sig(checkpoint387.privateKey,cpBody387(s)));
  const archives387=states387.map((_,i)=>Buffer.from(JSON.stringify(records387.slice(0,i))));
  function recover387(raw,pin,proof,historical=history387){
    if(!Buffer.isBuffer(raw)||raw.length>32768)throw Error('v387 size');
    const records=JSON.parse(raw);if(!Array.isArray(records)||records.length>8||!raw.equals(Buffer.from(JSON.stringify(records))))throw Error('v387 canonical');
    if(!pin||pin.history!==historyPin387||pin.generation!==records.length)throw Error('v387 floor');
    historical387(historical);let s=root387;for(const r of records)s=advance387(s,r);
    if(s.head!==pin.head)throw Error('v387 floor');if(!ok(cpId387,cpBody387(s),proof))throw Error('v387 checkpoint');
    return Object.freeze({generation:s.generation,head:s.head,revoked:Object.freeze(s.revoked.map(fp)),historical:'VERIFIED',authorization:'DENY',decision:'QUARANTINE'});
  }
  let accepted387=0,denied387=0;const deny387=(fn,reason)=>{assert.throws(fn,reason);denied387++;};
  for(let i=0;i<3;i++){const r=recover387(archives387[i],pins387[i],proofs387[i]);assert.deepEqual(r.revoked,roster387.slice(0,i).flat().map(fp));assert.equal(r.authorization,'DENY');accepted387++;}
  const p387=pins387[2],s387=states387[1],b387=archives387[2];
  const mutate387=(fn,reason)=>{const a=structuredClone(records387);fn(a);deny387(()=>recover387(Buffer.from(JSON.stringify(a)),p387,proofs387[2]),reason);};
  deny387(()=>recover387(archives387[1],p387,proofs387[1]),/v387 floor/);
  deny387(()=>recover387(b387,{...p387,head:root387.head},proofs387[2]),/v387 floor/);
  deny387(()=>recover387(b387,p387,proofs387[1]),/v387 checkpoint/);
  deny387(()=>recover387(b387,p387,proofs387[2],Buffer.from('[]')), /v387 historical floor/);
  mutate387(a=>a[1][0]=keys386,/v387 policy/);
  mutate387(a=>a[1][0]=[roster387[2][0],roster387[2][0]],/v387 policy/);
  mutate387(a=>a[1][0]=[anchorId386,roster387[2][1]],/v387 policy/);
  mutate387(a=>a[1][1][0]='00'.repeat(64),/v387 succession proof/);
  mutate387(a=>a[1][2].reverse(),/v387 succession proof/);
  mutate387(a=>a[1][3][0]='00'.repeat(64),/v387 receipt proof/);
  mutate387(a=>a[1][3][0]=sig(publishers386[0].privateKey,receipt387(s387,sha(U387('rotation',[body387(s387,a[1][0]),a[1][1],a[1][2]])),a[1][0],0)),/v387 receipt proof/);
  mutate387(a=>a.reverse(),/v387 succession proof/);
  const fork387=propose387(root387,groups387[0],groups387[2]),forkState387=advance387(root387,fork387);
  deny387(()=>recover387(Buffer.from(JSON.stringify([fork387])),pins387[1],sig(checkpoint387.privateKey,cpBody387(forkState387))),/v387 floor/);
  deny387(()=>recover387(Buffer.concat([b387,Buffer.from(' ')]),p387,proofs387[2]),/v387 canonical/);
  deny387(()=>recover387(Buffer.alloc(32769),p387,proofs387[2]),/v387 size/);
  assert.equal(sha(history387),historyPin387);assert.deepEqual([accepted387,denied387,states387[2].revoked.length],[3,15,4]);
  console.log('RESOURCE-REPLAY-PUBLICATION-SUCCESSION v387 accepted=3 denied=15 rotations=2 retired=4 authorization=DENY');
  // v388: cold replay from two durable copies, including actual v385 frames.
  const ctx388={trust:trust377,writer:config384,pins:pins385,publication:cfg386,checkpoint:cpId387,reserved:reserved387};
  const bytes388=archives387.map((b,i)=>Buffer.from(JSON.stringify([history387.toString('hex'),JSON.parse(b),proofs387[i],frames385.map(f=>f.toString('hex'))])));
  const floors388=pins387.map((p,i)=>({...p,digest:sha(bytes388[i])}));
  const dirs388=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-publication-v388-')));
  const store388=(c,b,interrupt=false)=>{const dir=dirs388[c],stage=join(dir,'stage'),fd=openSync(stage,'wx',0o600);try{writeFileSync(fd,b);fsyncSync(fd);}finally{closeSync(fd);}if(!interrupt){renameSync(stage,join(dir,'archive'));syncDir(dir);}};
  const cold388=(pin,ctx=ctx388)=>{const c=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v388'],{input:JSON.stringify([capsule377.toString('hex'),ctx,pin,dirs388]),encoding:'utf8',timeout:15000,maxBuffer:1048576});if(c.error)throw c.error;if(c.status!==0)throw Error(c.stderr);return JSON.parse(c.stdout);};
  let accepted388=0,denied388=0,interrupted388=0;
  const reject388=(fn,reason)=>{assert.throws(fn,reason);denied388++;};
  try{
    for(let i=0;i<3;i++){
      store388(0,bytes388[i]);
      if(i){reject388(()=>cold388(floors388[i]),/v388 split view/);store388(1,bytes388[i],true);reject388(()=>cold388(floors388[i]),/v388 uncertain/);interrupted388++;unlinkSync(join(dirs388[1],'stage'));syncDir(dirs388[1]);}
      store388(1,bytes388[i]);assert.deepEqual(cold388(floors388[i]),{...recover387(archives387[i],pins387[i],proofs387[i]),archive:'VERIFIED'});accepted388++;
    }
    const p=floors388[2],b=bytes388[2],both=x=>{store388(0,x);store388(1,x);};
    both(bytes388[1]);reject388(()=>cold388(p),/v388 external floor/);both(b);
    reject388(()=>cold388({...p,head:root387.head}),/v388 succession floor/);
    reject388(()=>cold388(p,{...ctx388,checkpoint:keys386[0]}),/v388 roles/);
    reject388(()=>cold388(null),/v388 external floor/);
    for(const [mutate,reason] of [[a=>a[3].pop(),/v388 frame count/],[a=>a[3][2]=a[3][1],/v385 pin/],[a=>a[1].pop(),/v388 succession floor/],[a=>a[1][1][3][0]='00'.repeat(64),/v388 receipt proof/],[a=>a[2]='00'.repeat(64),/v388 checkpoint/],[a=>a[0]='5b5d',/v388 historical floor/]]){
      const a=JSON.parse(b);mutate(a);const m=Buffer.from(JSON.stringify(a));both(m);reject388(()=>cold388({...p,digest:sha(m)}),reason);
    }
    both(b);unlinkSync(join(dirs388[1],'archive'));syncDir(dirs388[1]);reject388(()=>cold388(p),/ENOENT/);store388(1,b);
    const padded=Buffer.concat([b,Buffer.from(' ')]);both(padded);reject388(()=>cold388({...p,digest:sha(padded)}),/v388 canonical/);both(b);
    assert.equal(cold388(p).authorization,'DENY');accepted388++;
  }finally{for(const d of dirs388)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted388,denied388,interrupted388],[4,16,2]);
  console.log('RESOURCE-REPLAY-PUBLICATION-ARCHIVE v388 accepted=4 denied=16 interrupted=2 copies=2 authorization=DENY');
  // v389: separate custody receipts and recovery quorum bind the same cold archive.
  const custody389=[0,1].map(()=>generateKeyPairSync('ed25519')),recovery389=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const cfg389={custody:custody389.map(k=>der(k.publicKey)),recovery:recovery389.map(k=>der(k.publicKey))};
  const context389=sha(Buffer.from(JSON.stringify(ctx388))),capsuleHash389=sha(capsule377);
  const logs389=[[],[]],pins389=[],packages389=[],proofs389=[];let prior389=[null,null];
  for(let i=0;i<3;i++){
    const p=floors388[i],body=[scope379,i,p.head,p.history,p.digest,prior389,context389,capsuleHash389];
    const entries=custody389.map((k,c)=>[body,sig(k.privateKey,domain389('receipt',[c,body]))]);
    for(let c=0;c<2;c++)logs389[c].push(entries[c]);prior389=entries.map(head389);
    const pin={...p,receipts:prior389};pins389.push(pin);
    proofs389.push(recovery389.map(k=>sig(k.privateKey,recoveryMessage389(scope379,pin,cfg389,context389,capsuleHash389))));
    packages389.push(logs389.map(log=>Buffer.from(JSON.stringify([bytes388[i].toString('hex'),log]))));
  }
  const dirs389=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-cross-custody-v389-')));
  const save389=(c,b)=>{const dir=dirs389[c],stage=join(dir,'stage'),fd=openSync(stage,'wx',0o600);try{writeFileSync(fd,b);fsyncSync(fd);}finally{closeSync(fd);}renameSync(stage,join(dir,'archive'));syncDir(dir);};
  const cold389=(p,proof,config=cfg389,ctx=ctx388)=>{const c=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v389'],{input:JSON.stringify([capsule377.toString('hex'),ctx,p,config,proof,dirs389]),encoding:'utf8',timeout:15000,maxBuffer:1048576});if(c.error)throw c.error;if(c.status!==0)throw Error(c.stderr);return JSON.parse(c.stdout);};
  let accepted389=0,denied389=0;const deny389=(fn,reason)=>{assert.throws(fn,reason);denied389++;};
  try{
    for(let i=0;i<3;i++){
      save389(0,packages389[i][0]);if(i)deny389(()=>cold389(pins389[i],proofs389[i]),/v389 split view/);
      save389(1,packages389[i][1]);const r=cold389(pins389[i],proofs389[i]);
      assert.deepEqual(r,{...recover387(archives387[i],pins387[i],proofs387[i]),archive:'VERIFIED',recovery:'VERIFIED'});accepted389++;
    }
    const p=pins389[2],proof=proofs389[2],restore=()=>{for(let c=0;c<2;c++)save389(c,packages389[2][c]);};
    for(let c=0;c<2;c++)save389(c,packages389[1][c]);deny389(()=>cold389(p,proof),/v389 floor/);restore();
    deny389(()=>cold389(p,proofs389[1]),/v389 recovery quorum/);
    deny389(()=>cold389(p,[proof[0]]),/v389 recovery quorum/);
    deny389(()=>cold389(p,[proof[0],proof[0]]),/v389 recovery quorum/);
    deny389(()=>cold389(p,proof.slice().reverse()),/v389 recovery quorum/);
    deny389(()=>cold389(p,proof,{...cfg389,recovery:[cfg389.custody[0],cfg389.recovery[1]]}),/v389 roles/);
    deny389(()=>cold389(p,proof,{...cfg389,recovery:[roster387[2][0],cfg389.recovery[1]]}),/v389 roles/);
    deny389(()=>cold389(p,proof,cfg389,{...ctx388,checkpoint:keys386[0]}),/v389 recovery quorum/);
    save389(1,packages389[2][0]);deny389(()=>cold389(p,proof),/v389 receipt proof/);restore();
    const bad=JSON.parse(packages389[2][1]);bad[1][2][1]='00'.repeat(64);save389(1,Buffer.from(JSON.stringify(bad)));deny389(()=>cold389(p,proof),/v389 receipt proof/);restore();
    const forkBody=structuredClone(logs389[0][2][0]);forkBody[5]=['00'.repeat(32),forkBody[5][1]];
    for(let c=0;c<2;c++){const a=JSON.parse(packages389[2][c]);a[1][2]=[forkBody,sig(custody389[c].privateKey,domain389('receipt',[c,forkBody]))];save389(c,Buffer.from(JSON.stringify(a)));}
    deny389(()=>cold389(p,proof),/v389 receipt continuity/);restore();
    const forkBody2=structuredClone(logs389[0][2][0]);forkBody2[2]='00'.repeat(32);
    for(let c=0;c<2;c++){const a=JSON.parse(packages389[2][c]);a[1][2]=[forkBody2,sig(custody389[c].privateKey,domain389('receipt',[c,forkBody2]))];save389(c,Buffer.from(JSON.stringify(a)));}
    deny389(()=>cold389(p,proof),/v389 receipt floor/);restore();
    unlinkSync(join(dirs389[1],'archive'));syncDir(dirs389[1]);deny389(()=>cold389(p,proof),/ENOENT/);restore();
    const fd=openSync(join(dirs389[1],'stage'),'wx',0o600);closeSync(fd);deny389(()=>cold389(p,proof),/v389 uncertain/);unlinkSync(join(dirs389[1],'stage'));syncDir(dirs389[1]);
    assert.equal(cold389(p,proof).authorization,'DENY');accepted389++;
  }finally{for(const d of dirs389)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted389,denied389],[4,16]);
  console.log('RESOURCE-REPLAY-CROSS-CUSTODY v389 accepted=4 denied=16 custodians=2 witnesses=2 authorization=DENY');
  // v390: rotate the recovery quorum, keeping original v389 attestations historical.
  const pairs390=[recovery389,...Array.from({length:3},()=>[0,1].map(()=>generateKeyPairSync('ed25519')))];
  const ids390=pairs390.map(ps=>ps.map(k=>der(k.publicKey)));
  const checkpoint390=generateKeyPairSync('ed25519'),cp390=der(checkpoint390.publicKey);
  const fixed390={initial:cfg389,checkpoint:cp390,archive:pins389[2]};
  const historical390=pins389.map((p,i)=>[p,proofs389[i]]);
  const history390=sha(Buffer.from(JSON.stringify(historical390)));
  const scope390=sha(domain390('scope',[scope379,context389,capsuleHash389,fixed390,history390]));
  const root390={epoch:0,head:sha(domain390('root',[scope390,ids390[0]])),active:ids390[0],retired:[]};
  const states390=[root390],chain390=[];
  function propose390(s,outgoing,incoming){
    const next=incoming.map(k=>der(k.publicKey)),body=[scope390,s.epoch,s.head,s.active,s.retired,next];
    return [next,outgoing.map(k=>sig(k.privateKey,domain390('outgoing',body))),incoming.map(k=>sig(k.privateKey,domain390('incoming',body)))];
  }
  for(let i=0;i<2;i++){
    const s=states390[i],r=propose390(s,pairs390[i],pairs390[i+1]),body=[scope390,s.epoch,s.head,s.active,s.retired,r[0]];
    chain390.push(r);states390.push({epoch:i+1,head:sha(domain390('entry',[body,r])),active:r[0],retired:[...s.retired,...s.active]});
  }
  const pin390=s=>({epoch:s.epoch,head:s.head,history:history390});
  const checkpointProof390=s=>sig(checkpoint390.privateKey,domain390('checkpoint',[scope390,s.epoch,s.head,s.active,s.retired]));
  const activeProof390=(s,ks)=>ks.map(k=>sig(k.privateKey,domain390('active',[scope390,s.epoch,s.head,fixed390.archive.digest])));
  const dirs390=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-recovery-v390-')));
  const cold390=(chain,pin,cp,active,hist=historical390,fixed=fixed390)=>{
    const c=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v390'],{input:JSON.stringify([capsule377.toString('hex'),ctx388,fixed,hist,chain,pin,cp,active,dirs390]),encoding:'utf8',timeout:15000,maxBuffer:1048576});
    if(c.error)throw c.error;if(c.status!==0)throw Error(c.stderr);return JSON.parse(c.stdout);
  };
  let accepted390=0,denied390=0;
  const deny390=(fn,reason)=>{assert.throws(fn,reason);denied390++;};
  try{
    for(let c=0;c<2;c++){
      const fd=openSync(join(dirs390[c],'archive'),'wx',0o600);try{writeFileSync(fd,packages389[2][c]);fsyncSync(fd);}finally{closeSync(fd);}syncDir(dirs390[c]);
    }
    for(let i=0;i<3;i++){
      const s=states390[i],r=cold390(chain390.slice(0,i),pin390(s),checkpointProof390(s),activeProof390(s,pairs390[i]));
      assert.deepEqual(r.retiredRecovery,s.retired.map(fp));assert.equal(r.recoveryEpoch,i);assert.equal(r.authorization,'DENY');assert.equal(r.decision,'QUARANTINE');accepted390++;
    }
    const s=states390[2],p=pin390(s),cp=checkpointProof390(s),active=activeProof390(s,pairs390[2]);
    const invoke=(chain=chain390,pin=p,checkpoint=cp,proof=active,hist=historical390,fixed=fixed390)=>cold390(chain,pin,checkpoint,proof,hist,fixed);
    deny390(()=>invoke(chain390.slice(0,1)),/v390 floor/);
    deny390(()=>invoke(chain390,{...p,head:root390.head}),/v390 floor/);
    deny390(()=>invoke(chain390,p,checkpointProof390(states390[1])),/v390 checkpoint/);
    deny390(()=>invoke(chain390,p,cp,activeProof390(s,pairs390[0])),/v390 active quorum/);
    deny390(()=>invoke(chain390,p,cp,activeProof390(s,pairs390[1])),/v390 active quorum/);
    deny390(()=>invoke(chain390,p,cp,[active[0],active[0]]),/v390 active quorum/);
    deny390(()=>invoke(chain390,p,cp,active.slice().reverse()),/v390 active quorum/);
    deny390(()=>invoke(chain390,p,cp,active,historical390.slice(1)),/v390 history floor/);
    const badHistory=structuredClone(historical390);badHistory[0][1][0]='00'.repeat(64);
    deny390(()=>invoke(chain390,{...p,history:sha(Buffer.from(JSON.stringify(badHistory)))},cp,active,badHistory),/v390 historical proof/);
    for(const next of [ids390[0],[ids390[3][0],ids390[3][0]],[cfg389.custody[0],ids390[3][1]],[roster387[2][0],ids390[3][1]]]){
      const r=structuredClone(chain390);r[1][0]=next;deny390(()=>invoke(r),/v390 rotation policy/);
    }
    const wrong=structuredClone(chain390);wrong[1][1][0]='00'.repeat(64);deny390(()=>invoke(wrong),/v390 rotation proof/);
    const fork=propose390(root390,pairs390[0],pairs390[3]);deny390(()=>invoke([fork],pin390(states390[1])),/v390 floor/);
    for(let c=0;c<2;c++)assert.deepEqual(readFileSync(join(dirs390[c],'archive')),packages389[2][c]);
  }finally{for(const d of dirs390)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted390,denied390,states390[2].retired.length],[3,15,4]);
  console.log('RESOURCE-REPLAY-RECOVERY-WITNESS v390 accepted=3 denied=15 rotations=2 retired=4 authorization=DENY');
  // v391: durable dual-copy recovery succession ledger with independent revocation checkpoints.
  const witnesses391=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const keys391=witnesses391.map(k=>der(k.publicKey));
  const config391={keys:keys391,fixed:fixed390};
  const scope391=sha(domain391('scope',[scope390,keys391]));
  const rows391=[],frames391=[],pins391=[];let prior391=null;
  for(let i=0;i<3;i++){
    const s=states390[i],body=[scope391,i,prior391,pin390(s),checkpointProof390(s),activeProof390(s,pairs390[i]),i?chain390[i-1]:null,s.retired.map(fp)];
    const row=[body,witnesses391.map((k,c)=>sig(k.privateKey,domain391('checkpoint',[c,body])))];
    rows391.push(row);prior391=sha(domain391('entry',row));
    const raw=Buffer.from(JSON.stringify([historical390,rows391]));frames391.push(raw);pins391.push({epoch:i,head:prior391,digest:sha(raw)});
  }
  const dirs391=[0,1,2,3].map(()=>mkdtempSync(join(tmpdir(),'palaco-revocations-v391-')));
  const put391=(c,b)=>writeLedger381(dirs391[c],b,'none');
  const cold391=(p,cfg=config391)=>recoverLedger391(capsule377,ctx388,cfg,p,dirs391.slice(0,2),dirs391.slice(2));
  let accepted391=0,denied391=0,crashes391=0;
  const deny391=(fn,reason)=>{assert.throws(fn,reason);denied391++;};
  const accept391=i=>{const r=cold391(pins391[i]);assert.equal(r.authorization,'DENY');assert.equal(r.recoveryEpoch,i);assert.deepEqual(r.retiredRecovery,states390[i].retired.map(fp));accepted391++;};
  try{
    for(let c=0;c<2;c++){const fd=openSync(join(dirs391[c+2],'archive'),'wx',0o600);try{writeFileSync(fd,packages389[2][c]);fsyncSync(fd);}finally{closeSync(fd);}syncDir(dirs391[c+2]);}
    for(let i=0;i<3;i++){
      put391(0,frames391[i]);if(i)deny391(()=>cold391(pins391[i]),/v391 split view/);
      put391(1,frames391[i]);accept391(i);
    }
    const p=pins391[2],restore=()=>{for(let c=0;c<2;c++)put391(c,frames391[2]);};
    for(let c=0;c<2;c++)put391(c,frames391[1]);deny391(()=>cold391(p),/v391 floor/);restore();
    deny391(()=>cold391({...p,head:pins391[1].head}),/v391 head/);
    deny391(()=>cold391(p,{...config391,keys:[keys391[0],keys391[0]]}),/v391 roles/);
    deny391(()=>cold391(p,{...config391,keys:[ids390[2][0],keys391[1]]}),/v391 roles/);
    for(const [mutate,reason] of [[a=>a[1][2][1][0]='00'.repeat(64),/v391 checkpoint proof/],[a=>a[1][2][1].reverse(),/v391 checkpoint proof/],[a=>a[1].pop(),/v391 count/]]){
      const a=JSON.parse(frames391[2]);mutate(a);const b=Buffer.from(JSON.stringify(a));for(let c=0;c<2;c++)put391(c,b);deny391(()=>cold391({...p,digest:sha(b)}),reason);restore();
    }
    // A genuinely signed checkpoint must not reuse an active publisher identity.
    const collision={...config391,keys:[roster387[2][0],keys391[1]]};
    const collisionBody=structuredClone(rows391[0][0]);collisionBody[0]=sha(domain391('scope',[scope390,collision.keys]));
    const collisionRow=[collisionBody,[sig(groups387[2][0].privateKey,domain391('checkpoint',[0,collisionBody])),sig(witnesses391[1].privateKey,domain391('checkpoint',[1,collisionBody]))]];
    const collisionBytes=Buffer.from(JSON.stringify([historical390,[collisionRow]]));for(let c=0;c<2;c++)put391(c,collisionBytes);
    deny391(()=>cold391({epoch:0,head:sha(domain391('entry',collisionRow)),digest:sha(collisionBytes)},collision),/v390 independent roles/);restore();
    // Even two valid new signatures cannot falsify the reconstructed revocation list.
    const fork=JSON.parse(frames391[2]);fork[1][2][0][7]=[];
    fork[1][2][1]=witnesses391.map((k,c)=>sig(k.privateKey,domain391('checkpoint',[c,fork[1][2][0]])));
    const forkBytes=Buffer.from(JSON.stringify(fork));for(let c=0;c<2;c++)put391(c,forkBytes);
    deny391(()=>cold391({...p,digest:sha(forkBytes),head:sha(domain391('entry',fork[1][2]))}),/v391 revocation binding/);restore();
    for(const point of ['stage-synced','renamed']){
      for(let c=0;c<2;c++)put391(c,frames391[1]);
      const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--write-v381'],{input:JSON.stringify([dirs391[0],frames391[2].toString('hex'),point]),encoding:'utf8',timeout:15000,maxBuffer:1048576});
      if(child.error)throw child.error;assert.equal(child.signal,'SIGKILL',child.stderr);crashes391++;
      if(point==='stage-synced'){deny391(()=>cold391(p),/v379 uncertain custody/);unlinkSync(join(dirs391[0],'stage'));syncDir(dirs391[0]);}
      else deny391(()=>cold391(p),/v391 split view/);
      restore();accept391(2);
    }
    unlinkSync(join(dirs391[1],'receipts'));syncDir(dirs391[1]);deny391(()=>cold391(p),/ENOENT/);restore();
    assert.deepEqual(dirs391.slice(0,2).map(d=>readCustody379(d)),[frames391[2],frames391[2]]);
  }finally{for(const d of dirs391)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted391,denied391,crashes391],[5,14,2]);
  console.log('RESOURCE-REPLAY-RECOVERY-REVOCATION v391 accepted=5 denied=14 crashes=2 copies=2 witnesses=2 authorization=DENY');
  // v392: rotate revocation checkpoint witnesses while retaining the v391 ledger.
  const pairs392=[witnesses391,...Array.from({length:3},()=>[0,1].map(()=>generateKeyPairSync('ed25519')))];
  const ids392=pairs392.map(ks=>ks.map(k=>der(k.publicKey))),anchor392=generateKeyPairSync('ed25519');
  const cfg392={ledger:config391,base:pins391[2],anchor:der(anchor392.publicKey)};
  const scope392=scopeFor392(capsule377,ctx388,cfg392),states392=[{epoch:0,head:sha(domain392('root',[scope392,keys391])),active:keys391,retired:[]}],chain392=[];
  function propose392(s,outgoing,incoming){
    const next=incoming.map(k=>der(k.publicKey)),body=[scope392,s.epoch,s.head,s.active,s.retired,next];
    return [next,outgoing.map(k=>sig(k.privateKey,domain392('outgoing',body))),incoming.map(k=>sig(k.privateKey,domain392('incoming',body)))];
  }
  for(let i=0;i<2;i++){const s=states392[i],r=propose392(s,pairs392[i],pairs392[i+1]),body=[scope392,s.epoch,s.head,s.active,s.retired,r[0]];chain392.push(r);states392.push({epoch:i+1,head:sha(domain392('entry',[body,r])),active:r[0],retired:[...s.retired,...s.active]});}
  const pin392=s=>({epoch:s.epoch,head:s.head}),cp392=s=>sig(anchor392.privateKey,domain392('checkpoint',[scope392,s.epoch,s.head,s.active,s.retired]));
  const active392=(s,ks)=>ks.map(k=>sig(k.privateKey,domain392('active',[scope392,s.epoch,s.head,cfg392.base.digest])));
  const frames392=states392.map((s,i)=>Buffer.from(JSON.stringify([chain392.slice(0,i),cp392(s),active392(s,pairs392[i])])));
  const pins392=states392.map((s,i)=>({...pin392(s),digest:sha(frames392[i])}));
  const dirs392=Array.from({length:6},()=>mkdtempSync(join(tmpdir(),'palaco-checkpoint-v392-')));
  const put392=(c,b)=>writeLedger381(dirs392[c],b,'none');
  const read392=(p,cfg=cfg392)=>recoverCheckpoint392(capsule377,ctx388,cfg,p,dirs392);
  let accepted392=0,denied392=0;
  const deny392=(fn,reason)=>{assert.throws(fn,reason);denied392++;};
  try{
    for(let c=0;c<2;c++){put392(c+2,frames391[2]);const fd=openSync(join(dirs392[c+4],'archive'),'wx',0o600);try{writeFileSync(fd,packages389[2][c]);fsyncSync(fd);}finally{closeSync(fd);}syncDir(dirs392[c+4]);}
    for(let i=0;i<3;i++){put392(0,frames392[i]);if(i)deny392(()=>read392(pins392[i]),/v392 split view/);put392(1,frames392[i]);const r=read392(pins392[i]);assert.deepEqual(r.retiredCheckpoints,states392[i].retired.map(fp));assert.equal(r.authorization,'DENY');accepted392++;}
    const p=pins392[2],s=states392[2],both=b=>{put392(0,b);put392(1,b);},restore=()=>both(frames392[2]);
    both(frames392[1]);deny392(()=>read392(p),/v392 floor/);restore();
    const mutate=(fn,reason)=>{const a=JSON.parse(frames392[2]);fn(a);const b=Buffer.from(JSON.stringify(a));both(b);deny392(()=>read392({...p,digest:sha(b)}),reason);restore();};
    mutate(a=>a[0].pop(),/v392 count/);
    mutate(a=>a[0][1][0]=ids392[0],/v392 policy/);
    mutate(a=>a[0][1][0]=[ids392[2][0],ids392[2][0]],/v392 policy/);
    mutate(a=>a[0][1][1][0]='00'.repeat(64),/v392 rotation proof/);
    mutate(a=>a[0][1][2].reverse(),/v392 rotation proof/);
    mutate(a=>a[1]=cp392(states392[1]),/v392 checkpoint/);
    mutate(a=>a[2]=active392(s,pairs392[0]),/v392 active quorum/);
    mutate(a=>a[2]=[a[2][0],a[2][0]],/v392 active quorum/);
    // Valid rotation to an existing publisher is still forbidden by independent role checks.
    const collision=propose392(states392[1],pairs392[1],[groups387[2][0],pairs392[3][1]]);
    const body=[scope392,1,states392[1].head,states392[1].active,states392[1].retired,collision[0]],fork={epoch:2,head:sha(domain392('entry',[body,collision])),active:collision[0],retired:s.retired};
    const b=Buffer.from(JSON.stringify([[chain392[0],collision],cp392(fork),active392(fork,[groups387[2][0],pairs392[3][1]])]));both(b);
    deny392(()=>read392({...pin392(fork),digest:sha(b)}),/v390 independent roles/);restore();
    deny392(()=>read392({...p,head:states392[1].head}),/v392 head/);
    put392(2,frames391[1]);put392(3,frames391[1]);deny392(()=>read392(p),/v391 floor/);put392(2,frames391[2]);put392(3,frames391[2]);
    const fd=openSync(join(dirs392[1],'stage'),'wx',0o600);closeSync(fd);deny392(()=>read392(p),/v379 uncertain custody/);unlinkSync(join(dirs392[1],'stage'));syncDir(dirs392[1]);
    assert.equal(read392(p).checkpointSuccession,'VERIFIED');accepted392++;
  }finally{for(const d of dirs392)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted392,denied392,states392[2].retired.length],[4,15,4]);
  console.log('RESOURCE-REPLAY-CHECKPOINT-SUCCESSION v392 accepted=4 denied=15 rotations=2 retired=4 copies=2 authorization=DENY');
  // v393: inventory of the actually admitted v373-v392 key histories.
  // Unused negative-test keys and independent v371/v372 fixtures are excluded.
  const row393=(role,generations,retired,evidence)=>[role,generations,retired,sha(Buffer.from(JSON.stringify(evidence)))];
  const rows393=[
    row393('registry-checkpoint',[[registryId]],[],last.head),
    row393('logical-clock',[clockIds],[],nextBundles.map(b=>b.floor)),
    row393('journal-anchor',[anchorIds],[],nextBundles.map(b=>b.proof)),
    row393('temporal-witness',[rosters[0],...rotations.map(r=>r[0])],last.revoked,last.head),
    row393('temporal-custody',[custodyIds,...records375.map(r=>r[0])],states375[2].revoked,floor375[2]),
    row393('temporal-floor',[[floorId]],[],signed375[2]),
    row393('capsule-recovery',[recoveryIds,...chain378.map(r=>r[0])],revoked378,heads378[2]),
    row393('checkpoint-custody',[keys379,...records380.map(r=>r[0])],state380.retired,pins380[2]),
    row393('writer',writerIds383.map(k=>[k]),current383.revoked,floors384[2]),
    row393('writer-recovery',[witnessIds383],[],floors384[2]),
    row393('publication',[keys386,...records387.map(r=>r[0])],states387[2].revoked,pins387[2]),
    row393('publication-anchor',[[anchorId386]],[],sha(anchors386[2])),
    row393('publication-succession-anchor',[[cpId387]],[],proofs387[2]),
    row393('cross-custody',[cfg389.custody],[],pins389[2]),
    row393('archive-recovery',[cfg389.recovery,...chain390.map(r=>r[0])],states390[2].retired,pin390(states390[2])),
    row393('recovery-succession-anchor',[[cp390]],[],checkpointProof390(states390[2])),
    row393('revocation-checkpoint',[keys391,...chain392.map(r=>r[0])],states392[2].retired,pins392[2]),
    row393('revocation-succession-anchor',[[cfg392.anchor]],[],cp392(states392[2]))
  ];
  // Edges denote declared verification prerequisites, not endorsement in both directions.
  const edges393=[['temporal-witness','registry-checkpoint'],['temporal-custody','temporal-witness'],['temporal-custody','logical-clock'],['temporal-custody','journal-anchor'],['temporal-custody','temporal-floor'],['capsule-recovery','temporal-custody'],['checkpoint-custody','capsule-recovery'],['writer','writer-recovery'],['writer','checkpoint-custody'],['publication','writer'],['publication','publication-anchor'],['publication','publication-succession-anchor'],['cross-custody','publication'],['archive-recovery','cross-custody'],['archive-recovery','recovery-succession-anchor'],['revocation-checkpoint','archive-recovery'],['revocation-checkpoint','revocation-succession-anchor']];
  const auditors393=[0,1].map(()=>generateKeyPairSync('ed25519')),auditIds393=auditors393.map(k=>der(k.publicKey));
  const manifest393=[scope379,rows393,edges393],raw393=Buffer.from(JSON.stringify(manifest393)),pin393=sha(raw393);
  const proof393=b=>auditors393.map(k=>sig(k.privateKey,graphMessage393(scope379,sha(b),auditIds393)));
  const good393=proof393(raw393);let accepted393=0,denied393=0;
  const run393=(b=raw393,p=pin393,proof=good393,ids=auditIds393)=>verifyGraph393(b,scope379,p,ids,proof);
  const got393=run393();assert.equal(got393.authorization,'DENY');assert.equal(got393.roles,18);assert.equal(got393.keys,rows393.flatMap(r=>r[1].flat()).length);accepted393++;
  const deny393=(fn,reason)=>{assert.throws(fn,reason);denied393++;};
  const mutate393=(change,reason)=>{const a=structuredClone(manifest393);change(a);const b=Buffer.from(JSON.stringify(a));deny393(()=>run393(b,sha(b),proof393(b)),reason);};
  mutate393(a=>a[1][1][1][0][0]=registryId,/v393 key reuse/);
  mutate393(a=>a[1][3][1][2][0]=rosters[0][0],/v393 key reuse/);
  mutate393(a=>a[1][3][2].pop(),/v393 revocation/);
  mutate393(a=>a[1][0][2]=[registryId],/v393 revocation/);
  mutate393(a=>a[1][0][0]=a[1][1][0],/v393 role/);
  mutate393(a=>a[2].push(['registry-checkpoint','temporal-witness']),/v393 cycle/);
  mutate393(a=>a[2].push(['registry-checkpoint','registry-checkpoint']),/v393 cycle/);
  mutate393(a=>a[2].push(['registry-checkpoint','unknown']),/v393 edge/);
  mutate393(a=>a[2].push(a[2][0]),/v393 edge/);
  mutate393(a=>a[1][0][3]='bad',/v393 evidence/);
  const altered393=structuredClone(manifest393);altered393[2].pop();const alteredBytes393=Buffer.from(JSON.stringify(altered393));
  deny393(()=>run393(alteredBytes393,pin393,proof393(alteredBytes393)),/v393 floor/);
  deny393(()=>run393(raw393,pin393,[good393[0],good393[0]]),/v393 quorum/);
  deny393(()=>run393(raw393,pin393,good393,[registryId,auditIds393[1]]),/v393 auditor roles/);
  deny393(()=>run393(Buffer.concat([raw393,Buffer.from(' ')]),sha(Buffer.concat([raw393,Buffer.from(' ')])),good393),/v393 canonical/);
  deny393(()=>run393(Buffer.alloc(65537)),/v393 size/);
  assert.deepEqual(run393(),got393);accepted393++;
  assert.deepEqual([accepted393,denied393],[2,15]);
  console.log('RESOURCE-REPLAY-TRUST-GRAPH v393 accepted=2 denied=15 roles='+got393.roles+' keys='+got393.keys+' retired='+got393.retired+' edges='+got393.edges+' authorization=DENY');
  // v394: reconstruct the graph from verified source archives, never from the proposed graph.
  const evidence394=Buffer.from(JSON.stringify([capsule377.toString('hex'),frames392[2].toString('hex'),frames391[2].toString('hex'),packages389[2].map(b=>b.toString('hex'))]));
  const config394={context:ctx388,checkpoint:cfg392,floor:pins392[2],evidence:sha(evidence394)};
  const child394=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--cold-v394'],{input:JSON.stringify([evidence394.toString('hex'),config394]),encoding:'utf8',timeout:30000,maxBuffer:1048576});
  if(child394.error)throw child394.error;assert.equal(child394.status,0,child394.stderr);
  const rebuilt394=Buffer.from(child394.stdout.trim(),'hex');assert.deepEqual(rebuilt394,raw393);
  const gate394=(b,p=sha(b),proof=proof393(b))=>admitGraph394(rebuilt394,b,scope379,p,auditIds393,proof);
  let accepted394=0,denied394=0;
  assert.deepEqual(gate394(raw393),{...got393,evidence:'VERIFIED'});accepted394++;
  const deny394=(fn,reason)=>{assert.throws(fn,reason);denied394++;};
  const mutate394=(fn)=>{const a=JSON.parse(raw393);fn(a);const b=Buffer.from(JSON.stringify(a));deny394(()=>gate394(b),/v394 evidence completeness/);};
  // These manifests remain internally consistent and are freshly signed by both auditors.
  mutate394(a=>{a[1]=a[1].filter(r=>r[0]!=='logical-clock');a[2]=a[2].filter(e=>!e.includes('logical-clock'));});
  mutate394(a=>a[2].pop());
  mutate394(a=>a[1].reverse());
  mutate394(a=>{const r=a[1].find(r=>r[0]==='writer');r[1].shift();r[2].shift();});
  mutate394(a=>a[1][0][3]='00'.repeat(32));
  mutate394(a=>a[1].push(['extra-role',[[der(generateKeyPairSync('ed25519').publicKey)]],[],'00'.repeat(32)]));
  mutate394(a=>a[2].push(['logical-clock','registry-checkpoint']));
  deny394(()=>gate394(raw393,pin393,[good393[0],good393[0]]),/v393 quorum/);
  const broken394=JSON.parse(evidence394);broken394.pop();const brokenBytes394=Buffer.from(JSON.stringify(broken394));
  deny394(()=>reconstructGraph394(brokenBytes394,config394),/v394 evidence floor/);
  deny394(()=>reconstructGraph394(brokenBytes394,{...config394,evidence:sha(brokenBytes394)}),/v394 evidence shape/);
  const damaged394=JSON.parse(evidence394);damaged394[1]='5b5d';const damagedBytes394=Buffer.from(JSON.stringify(damaged394));
  deny394(()=>reconstructGraph394(damagedBytes394,{...config394,evidence:sha(damagedBytes394)}),/v392 floor/);
  assert.deepEqual(gate394(raw393),{...got393,evidence:'VERIFIED'});accepted394++;
  assert.deepEqual([accepted394,denied394],[2,11]);
  console.log('RESOURCE-REPLAY-GRAPH-RECONSTRUCTION v394 accepted=2 denied=11 roles=18 keys=59 retired=30 edges=17 authorization=DENY');
  // v395: append-only policy evolution over the independently rebuilt v394 graph.
  const policy395=[0,1].map(()=>generateKeyPairSync('ed25519')),anchor395=generateKeyPairSync('ed25519');
  const cfg395={scope:scope379,evidence:config394.evidence,auditors:auditIds393,policy:policy395.map(k=>der(k.publicKey)),anchor:der(anchor395.publicKey)};
  const root395=sha(domain395('root',[cfg395,sha(rebuilt394)]));
  const base395={epoch:0,head:root395,graph:rebuilt394};
  const sign395=(s,edges,signers=policy395)=>{
    const graph=JSON.parse(s.graph);graph[2]=edges;const raw=Buffer.from(JSON.stringify(graph)),audit=proof393(raw);
    const body=[cfg395.scope,s.epoch+1,s.head,sha(s.graph),sha(raw),edges];
    const row=[body,audit,signers.map(k=>sig(k.privateKey,domain395('transition',body)))];
    return {row,state:{epoch:s.epoch+1,head:sha(domain395('entry',row)),graph:raw}};
  };
  const edges395=JSON.parse(rebuilt394)[2],extra395=[['writer','registry-checkpoint'],['cross-custody','checkpoint-custody']];
  const t1395=sign395(base395,[...edges395,extra395[0]]),t2395=sign395(t1395.state,[...edges395,...extra395]);
  const rows395=[t1395.row,t2395.row],states395=[base395,t1395.state,t2395.state];
  const pin395=s=>({epoch:s.epoch,head:s.head,graph:sha(s.graph)});
  const cp395=p=>sig(anchor395.privateKey,domain395('checkpoint',[cfg395,p]));
  const run395=(rows,p,proof=cp395(p),cfg=cfg395)=>verifyEvolution395(rebuilt394,good393,Buffer.from(JSON.stringify(rows)),cfg,p,proof);
  let accepted395=0,denied395=0;
  const deny395=(fn,reason)=>{assert.throws(fn,reason);denied395++;};
  for(let i=0;i<3;i++){const r=run395(rows395.slice(0,i),pin395(states395[i]));assert.equal(r.epoch,i);assert.equal(r.edges,17+i);assert.equal(r.authorization,'DENY');accepted395++;}
  const p395=pin395(t2395.state);
  const bad395=(edges,reason)=>{const x=sign395(t1395.state,edges);deny395(()=>run395([t1395.row,x.row],pin395(x.state)),reason);};
  bad395([...edges395.slice(1),...extra395],/v395 dependency removal/);
  bad395([...edges395,extra395[1]],/v395 dependency removal/);
  bad395([...edges395,extra395[0],['logical-clock','registry-checkpoint']],/v395 policy edge/);
  bad395([...edges395,extra395[0],['registry-checkpoint','temporal-witness']],/v393 cycle/);
  bad395([...edges395,extra395[0],extra395[0]],/v393 edge/);
  const fork1395=sign395(base395,[...edges395,extra395[1]]),fork2395=sign395(fork1395.state,[...edges395,extra395[1],extra395[0]]);
  assert.equal(run395([fork1395.row,fork2395.row],pin395(fork2395.state)).epoch,2);accepted395++;
  deny395(()=>run395([fork1395.row,fork2395.row],p395),/v395 floor/);
  deny395(()=>run395(rows395.slice(0,1),p395),/v395 count/);
  deny395(()=>run395(rows395,p395,cp395(pin395(t1395.state))),/v395 checkpoint/);
  deny395(()=>run395(rows395,p395,cp395(p395),{...cfg395,policy:[auditIds393[0],cfg395.policy[1]]}),/v395 roles/);
  deny395(()=>run395(rows395,p395,cp395(p395),{...cfg395,anchor:registryId}),/v395 roles/);
  const wrong395=structuredClone(rows395);wrong395[1][2][0]=wrong395[1][2][1];deny395(()=>run395(wrong395,p395),/v395 policy quorum/);
  const broken395=structuredClone(rows395);broken395[1][0][2]=root395;deny395(()=>run395(broken395,p395),/v395 continuity/);
  const noAudit395=structuredClone(rows395);noAudit395[1][1]=[];deny395(()=>run395(noAudit395,p395),/v393 quorum/);
  const padded395=Buffer.from(JSON.stringify(rows395)+' ');deny395(()=>verifyEvolution395(rebuilt394,good393,padded395,cfg395,p395,cp395(p395)),/v395 canonical/);
  assert.deepEqual(run395(rows395,p395),{...got393,edges:19,epoch:2,head:p395.head,policy:'VERIFIED'});accepted395++;
  assert.deepEqual([accepted395,denied395],[5,14]);
  console.log('RESOURCE-REPLAY-GRAPH-EVOLUTION v395 accepted=5 denied=14 roles=18 baselineEdges=17 finalEdges=19 authorization=DENY');
  // v396: publish actual policy prefixes with two separate witness signatures.
  const witnesses396=[0,1].map(()=>generateKeyPairSync('ed25519')),keys396=witnesses396.map(k=>der(k.publicKey));
  const cfg396={policy:cfg395,keys:keys396},scope396=policyScope396(rebuilt394,cfg396);
  function publish396(rows,states){
    const receipts=[],checkpoints=[],frames=[],pins=[];let prior=null;
    for(let i=0;i<states.length;i++){
      const p=pin395(states[i]),cp=cp395(p),prefix=rows.slice(0,i);checkpoints.push(cp);
      const body=[scope396,i,prior,p.head,p.graph,sha(Buffer.from(JSON.stringify(prefix))),sha(Buffer.from(JSON.stringify(cp)))];
      const r=[body,witnesses396.map((k,c)=>sig(k.privateKey,domain396('receipt',[c,body])))];receipts.push(r);prior=sha(domain396('entry',r));
      const raw=Buffer.from(JSON.stringify([prefix,checkpoints,receipts]));frames.push(raw);pins.push({epoch:i,head:prior,digest:sha(raw)});
    }return {frames,pins};
  }
  const pub396=publish396(rows395,states395),fork396=publish396([fork1395.row,fork2395.row],[base395,fork1395.state,fork2395.state]);
  const dirs396=[0,1].map(()=>mkdtempSync(join(tmpdir(),'palaco-policy-v396-')));
  const put396=(c,b)=>writeLedger381(dirs396[c],b,'none'),both396=b=>{put396(0,b);put396(1,b);};
  const read396=(p,cfg=cfg396)=>recoverPolicy396(rebuilt394,good393,cfg,p,dirs396);
  let accepted396=0,denied396=0,crashes396=0;const deny396=(fn,reason)=>{assert.throws(fn,reason);denied396++;};
  try{
    for(let i=0;i<3;i++){put396(0,pub396.frames[i]);if(i)deny396(()=>read396(pub396.pins[i]),/v396 split view/);put396(1,pub396.frames[i]);const r=read396(pub396.pins[i]);assert.equal(r.edges,17+i);assert.equal(r.authorization,'DENY');accepted396++;}
    const p=pub396.pins[2],restore=()=>both396(pub396.frames[2]);
    both396(pub396.frames[1]);deny396(()=>read396(p),/v396 floor/);restore();
    put396(1,fork396.frames[2]);deny396(()=>read396(p),/v396 split view/);
    both396(fork396.frames[2]);deny396(()=>read396(p),/v396 floor/);assert.equal(read396(fork396.pins[2]).epoch,2);accepted396++;restore();
    deny396(()=>read396({...p,head:pub396.pins[1].head}),/v396 head/);
    deny396(()=>read396(p,{...cfg396,keys:[keys396[0],keys396[0]]}),/v396 roles/);
    deny396(()=>read396(p,{...cfg396,keys:[cfg395.policy[0],keys396[1]]}),/v396 roles/);
    const mutate=(fn,reason)=>{const a=JSON.parse(pub396.frames[2]);fn(a);const b=Buffer.from(JSON.stringify(a));both396(b);deny396(()=>read396({...p,digest:sha(b)}),reason);restore();};
    mutate(a=>a[2].pop(),/v396 count/);
    mutate(a=>a[2][2][1][0]='00'.repeat(64),/v396 receipt proof/);
    mutate(a=>a[1][2]=a[1][1],/v396 receipt binding/);
    mutate(a=>a[2][2][0][2]='00'.repeat(32),/v396 continuity/);
    for(const point of ['stage-synced','renamed']){
      both396(pub396.frames[1]);const child=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--write-v381'],{input:JSON.stringify([dirs396[0],pub396.frames[2].toString('hex'),point]),encoding:'utf8',timeout:15000,maxBuffer:1048576});
      if(child.error)throw child.error;assert.equal(child.signal,'SIGKILL',child.stderr);crashes396++;
      if(point==='stage-synced'){deny396(()=>read396(p),/v379 uncertain custody/);unlinkSync(join(dirs396[0],'stage'));syncDir(dirs396[0]);}else deny396(()=>read396(p),/v396 split view/);
      restore();assert.equal(read396(p).policyLedger,'VERIFIED');accepted396++;
    }
    unlinkSync(join(dirs396[1],'receipts'));syncDir(dirs396[1]);deny396(()=>read396(p),/ENOENT/);restore();
    assert.equal(read396(p).authorization,'DENY');accepted396++;
  }finally{for(const d of dirs396)rmSync(d,{recursive:true,force:true});}
  assert.deepEqual([accepted396,denied396,crashes396],[7,15,2]);
  console.log('RESOURCE-REPLAY-POLICY-LEDGER v396 accepted=7 denied=15 crashes=2 copies=2 witnesses=2 authorization=DENY');
}
const capsulePin377=t=>Buffer.from('PALACO-COLD-CAPSULE-PIN-v377\0'+JSON.stringify([t.session,t.initial,t.registryId,t.clockIds,t.anchorIds,t.custodyIds,t.floorId,t.recoveryIds,t.registry,t.baseline,t.epoch,t.head,t.rotation,t.digest]));
// v377: public-key-only cold recovery. The trust configuration is not read from the capsule.
function recoverCapsule377(bytes,t){
  const check=(v,m)=>{if(!v)throw Error('v377 '+m);};
  const eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const domain=(d,k,v)=>Buffer.from(d+'\0'+k+'\0'+JSON.stringify(v));
  const E=(k,v)=>domain('PALACO-DUAL-TIME-v373',k,v),P=(k,v)=>domain('PALACO-TEMPORAL-CUSTODY-v374',k,v),S=(k,v)=>domain('PALACO-TEMPORAL-CUSTODIAN-SUCCESSION-v375',k,v);
  check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=524288,'size');
  check(sha(bytes)===t.digest,'pin');
  check(Array.isArray(t.recoveryIds)&&t.recoveryIds.length===2&&new Set(t.recoveryIds).size===2&&Array.isArray(t.recoveryProofs)&&t.recoveryProofs.length===2&&t.recoveryIds.every((k,c)=>ok(k,capsulePin377(t),t.recoveryProofs[c])),'recovery quorum');
  const a=JSON.parse(bytes);check(bytes.equals(Buffer.from(JSON.stringify(a)))&&Array.isArray(a)&&a.length===7,'canonical');
  const [rotations,registryProof,baseReceipts,baseJournals,records,histories,finalProof]=a;
  const {session,initial,registryId,clockIds,anchorIds,custodyIds,floorId}=t;
  check([initial,clockIds,anchorIds,custodyIds].every(x=>Array.isArray(x)&&x.length===2),'root roles');
  const fixed=[...initial,registryId,...clockIds,...anchorIds,...custodyIds,floorId,...t.recoveryIds];
  check(new Set(fixed).size===fixed.length,'roots');fixed.forEach(key);
  const g=gate(session,initial,registryId),states=[g.start];
  check(Array.isArray(rotations)&&rotations.length===2,'registry length');
  for(const r of rotations)states.push(g.advance(states.at(-1),r));
  const last=states.at(-1),reserved=[...states.flatMap(s=>s.roster),registryId,...clockIds,...anchorIds,floorId,...t.recoveryIds];
  check(new Set([...reserved,...custodyIds]).size===reserved.length+2,'root separation');
  const registry=g.recover(Buffer.from(JSON.stringify(rotations)),{epoch:2,head:t.registry},registryProof);
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  function journals(bs,prior){
    check(Array.isArray(bs)&&bs.length===2,'journal pair');
    const views=bs.map((b,c)=>{
      check(Array.isArray(b)&&b.length===5&&typeof b[0]==='string'&&b[0].length<=65536&&b[0].length%2===0&&hex(b[0],b[0].length),'journal bytes');
      const raw=Buffer.from(b[0],'hex'),rows=JSON.parse(raw);check(raw.equals(Buffer.from(JSON.stringify(rows)))&&Array.isArray(rows)&&rows.length===b[1]&&rows.length<=32&&b[3]===last.head,'journal shape');
      check(ok(anchorIds[c],E('checkpoint',[session,c,clockIds[c],anchorIds[c],b[1],b[2],b[3]]),b[4]),'journal checkpoint');
      let head=sha(E('root',[session,c,clockIds[c],anchorIds[c],registryId,states[0].head])),tick=-1,epoch=0;const seen=new Set();
      const events=rows.map((r,i)=>{check(Array.isArray(r)&&r.length===2&&Array.isArray(r[0])&&r[0].length===6,'record');const [body,proof]=r,[scope,ch,prev,index,time,event]=body;
        check(ok(clockIds[c],E('event',body),proof)&&scope===session&&ch===c&&prev===head&&index===i&&Number.isSafeInteger(time)&&time>tick,'journal proof');
        check(Array.isArray(event)&&event.length===4&&event[1]===epoch&&event[2]===states[epoch].head,'epoch');
        if(event[0]==='rotation'){check(epoch<2&&event[3]===states[epoch+1].head,'rotation');epoch++;}else{check(event[0]==='proof'&&hex(event[3],64)&&!seen.has(event[3]),'commitment');seen.add(event[3]);}
        head=sha(E('chain',r));tick=time;return event;});
      check(head===b[2]&&epoch===2,'journal head');
      if(prior){const p=JSON.parse(Buffer.from(prior[c][0],'hex'));check(rows.length>p.length&&eq(rows.slice(0,p.length),p),'append only');}
      return events;
    });check(eq(views[0],views[1]),'split view');return bs.map(b=>[b[1],b[2],b[3],sha(Buffer.from(b[0],'hex')),b[4]]);
  }
  let prev=sha(P('root',[session,registryId,clockIds,anchorIds,custodyIds])),prior=null,receiptHashes;
  check(Array.isArray(baseReceipts)&&baseReceipts.length===2&&baseReceipts.every(r=>Array.isArray(r)&&r.length===2)&&Array.isArray(baseJournals)&&baseJournals.length===2,'baseline');
  for(let i=0;i<2;i++){
    const desc=journals(baseJournals[i],prior),body=[session,i,prev,last.head,desc,clockIds,anchorIds,custodyIds];
    const hashes=[];let next;
    for(let c=0;c<2;c++){const raw=Buffer.from(baseReceipts[i][c],'hex'),r=JSON.parse(raw);check(raw.equals(Buffer.from(JSON.stringify(r)))&&r.length===4&&eq(r[0],body)&&r[2]===c&&quorum(anchorIds,P('publication',body),r[1]),'baseline publication');
      const h=sha(P('head',[body,r[1]]));check(ok(custodyIds[c],P('receipt',[h,c,custodyIds[c]]),r[3])&&(c===0||next===h),'baseline receipt');next=h;hashes.push(sha(raw));}
    prev=next;prior=baseJournals[i];receiptHashes=hashes;
  }
  check(prev===t.baseline,'baseline pin');
  let s={epoch:0,generation:1,head:prev,rotation:sha(S('root',[session,prev,receiptHashes,custodyIds,floorId])),roster:custodyIds,revoked:[],receipts:receiptHashes};
  check(Array.isArray(records)&&records.length===t.epoch&&records.length<=8&&histories.length===records.length,'archive count');
  for(let i=0;i<records.length;i++){
    const [next,out,inc,pub,att,receipts]=records[i];check(records[i].length===6&&Array.isArray(next)&&next.length===2&&new Set(next).size===2&&next.every(k=>!reserved.includes(k)&&!s.roster.includes(k)&&!s.revoked.includes(k)),'custodian policy');next.forEach(key);
    const body=[session,s.epoch,s.generation,s.head,s.rotation,s.receipts,s.roster,s.revoked,next,floorId];
    check(quorum(s.roster,S('outgoing',body),out)&&quorum(next,S('incoming',body),inc),'succession proof');
    const rotation=sha(S('rotation',[body,out,inc])),desc=journals(histories[i],prior);
    check(eq(pub,[session,s.generation+1,s.head,rotation,last.head,next,desc])&&quorum(anchorIds,S('publication',pub),att),'publication');
    const head=sha(S('head',[pub,att]));check(Array.isArray(receipts)&&receipts.length===2&&next.every((k,c)=>ok(k,S('receipt',[session,head,rotation,c,k]),receipts[c])),'successor receipt');
    s={epoch:s.epoch+1,generation:s.generation+1,head,rotation,roster:next,revoked:[...s.revoked,...s.roster],receipts:receipts.map((p,c)=>sha(S('receipt-record',[head,rotation,c,next[c],p])))};prior=histories[i];
  }
  check(s.head===t.head&&s.rotation===t.rotation&&ok(floorId,S('checkpoint',[session,s.epoch,s.generation,s.head,s.rotation,s.roster,s.revoked,s.receipts,floorId]),finalProof),'final checkpoint');
  return {epoch:s.epoch,head:s.head,revoked:s.revoked.map(fp),registry:registry.head,authorization:'DENY',decision:'QUARANTINE'};
}
// Review-only root succession; the caller must pin both the initial trust and current root head.
function recoverRoots378(bytes,t,chain,pin,proofs){
  const check=(v,m)=>{if(!v)throw Error('v378 '+m);};
  const R=(kind,value)=>Buffer.from('PALACO-RECOVERY-ROOT-v378\0'+kind+'\0'+JSON.stringify(value));
  const recovered=recoverCapsule377(bytes,t),scope=sha(capsulePin377(t));
  const a=JSON.parse(bytes);
  const reserved=[...t.initial,t.registryId,...t.clockIds,...t.anchorIds,...t.custodyIds,t.floorId,...a[0].flatMap(r=>r[0]),...a[4].flatMap(r=>r[0])];
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  check(Array.isArray(chain)&&chain.length<=8&&pin&&Number.isInteger(pin.generation)&&pin.generation===chain.length&&hex(pin.head,64),'floor');
  let active=t.recoveryIds.slice(),retired=[],head=sha(R('root',[scope,active]));
  for(let i=0;i<chain.length;i++){
    const r=chain[i];check(Array.isArray(r)&&r.length===3&&Array.isArray(r[0])&&r[0].length===2,'rotation shape');
    const [next,out,inc]=r;next.forEach(key);
    check(new Set(next).size===2&&next.every(k=>![...reserved,...active,...retired].includes(k)),'rotation policy');
    const body=[scope,i,head,active,retired,next];
    check(quorum(active,R('outgoing',body),out)&&quorum(next,R('incoming',body),inc),'rotation proof');
    head=sha(R('entry',[body,r]));retired=[...retired,...active];active=next.slice();
  }
  check(head===pin.head,'floor');
  check(quorum(active,R('active',[scope,pin.generation,head,t.digest]),proofs),'active quorum');
  return {...recovered,generation:pin.generation,retiredRecovery:retired.map(fp)};
}
// Review-only mandatory custody gate. The supplied pin must come from trusted storage,
// never from either candidate receipt journal. No authorization is granted here.
const custodyMessage379=(c,b)=>Buffer.from('PALACO-ROOT-CUSTODY-v379\0receipt\0'+JSON.stringify([c,b]));
const custodyHead379=r=>sha(Buffer.from('PALACO-ROOT-CUSTODY-v379\0head\0'+JSON.stringify(r)));
function readCustody379(dir){
  try{lstatSync(join(dir,'stage'));throw Error('v379 uncertain custody');}catch(e){if(e.code!=='ENOENT')throw e;}
  const fd=openSync(join(dir,'receipts'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{const st=fstatSync(fd);if(!st.isFile()||st.size<1||st.size>32768)throw Error('v379 receipt size');
    const b=Buffer.alloc(st.size);let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,null);if(!n)throw Error('v379 receipt truncated');at+=n;}
    if(readSync(fd,Buffer.alloc(1),0,1,null)!==0)throw Error('v379 receipt growth');return b;
  }finally{closeSync(fd);}
}
function admitCustody379(bytes,t,chain,pin,proofs,dirs){
  const check=(v,m)=>{if(!v)throw Error('v379 '+m);};
  const scope=sha(capsulePin377(t));
  check(pin&&pin.scope===scope,'scope');
  check(Array.isArray(chain)&&chain.length<=8&&pin.generation===chain.length&&hex(pin.head,64),'floor');
  check(Array.isArray(pin.keys)&&pin.keys.length===2&&new Set(pin.keys).size===2,'key separation');
  const recovered=recoverRoots378(bytes,t,chain,{generation:pin.generation,head:pin.head},proofs);
  const a=JSON.parse(bytes),reserved=[...t.initial,t.registryId,...t.clockIds,...t.anchorIds,...t.custodyIds,t.floorId,...t.recoveryIds,...a[0].flatMap(r=>r[0]),...a[4].flatMap(r=>r[0]),...chain.flatMap(r=>r[0])];
  check(pin.keys.every(k=>!reserved.includes(k)),'key separation');pin.keys.forEach(key);
  check(Array.isArray(pin.receipts)&&pin.receipts.length===2&&pin.receipts.every(h=>hex(h,64)),'receipt floor');
  check(Array.isArray(dirs)&&dirs.length===2&&dirs[0]!==dirs[1],'custody directories');
  const logs=dirs.map(dir=>{const b=readCustody379(dir),r=JSON.parse(b);check(Array.isArray(r)&&b.equals(Buffer.from(JSON.stringify(r))),'receipt canonical');check(r.length===pin.generation+1,'receipt count');return r;});
  const R=(kind,value)=>Buffer.from('PALACO-RECOVERY-ROOT-v378\0'+kind+'\0'+JSON.stringify(value));
  let active=t.recoveryIds.slice(),retired=[],head=sha(R('root',[scope,active])),previous=[null,null];
  for(let i=0;i<=pin.generation;i++){
    if(i){const r=chain[i-1],body=[scope,i-1,head,active,retired,r[0]];head=sha(R('entry',[body,r]));retired=[...retired,...active];active=r[0];}
    const body=[scope,i,head,previous],entries=logs.map(log=>log[i]);
    for(let c=0;c<2;c++){const r=entries[c];check(Array.isArray(r)&&r.length===2&&JSON.stringify(r[0])===JSON.stringify(body),'receipt binding');check(ok(pin.keys[c],custodyMessage379(c,body),r[1]),'receipt proof');}
    previous=entries.map(custodyHead379);
  }
  check(head===pin.head&&JSON.stringify(previous)===JSON.stringify(pin.receipts),'receipt floor');
  return {...recovered,custody:'VERIFIED'};
}
// Review-only cross-generation custody admission, with externally pinned genesis keys and final heads.
function admitRotation380(bytes,t,chain,records,base,pin,proofs){
  const check=(v,m)=>{if(!v)throw Error('v380 '+m);};
  const D=(kind,v)=>Buffer.from('PALACO-CHECKPOINT-CUSTODIAN-v380\0'+kind+'\0'+JSON.stringify(v));
  const R=(kind,v)=>Buffer.from('PALACO-RECOVERY-ROOT-v378\0'+kind+'\0'+JSON.stringify(v));
  const scope=sha(capsulePin377(t));
  check(pin&&pin.scope===scope,'scope');
  check(Array.isArray(chain)&&Array.isArray(records)&&records.length===chain.length&&records.length===pin.generation&&records.length<=8,'count');
  const recovered=recoverRoots378(bytes,t,chain,{generation:pin.generation,head:pin.head},proofs);
  const a=JSON.parse(bytes),reserved=[...t.initial,t.registryId,...t.clockIds,...t.anchorIds,...t.custodyIds,t.floorId,...t.recoveryIds,...a[0].flatMap(r=>r[0]),...a[4].flatMap(r=>r[0]),...chain.flatMap(r=>r[0])];
  const validKeys=ks=>Array.isArray(ks)&&ks.length===2&&new Set(ks).size===2&&ks.every(k=>!reserved.includes(k));
  check(validKeys(pin.keys),'key separation');pin.keys.forEach(key);
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  let rootKeys=t.recoveryIds.slice(),retiredRoots=[],rootHead=sha(R('root',[scope,rootKeys]));
  const genesisBody=[scope,0,rootHead,[null,null]];
  check(Array.isArray(base)&&base.length===2,'genesis');
  check(base.every((r,c)=>Array.isArray(r)&&r.length===2&&JSON.stringify(r[0])===JSON.stringify(genesisBody)&&ok(pin.keys[c],custodyMessage379(c,genesisBody),r[1])),'genesis proof');
  let active=pin.keys.slice(),retired=[],receipts=base.map(custodyHead379),head=sha(D('root',[scope,active,receipts]));
  for(let i=1;i<=records.length;i++){
    const root=chain[i-1],rb=[scope,i-1,rootHead,rootKeys,retiredRoots,root[0]];
    rootHead=sha(R('entry',[rb,root]));retiredRoots=[...retiredRoots,...rootKeys];rootKeys=root[0];
    const r=records[i-1];check(Array.isArray(r)&&r.length===4,'rotation shape');
    const [next,out,inc,rs]=r;
    check(validKeys(next)&&next.every(k=>!active.includes(k)&&!retired.includes(k)),'rotation policy');next.forEach(key);
    const body=[scope,i,head,receipts,rootHead,active,retired,next];
    check(quorum(active,D('outgoing',body),out)&&quorum(next,D('incoming',body),inc),'rotation proof');
    head=sha(D('rotation',[body,out,inc]));
    check(Array.isArray(rs)&&rs.length===2&&next.every((k,c)=>ok(k,D('receipt',[scope,i,head,c,k,rootHead,receipts]),rs[c])),'receipt proof');
    receipts=rs.map((p,c)=>sha(D('receipt-head',[head,c,p])));retired=[...retired,...active];active=next.slice();
  }
  check(head===pin.custodyHead&&rootHead===pin.head&&JSON.stringify(receipts)===JSON.stringify(pin.receipts),'floor');
  return {...recovered,custody:'VERIFIED',retiredCustody:retired.map(fp)};
}
// Review-only POSIX single-writer fixture. An external digest is mandatory.
function admitLedger381(bytes,t,pin,dir){
  const raw=readCustody379(dir);
  if(!pin||sha(raw)!==pin.archiveDigest)throw Error('v381 archive pin');
  const a=JSON.parse(raw);
  if(!Array.isArray(a)||a.length!==6||!raw.equals(Buffer.from(JSON.stringify(a)))||a[0]!==pin.scope||a[1]!==pin.generation)throw Error('v381 archive shape');
  const result=admitRotation380(bytes,t,a[2],a[3],a[4],pin,a[5]);
  return {...result,ledger:'VERIFIED'};
}
function writeLedger381(dir,bytes,point){
  if(!Buffer.isBuffer(bytes)||bytes.length<1||bytes.length>32768||!['none','partial','stage-synced','renamed','directory-synced'].includes(point))throw Error('v381 write bounds');
  const stage=join(dir,'stage'),fd=openSync(stage,'wx',0o600);
  const stop=p=>{if(point===p)process.kill(process.pid,'SIGKILL');};
  try{if(point==='partial'){writeFileSync(fd,bytes.subarray(0,Math.floor(bytes.length/2)));stop('partial');}
    writeFileSync(fd,bytes);fsyncSync(fd);stop('stage-synced');}finally{closeSync(fd);}
  renameSync(stage,join(dir,'receipts'));stop('renamed');
  const d=openSync(dir,'r');try{fsyncSync(d);}finally{closeSync(d);}stop('directory-synced');
}
// Review-only cooperative POSIX writers. Pins are trusted fixture inputs, not supplied by an untrusted writer in production.
function present382(path){try{lstatSync(path);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}}
function admitLedger382(bytes,t,pin,dir){
  const lock=join(dir,'writer.lock');if(present382(lock))throw Error('v382 locked');
  const result=admitLedger381(bytes,t,pin,dir);
  if(present382(lock))throw Error('v382 locked');return result;
}
function casLedger382(dir,bytes,t,prior,next,candidate,point,guard=null){
  const lock=join(dir,'writer.lock');let fd;
  try{fd=openSync(lock,'wx',0o600);}catch(e){if(e.code==='EEXIST')return 'BUSY';throw e;}
  let release=false;
  const sync=()=>{const d=openSync(dir,'r');try{fsyncSync(d);}finally{closeSync(d);}};
  try{
    fsyncSync(fd);sync();
    if(present382(join(dir,'stage')))return 'UNCERTAIN';
    const raw=readCustody379(dir);
    if(sha(raw)!==prior.archiveDigest){release=true;return 'STALE';}
    try{
      admitLedger381(bytes,t,prior,dir);
      if(guard)guard();
      if(next.generation!==prior.generation+1||next.scope!==prior.scope||JSON.stringify(next.keys)!==JSON.stringify(prior.keys)||candidate.length>32768||sha(candidate)!==next.archiveDigest)throw Error('candidate');
      const a=JSON.parse(raw),b=JSON.parse(candidate),eq=(x,y)=>JSON.stringify(x)===JSON.stringify(y);
      if(!Array.isArray(b)||b.length!==6||!candidate.equals(Buffer.from(JSON.stringify(b)))||b[0]!==next.scope||b[1]!==next.generation||!eq(a[4],b[4])||![2,3].every(i=>Array.isArray(b[i])&&b[i].length===a[i].length+1&&eq(a[i],b[i].slice(0,-1))))throw Error('continuity');
      admitRotation380(bytes,t,b[2],b[3],b[4],next,b[5]);
    }catch{release=true;return 'INVALID';}
    writeLedger381(dir,candidate,point);release=true;return 'COMMITTED';
  }finally{closeSync(fd);if(release){unlinkSync(lock);sync();}}
}
// Review-only durable revocation ledger. Root config and floor are trusted caller inputs.
const writerDomain384=(kind,v)=>Buffer.from('PALACO-WRITER-FENCE-v383\0'+kind+'\0'+JSON.stringify(v));
const writerMessage384=(config,floor,prior,next)=>Buffer.from('PALACO-SIGNED-CAS-v384\0'+JSON.stringify([config.scope,floor.epoch,floor.head,floor.digest,prior.archiveDigest,next.archiveDigest]));
function storeWriter384(dir,bytes){
  const stage=join(dir,'writer-ledger.stage'),fd=openSync(stage,'wx',0o600);
  try{writeFileSync(fd,bytes);fsyncSync(fd);}finally{closeSync(fd);}
  renameSync(stage,join(dir,'writer-ledger'));const d=openSync(dir,'r');try{fsyncSync(d);}finally{closeSync(d);}
}
function replayWriter384(dir,c,pin){
  const check=(v,m)=>{if(!v)throw Error('v384 '+m);};
  check(!present382(join(dir,'writer-ledger.stage')),'uncertain');
  const fd=openSync(join(dir,'writer-ledger'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);let raw;
  try{const st=fstatSync(fd);check(st.isFile()&&st.size>0&&st.size<=32768,'size');raw=Buffer.alloc(st.size);let at=0;while(at<raw.length){const n=readSync(fd,raw,at,raw.length-at,null);check(n>0,'truncated');at+=n;}check(readSync(fd,Buffer.alloc(1),0,1,null)===0,'growth');}finally{closeSync(fd);}
  return replayWriterBytes384(raw,c,pin);
}
function replayWriterBytes384(raw,c,pin){
  const check=(v,m)=>{if(!v)throw Error('v384 '+m);};
  check(pin&&sha(raw)===pin.digest,'pin');
  const rows=JSON.parse(raw);check(Array.isArray(rows)&&rows.length===pin.epoch&&rows.length<=8&&raw.equals(Buffer.from(JSON.stringify(rows))),'shape');
  check(Array.isArray(c.witnesses)&&c.witnesses.length===2&&new Set([c.first,...c.witnesses]).size===3&&[c.first,...c.witnesses].every(k=>!c.reserved.includes(k)),'roles');[c.first,...c.witnesses].forEach(key);
  let writer=c.first,revoked=[],head=sha(writerDomain384('root',[c.scope,writer,c.witnesses,c.archive]));
  for(let i=0;i<rows.length;i++){
    const r=rows[i];check(Array.isArray(r)&&r.length===2&&Array.isArray(r[0])&&r[0].length===8,'entry');const [b,p]=r,next=b[5];key(next);
    check(![writer,...revoked,...c.reserved,...c.witnesses].includes(next),'policy');
    check(hex(b[6],64)&&JSON.stringify(b)===JSON.stringify([c.scope,i,head,writer,revoked,next,b[6],c.witnesses]),'continuity');
    check(Array.isArray(p)&&p.length===2&&c.witnesses.every((k,j)=>ok(k,writerDomain384('recovery',b),p[j])),'quorum');
    head=sha(writerDomain384('transition',r));revoked=[...revoked,writer];writer=next;
  }
  check(head===pin.head,'head');return Object.freeze({writer,revoked:Object.freeze(revoked),head,epoch:rows.length});
}
function casSigned384(dir,bytes,t,prior,next,candidate,config,floor,proof){
  return casLedger382(dir,bytes,t,prior,next,candidate,'none',()=>{
    if(config.scope!==prior.scope)throw Error('v384 scope');
    const state=replayWriter384(dir,config,floor);
    if(!ok(state.writer,writerMessage384(config,floor,prior,next),proof))throw Error('v384 token');
  });
}
// Review-only unified transaction; component pins and combined digest are trusted inputs.
const unifiedMessage385=(c,p,n)=>Buffer.from('PALACO-UNIFIED-CAS-v385\0'+JSON.stringify([c.scope,p.digest,n.digest,p.writer.head,n.writer.head,p.archive.archiveDigest,n.archive.archiveDigest]));
function verifyUnified385(raw,bytes,t,c,p){
  const check=(v,m)=>{if(!v)throw Error('v385 '+m);};
  check(p&&raw.length>0&&raw.length<=32768&&sha(raw)===p.digest,'pin');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===4&&raw.equals(Buffer.from(JSON.stringify(a)))&&a[0]===c.scope&&a[0]===p.archive.scope&&a[1]===p.archive.generation&&a[1]===p.writer.epoch,'shape');
  const b=Buffer.from(JSON.stringify(a[2])),w=Buffer.from(JSON.stringify(a[3]));
  check(sha(b)===p.archive.archiveDigest,'archive pin');
  check(Array.isArray(a[2])&&a[2].length===6&&a[2][0]===a[0]&&a[2][1]===a[1],'archive shape');
  const state=replayWriterBytes384(w,c,p.writer);
  const result=admitRotation380(bytes,t,a[2][2],a[2][3],a[2][4],p.archive,a[2][5]);
  return {...result,writer:state.writer,revoked:state.revoked,unified:'VERIFIED'};
}
function admitUnified385(dir,bytes,t,c,p){
  const lock=join(dir,'writer.lock');if(present382(lock))throw Error('v385 locked');
  const result=verifyUnified385(readCustody379(dir),bytes,t,c,p);
  if(present382(lock))throw Error('v385 locked');return result;
}
function casUnified385(dir,bytes,t,c,prior,next,candidate,proof,point){
  const lock=join(dir,'writer.lock');let fd;try{fd=openSync(lock,'wx',0o600);}catch(e){if(e.code==='EEXIST')return 'BUSY';throw e;}
  let release=false;const sync=()=>{const d=openSync(dir,'r');try{fsyncSync(d);}finally{closeSync(d);}};
  try{
    fsyncSync(fd);sync();if(present382(join(dir,'stage')))return 'UNCERTAIN';
    const raw=readCustody379(dir);if(sha(raw)!==prior.digest){release=true;return 'STALE';}
    try{
      const current=verifyUnified385(raw,bytes,t,c,prior);
      if(!ok(current.writer,unifiedMessage385(c,prior,next),proof))throw Error('token');
      const result=verifyUnified385(candidate,bytes,t,c,next),a=JSON.parse(raw),b=JSON.parse(candidate),eq=(x,y)=>JSON.stringify(x)===JSON.stringify(y);
      const append=(x,y)=>Array.isArray(x)&&Array.isArray(y)&&y.length===x.length+1&&eq(x,y.slice(0,-1));
      if(b[1]!==a[1]+1||!eq(prior.archive.keys,next.archive.keys)||!eq(a[2][4],b[2][4])||![2,3].every(i=>append(a[2][i],b[2][i]))||!append(a[3],b[3])||!result.revoked.includes(current.writer))throw Error('continuity');
    }catch{release=true;return 'INVALID';}
    writeLedger381(dir,candidate,point);release=true;return 'COMMITTED';
  }finally{closeSync(fd);if(release){unlinkSync(lock);sync();}}
}
async function raceLedger382(input){
  const {spawn}=await import('node:child_process');
  const run=()=>new Promise((resolve,reject)=>{
    const c=spawn(process.execPath,[fileURLToPath(import.meta.url),'--cas-v382'],{stdio:['pipe','pipe','pipe']});let out='',err='';
    c.stdout.setEncoding('utf8');c.stderr.setEncoding('utf8');c.stdout.on('data',s=>out+=s);c.stderr.on('data',s=>err+=s);
    c.on('error',reject);c.on('close',(code,signal)=>{if(code!==0)reject(Error(err||signal));else{try{resolve(JSON.parse(out));}catch(e){reject(e);}}});c.stdin.on('error',reject);c.stdin.end(JSON.stringify(input));
  });
  return Promise.all([run(),run()]);
}
// Review-only cold verifier: trust configuration and exact floor supplied independently.
function recoverPublication388(capsule,ctx,pin,dirs){
  const check=(v,m)=>{if(!v)throw Error('v388 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  function read(dir){
    check(!present382(join(dir,'stage')),'uncertain');const fd=openSync(join(dir,'archive'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{const st=fstatSync(fd);check(st.isFile()&&st.size>0&&st.size<=262144,'size');const b=Buffer.alloc(st.size);let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,null);check(n>0,'truncated');at+=n;}check(readSync(fd,Buffer.alloc(1),0,1,null)===0,'growth');return b;}finally{closeSync(fd);}
  }
  check(Array.isArray(dirs)&&dirs.length===2&&dirs[0]!==dirs[1],'directories');const [raw,other]=dirs.map(read);
  check(raw.equals(other),'split view');return verifyPublicationBytes388(capsule,ctx,pin,raw);
}
function verifyPublicationBytes388(capsule,ctx,pin,raw){
  const check=(v,m)=>{if(!v)throw Error('v388 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const D=(kind,v)=>Buffer.from('PALACO-UNIFIED-PUBLICATION-v386\0'+kind+'\0'+JSON.stringify(v));
  const U=(kind,v)=>Buffer.from('PALACO-PUBLICATION-SUCCESSION-v387\0'+kind+'\0'+JSON.stringify(v));
  check(pin&&sha(raw)===pin.digest,'external floor');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===4&&raw.equals(Buffer.from(JSON.stringify(a))),'canonical');
  const [historyHex,records,proof,frames]=a,{trust,writer,pins,publication,checkpoint,reserved}=ctx;
  const {scope,keys,anchor}=publication;
  check(scope===writer.scope&&Array.isArray(keys)&&keys.length===2&&new Set([...keys,anchor,checkpoint]).size===4&&Array.isArray(reserved)&&reserved.includes(anchor)&&reserved.includes(checkpoint)&&keys.every(k=>!reserved.includes(k)),'roles');[...keys,anchor,checkpoint].forEach(key);
  const decode=(h,max)=>{check(typeof h==='string'&&h.length>0&&h.length<=max*2&&h.length%2===0&&hex(h,h.length),'encoding');return Buffer.from(h,'hex');};
  const history=decode(historyHex,65536);check(sha(history)===pin.history,'historical floor');
  const h=JSON.parse(history);check(Array.isArray(h)&&h.length===2&&history.equals(Buffer.from(JSON.stringify(h)))&&Array.isArray(h[0])&&h[0].length===2&&Array.isArray(h[1])&&h[1].length===3,'historical shape');
  check(Array.isArray(frames)&&frames.length===3&&Array.isArray(pins)&&pins.length===3,'frame count');
  const logs=h[0].map(x=>{const b=decode(x,32768),l=JSON.parse(b);check(Array.isArray(l)&&l.length===3&&b.equals(Buffer.from(JSON.stringify(l))),'historical journal');return l;});
  let prior=[null,null],state;
  for(let i=0;i<3;i++){
    const next=verifyUnified385(decode(frames[i],32768),capsule,trust,writer,pins[i]);
    const entries=logs.map(l=>l[i]),token=entries[0]?.[0]?.[7],p=pins[i],body=[scope,i,p.digest,p.archive.archiveDigest,p.writer.head,p.writer.digest,prior,token];
    check(entries.every((r,c)=>Array.isArray(r)&&r.length===2&&eq(r[0],body)&&ok(keys[c],D('receipt',[c,body]),r[1])),'historical receipt');
    check(i===0?token===null:ok(state.writer,unifiedMessage385(writer,pins[i-1],p),token),'historical writer');state=next;prior=entries.map(r=>sha(D('entry',r)));
    const b=decode(h[1][i],32768),cp=JSON.parse(b);check(Array.isArray(cp)&&cp.length===2&&b.equals(Buffer.from(JSON.stringify(cp)))&&eq(cp[0],[scope,i,p.digest,prior,keys,anchor])&&ok(anchor,D('checkpoint',cp[0]),cp[1]),'historical checkpoint');
  }
  check(Array.isArray(records)&&records.length<=8&&records.length===pin.generation,'succession floor');
  let s={generation:0,head:sha(U('root',[scope,pin.history,keys,anchor,checkpoint])),active:keys,revoked:[]};
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  for(const r of records){check(Array.isArray(r)&&r.length===4&&Array.isArray(r[0])&&r[0].length===2,'rotation shape');const [next,out,inc,receipts]=r;next.forEach(key);
    check(new Set(next).size===2&&next.every(k=>![...reserved,...s.active,...s.revoked].includes(k)),'rotation policy');
    const body=[scope,s.generation,s.head,pin.history,s.active,s.revoked,next,checkpoint];check(quorum(s.active,U('outgoing',body),out)&&quorum(next,U('incoming',body),inc),'rotation proof');
    const head=sha(U('rotation',[body,out,inc]));check(Array.isArray(receipts)&&receipts.length===2&&next.every((k,c)=>ok(k,U('receipt',[scope,s.generation+1,head,pin.history,c,k]),receipts[c])),'receipt proof');
    s={generation:s.generation+1,head:sha(U('entry',[head,receipts])),active:next,revoked:[...s.revoked,...s.active]};
  }
  check(s.head===pin.head,'succession floor');check(ok(checkpoint,U('checkpoint',[scope,s.generation,s.head,pin.history,s.active,s.revoked,checkpoint]),proof),'checkpoint');
  return {generation:s.generation,head:s.head,revoked:s.revoked.map(fp),historical:'VERIFIED',authorization:'DENY',decision:'QUARANTINE',archive:'VERIFIED'};
}
// Review-only: four distinct key roles, external exact floor, no lock release or authorization.
const domain389=(kind,v)=>Buffer.from('PALACO-PUBLICATION-RECOVERY-v389\0'+kind+'\0'+JSON.stringify(v));
const head389=r=>sha(domain389('head',r));
const recoveryMessage389=(scope,p,c,context,capsule)=>domain389('recovery',[scope,p.generation,p.head,p.history,p.digest,p.receipts,c.custody,c.recovery,context,capsule]);
function recoverCrossCustody389(capsule,ctx,pin,cfg,proof,dirs,inspect=null){
  const check=(v,m)=>{if(!v)throw Error('v389 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const scope=ctx.publication.scope,context=sha(Buffer.from(JSON.stringify(ctx))),capsuleHash=sha(capsule);
  check(Array.isArray(dirs)&&dirs.length===2&&dirs[0]!==dirs[1],'directories');
  function read(dir){
    check(!present382(join(dir,'stage')),'uncertain');const fd=openSync(join(dir,'archive'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
    try{const st=fstatSync(fd);check(st.isFile()&&st.size>0&&st.size<=600000,'size');const b=Buffer.alloc(st.size);let at=0;while(at<b.length){const n=readSync(fd,b,at,b.length-at,null);check(n>0,'truncated');at+=n;}check(readSync(fd,Buffer.alloc(1),0,1,null)===0,'growth');
      const a=JSON.parse(b);check(Array.isArray(a)&&a.length===2&&b.equals(Buffer.from(JSON.stringify(a)))&&typeof a[0]==='string'&&a[0].length>0&&a[0].length<=524288&&a[0].length%2===0&&hex(a[0],a[0].length)&&Array.isArray(a[1]),'canonical');return a;
    }finally{closeSync(fd);}
  }
  const packs=dirs.map(read);check(packs[0][0]===packs[1][0],'split view');const raw=Buffer.from(packs[0][0],'hex');
  check(pin&&Number.isInteger(pin.generation)&&pin.generation>=0&&pin.generation<=8&&sha(raw)===pin.digest&&Array.isArray(pin.receipts)&&pin.receipts.length===2&&pin.receipts.every(h=>hex(h,64)),'floor');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===4&&Array.isArray(a[1]),'archive shape');
  const reserved=[...ctx.reserved,...ctx.publication.keys,ctx.publication.anchor,ctx.checkpoint,...a[1].flatMap(r=>r[0])];
  check(cfg&&[cfg.custody,cfg.recovery].every(k=>Array.isArray(k)&&k.length===2)&&new Set([...cfg.custody,...cfg.recovery]).size===4&&[...cfg.custody,...cfg.recovery].every(k=>!reserved.includes(k)),'roles');[...cfg.custody,...cfg.recovery].forEach(key);
  check(Array.isArray(proof)&&proof.length===2&&cfg.recovery.every((k,c)=>ok(k,recoveryMessage389(scope,pin,cfg,context,capsuleHash),proof[c])),'recovery quorum');
  const logs=packs.map(a=>a[1]);check(logs.every(l=>l.length===pin.generation+1),'receipt count');let prior=[null,null],last;
  for(let i=0;i<=pin.generation;i++){
    const entries=logs.map(l=>l[i]),body=entries[0]?.[0];
    check(Array.isArray(body)&&body.length===8&&body[0]===scope&&body[1]===i&&hex(body[2],64)&&body[3]===pin.history&&hex(body[4],64)&&eq(body[5],prior)&&body[6]===context&&body[7]===capsuleHash,'receipt continuity');
    check(entries.every((r,c)=>Array.isArray(r)&&r.length===2&&eq(r[0],body)&&ok(cfg.custody[c],domain389('receipt',[c,body]),r[1])),'receipt proof');prior=entries.map(head389);last=body;
  }
  check(last[2]===pin.head&&last[4]===pin.digest&&eq(prior,pin.receipts),'receipt floor');
  const recovered=verifyPublicationBytes388(capsule,ctx,pin,raw);if(inspect)inspect(raw);return {...recovered,recovery:'VERIFIED'};
}
// Review-only: historical attestations never substitute for the active recovery quorum.
const domain390=(kind,v)=>Buffer.from('PALACO-RECOVERY-WITNESS-v390\0'+kind+'\0'+JSON.stringify(v));
function recoverWitness390(capsule,ctx,fixed,historical,chain,pin,checkpoint,active,dirs,independent=[]){
  const check=(v,m)=>{if(!v)throw Error('v390 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  const {initial,archive}=fixed,scope=ctx.publication.scope,context=sha(Buffer.from(JSON.stringify(ctx))),cap=sha(capsule);
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  check(pin&&Array.isArray(historical)&&historical.length===archive.generation+1&&historical.length<=9&&sha(Buffer.from(JSON.stringify(historical)))===pin.history,'history floor');
  for(let i=0;i<historical.length;i++){
    const r=historical[i];check(Array.isArray(r)&&r.length===2&&r[0].generation===i&&r[0].history===archive.history&&quorum(initial.recovery,recoveryMessage389(scope,r[0],initial,context,cap),r[1]),'historical proof');
  }
  check(eq(historical.at(-1)[0],archive),'historical floor');
  let publisherKeys;
  const recovered=recoverCrossCustody389(capsule,ctx,archive,initial,historical.at(-1)[1],dirs,raw=>{publisherKeys=JSON.parse(raw)[1].flatMap(r=>r[0]);});
  // Reserve every public key already present in the trusted context and verified capsule,
  // including retired publisher identities (fingerprints in the verified result).
  const capData=JSON.parse(capsule),reserved=[...publisherKeys,...ctx.reserved,...ctx.publication.keys,ctx.publication.anchor,ctx.checkpoint,...initial.custody,...ctx.trust.initial,ctx.trust.registryId,...ctx.trust.clockIds,...ctx.trust.anchorIds,...ctx.trust.custodyIds,ctx.trust.floorId,...ctx.trust.recoveryIds,...capData[0].flatMap(r=>r[0]),...capData[4].flatMap(r=>r[0])];
  key(fixed.checkpoint);check(![...reserved,...initial.recovery].includes(fixed.checkpoint)&&!recovered.revoked.includes(fp(fixed.checkpoint)),'roles');reserved.push(fixed.checkpoint);
  check(independent.every(k=>![...reserved,...initial.recovery].includes(k)&&!recovered.revoked.includes(fp(k))),'independent roles');reserved.push(...independent);
  const scope390=sha(domain390('scope',[scope,context,cap,fixed,pin.history]));
  check(Array.isArray(chain)&&chain.length<=8&&Number.isInteger(pin.epoch)&&pin.epoch===chain.length&&hex(pin.head,64),'floor');
  let keys=initial.recovery.slice(),retired=[],head=sha(domain390('root',[scope390,keys]));
  for(let i=0;i<chain.length;i++){
    const r=chain[i];check(Array.isArray(r)&&r.length===3&&Array.isArray(r[0])&&r[0].length===2,'rotation shape');
    const [next,out,inc]=r;next.forEach(key);
    check(new Set(next).size===2&&next.every(k=>![...reserved,...keys,...retired].includes(k)&&!recovered.revoked.includes(fp(k))),'rotation policy');
    const body=[scope390,i,head,keys,retired,next];check(quorum(keys,domain390('outgoing',body),out)&&quorum(next,domain390('incoming',body),inc),'rotation proof');
    head=sha(domain390('entry',[body,r]));retired=[...retired,...keys];keys=next.slice();
  }
  check(head===pin.head,'floor');check(ok(fixed.checkpoint,domain390('checkpoint',[scope390,pin.epoch,head,keys,retired]),checkpoint),'checkpoint');
  check(quorum(keys,domain390('active',[scope390,pin.epoch,head,archive.digest]),active),'active quorum');
  return {...recovered,recoveryEpoch:pin.epoch,retiredRecovery:retired.map(fp)};
}
// Review-only: independently supplied exact floor and checkpoint public keys.
const domain391=(kind,v)=>Buffer.from('PALACO-RECOVERY-REVOCATION-v391\0'+kind+'\0'+JSON.stringify(v));
function recoverLedger391(capsule,ctx,config,pin,dirs,archiveDirs,extra=[]){
  const check=(v,m)=>{if(!v)throw Error('v391 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  check(Array.isArray(dirs)&&dirs.length===2&&dirs[0]!==dirs[1],'directories');
  const [raw,other]=dirs.map(readCustody379);check(raw.equals(other),'split view');
  check(pin&&sha(raw)===pin.digest,'floor');const a=JSON.parse(raw);
  check(Array.isArray(a)&&a.length===2&&raw.equals(Buffer.from(JSON.stringify(a)))&&Array.isArray(a[0])&&Array.isArray(a[1]),'canonical');
  const [historical,rows]=a,{keys,fixed}=config;
  check(Number.isInteger(pin.epoch)&&pin.epoch>=0&&pin.epoch<=8&&rows.length===pin.epoch+1,'count');
  const reserved=[...ctx.reserved,...ctx.publication.keys,ctx.publication.anchor,ctx.checkpoint,...fixed.initial.custody,...fixed.initial.recovery,fixed.checkpoint,...rows.flatMap(r=>Array.isArray(r?.[0]?.[6]?.[0])?r[0][6][0]:[])];
  check(Array.isArray(keys)&&keys.length===2&&new Set(keys).size===2&&keys.every(k=>!reserved.includes(k)),'roles');keys.forEach(key);
  const history=sha(Buffer.from(JSON.stringify(historical))),context=sha(Buffer.from(JSON.stringify(ctx))),cap=sha(capsule);
  const scope390=sha(domain390('scope',[ctx.publication.scope,context,cap,fixed,history])),scope=sha(domain391('scope',[scope390,keys]));
  let previous=null,chain=[],result;
  for(let i=0;i<rows.length;i++){
    const r=rows[i];check(Array.isArray(r)&&r.length===2&&Array.isArray(r[0])&&r[0].length===8,'entry');const [b,proofs]=r;
    check(b[0]===scope&&b[1]===i&&b[2]===previous&&b[3]?.epoch===i&&b[3]?.history===history,'continuity');
    check(Array.isArray(proofs)&&proofs.length===2&&keys.every((k,c)=>ok(k,domain391('checkpoint',[c,b]),proofs[c])),'checkpoint proof');
    if(i===0)check(b[6]===null,'genesis');else chain.push(b[6]);
    result=recoverWitness390(capsule,ctx,fixed,historical,chain,b[3],b[4],b[5],archiveDirs,[...keys,...extra]);
    check(eq(result.retiredRecovery,b[7]),'revocation binding');previous=sha(domain391('entry',r));
  }
  check(previous===pin.head,'head');return {...result,revocationLedger:'VERIFIED'};
}
// Review-only: historical revocation ledger is pinned separately from checkpoint succession.
const domain392=(kind,v)=>Buffer.from('PALACO-REVOCATION-CHECKPOINT-SUCCESSION-v392\0'+kind+'\0'+JSON.stringify(v));
const scopeFor392=(capsule,ctx,cfg)=>sha(domain392('scope',[sha(capsule),sha(Buffer.from(JSON.stringify(ctx))),cfg]));
function recoverCheckpoint392(capsule,ctx,cfg,pin,dirs){
  const check=(v,m)=>{if(!v)throw Error('v392 '+m);};
  check(Array.isArray(dirs)&&dirs.length===6&&new Set(dirs).size===6,'directories');
  const [raw,other]=dirs.slice(0,2).map(readCustody379);check(raw.equals(other),'split view');check(pin&&sha(raw)===pin.digest,'floor');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===3&&raw.equals(Buffer.from(JSON.stringify(a))),'canonical');
  const [chain,cp,active]=a;check(Array.isArray(chain)&&chain.length<=8&&chain.length===pin.epoch,'count');
  const scope=scopeFor392(capsule,ctx,cfg),initial=cfg.ledger.keys;key(cfg.anchor);check(!initial.includes(cfg.anchor),'roles');
  let keys=initial.slice(),retired=[],head=sha(domain392('root',[scope,keys]));
  const quorum=(ks,b,ps)=>Array.isArray(ps)&&ps.length===2&&ks.every((k,c)=>ok(k,b,ps[c]));
  for(let i=0;i<chain.length;i++){
    const r=chain[i];check(Array.isArray(r)&&r.length===3&&Array.isArray(r[0])&&r[0].length===2,'shape');const [next,out,inc]=r;next.forEach(key);
    check(new Set(next).size===2&&next.every(k=>![...keys,...retired,cfg.anchor].includes(k)),'policy');
    const body=[scope,i,head,keys,retired,next];check(quorum(keys,domain392('outgoing',body),out)&&quorum(next,domain392('incoming',body),inc),'rotation proof');
    head=sha(domain392('entry',[body,r]));retired=[...retired,...keys];keys=next.slice();
  }
  check(head===pin.head,'head');check(ok(cfg.anchor,domain392('checkpoint',[scope,pin.epoch,head,keys,retired]),cp),'checkpoint');
  check(quorum(keys,domain392('active',[scope,pin.epoch,head,cfg.base.digest]),active),'active quorum');
  const extra=[cfg.anchor,...chain.flatMap(r=>r[0])];
  const result=recoverLedger391(capsule,ctx,cfg.ledger,cfg.base,dirs.slice(2,4),dirs.slice(4),extra);
  return {...result,checkpointEpoch:pin.epoch,retiredCheckpoints:retired.map(fp),checkpointSuccession:'VERIFIED'};
}
// Review-only graph validator. The expected digest and auditor keys must be pinned outside the manifest.
const graphMessage393=(scope,digest,keys)=>Buffer.from('PALACO-CONSTITUTIONAL-TRUST-GRAPH-v393\0'+JSON.stringify([scope,digest,keys]));
function verifyGraph393(raw,scope,pin,auditors,proof){
  const check=(v,m)=>{if(!v)throw Error('v393 '+m);};
  check(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=65536,'size');check(sha(raw)===pin,'floor');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===3&&a[0]===scope&&raw.equals(Buffer.from(JSON.stringify(a))),'canonical');
  const [,rows,edges]=a;check(Array.isArray(rows)&&rows.length>0&&rows.length<=64&&Array.isArray(edges)&&edges.length<=256,'shape');
  const names=new Set(),used=new Set();let retired=0;
  for(const r of rows){
    check(Array.isArray(r)&&r.length===4,'role');const [name,gens,revoked,evidence]=r;
    check(typeof name==='string'&&/^[a-z][a-z-]{0,63}$/.test(name)&&!names.has(name),'role');names.add(name);
    check(hex(evidence,64),'evidence');check(Array.isArray(gens)&&gens.length>0&&gens.length<=9&&gens.every(g=>Array.isArray(g)&&g.length>0&&g.length<=2),'generation');
    const width=gens[0].length;check(gens.every(g=>g.length===width),'generation');
    for(const k of gens.flat()){key(k);check(!used.has(k),'key reuse');used.add(k);}
    check(Array.isArray(revoked)&&JSON.stringify(revoked)===JSON.stringify(gens.slice(0,-1).flat()),'revocation');retired+=revoked.length;
  }
  const adjacency=new Map([...names].map(n=>[n,[]])),seen=new Set();
  for(const e of edges){check(Array.isArray(e)&&e.length===2&&e.every(n=>names.has(n))&&!seen.has(JSON.stringify(e)),'edge');seen.add(JSON.stringify(e));adjacency.get(e[0]).push(e[1]);}
  const visiting=new Set(),done=new Set();function visit(n){check(!visiting.has(n),'cycle');if(done.has(n))return;visiting.add(n);for(const d of adjacency.get(n))visit(d);visiting.delete(n);done.add(n);}for(const n of names)visit(n);
  check(Array.isArray(auditors)&&auditors.length===2&&new Set(auditors).size===2&&auditors.every(k=>!used.has(k)),'auditor roles');auditors.forEach(key);
  check(Array.isArray(proof)&&proof.length===2&&auditors.every((k,c)=>ok(k,graphMessage393(scope,pin,auditors),proof[c])),'quorum');
  return Object.freeze({roles:names.size,keys:used.size,retired,edges:seen.size,authorization:'DENY',decision:'QUARANTINE'});
}
// Review-only reconstruction from pinned source evidence. Graph dependencies are fixed policy.
function reconstructGraph394(bytes,cfg){
  const check=(v,m)=>{if(!v)throw Error('v394 '+m);};
  check(Buffer.isBuffer(bytes)&&bytes.length>0&&bytes.length<=4194304&&sha(bytes)===cfg.evidence,'evidence floor');
  const a=JSON.parse(bytes);check(Array.isArray(a)&&a.length===4&&Array.isArray(a[3])&&a[3].length===2&&bytes.equals(Buffer.from(JSON.stringify(a))),'evidence shape');
  const decode=(h,max)=>{check(typeof h==='string'&&h.length>0&&h.length<=max*2&&h.length%2===0&&hex(h,h.length),'encoding');return Buffer.from(h,'hex');};
  const capsule=decode(a[0],524288),rotation=decode(a[1],32768),ledger=decode(a[2],32768),packs=a[3].map(h=>decode(h,600000));
  const {context:ctx,checkpoint:c,floor:p}=cfg;
  const dirs=Array.from({length:6},()=>mkdtempSync(join(tmpdir(),'palaco-graph-v394-')));
  try{
    for(let i=0;i<2;i++){writeLedger381(dirs[i],rotation,'none');writeLedger381(dirs[i+2],ledger,'none');writeFileSync(join(dirs[i+4],'archive'),packs[i],{flag:'wx',mode:0o600});}
    const verified=recoverCheckpoint392(capsule,ctx,c,p,dirs);check(verified.authorization==='DENY'&&verified.checkpointSuccession==='VERIFIED','source verification');
    const cap=JSON.parse(capsule),rot=JSON.parse(rotation),led=JSON.parse(ledger),pack=JSON.parse(packs[0]),archive=JSON.parse(Buffer.from(pack[0],'hex'));
    const history=JSON.parse(Buffer.from(archive[0],'hex')),lastFrame=JSON.parse(Buffer.from(archive[3].at(-1),'hex')),lastArchive=lastFrame[2];
    const t=ctx.trust,w=ctx.writer,f=c.ledger.fixed,arch=f.archive,final=ctx.pins.at(-1),{archiveDigest,...archivePin}=final.archive;
    const lastRow=led[1].at(-1)[0],next=cap[3][1],floor={epoch:t.epoch,head:t.head,rotation:t.rotation};
    const rows=[],add=(role,gens,evidence)=>rows.push([role,gens,gens.slice(0,-1).flat(),sha(Buffer.from(JSON.stringify(evidence)))]);
    const chain=(initial,records)=>[initial,...records.map(r=>r[0])];
    add('registry-checkpoint',[[t.registryId]],t.registry);
    add('logical-clock',[t.clockIds],next.map(b=>({count:b[1],head:b[2],registry:b[3]})));
    add('journal-anchor',[t.anchorIds],next.map(b=>b[4]));
    add('temporal-witness',chain(t.initial,cap[0]),t.registry);
    add('temporal-custody',chain(t.custodyIds,cap[4]),floor);
    add('temporal-floor',[[t.floorId]],cap[6]);
    add('capsule-recovery',chain(t.recoveryIds,lastArchive[2]),archivePin.head);
    add('checkpoint-custody',chain(archivePin.keys,lastArchive[3]),archivePin);
    add('writer',[[w.first],...lastFrame[3].map(r=>[r[0][5]])],final.writer);
    add('writer-recovery',[w.witnesses],final.writer);
    add('publication',chain(ctx.publication.keys,archive[1]),{generation:arch.generation,head:arch.head,history:arch.history});
    add('publication-anchor',[[ctx.publication.anchor]],sha(Buffer.from(history[1].at(-1),'hex')));
    add('publication-succession-anchor',[[ctx.checkpoint]],archive[2]);
    add('cross-custody',[f.initial.custody],arch);
    add('archive-recovery',chain(f.initial.recovery,led[1].slice(1).map(r=>r[0][6])),lastRow[3]);
    add('recovery-succession-anchor',[[f.checkpoint]],lastRow[4]);
    add('revocation-checkpoint',chain(c.ledger.keys,rot[0]),p);
    add('revocation-succession-anchor',[[c.anchor]],rot[1]);
    const edges=[['temporal-witness','registry-checkpoint'],['temporal-custody','temporal-witness'],['temporal-custody','logical-clock'],['temporal-custody','journal-anchor'],['temporal-custody','temporal-floor'],['capsule-recovery','temporal-custody'],['checkpoint-custody','capsule-recovery'],['writer','writer-recovery'],['writer','checkpoint-custody'],['publication','writer'],['publication','publication-anchor'],['publication','publication-succession-anchor'],['cross-custody','publication'],['archive-recovery','cross-custody'],['archive-recovery','recovery-succession-anchor'],['revocation-checkpoint','archive-recovery'],['revocation-checkpoint','revocation-succession-anchor']];
    return Buffer.from(JSON.stringify([w.scope,rows,edges]));
  }finally{for(const d of dirs)rmSync(d,{recursive:true,force:true});}
}
function admitGraph394(rebuilt,raw,scope,pin,auditors,proof){
  const result=verifyGraph393(raw,scope,pin,auditors,proof);
  if(!rebuilt.equals(raw))throw Error('v394 evidence completeness');
  return Object.freeze({...result,evidence:'VERIFIED'});
}
// Review-only policy evolution: immutable evidence rows, additive allowlisted dependencies, exact external floor.
const domain395=(kind,v)=>Buffer.from('PALACO-TRUST-GRAPH-EVOLUTION-v395\0'+kind+'\0'+JSON.stringify(v));
function verifyEvolution395(base,baseProof,raw,cfg,pin,checkpoint){
  const check=(v,m)=>{if(!v)throw Error('v395 '+m);},eq=(a,b)=>JSON.stringify(a)===JSON.stringify(b);
  check(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=65536,'size');
  const initial=verifyGraph393(base,cfg.scope,sha(base),cfg.auditors,baseProof),graph=JSON.parse(base);
  const used=graph[1].flatMap(r=>r[1].flat());
  check(hex(cfg.evidence,64)&&Array.isArray(cfg.policy)&&cfg.policy.length===2&&new Set([...cfg.auditors,...cfg.policy,cfg.anchor]).size===5&&[...cfg.policy,cfg.anchor].every(k=>!used.includes(k)),'roles');[...cfg.policy,cfg.anchor].forEach(key);
  const rows=JSON.parse(raw);check(Array.isArray(rows)&&raw.equals(Buffer.from(JSON.stringify(rows))),'canonical');
  check(pin&&Number.isInteger(pin.epoch)&&pin.epoch>=0&&pin.epoch<=8&&rows.length===pin.epoch,'count');
  let previous=base,head=sha(domain395('root',[cfg,sha(base)])),result=initial;
  const allowed=[['writer','registry-checkpoint'],['cross-custody','checkpoint-custody']];
  for(let i=0;i<rows.length;i++){
    const row=rows[i];check(Array.isArray(row)&&row.length===3&&Array.isArray(row[0])&&row[0].length===6,'shape');
    const [body,audit,proof]=row,edges=body[5],old=JSON.parse(previous)[2];
    check(body[0]===cfg.scope&&body[1]===i+1&&body[2]===head&&body[3]===sha(previous),'continuity');
    check(Array.isArray(edges)&&edges.length===old.length+1&&eq(edges.slice(0,old.length),old),'dependency removal');
    const candidate=Buffer.from(JSON.stringify([graph[0],graph[1],edges]));check(body[4]===sha(candidate),'candidate digest');
    result=verifyGraph393(candidate,cfg.scope,sha(candidate),cfg.auditors,audit);
    check(allowed.some(e=>eq(e,edges.at(-1))),'policy edge');
    check(Array.isArray(proof)&&proof.length===2&&cfg.policy.every((k,c)=>ok(k,domain395('transition',body),proof[c])),'policy quorum');
    previous=candidate;head=sha(domain395('entry',row));
  }
  check(pin.head===head&&pin.graph===sha(previous),'floor');check(ok(cfg.anchor,domain395('checkpoint',[cfg,pin]),checkpoint),'checkpoint');
  return Object.freeze({...result,epoch:pin.epoch,head,policy:'VERIFIED'});
}
// Review-only: two locally durable copies and independently supplied exact publication floor.
const domain396=(kind,v)=>Buffer.from('PALACO-POLICY-LEDGER-v396\0'+kind+'\0'+JSON.stringify(v));
const policyScope396=(base,cfg)=>sha(domain396('scope',[sha(base),cfg]));
function recoverPolicy396(base,baseProof,cfg,pin,dirs){
  const check=(v,m)=>{if(!v)throw Error('v396 '+m);};
  check(Array.isArray(dirs)&&dirs.length===2&&dirs[0]!==dirs[1],'directories');
  const [raw,other]=dirs.map(readCustody379);check(raw.equals(other),'split view');check(pin&&sha(raw)===pin.digest,'floor');
  const a=JSON.parse(raw);check(Array.isArray(a)&&a.length===3&&raw.equals(Buffer.from(JSON.stringify(a))),'canonical');
  const [rows,checkpoints,receipts]=a;check(Number.isInteger(pin.epoch)&&pin.epoch>=0&&pin.epoch<=8&&Array.isArray(rows)&&rows.length===pin.epoch&&[checkpoints,receipts].every(x=>Array.isArray(x)&&x.length===pin.epoch+1),'count');
  const c=cfg.policy,used=[...JSON.parse(base)[1].flatMap(r=>r[1].flat()),...c.auditors,...c.policy,c.anchor];
  check(Array.isArray(cfg.keys)&&cfg.keys.length===2&&new Set(cfg.keys).size===2&&cfg.keys.every(k=>!used.includes(k)),'roles');cfg.keys.forEach(key);
  const scope=policyScope396(base,cfg);let previous=null,result;
  for(let i=0;i<=pin.epoch;i++){
    const r=receipts[i];check(Array.isArray(r)&&r.length===2&&Array.isArray(r[0])&&r[0].length===7,'entry');const [b,proof]=r;
    check(b[0]===scope&&b[1]===i&&b[2]===previous&&hex(b[3],64)&&hex(b[4],64),'continuity');
    const prefix=Buffer.from(JSON.stringify(rows.slice(0,i))),cp=checkpoints[i];
    check(b[5]===sha(prefix)&&b[6]===sha(Buffer.from(JSON.stringify(cp))),'receipt binding');
    check(Array.isArray(proof)&&proof.length===2&&cfg.keys.every((k,j)=>ok(k,domain396('receipt',[j,b]),proof[j])),'receipt proof');
    result=verifyEvolution395(base,baseProof,prefix,c,{epoch:i,head:b[3],graph:b[4]},cp);previous=sha(domain396('entry',r));
  }
  check(previous===pin.head,'head');return Object.freeze({...result,policyLedger:'VERIFIED'});
}
if(process.argv[1]===fileURLToPath(import.meta.url)){if(process.argv[2]==='--cold-v394'){const [b,c]=JSON.parse(readFileSync(0,'utf8'));console.log(reconstructGraph394(Buffer.from(b,'hex'),c).toString('hex'));}else if(process.argv[2]==='--cold-v390'){const [b,c,f,h,r,p,k,s,d]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(recoverWitness390(Buffer.from(b,'hex'),c,f,h,r,p,k,s,d)));}else if(process.argv[2]==='--cold-v389'){const [b,c,p,k,s,d]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(recoverCrossCustody389(Buffer.from(b,'hex'),c,p,k,s,d)));}else if(process.argv[2]==='--cold-v388'){const [b,c,p,d]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(recoverPublication388(Buffer.from(b,'hex'),c,p,d)));}else if(process.argv[2]==='--cas-v385'){const [d,b,t,c,p,n,a,s,x]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(casUnified385(d,Buffer.from(b,'hex'),t,c,p,n,Buffer.from(a,'hex'),s,x)));}else if(process.argv[2]==='--cas-v382'){const [d,b,t,p,n,c,x]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(casLedger382(d,Buffer.from(b,'hex'),t,p,n,Buffer.from(c,'hex'),x)));}else if(process.argv[2]==='--race-v382'){console.log(JSON.stringify(await raceLedger382(JSON.parse(readFileSync(0,'utf8')))));}else if(process.argv[2]==='--write-v381'){const [d,b,p]=JSON.parse(readFileSync(0,'utf8'));writeLedger381(d,Buffer.from(b,'hex'),p);}else if(process.argv[2]==='--cold-v380'){const [b,t,c,r,a,p,s]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(admitRotation380(Buffer.from(b,'hex'),t,c,r,a,p,s)));}else if(process.argv[2]==='--cold-v379'){const [b,t,c,p,s,d]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(admitCustody379(Buffer.from(b,'hex'),t,c,p,s,d)));}else if(process.argv[2]==='--cold-v378'){const [b,t,c,p,s]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(recoverRoots378(Buffer.from(b,'hex'),t,c,p,s)));}else if(process.argv[2]==='--cold-v377'){const [b,t]=JSON.parse(readFileSync(0,'utf8'));console.log(JSON.stringify(recoverCapsule377(Buffer.from(b,'hex'),t)));}else{runWitnessRotation371();runHistoricalChronology372();runDualTimeWitness373();}}
