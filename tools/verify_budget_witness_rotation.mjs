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
if(process.argv[1]===fileURLToPath(import.meta.url))runWitnessRotation371();
