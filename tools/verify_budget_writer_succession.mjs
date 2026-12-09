// PALACO GENESIS v369 — review-only Ed25519 recovery succession; GO-13 HOLD.
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto';
import { fileURLToPath } from 'node:url';
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const hex = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const domain = 'PALACO-WRITER-SUCCESSION-v369\0';
const root = 'b3ddb17483baf7a16822cc2b26ec782cd1cc5cbb5416741ba015e52c0384208c';
const successor = '462b2c070fe5e0062312d145212ab8212dbf523efa9df509e6ee543cc64fd1ee';
const identity = key => sha(key.export({type:'spki',format:'der'}));
const encode = fields => Buffer.from(domain + JSON.stringify(fields),'utf8');
function evidence(live,stage,lock) {
  return sha(encode(['evidence',sha(live),stage===null?null:sha(stage),sha(lock)]));
}
function verifier(witnesses,session,expectedEvidence) {
  const ids=witnesses.map(identity);
  assert.equal(witnesses.length,2);assert.equal(new Set(ids).size,2);
  const body=(state,next)=>[session,state.epoch,state.head,state.writer,next,
    state.evidence,state.revoked,state.previous,ids];
  const advance=(state,next,proofs)=>{
    if(state.phase!=='FENCED'||state.evidence!==expectedEvidence||!hex(next)||
       next===state.writer||state.revoked.includes(next)||ids.includes(next)) throw Error('succession policy');
    if(!Array.isArray(proofs)||proofs.length!==2)throw Error('witness quorum');
    const bytes=encode(body(state,next));
    for(let i=0;i<2;i++){
      const p=proofs[i];
      if(!p||p.id!==ids[i]||typeof p.signature!=='string'||!/^[0-9a-f]{128}$/.test(p.signature)||
         !verify(null,bytes,witnesses[i],Buffer.from(p.signature,'hex')))throw Error('witness proof');
    }
    const revoked=Object.freeze([...state.revoked,state.writer]);
    return Object.freeze({epoch:state.epoch+1,head:state.head,writer:next,evidence:state.evidence,
      revoked,previous:sha(bytes),phase:'FENCED',authorization:'DENY'});
  };
  return {body,advance};
}
export function runWriterSuccession369(){
  // Ephemeral local fixture keys; no production signing or fence removal.
  const witnesses=[0,1].map(()=>generateKeyPairSync('ed25519'));
  const outsider=generateKeyPairSync('ed25519');
  const writers=[0,1,2].map(()=>identity(generateKeyPairSync('ed25519').publicKey));
  const live=Buffer.from(JSON.stringify([1,root,['reserve:0']]));
  const stage=Buffer.from(JSON.stringify([2,successor,['reserve:0','commit:0']]));
  const lock=Buffer.from(JSON.stringify([root,successor]));
  const anchor=evidence(live,stage,lock);
  const session='PALACO-v369-local-fixture';
  const gate=verifier(witnesses.map(w=>w.publicKey),session,anchor);
  const state0=Object.freeze({epoch:0,head:root,writer:writers[0],evidence:anchor,
    revoked:Object.freeze([]),previous:sha(encode(['root',session])),phase:'FENCED',authorization:'DENY'});
  const attest=(state,next,keys=witnesses,body=gate.body(state,next))=>keys.map(w=>({
    id:identity(w.publicKey),signature:sign(null,encode(body),w.privateKey).toString('hex')}));
  let denied=0;
  const reject=(fn,reason)=>{assert.throws(fn,reason);denied++;};
  let current=state0;
  const apply=(expected,next,proofs)=>{
    if(expected!==current)throw Error('stale writer state');
    const advanced=gate.advance(current,next,proofs);
    current=advanced;return advanced;
  };
  const p1=attest(state0,writers[1]);
  const state1=apply(state0,writers[1],p1);
  const p2=attest(state1,writers[2]);
  const state2=apply(state1,writers[2],p2);
  reject(()=>apply(state0,writers[1],p1),/stale writer state/);
  reject(()=>apply(state1,writers[2],p2),/stale writer state/);
  reject(()=>apply(state2,writers[0],attest(state2,writers[0])),/succession policy/);
  assert.equal(current,state2);
  assert.deepEqual(state2.revoked,writers.slice(0,2));
  assert.equal(state2.epoch,2);assert.equal(state2.writer,writers[2]);
  assert.equal(state1.previous,sha(encode(gate.body(state0,writers[1]))));
  assert.equal(state2.previous,sha(encode(gate.body(state1,writers[2]))));
  for(const s of [state0,state1,state2]){
    assert.equal(s.authorization,'DENY');assert.equal(s.phase,'FENCED');
    assert.ok(Object.isFrozen(s)&&Object.isFrozen(s.revoked));
  }
  reject(()=>gate.advance(state0,writers[1],[]),/witness quorum/);
  reject(()=>gate.advance(state0,writers[1],[p1[0]]),/witness quorum/);
  reject(()=>gate.advance(state0,writers[1],[p1[0],p1[0]]),/witness proof/);
  reject(()=>gate.advance(state0,writers[1],p1.slice().reverse()),/witness proof/);
  reject(()=>gate.advance(state0,writers[1],attest(state0,writers[1],[witnesses[0],outsider])),/witness proof/);
  reject(()=>gate.advance(state0,writers[1],[{...p1[0],signature:'00'.repeat(64)},p1[1]]),/witness proof/);
  reject(()=>gate.advance(state0,writers[2],p1),/witness proof/);
  reject(()=>gate.advance(state1,writers[2],p1),/witness proof/);
  reject(()=>gate.advance(state2,writers[0],attest(state2,writers[0])),/succession policy/);
  reject(()=>gate.advance(state2,writers[1],attest(state2,writers[1])),/succession policy/);
  reject(()=>gate.advance(state2,writers[2],attest(state2,writers[2])),/succession policy/);
  reject(()=>gate.advance(state0,identity(witnesses[0].publicKey),p1),/succession policy/);
  reject(()=>gate.advance({...state0,head:successor},writers[1],p1),/witness proof/);
  reject(()=>gate.advance({...state0,epoch:1},writers[1],p1),/witness proof/);
  reject(()=>gate.advance({...state0,previous:'00'.repeat(32)},writers[1],p1),/witness proof/);
  reject(()=>gate.advance({...state0,evidence:evidence(live,null,lock)},writers[1],p1),/succession policy/);
  reject(()=>gate.advance({...state0,phase:'OPEN'},writers[1],p1),/succession policy/);
  reject(()=>verifier(witnesses.map(w=>w.publicKey),'other-session',anchor).advance(state0,writers[1],p1),/witness proof/);
  reject(()=>verifier([witnesses[0].publicKey,witnesses[0].publicKey],session,anchor),/Expected values/);
  for(const bytes of [live,stage,lock]){
    bytes[0]^=1;
    try{assert.notEqual(evidence(live,stage,lock),anchor);}finally{bytes[0]^=1;}
  }
  assert.equal(evidence(live,stage,lock),anchor);
  assert.deepEqual(state0.revoked,[]);assert.deepEqual(state1.revoked,[writers[0]]);
  assert.equal(denied,22);
  console.log('RESOURCE-REPLAY-WRITER-SUCCESSION v369 accepted=2 denied=22 evidenceMutations=3 revoked=2 authorization=DENY');
}
if(process.argv[1]===fileURLToPath(import.meta.url))runWriterSuccession369();
