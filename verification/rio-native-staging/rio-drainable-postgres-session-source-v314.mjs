/** Terminal source drain over v313. No pool disposal, forced cancellation or session issuance. */
import {createRioOnePostgresSessionSourceV313} from './rio-one-postgres-session-source-v313.mjs';
const limits=Object.freeze({sessionIssuance:false,realIdpVerified:false,acceptance:'HOLD',authorization:'NONE',productionReady:false});
export function createRioDrainablePostgresSessionSourceV314(configuration){
 const source=createRioOnePostgresSessionSourceV313(configuration);
 configuration=undefined;
 let state='OPEN',inFlightAuthentications=0,resolveCompletion;
 const completion=new Promise(resolve=>{resolveCompletion=resolve;});
 function getStatus(){
  const s=source.getStatus();
  return Object.freeze({format:'rio-drainable-postgres-source-status-v314',state,inFlightAuthentications,
   inFlightLookups:s.inFlightLookups,activeDatabaseReads:s.activeDatabaseReads,capacity:s.capacity,
   readMode:s.readMode,...limits});
 }
 function finishDrain(){
  if(state!=='DRAINING'||inFlightAuthentications!==0)return;
  const s=source.getStatus();
  if(s.inFlightLookups!==0||s.activeDatabaseReads!==0)return;
  state='CLOSED';resolveCompletion(getStatus());
 }
 async function readAuthenticatedOneSession(request){
  if(state!=='OPEN')return null;
  inFlightAuthentications++;
  try{
   const value=await source.readAuthenticatedOneSession(request);
   // Pending work can finish its real cleanup; shutdown withholds its session facts.
   return state==='OPEN'?value:null;
  }catch{return null;}
  finally{inFlightAuthentications--;finishDrain();}
 }
 function close(){
  if(state==='OPEN'){state='DRAINING';finishDrain();}
  return completion;
 }
 return Object.freeze({format:'rio-drainable-postgres-source-v314',
  authentication:Object.freeze({readAuthenticatedOneSession,acceptance:'HOLD',authorization:'NONE'}),
  control:Object.freeze({getStatus,close,acceptance:'HOLD',authorization:'NONE'}),...limits});
}
