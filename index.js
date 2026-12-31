import {
  generateRegistrationOptions, verifyRegistrationResponse,
  generateAuthenticationOptions, verifyAuthenticationResponse
} from '@simplewebauthn/server';

const cors = (env) => ({
  'Access-Control-Allow-Origin': env.ORIGIN,
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Vary': 'Origin'
});
const json = (data, status=200, env) => new Response(JSON.stringify(data), {status, headers:{'Content-Type':'application/json', ...cors(env)}});
const b64 = (v) => btoa(String.fromCharCode(...new Uint8Array(v))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=/g,'');
async function db(env, path, init={}) {
  const r = await fetch(`${env.SUPABASE_URL}/rest/v1/${path}`, { ...init, headers:{ apikey:env.SUPABASE_SERVICE_ROLE_KEY, Authorization:`Bearer ${env.SUPABASE_SERVICE_ROLE_KEY}`, 'Content-Type':'application/json', ...(init.headers||{}) }});
  if (!r.ok) { const k=env.SUPABASE_SERVICE_ROLE_KEY||''; throw new Error(`Database request failed (${r.status}). Key check: ${k?k.slice(0,10):'MISSING'}, length ${k.length}`); }
  return r.status===204 ? null : r.json();
}
async function requireUser(req, env) {
  const token=(req.headers.get('Authorization')||'').replace(/^Bearer\s+/i,'');
  if(!token) throw new Error('Authentication required');
  const r=await fetch(`${env.SUPABASE_URL}/auth/v1/user`,{headers:{apikey:env.SUPABASE_ANON_KEY,Authorization:`Bearer ${token}`}});
  if(!r.ok) throw new Error('Invalid or expired school login');
  return r.json();
}
async function staffFor(user, env) {
  const rows=await db(env,`staff?user_id=eq.${encodeURIComponent(user.id)}&select=id,user_id,full_name,email,is_admin,is_approved,is_active&limit=1`);
  if(!rows.length || !rows[0].is_approved || !rows[0].is_active) throw new Error('Staff account is not active and approved');
  return rows[0];
}
export default {
 async fetch(req, env) {
  if(req.method==='OPTIONS') return new Response(null,{headers:cors(env)});
  try {
   if(req.method!=='POST') return json({error:'POST required'},405,env);
   const {action,...payload}=await req.json();
   const user=await requireUser(req,env); const staff=await staffFor(user,env);
   const uid=user.id;
   if(action==='register-options') {
    const existing=await db(env,`ombugo_biometric_credentials?user_id=eq.${uid}&select=credential_id`);
    const options=await generateRegistrationOptions({rpName:env.RP_NAME,rpID:env.RP_ID,userID:new TextEncoder().encode(uid),userName:staff.email||user.email,userDisplayName:staff.full_name||user.email,attestationType:'none',authenticatorSelection:{residentKey:'preferred',userVerification:'required'},excludeCredentials:existing.map(x=>({id:x.credential_id,type:'public-key'}))});
    await env.KV_BINDING.put(`reg:${uid}`,options.challenge,{expirationTtl:300}); return json(options,200,env);
   }
   if(action==='register-verify') {
    const challenge=await env.KV_BINDING.get(`reg:${uid}`); if(!challenge) throw new Error('Registration expired; start again');
    const v=await verifyRegistrationResponse({response:payload.response,expectedChallenge:challenge,expectedOrigin:env.ORIGIN,expectedRPID:env.RP_ID,requireUserVerification:true});
    if(!v.verified||!v.registrationInfo) throw new Error('Biometric registration was not verified');
    const i=v.registrationInfo, credential=i.credential||{id:i.credentialID,publicKey:i.credentialPublicKey,counter:i.counter};
    await db(env,'ombugo_biometric_credentials',{method:'POST',headers:{Prefer:'return=minimal'},body:JSON.stringify({user_id:uid,credential_id:credential.id,public_key:b64(credential.publicKey),sign_count:credential.counter,transports:payload.response.response?.transports||[],created_by:uid})});
    await env.KV_BINDING.delete(`reg:${uid}`); return json({verified:true},200,env);
   }
   if(action==='auth-options') {
    const creds=await db(env,`ombugo_biometric_credentials?user_id=eq.${uid}&select=credential_id,transports`);
    if(!creds.length) throw new Error('No biometric credential registered for this teacher');
    const options=await generateAuthenticationOptions({rpID:env.RP_ID,allowCredentials:creds.map(c=>({id:c.credential_id,type:'public-key',transports:c.transports||[]})),userVerification:'required'});
    await env.KV_BINDING.put(`auth:${uid}`,options.challenge,{expirationTtl:180}); return json(options,200,env);
   }
   if(action==='auth-verify') {
    const challenge=await env.KV_BINDING.get(`auth:${uid}`); if(!challenge) throw new Error('Biometric challenge expired; try again');
    const id=payload.response?.id; const rows=await db(env,`ombugo_biometric_credentials?user_id=eq.${uid}&credential_id=eq.${encodeURIComponent(id)}&select=*`);
    if(!rows.length) throw new Error('Biometric credential is not registered to this teacher');
    const c=rows[0]; const v=await verifyAuthenticationResponse({response:payload.response,expectedChallenge:challenge,expectedOrigin:env.ORIGIN,expectedRPID:env.RP_ID,credential:{id:c.credential_id,publicKey:Uint8Array.from(atob(c.public_key.replace(/-/g,'+').replace(/_/g,'/')),x=>x.charCodeAt(0)),counter:Number(c.sign_count),transports:c.transports||[]},requireUserVerification:true});
    if(!v.verified) throw new Error('Biometric verification failed');
    await db(env,`ombugo_biometric_credentials?credential_id=eq.${encodeURIComponent(id)}`,{method:'PATCH',body:JSON.stringify({sign_count:v.authenticationInfo.newCounter,last_used_at:new Date().toISOString()})});
    await env.KV_BINDING.delete(`auth:${uid}`); const proof=crypto.randomUUID(); await env.KV_BINDING.put(`proof:${uid}`,JSON.stringify({proof,staff_id:staff.id}),{expirationTtl:60}); return json({verified:true,staff_id:staff.id,proof},200,env);
   }
   if(action==='attendance-event') {
    const saved=await env.KV_BINDING.get(`proof:${uid}`,'json');
    if(!saved || !payload.proof || saved.proof!==payload.proof) throw new Error('Biometric verification is missing or expired. Verify your fingerprint again.');
    if(!['check-in','check-out'].includes(payload.event)) throw new Error('Invalid attendance event');
    await env.KV_BINDING.delete(`proof:${uid}`);
    const rows=await db(env,'rpc/ombugo_record_teacher_attendance',{method:'POST',body:JSON.stringify({p_user_id:uid,p_event:payload.event})});
    const record=Array.isArray(rows)?rows[0]:rows;
    return json({recorded:true,event:payload.event,attendance:record},200,env);
   }
   if(action==='admin-revoke') {
    const admin=staff.is_admin===true; if(!admin) throw new Error('Administrator permission required');
    if(!payload.user_id) throw new Error('Target teacher is required');
    await db(env,`ombugo_biometric_credentials?user_id=eq.${encodeURIComponent(payload.user_id)}`,{method:'DELETE',headers:{Prefer:'return=minimal'}});
    return json({revoked:true},200,env);
   }
   return json({error:'Unknown action'},400,env);
  } catch(e) { return json({error:e.message||'Request failed'},400,env); }
 }
};
