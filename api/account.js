const {verify,createPublicKey,createHash,randomBytes}=require('node:crypto')
const session='__Host-noorGoogle',challenge='__Host-noorNonce'
const cookie=(k,v,ttl)=>k+'='+v+'; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age='+ttl
let cache,loading
async function googleKeys(){
 if(cache&&cache.until>Date.now())return cache.keys
 if(!loading)loading=(async()=>{
  const r=await fetch('https://www.googleapis.com/oauth2/v3/certs',{signal:AbortSignal.timeout(4500),redirect:'error'})
  if(!r.ok)throw Error('JWKS')
  const {keys}=await r.json()
  if(!Array.isArray(keys)||!keys.length)throw Error('JWKS')
  const ttl=Number(r.headers.get('cache-control')?.match(/max-age=(\d+)/)?.[1]||300)
  cache={keys,until:Date.now()+Math.min(3600,ttl)*1000}
  return keys
 })().finally(()=>{loading=null})
 return loading
}
async function validate(token,client,nonce){
 if(typeof token!=='string'||token.length>3800||!/^[\w-]+\.[\w-]+\.[\w-]+$/.test(token))return null
 const [h,p,s]=token.split('.')
 const parse=str=>JSON.parse(Buffer.from(str,'base64url').toString('utf8'))
 let header,user
 try{header=parse(h);user=parse(p)}catch{return null}
 const now=Math.floor(Date.now()/1000)
 if(header?.alg!=='RS256'||typeof header.kid!=='string'||header.crit||!user||
 !['accounts.google.com','https://accounts.google.com'].includes(user.iss)||user.aud!==client||
 (user.azp&&user.azp!==client)||typeof user.sub!=='string'||!user.sub||user.sub.length>255||
 !Number.isInteger(user.exp)||user.exp<=now||!Number.isInteger(user.iat)||user.iat>now+60||
 user.exp-user.iat>3900||user.exp<=user.iat||(user.nbf!=null&&user.nbf>now)||
 (nonce!==undefined&&(!nonce||nonce!==user.nonce||user.iat<now-600)))return null
 const key=(await googleKeys()).find(k=>k.kid===header.kid&&k.kty==='RSA'&&k.use==='sig'&&k.alg==='RS256')
 if(!key||!verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key,format:'jwk'}),Buffer.from(s,'base64url')))return null
 return {id:createHash('sha256').update('noor-studio/google/'+user.sub).digest('hex').slice(0,32),name:typeof user.name==='string'?user.name.slice(0,90):'Google',exp:user.exp}
}
module.exports=async(req,res)=>{
 const client=(process.env.NOOR_GOOGLE_CLIENT_ID||'').trim()
 const enabled=/^\d+-[\w-]+\.apps\.googleusercontent\.com$/.test(client)
 const boot=req.method==='GET'&&new URL(req.url,'https://noor.invalid').searchParams.has('boot')
 res.setHeader('Cache-Control','private, no-store')
 res.setHeader('Vary','Cookie')
 res.setHeader('Cross-Origin-Resource-Policy','same-origin')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('X-Robots-Tag','noindex')
 const reply=(code,data={})=>{
  res.statusCode=code
  res.setHeader('Content-Type',boot?'application/javascript; charset=utf-8':'application/json')
  res.end(boot?'window.noorAccount='+JSON.stringify(data).replace(/</g,'\\u003c')+';':JSON.stringify(data))
 }
 const get=k=>(req.headers.cookie||'').split(/;\s*/).find(v=>v.startsWith(k+'='))?.slice(k.length+1)
 if(req.headers['sec-fetch-site']&& !['same-origin','none'].includes(req.headers['sec-fetch-site']))return reply(403)
 try{
 if(req.method==='GET'){
  const user=enabled&&get(session)?await validate(get(session),client):null
  if(!user&&get(session))res.setHeader('Set-Cookie',cookie(session,'',0))
  return reply(200,{enabled,user})
 }
 if(req.method!=='POST')return reply(405)
 if(req.headers.origin!=='https://'+req.headers.host||req.headers['x-noor']!=='account'||!/^application\/json\b/i.test(req.headers['content-type']||''))return reply(403)
 let body=req.body
 if(typeof body==='string'){try{body=JSON.parse(body)}catch{return reply(400)}}
 if(body?.action==='logout'){
  res.setHeader('Set-Cookie',[cookie(session,'',0),cookie(challenge,'',0),cookie('__Host-noor','',0)])
  return reply(200,{ok:true})
 }
 if(!enabled)return reply(503)
 if(body?.action==='start'){
  const nonce=randomBytes(24).toString('hex')
  res.setHeader('Set-Cookie',cookie(challenge,nonce,600))
  return reply(200,{client,nonce})
 }
 if(body?.action!=='login')return reply(400)
 const user=await validate(body.credential,client,get(challenge)||'')
 if(!user)return reply(401)
 res.setHeader('Set-Cookie',[cookie(challenge,'',0),cookie(session,body.credential,user.exp-Math.floor(Date.now()/1000))])
 return reply(200,{ok:true})
 }catch{return reply(503)}
}
