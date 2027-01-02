// Ko-fi -> Noor Studio Pro order recording.
// Ko-fi POSTs application/x-www-form-urlencoded with field `data` = JSON
// (verification_token, type, amount, currency, email, kofi_transaction_id,
// shop_items[].direct_link_code). Eligible Daleel/Pro shop orders are
// recorded so the buyer can redeem their Pro code at /api/redeem with the
// email + transaction ID from their Ko-fi receipt. Every payload is also
// forwarded to the ATHAR house-tier webhook so that system keeps working.
const {createHash,timingSafeEqual}=require('node:crypto')
const ELIGIBLE=new Set([
 '4d2f1c0a1f', // Daleel guide (current)
 'cb9b1ebf03', // Guide + Pro bundle (current)
 '05a4cbf8eb','8b6f6b90e8','1cf9cd6d31', // guide / Pro / bundle (earlier)
 '9ce343364f','41b12e6b64','b645c2bb0b'  // Daleel Arabic / English / both
])
const ATHAR_HOOK='https://njcimzujzztbedblmafg.supabase.co/functions/v1/kofi-webhook'
const hash=s=>createHash('sha256').update(s).digest()
const emailHash=e=>createHash('sha256').update(String(e).trim().toLowerCase()).digest('hex')
function codeId(tx){return createHash('sha256').update('noor:kofi:order:'+tx).digest('hex').slice(0,32)}
async function rpc(name,body){
 const url=process.env.SUPABASE_URL, anon=process.env.SUPABASE_ANON_KEY
 if(!url||!anon)throw Error('not_configured')
 const r=await fetch(url+'/rest/v1/rpc/'+name,{method:'POST',
  headers:{'Content-Type':'application/json',apikey:anon,Authorization:'Bearer '+anon},
  body:JSON.stringify(body)})
 if(!r.ok)throw Error('rpc_'+r.status)
 return r.json().catch(()=>null)
}
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store')
 if(req.method!=='POST'){res.statusCode=405;return res.end()}
 let raw=''
 await new Promise(done=>{req.on('data',c=>{raw+=c;if(raw.length>65536)req.destroy()});req.on('end',done);req.on('error',done)})
 let payload
 try{payload=JSON.parse(new URLSearchParams(raw).get('data')||'{}')}
 catch{res.statusCode=400;return res.end()}
 const expected=process.env.KOFI_VERIFICATION_TOKEN||''
 if(!expected||!timingSafeEqual(hash(String(payload.verification_token||'')),hash(expected))){
  res.statusCode=401;return res.end()
 }
 // Keep ATHAR house-tier activation working exactly as before.
 try{await fetch(ATHAR_HOOK,{method:'POST',
  headers:{'Content-Type':'application/x-www-form-urlencoded'},body:raw})}catch{}
 try{
  const items=Array.isArray(payload.shop_items)?payload.shop_items:[]
  const eligible=payload.type==='Shop Order'&&
   items.some(i=>ELIGIBLE.has(String(i.direct_link_code||'')))&&
   String(payload.currency||'USD').toUpperCase()==='USD'&&
   Number(payload.amount||0)>=5.50&&
   typeof payload.email==='string'&&payload.email.includes('@')&&
   typeof payload.kofi_transaction_id==='string'&&payload.kofi_transaction_id.length>=5
  if(eligible){
   await rpc('noor_record_order',{
    p_secret:process.env.NOOR_ORDER_SECRET||'',
    p_txid:payload.kofi_transaction_id,
    p_email_hash:emailHash(payload.email),
    p_code_id:codeId(payload.kofi_transaction_id),
    p_amount:Number(payload.amount)})
  }
 }catch{res.statusCode=502;return res.end()}
 res.setHeader('Content-Type','application/json')
 res.end(JSON.stringify({ok:true}))
}
