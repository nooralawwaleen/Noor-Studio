// Buyer self-service Pro code redemption: email + Ko-fi transaction ID
// from the receipt -> the deterministic Pro code for that order.
const {randomBytes,createHash,createPrivateKey,sign}=require('node:crypto')
const emailHash=e=>createHash('sha256').update(String(e).trim().toLowerCase()).digest('hex')
function issue(tx){
 try{
  const raw=(process.env.NOOR_MUSE_PRIVATE_KEY||'').trim()
  if(!raw)return null
  const pem=raw.includes('BEGIN')?raw.replace(/\\n/g,'\n'):Buffer.from(raw,'base64').toString('utf8')
  const key=createPrivateKey(pem)
  if(key.asymmetricKeyType!=='ed25519')return null
  const id=createHash('sha256').update('noor:kofi:order:'+tx).digest('hex').slice(0,32)
  const sig=sign(null,Buffer.from('noor-studio-bice.vercel.app:pro:v1:'+id),key).toString('base64url')
  return {id,code:'NS1.'+id+'.'+sig}
 }catch{return null}
}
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
 const nonce=randomBytes(18).toString('base64')
 res.setHeader('Cache-Control','private, no-store')
 res.setHeader('X-Robots-Tag','noindex, nofollow')
 res.setHeader('Referrer-Policy','no-referrer')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Content-Security-Policy',"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; img-src 'self'; font-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'")
 if(req.method==='GET'){
  res.setHeader('Content-Type','text/html; charset=utf-8')
  return res.end(page.replaceAll('NONCE',nonce))
 }
 if(req.method!=='POST'){res.statusCode=405;return res.end()}
 if(req.headers.origin!=='https://'+req.headers.host||req.headers['x-noor']!=='redeem'||
    !/^application\/json\b/i.test(req.headers['content-type']||'')){res.statusCode=403;return res.end()}
 let b=req.body
 if(typeof b==='string'){try{b=JSON.parse(b)}catch{res.statusCode=400;return res.end()}}
 const email=typeof b?.email==='string'?b.email.trim():''
 const txid=typeof b?.txid==='string'?b.txid.trim():''
 res.setHeader('Content-Type','application/json')
 if(!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)||!/^[A-Za-z0-9._:-]{5,128}$/.test(txid)){
  res.statusCode=400;return res.end(JSON.stringify({state:'format'}))
 }
 try{
  const found=await rpc('noor_redeem',{p_txid:txid,p_email_hash:emailHash(email)})
  const made=found?issue(txid):null
  if(!made||made.id!==found){
   await new Promise(r=>setTimeout(r,800))
   return res.end(JSON.stringify({state:'not_found'}))
  }
  res.end(JSON.stringify({state:'ok',code:made.code}))
 }catch{res.statusCode=502;res.end(JSON.stringify({state:'error'}))}
}
const page=`<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>استلام كود Pro · استوديو نور</title><link rel="icon" href="/sun.svg">
<style nonce="NONCE">
@font-face{font-family:T;src:url(/t500.woff2);font-weight:500}
@font-face{font-family:T;src:url(/t700.woff2);font-weight:700}
*{box-sizing:border-box}body{margin:auto;width:min(94%,640px);background:#fffbf2;color:#073e42;font:500 17px/1.65 T,Arial}
header{display:flex;align-items:center;justify-content:space-between;padding:22px 0 16px}
section{background:white;border:1px solid #e3d9c4;border-radius:18px;padding:20px;margin:16px 0}
button,input,textarea{font:inherit;border-radius:12px;padding:11px 15px;border:1px solid #bdcec6}
input,textarea{width:100%;margin:8px 0 14px;direction:ltr;color:inherit;background:#fbfcf9;font-size:16px}
button{cursor:pointer;font-weight:700;background:#064b4b;color:white;border:0}button:hover{background:#116762}
.alt{background:#e7f3ee;color:#064b4b}.alt:hover{background:#d2e8de}
#note{background:#ffe9bd;color:#63380e;border-radius:12px;padding:10px}#note:empty{display:none}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}small{color:#5a6b68}
</style>
<header><strong><img width="38" src="/sun.svg" alt=""> استوديو نور</strong><a href="/">العودة للموقع</a></header>
<main><div role="status" id="note"></div>
<section><h1>استلام كود Pro</h1>
<p>اشتريت الدليل أو الباقة من Ko-fi؟ أدخل بريدك اللي اشتريت فيه ورقم المعاملة من إيصال Ko-fi، ويطلع لك كود التفعيل فورًا.</p>
<p dir="ltr" style="text-align:left">Bought the guide or bundle on Ko-fi? Enter the email you bought with and the transaction ID from your Ko-fi receipt to get your Pro code.</p>
<form id="redeem">
<label for="email">البريد الإلكتروني · Email</label>
<input id="email" type="email" required autocomplete="email" placeholder="you@example.com">
<label for="txid">رقم المعاملة · Transaction ID</label>
<input id="txid" required maxlength="128" autocomplete="off" placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx">
<button>استلام الكود</button></form>
<div id="out" hidden>
<label for="code">كودك · Your code</label>
<textarea id="code" readonly rows="3"></textarea>
<div class="row"><button class="alt" id="copy">نسخ الكود</button>
<a href="/#activate">صفحة التفعيل ↗</a></div>
<p><small>احتفظ بالكود لإعادة التفعيل ولا تشاركه. تقدر ترجع لهذه الصفحة أي وقت لاستلامه من جديد.</small></p>
</div>
<p><small>ما لقيت طلبك؟ تأكد من البريد ورقم المعاملة، أو أرسل «مساعدة» على إنستغرام @nooralawwaleen مع رقم الطلب.</small></p>
</section></main>
<script nonce="NONCE">
const el=id=>document.getElementById(id)
const notify=t=>el('note').textContent=t
el('redeem').onsubmit=async e=>{
 e.preventDefault();notify('جارٍ التحقق…');el('out').hidden=true
 try{
  const r=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json','X-Noor':'redeem'},
   body:JSON.stringify({email:el('email').value,txid:el('txid').value})})
  const data=await r.json().catch(()=>({}))
  if(data.state==='ok'){el('code').value=data.code;el('out').hidden=false;notify('تم. انسخ الكود وفعّله من صفحة التفعيل.')}
  else if(data.state==='not_found')notify('ما لقينا طلبًا مطابقًا. تأكد من البريد ورقم المعاملة من الإيصال.')
  else if(data.state==='format')notify('تأكد من صيغة البريد ورقم المعاملة.')
  else notify('تعذّر التحقق الحين. حاول بعد دقائق.')
 }catch{notify('تعذّر الاتصال. حاول مجددًا.')}
}
el('copy').onclick=async()=>{
 try{await navigator.clipboard.writeText(el('code').value);notify('تم النسخ')}
 catch{prompt('انسخ الكود',el('code').value)}
}
</script></html>`
