const {randomBytes,createHash,timingSafeEqual,createPublicKey,createPrivateKey,sign,verify,createHmac}=require('node:crypto')
const hash=s=>createHash('sha256').update(s).digest()
const pattern=/^[a-f0-9]{32}$/
function signingKey(){
 try{
  const raw=(process.env.NOOR_MUSE_PRIVATE_KEY||'').trim()
  if(!raw)return null
  const pem=raw.includes('BEGIN')?raw.replace(/\\n/g,'\n'):Buffer.from(raw,'base64').toString('utf8')
  const key=createPrivateKey(pem)
  return key.asymmetricKeyType==='ed25519'?key:null
 }catch{return null}
}
function issue(tx){
 const key=signingKey()
 if(!key)return null
 const id=createHash('sha256').update('noor:kofi:order:'+tx).digest('hex').slice(0,32)
 const sig=sign(null,Buffer.from('noor-studio-bice.vercel.app:pro:v1:'+id),key).toString('base64url')
 return {id,code:'NS1.'+id+'.'+sig,ref:tx}
}
function inspect(code){
 let key
 try{
  key=createPublicKey({key:Buffer.from(process.env.NOOR_MUSE_PUBLIC_KEY.trim(),'base64'),type:'spki',format:'der'})
  if(key.asymmetricKeyType!=='ed25519')key=null
 }catch{}
 const ids=[...new Set((process.env.NOOR_REVOKED_IDS||'').split(/[\s,]+/).filter(id=>pattern.test(id)))]
 const data={ready:!!key,canIssue:!!signingKey(),ids}
 if(!code)return data
 if(!key)return {...data,state:'offline'}
 if(!/^NS1\.[a-f0-9]{32}\.[a-zA-Z0-9_-]{86}$/.test(code))return {...data,state:'format'}
 const [,id,sig]=code.split('.')
 if(!verify(null,Buffer.from('noor-studio-bice.vercel.app:pro:v1:'+id),key,Buffer.from(sig,'base64url')))return {...data,state:'invalid'}
 return {...data,id,state:ids.includes(id)?'blocked':'valid'}
}
module.exports=(req,res)=>{
 const nonce=randomBytes(18).toString('base64')
 res.setHeader('Cache-Control','private, no-store')
 res.setHeader('X-Robots-Tag','noindex, nofollow')
 res.setHeader('Referrer-Policy','no-referrer')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('Content-Security-Policy',"default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'; connect-src 'self'; img-src 'self'; font-src 'self'; style-src 'nonce-"+nonce+"'; script-src 'nonce-"+nonce+"'")
 const secret=process.env.NOOR_ADMIN_SECRET?.trim()
 const configured=secret?.length>=32
 if(req.method==='GET'){
  res.setHeader('Content-Type','text/html; charset=utf-8')
  return res.end(page.replaceAll('NONCE',nonce).replace('SETUP',configured?'hidden':'').replace('LOGIN',configured?'':'hidden'))
 }
 const fail=n=>{res.statusCode=n;res.end()}
 if(req.method!=='POST')return fail(405)
 if(!configured)return fail(503)
 if(req.headers.origin!=='https://'+req.headers.host||req.headers['x-noor']!=='admin'||!/^application\/json\b/i.test(req.headers['content-type']||''))return fail(403)
 let b=req.body
 if(typeof b==='string'){try{b=JSON.parse(b)}catch{return fail(400)}}
 const mac=exp=>createHmac('sha256',secret).update('noor-admin:'+exp).digest('hex')
 const cookie=(req.headers.cookie||'').match(/(?:^|;\s*)noor_admin=([0-9]+)\.([a-f0-9]{64})/)
 const session=!!cookie&&Number(cookie[1])>Date.now()&&timingSafeEqual(Buffer.from(cookie[2]),Buffer.from(mac(cookie[1])))
 const bySecret=typeof b?.secret==='string'&&b.secret.length>0&&timingSafeEqual(hash(b.secret),hash(secret))
 if(!session&&!bySecret)return fail(401)
 if(b.action==='logout'){
  res.setHeader('Set-Cookie','noor_admin=; Path=/api/admin; Max-Age=0; HttpOnly; Secure; SameSite=Strict')
  res.setHeader('Content-Type','application/json');return res.end(JSON.stringify({ok:true}))
 }
 if(bySecret){
  const exp=String(Date.now()+30*864e5)
  res.setHeader('Set-Cookie','noor_admin='+exp+'.'+mac(exp)+'; Path=/api/admin; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict')
 }
 res.setHeader('Content-Type','application/json')
 if(b.action==='issue'){
  if(typeof b.ref!=='string'||!/^[A-Za-z0-9._:-]{5,128}$/.test(b.ref))return fail(400)
  const made=issue(b.ref)
  if(!made)return fail(503)
  return res.end(JSON.stringify({...inspect(''),issued:made}))
 }
 if(typeof b.code!=='string'||b.code.length>256)return fail(400)
 res.end(JSON.stringify(inspect(b.code.trim())))
}
const page=`<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>لوحة المالك · استوديو نور</title><link rel="icon" href="/sun.svg">
<style nonce="NONCE">
@font-face{font-family:T;src:url(/t500.woff2);font-weight:500}
@font-face{font-family:T;src:url(/t700.woff2);font-weight:700}
*{box-sizing:border-box}body{margin:auto;width:min(94%,840px);background:#fffbf2;color:#073e42;font:500 17px/1.65 T,Arial}
header,.row{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
header{padding:22px 0 16px;border-bottom:1px solid #deded2}img{vertical-align:middle;margin-left:7px}
a{color:#056862;text-underline-offset:4px}main{margin:5vh auto}#gate{max-width:480px;margin:auto}
section,details{background:white;padding:clamp(18px,4vw,32px);border-radius:22px;border:1px solid #e4e6dd;margin:16px 0;box-shadow:0 8px 24px #073e4207}
h1,h2,p{margin:0 0 12px}h1{font-size:30px}h2{font-size:21px}p,small{color:#466663}
button,input,textarea{font:inherit;border-radius:12px;padding:11px 15px;border:1px solid #bdcec6}
input,textarea{width:100%;margin:8px 0 14px;direction:ltr;color:inherit;background:#fbfcf9;font-size:16px}
button,summary{cursor:pointer;font-weight:700}button{background:#064b4b;color:white;border:0}button:hover{background:#116762}
.alt{background:#e7f3ee;color:#064b4b}.alt:hover{background:#d2e8de}
#hero{background:#073e42;color:white}#hero b{color:#ffcf78;font-size:22px}
#note{position:sticky;top:10px;background:#ffe9bd;color:#63380e;border-radius:12px;padding:10px;z-index:1}
#note:empty{display:none}code,output{overflow-wrap:anywhere}output{display:block;margin:14px 0;color:#94420d;font-weight:bold}
li{margin-bottom:12px}ol{padding-right:20px}summary{font-size:19px}
</style>
<header><strong><img width="38" src="/sun.svg" alt="">استوديو نور</strong><a href="/">العودة للموقع</a></header>
<main><div role="status" id="note"></div>
<div id="gate"><section><h1>لوحة المالك</h1>
<form id="login" LOGIN><label for="password">مفتاح الإدارة</label><input type="password" required id="password" autocomplete="current-password" minlength="32"><button>دخول</button></form>
<div SETUP><p>الدخول مقفل حتى تضيف مفتاح الإدارة في Vercel.</p>
<ol><li>احفظ مفتاحًا عشوائيًا من ٣٢ حرفًا أو أكثر في مدير كلمات المرور.</li>
<li>في إعدادات المشروع، أضف متغيرًا سريًا باسم <code>NOOR_ADMIN_SECRET</code> في Production وضع المفتاح كقيمة له.</li>
<li>أعد النشر ثم حدّث هذه الصفحة.</li></ol><a href="https://vercel.com/nooralawwaleen/noor-studio/settings/environment-variables">فتح إعدادات Vercel ↗</a></div>
</section><small>أكواد المشترين مخصّصة لتفعيل Pro فقط.</small></div>
<div id="panel" hidden>
<div class="row"><h1>لوحة المالك</h1><button class="alt" id="exit">خروج</button></div>
<section id="hero" class="row"><div>ربط Muse<br><b id="health"></b></div><div>الأكواد الموقوفة<br><b id="count"></b></div><button class="alt" id="reload">تحديث</button></section>
<section><h2>توليد كود Pro</h2><p>لمن تريد دعوتهم للتجربة، أو لطلب مؤكد برقمه المرجعي. نفس المرجع يعطي نفس الكود دائمًا، واتركه فارغًا لكود تجريبي جديد.</p>
<form id="issue"><input aria-label="المرجع" id="ref" placeholder="trial-… أو رقم الطلب" maxlength="128" autocomplete="off"><button>توليد الكود</button></form>
<textarea id="issued" readonly rows="3" aria-label="الكود المولّد" placeholder="سيظهر الكود هنا"></textarea>
<div class="row"><button class="alt" id="copycode">نسخ الكود</button><output id="issueref"></output></div></section>
<section><h2>فحص كود Pro</h2><p>تحقق من التوقيع وحالة الإيقاف دون تفعيل الكود على جهازك.</p>
<form id="check"><input type="password" aria-label="كود Muse" id="code" placeholder="NS1.…" required maxlength="256" autocomplete="off"><button>فحص الكود</button></form>
<output id="result"></output><div id="actions" hidden><button class="alt" id="change"></button></div></section>
<details id="list"><summary>إدارة قائمة الإيقاف</summary>
<p>هذه مسودة. انسخ القائمة كاملة إلى المتغير NOOR_REVOKED_IDS في Production ثم أعد النشر. إذا فرغت القائمة احذف هذا المتغير فقط. حدّث اللوحة للتأكد.</p>
<textarea id="ids" readonly rows="4" aria-label="معرّفات الإيقاف"></textarea>
<div class="row"><button id="copy">نسخ القائمة</button><a href="https://vercel.com/nooralawwaleen/noor-studio/settings/environment-variables" target="_blank" rel="noopener">إعدادات Vercel ↗</a></div></details>
<section><h2>خدمة المشترين</h2><div class="row"><button class="alt" id="support">نسخ تعليمات التفعيل</button><a href="/#activate" target="_blank" rel="noopener">صفحة التفعيل ↗</a><a href="https://ko-fi.com/nooralawwaleen/shop" target="_blank" rel="noopener">المتجر ↗</a></div></section>
<small>يبقى الدخول محفوظًا على هذا الجهاز ٣٠ يومًا. إصدار الأكواد عند Muse ومن هذه اللوحة، وتسليم أكواد الطلبات عند Muse.</small></div></main>
<script nonce="NONCE">
const el=id=>document.getElementById(id)
let key='', timer, version=0, candidate, selected
const notify=t=>el('note').textContent=t
function logout(){
 version++;key='';candidate=selected=null;clearTimeout(timer)
 for(const id of ['password','code','ids','ref','issued'])el(id).value='';el('issueref').textContent=''
 for(const id of ['result','count','health'])el(id).textContent=''
 el('panel').hidden=el('actions').hidden=true;el('gate').hidden=false;el('list').open=false;notify('')
}
function reset(){}
el('exit').onclick=async()=>{try{await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json','X-Noor':'admin'},body:JSON.stringify({action:'logout'})})}catch{}logout()}
async function query(code='',ref='',quiet=false){
 const seq=++version
 notify('جارٍ التحقق…');el('actions').hidden=true;el('result').textContent=''
 try{
 const r=await fetch(location.pathname,{method:'POST',headers:{'Content-Type':'application/json','X-Noor':'admin'},body:JSON.stringify(ref?{secret:key,action:'issue',ref}:{secret:key,code})})
 if(seq!==version)return
 if(!r.ok){logout();return notify(quiet?'':r.status===401?'مفتاح الإدارة غير صحيح.':'تعذّر الدخول. تأكد من إعدادات الخادم.')}
 const data=await r.json()
 if(seq!==version)return
 reset();notify('');el('gate').hidden=true;el('panel').hidden=false
 el('health').textContent=data.ready?'جاهز للتحقق':'غير جاهز'
 el('count').textContent=data.ids.length
 el('ids').value=data.ids.join(',')
 el('result').textContent=({valid:'الكود صالح',blocked:'الكود موقوف',invalid:'التوقيع غير صحيح',format:'صيغة الكود غير صحيحة',offline:'ربط Muse غير جاهز'})[data.state]||''
 if(data.issued){el('issued').value=data.issued.code;el('issueref').textContent='المرجع: '+data.issued.ref;notify('تم توليد الكود. انسخه وأرسله لمن تريد.')}
 if(data.id){
 selected=data.id;candidate=new Set(data.ids)
 el('result').textContent+=' · '+selected
 el('actions').hidden=false
 el('change').textContent=candidate.has(selected)?'تجهيز رفع الإيقاف':'تجهيز إيقاف الكود'
 }
 }catch{if(seq===version){logout();notify(quiet?'':'تعذّر الاتصال. حاول مجددًا.')}}
}
query('','',true)
el('login').onsubmit=e=>{e.preventDefault();key=el('password').value.trim();el('password').value='';query()}
el('reload').onclick=()=>query()
el('issue').onsubmit=e=>{e.preventDefault();let ref=el('ref').value.trim();if(!ref)ref='trial-'+Date.now().toString(36)+'-'+Math.random().toString(36).slice(2,8);query('',ref)}
el('copycode').onclick=()=>copy(el('issued').value)
el('check').onsubmit=e=>{e.preventDefault();const c=el('code').value.trim();el('code').value='';if(c)query(c)}
el('change').onclick=()=>{
 if(candidate.has(selected))candidate.delete(selected);else candidate.add(selected)
 el('ids').value=[...candidate].join(',');el('list').open=true;el('actions').hidden=true
 notify('المسودة جاهزة. الفحص التالي أو التحديث يعيد القائمة المنشورة.');reset()
}
async function copy(text){
 if(!text)return notify('لا يوجد نص للنسخ.')
 try{await navigator.clipboard.writeText(text);notify('تم النسخ');reset()}catch{notify('تعذّر النسخ التلقائي.');prompt('انسخ النص',text)}
}
el('copy').onclick=()=>copy(el('ids').value)
el('support').onclick=()=>copy('افتح https://noor-studio-bice.vercel.app/#activate والصق كود Muse كاملًا ثم اضغط تفعيل. إذا احتجت مساعدة أرسل كلمة «مساعدة» بالخاص مع رقم الطلب.')
</script></html>`
