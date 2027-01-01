const id='noor-app-11.1',shell=['/','/index.html','/manifest.webmanifest','/icon-192.png','/icon-512.png','/sun.svg','/sea.webp','/amiri.woff2','/t500.woff2','/t700.woff2','/t900.woff2','/assets/styles.webp',...['arba-kalimat','la-tadu','man-sam','tark-alsalah','ya-man-yara'].map(n=>'/assets/'+n+'.jpg')];
self.addEventListener('install',e=>e.waitUntil((async()=>{const c=await caches.open(id);await c.add('/');await Promise.allSettled(shell.slice(1).map(p=>c.add(p)));await self.skipWaiting()})()));
self.addEventListener('activate',e=>e.waitUntil((async()=>{for(const k of await caches.keys())if(k.startsWith('noor-app-')&&k!==id)await caches.delete(k);await self.clients.claim()})()));
self.addEventListener('fetch',e=>{const u=new URL(e.request.url);if(e.request.method!=='GET'||u.origin!==location.origin||!shell.includes(u.pathname))return;
 e.respondWith((async()=>{const c=await caches.open(id),path=e.request.mode==='navigate'?'/':u.pathname;try{const r=await fetch(e.request);if(r.ok&&r.type==='basic'&&!u.search)await c.put(path,r.clone()).catch(()=>{});return r}catch{return (await c.match(path))||Response.error()}})())
});
