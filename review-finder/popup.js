const $=id=>document.getElementById(id)
$('go').onclick=()=>{
 try{
 const u=new URL($('url').value.trim())
 if(u.protocol!=='https:'||!(/^(maps\.app\.goo\.gl|maps\.google\.(com|ca))$/.test(u.hostname)||(/^(www\.)?google\.(com|ca)$/.test(u.hostname)&&/^\/maps(\/|$)/.test(u.pathname))||(u.hostname==='goo.gl'&&u.pathname.startsWith('/maps/'))))throw Error()
 chrome.tabs.create({url:u.href})
 }catch{$('error').textContent='Copy a Google Maps link using Share.'}
}
document.querySelector('form').onsubmit=async e=>{
 e.preventDefault()
 const [tab]=await chrome.tabs.query({active:true,currentWindow:true})
 if(!/^https:\/\/(maps\.google\.(com|ca)\/|(?:www\.)?google\.(com|ca)\/maps\b)/.test(tab.url||''))return $('error').textContent='Open a Google Maps business page first.'
 try{
 await chrome.scripting.executeScript({target:{tabId:tab.id},func:scan,args:[$('query').value,$('partial').checked]})
 window.close()
 }catch{$('error').textContent='Reload the page and check the extension permissions.'}
}
function scan(name,partial){
 void run()
 async function run(){
 document.getElementById('review-finder-local')?.remove()
 document.getElementById('rf-colors')?.remove()
 document.querySelectorAll('[data-rf-hit]').forEach(c=>{c.removeAttribute('data-rf-hit');c.removeAttribute('data-rf-current')})
 const css=document.createElement('style')
 css.id='rf-colors'
 css.textContent='[data-rf-hit]{background-color:rgba(255,193,7,.27)!important;outline:3px solid #e99b00!important;outline-offset:-3px!important}'
 document.head.append(css)
 const box=document.createElement('div')
 box.id='review-finder-local'
 box.style='position:fixed;top:16px;right:16px;z-index:2147483647'
 document.body.append(box)
 const root=box.attachShadow({mode:'open'})
 root.innerHTML='<section dir="ltr" style="width:260px;background:white;color:#103646;padding:18px;border-radius:14px;box-shadow:0 4px 24px #0004;font:14px/1.6 Arial,sans-serif"><b></b><div role="status"></div><button>Stop and close</button></section>'
 const msg=root.querySelector('div')
 root.querySelector('b').textContent='Searching for author: '+name
 const list=document.createElement('div')
 list.style='max-height:45vh;overflow:auto'
 msg.after(list)
 root.querySelector('button').onclick=()=>{box.remove();css.remove();document.querySelectorAll('[data-rf-hit]').forEach(c=>{c.removeAttribute('data-rf-hit');c.removeAttribute('data-rf-current')})}
 const norm=s=>s.normalize('NFKC').toLowerCase().replace(/[يى]/g,'ی').replace(/ك/g,'ک').replace(/[\u200b-\u200f\u202a-\u202e\u2066-\u2069\u064b-\u065f]/g,'').replace(/\s+/g,' ').trim()
 const q=norm(name)
 if(!q)return msg.textContent='Enter a name.'
 const selector='.jftiEf[data-review-id], [data-review-id][role="article"]'
 let paused=false,finished=false,request=0,selected,returnY=0
 const resume=document.createElement('button')
 resume.hidden=true
 resume.textContent='Resume scanning'
 resume.style='background:#00685f;color:white;border:0;border-radius:8px;padding:8px;cursor:pointer'
 msg.after(resume)
 resume.onclick=()=>{
 request++
 if(panel?.isConnected)panel.scrollTop=returnY
 paused=false
 resume.hidden=true
 msg.textContent=summary()
 }
 async function show(id){
 const token=++request
 if(!paused)returnY=panel?.scrollTop||0
 paused=true
 resume.hidden=finished
 const item=hits.get(id)
 const find=()=>Array.from(document.querySelectorAll(selector)).find(c=>c.dataset.reviewId===id&&visible(c))
 let target=find()
 if(!target&&panel?.isConnected){
 msg.textContent='Finding the review…'
 panel.scrollTop=item.y
 for(let i=0;i<12&&!target;i++){
 await pause(300)
 if(token!==request||!box.isConnected)return
 target=find()
 }
 }
 if(!target){
 msg.textContent='This review is no longer available. Reopen the reviews list.'
 return
 }
 selected?.removeAttribute('data-rf-current')
 selected=target
 target.setAttribute('data-rf-current','')
 target.querySelector('button[data-expand-review], .MyEned button.w8nwRe')?.click()
 target.scrollIntoView({block:'center',inline:'nearest',behavior:'instant'})
 msg.textContent=item.name+' — '+summary()
 }
 css.textContent+='[data-rf-current][data-rf-hit]{outline:4px solid #1473df!important;background-color:rgba(69,157,255,.23)!important}'
 const seen=new Set(),hits=new Map()
 const words=s=>s.split(/[^\p{L}\p{M}\p{N}]+/u).filter(Boolean).join(' ')
 const key=words(q)
 const match=s=>partial?norm(s).includes(q):key?(' '+words(norm(s))+' ').includes(' '+key+' '):norm(s)===q
 const place=()=>location.pathname.match(/\/maps\/place\/([^/]+)/)?.[1]
 const initial=place()
 const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms))
 const cache=new WeakMap(),clicked=new WeakSet()
 let idle=0,panel,total='',opened=false,lastClick=-Infinity
 const summary=()=>hits.size+' matches from '+seen.size+' reviews checked'+(total?' | listed total: '+total:'')
 const visible=c=>c.getClientRects().length&&getComputedStyle(c).visibility!=='hidden'
 while(box.isConnected){
 if(paused){await pause(250);continue}
 if(initial&&place()&&initial!==place())return msg.textContent='The business page changed.'
 const scope=document.querySelector('[role="main"]')||document
 const label=c=>[c.innerText,c.getAttribute('aria-label')].filter(Boolean).map(norm)
 const more=/^(?:(?:see |show |view |read )?(?:more|all) reviews|(?:see |show |view |read )?all [\d,. ]+ reviews|نظرات بیشتر|نظرات بیش‌تر|سایر نظرات|همه نظرات|avis supplémentaires|plus d'avis)(?:\s*\(?[\p{N},.٬ ]+\)?)?$/u
 const controls=[...scope.querySelectorAll('button,[role="button"],a,[role="tab"]')].filter(c=>!clicked.has(c)&&!c.closest('[data-review-id]'))
 const expand=controls.find(c=>label(c).some(t=>more.test(t))&&visible(c))
 const tab=!opened&&controls.find(c=>c.getAttribute('role')==='tab'&&c.getAttribute('aria-selected')!=='true'&&label(c).some(t=>/^(reviews|نظرات|avis)$/.test(t))&&visible(c))
 const next=expand||tab
 if(next&&Date.now()-lastClick>4000){
 total=label(next).join(' ').match(/[\p{N}][\p{N},.٬]*/u)?.[0]||total
 clicked.add(next)
 opened=true
 lastClick=Date.now()
 panel=null
 idle=0
 msg.textContent='Opening reviews…'
 next.click()
 await pause(1500)
 continue
 }
 const cards=[...scope.querySelectorAll(selector)]
 if(!panel?.isConnected||!panel.contains(cards[0]||null)){
 panel=cards.find(visible)?.parentElement
 while(panel&&!/auto|scroll/.test(getComputedStyle(panel).overflowY))panel=panel.parentElement
 }
 const before=seen.size
 for(const card of cards){
 if(cache.get(card)===card.dataset.reviewId||!visible(card))continue
 const author=card.querySelector('.d4r55, .WNxzHc .TSUbDb, button[data-href*="/maps/contrib/"][aria-label]')
 const display=author?.innerText?.split('\n')[0]?.trim()||author?.getAttribute('aria-label')
 if(!display)continue
 cache.set(card,card.dataset.reviewId)
 seen.add(card.dataset.reviewId)
 const id=card.dataset.reviewId
 card.toggleAttribute('data-rf-hit',match(display))
 if(!match(display))continue
 if(!hits.has(id)){
 const button=document.createElement('button')
 button.style='display:block;width:100%;text-align:start;padding:8px;border:0;border-bottom:1px solid #ddd;background:#fff4cc;color:#313131;cursor:pointer'
 button.dir='auto'
 button.textContent=(hits.size+1)+'. '+display
 button.onclick=()=>show(id)
 list.append(button)
 }
 hits.set(id,{name:display,y:panel?panel.scrollTop+card.getBoundingClientRect().top-panel.getBoundingClientRect().top:0})
 }
 msg.textContent='Scanning… '+summary()

 if(panel){
 panel.scrollTop=panel.scrollHeight
 if(idle===7||idle===15)panel.scrollTop-=Math.min(350,panel.clientHeight)
 }
 idle=before===seen.size?idle+1:0
 if(idle>=25)break
 await new Promise(resolve=>setTimeout(resolve,850))
 }
 finished=true
 if(!box.isConnected)return
 msg.textContent=seen.size?summary()+' — Complete coverage could not be confirmed.':'No reviews were read. Check the Reviews tab.'
 }
}
