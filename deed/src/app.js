/*! AT1C Deed of Life. MIT licence, https://github.com/at1c-protocol/at1c-protocol-official
 * Includes @noble/hashes and @noble/ciphers, MIT licence, (c) Paul Miller (https://paulmillr.com).
 * Includes the EFF large word list, (c) 2016 Electronic Frontier Foundation, CC BY 3.0 US, with four words left out. */
// One file, any computer with a browser, no internet.
import { scryptAsync } from '@noble/hashes/scrypt.js'
import { gcm } from '@noble/ciphers/aes.js'
import { WORDS } from '../../packages/sdk/src/wordlist'
import { shell } from './shell.mjs'
// ---- the lock: the same recipe as AT1C's locked key file (scrypt, then AES-256-GCM) ----
const LABEL='AT1C/deed/v0',KDF={N:131072,r:8,p:1,dkLen:32},enc=new TextEncoder(),dec=new TextDecoder()
const rnd=k=>crypto.getRandomValues(new Uint8Array(k))
const b64=u=>{let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s)},un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0))
const tidy=p=>p.normalize('NFKC').toLowerCase().trim().split(/[\s,.]+/).filter(Boolean)
const word=()=>{const top=Math.floor(4294967296/WORDS.length)*WORDS.length;let x;do x=crypto.getRandomValues(new Uint32Array(1))[0];while(x>=top);return WORDS[x%WORDS.length]}
const keyFrom=(w,salt,tick)=>scryptAsync(enc.encode(w.join(' ')),salt,{...KDF,asyncTick:20,onProgress:tick})
const PAD=4096 // the size of the locked part says little about how much is in it
function lock(data,key,salt){const j=enc.encode(JSON.stringify(data)),p=new Uint8Array(Math.ceil((j.length+4)/PAD)*PAD);new DataView(p.buffer).setUint32(0,j.length);p.set(j,4)
 const nonce=rnd(12);return{file:LABEL,salt:b64(salt),nonce:b64(nonce),box:b64(gcm(key,nonce,enc.encode(LABEL+b64(salt))).encrypt(p))}}
function unlock(b,key){const p=gcm(key,un(b.nonce),enc.encode(LABEL+b.salt)).decrypt(un(b.box));return JSON.parse(dec.decode(p.subarray(4,4+new DataView(p.buffer,p.byteOffset).getUint32(0))))}
let K=null,dirty=false,busy='',fresh=null,LOCKED=JSON.parse(document.getElementById('box').textContent||'null')
const nudge=(el,k)=>{const bad=k!=='phone'&&/(\d[ -]?){8,}/.test(el.value);let m=el.nextElementSibling;if(!m||!m.classList.contains('nudge'))m=null
 if(bad&&!m)el.after($('span',{className:'nudge',role:'status',textContent:'That looks like an account number. Say where to find it instead.'}));if(!bad&&m)m.remove()}
const LAW={
 ni:['Northern Ireland','£','An Enduring Power of Attorney',['Sign your will on paper, with two witnesses there together. Someone who inherits should not be a witness.','An Enduring Power of Attorney covers money, not health. You can only make one while you are well.']],
 ew:['England or Wales','£','A Lasting Power of Attorney',['Sign your will on paper, in front of two witnesses. Electronic wills are not legal here yet.','There are two Lasting Powers of Attorney: one for money and one for health. You can only make them while you are well.']],
 ie:['Ireland','€','An Enduring Power of Attorney',['Wills cannot be signed electronically in Ireland. Sign on paper, with two witnesses.','Ask a solicitor about an Enduring Power of Attorney while you are well.']],
 eu:['the EU','€','A power for when you are ill',['Each EU country sets its own rules for wills, and an electronic signature is often not allowed for them.','Ask a local notary which form you need.']],
 us:['United States','$','A durable power of attorney',['Every state is different. Some allow electronic wills, and many still need paper and two witnesses.','Your permission for someone to open your online accounts can go in your will, trust or power of attorney.']],
 ca:['Canada','$','A power of attorney',['Every province is different. British Columbia allows electronic wills. Alberta does not yet.','Ask locally before you sign anything electronically.']],
 xx:['Somewhere else','','A power for when you are ill',['Ask a local solicitor, lawyer or notary what makes a will valid where you live.']]}
const NOW=['ni','ew','ie','us','ca']
const EURO='Austria,Belgium,Bulgaria,Croatia,Cyprus,Estonia,Finland,France,Germany,Greece,Italy,Latvia,Lithuania,Luxembourg,Malta,Netherlands,Portugal,Slovakia,Slovenia,Spain'.split(',')
const EU=[...EURO,'Czechia','Denmark','Hungary','Poland','Romania','Sweden'].sort()
const SOON={Scotland:'£',Australia:'$','New Zealand':'$',India:'₹',Japan:'¥',Brazil:'R$','South Africa':'R',Norway:'',Switzerland:'',Iceland:''}
const COMING=[...EU,...Object.keys(SOON)].sort()
const NAMES=['You','Your people','An emergency','Bills','What you leave','Your agents','Your papers']
const blank=()=>({at:-1,done:[],view:'ill',copy:0,saved:'',f:{},bills:[{}],things:[{}],agents:[{}]})
let S=blank()
const $=(t,p={},...k)=>{const e=document.createElement(t);for(const[a,v]of Object.entries(p))a in e&&a!=='list'?e[a]=v:e.setAttribute(a,v);e.append(...k.filter(x=>x!=null));return e}
let n=0
const inp=(o,k,label,cls='')=>$('input',{id:'i'+n++,className:cls,value:o[k]||'',placeholder:label,'aria-label':label,autocomplete:'off',spellcheck:false,oninput(){o[k]=this.value;dirty=true;nudge(this,k)}})
const pick=(o,k,label,opts,again)=>{const g=$('span',{className:'pick',role:'group','aria-label':label});for(const[v,t]of opts)g.append($('button',{type:'button',textContent:t,'aria-pressed':String(o[k]===v),onclick(){o[k]=v;dirty=true;if(again)draw(false);else for(const b of g.children)b.setAttribute('aria-pressed',String(b===this))}}));return g}
const say=(...k)=>$('p',{className:'fill'},...k)
const law=()=>{const w=S.f.where;if(LAW[w])return LAW[w];if(!COMING.includes(w))return LAW.xx
 const base=EU.includes(w)?LAW.eu:LAW.xx,sym=EURO.includes(w)?'€':SOON[w]||''
 return[w,sym,base[2],['The local rules for '+w+' are not written yet. Every other stone works the same for you today.',...base[3]]]}
const more=(list,text)=>$('button',{type:'button',className:'sec',textContent:text,onclick(){list.push({});draw(false)}})
const why=(...t)=>$('div',{className:'why'},...t.map(x=>$('p',{textContent:x})))
const STONES=[
 ()=>['First, you','Fill in the blanks. You can change anything later.',
  say('My name is ',inp(S.f,'name','your name'),'.'),
  say('I live in ',$('select',{id:'where','aria-label':'where you live',onchange(){S.f.where=this.value;dirty=true}},$('option',{value:'',textContent:'choose a place'}),$('optgroup',{label:'Local notes ready'},...NOW.map(v=>$('option',{value:v,textContent:LAW[v][0],selected:S.f.where===v}))),$('optgroup',{label:'Local notes coming'},...COMING.map(v=>$('option',{value:v,textContent:v,selected:S.f.where===v}))),$('option',{value:'xx',textContent:LAW.xx[0],selected:S.f.where==='xx'})),'.'),
  why('Where you live matters, because each place has its own rules about wills. We bring you the right ones later.')],
 ()=>['Who would you trust?','The same person can do more than one job.',
  say('If I am too ill to decide, ',inp(S.f,'standin','name'),' steps in for me.'),
  say('After I die, ',inp(S.f,'executor','name'),' looks after everything.'),
  say('A spare copy will be kept by ',inp(S.f,'extra','a solicitor, for example','l'),'.'),
  say('If something looks wrong, ask ',inp(S.f,'t1','name'),' or ',inp(S.f,'t2','name'),'.'),
  why('Are you a couple? Make one Deed each. You can choose each other to step in, and the same person to look after everything for both of you.','Choose somebody outside your home for the spare copy. Then it is safe if something happens to your home, or to both of you.','Tell these people you have chosen them. You can swap a name whenever you like.')],
 ()=>['If something happens suddenly','This is the page your people see first.',
  say('Call ',inp(S.f,'ring','name'),' on ',inp(S.f,'phone','phone number'),'.'),
  say('My doctor is ',inp(S.f,'doctor','doctor or practice','l'),'.'),
  say('I take ',inp(S.f,'meds','medicines, or nothing','l'),' and I am allergic to ',inp(S.f,'allergy','allergies, or nothing','l'),'.'),
  say('My papers are in ',inp(S.f,'papers','where to look','l'),'.'),
  why('This goes on the family card, so your people know who to call and what a doctor will ask.')],
 ()=>['Which bills must not stop?','The ones you want kept going while you are ill.',
  ...S.bills.map(b=>say(inp(b,'n','what for'),', about '+law()[1],inp(b,'a','amount','s'),' a month.')),
  more(S.bills,'Add another bill'),
  say('Please spend no more than '+law()[1],inp(S.f,'cap','limit','s'),' a month in total.'),
  why('This tells people what you want. AT1C does not pay bills. To pay from your account, the person who steps in needs a legal paper, such as a power of attorney. That is the last stone.')],
 ()=>['What are you leaving, and to whom?','A house, savings, photographs, a recipe. One at a time.',
  ...S.things.map(t=>$('div',{className:'item'},say('My ',inp(t,'n','what is it?'),'. To find it: ',inp(t,'w','where to look','l'),'.'),
   $('p',{},pick(t,'c','what happens to it',[['pass','Pass it on'],['see','Let them see it'],['end','Let it end with me']],true)),
   t.c==='pass'||t.c==='see'?say(t.c==='pass'?'It goes to ':'It can be seen by ',inp(t,'to','who?'),'.'):null)),
  more(S.things,'Add another thing'),
  why('Say where things are. Never write a password, a PIN or a full account number here.','Your will is what makes a gift legal, so the two should say the same.')],
 ()=>['Do any AI agents or machines work for you?','If not, just step on to the next stone.',
  ...S.agents.map(a=>$('div',{className:'item'},say(inp(a,'n','its name'),' ',inp(a,'j','what it does for you','l'),'.'),
   say('While I am ill it ',pick(a,'ill','while I am ill',[['on','carries on'],['off','waits']])),
   say('After I die it ',pick(a,'gone','after I die',[['pass','goes to someone'],['stop','stops for good']],true)),
   a.gone==='pass'?say('It goes to ',inp(a,'to','who?'),', who sets its limits afresh.'):null)),
  more(S.agents,'Add another agent'),
  why('This tells your family what you want. AT1C does not switch agents on or off by itself yet, so somebody still has to do it.')],
 ()=>{const L=law();return['The two papers that make it legal','This page helps your family find them. It does not replace them.',
  say('A will: ',pick(S.f,'will','a will',[['yes','I have one'],['no','Not yet']],true)),
  S.f.will==='yes'?say('It is kept at ',inp(S.f,'willAt','where','l'),'.'):null,
  say(L[2]+': ',pick(S.f,'poa','a power of attorney',[['yes','I have one'],['no','Not yet']],true)),
  S.f.poa==='yes'?say('It is kept at ',inp(S.f,'poaAt','where','l'),'.'):null,
  $('div',{className:'why'},$('h2',{textContent:S.f.where?'The rules where you live: '+L[0]:'Choose where you live on the first stone'}),...L[3].map(x=>$('p',{textContent:x})),$('p',{textContent:'General information, checked December 2026. Not legal advice.'}))]}]
const go=i=>{S.at=i;draw(true)}
const T=(v,g='not filled in yet')=>v&&v.trim()?$('b',{textContent:v.trim()}):$('span',{className:'gap',textContent:g})
const li=(...k)=>$('li',{},...k), money=v=>v&&v.trim()?law()[1]+v.trim():''
function deed(){const f=S.f,ill=S.view==='ill',b=S.bills.filter(x=>x.n),t=S.things.filter(x=>x.n),a=S.agents.filter(x=>x.n)
 const gaps=[];const need=(i,ok,x)=>ok||gaps.push([i,x])
 need(1,f.standin,'who steps in if you are ill');need(1,f.executor,'who looks after everything');need(1,f.extra,'who keeps a spare copy');need(1,f.t1&&f.t2,'two people to ask if something looks wrong');need(2,f.ring&&f.phone,'who to call');need(2,f.papers,'where your papers are');need(3,b.length,'the bills that must not stop');need(6,f.will==='yes','a will');need(6,f.poa==='yes',law()[2].replace(/^An? /,x=>x.toLowerCase()))
 const sheet=$('section',{className:'sheet'})
 if(ill)sheet.append($('h2',{textContent:'Right now'}),$('ul',{},li('Call ',T(f.ring),' on ',T(f.phone)),li('Doctor: ',T(f.doctor)),li('Medicines: ',T(f.meds)),li('Allergies: ',T(f.allergy)),li('Papers: ',T(f.papers))),
  $('h2',{textContent:'Who steps in'}),$('p',{},T(f.standin),', until '+(f.name||'the owner')+' is well again. If something looks wrong, ask ',T(f.t1),' or ',T(f.t2),'.'),
  $('h2',{textContent:'Bills to keep going'}),b.length?$('ul',{},...b.map(x=>li(x.n+(x.a?', about '+money(x.a)+' a month':''))),li('No more than ',T(money(f.cap)),' a month in total')):$('p',{},T('')),
  $('h2',{textContent:'Agents and machines'}),a.length?$('ul',{},...a.map(x=>li($('b',{textContent:x.n}),x.ill==='on'?' should carry on':x.ill==='off'?' should wait':': not chosen yet'))):$('p',{textContent:'None listed.'}))
 else sheet.append($('h2',{textContent:'Who looks after everything'}),$('p',{},T(f.executor),'. The will: ',f.will==='yes'?T(f.willAt,'somewhere not filled in yet'):$('span',{className:'gap',textContent:'not made yet'}),'.'),
  $('h2',{textContent:'What to find, and who it is for'}),t.length?$('ul',{},...t.map(x=>li($('b',{textContent:x.n}),x.c==='end'?': ends with '+(f.name||'the owner')+'. Please do not open it.':[': ',x.c==='see'?'may be seen by ':x.c==='pass'?'goes to ':'not chosen yet, ask '].join(''),x.c==='end'?null:T(x.to,'someone not named yet'),x.w&&x.c!=='end'?'. To find it: '+x.w+'.':null))):$('p',{},T('')),
  $('h2',{textContent:'Agents and machines'}),a.length?$('ul',{},...a.map(x=>li($('b',{textContent:x.n}),x.gone==='pass'?' goes to ':x.gone==='stop'?' should be stopped for good':': not chosen yet',x.gone==='pass'?T(x.to,'someone not named yet'):null))):$('p',{textContent:'None listed.'}))
 if(gaps.length)sheet.append($('h2',{textContent:'Still to fill in'}),$('ul',{},...gaps.map(([i,x])=>li($('button',{type:'button',textContent:x,onclick(){go(i)}})))))
 const tab=(v,x)=>$('button',{type:'button',textContent:x,'aria-pressed':String(S.view===v),onclick(){S.view=v;draw(false)}})
 return[$('h1',{textContent:gaps.length?'You are across. A few blanks are left.':'You are across.'}),
  S.saved?$('p',{textContent:`This is copy ${S.copy}, saved on ${S.saved}${dirty?', with changes not saved yet':''}. If you find another copy, use the one with the highest number.`}):$('p',{textContent:'This is what your people would read. Nothing is saved yet.'}),
  $('div',{className:'tabs'},$('span',{className:'pick'},tab('ill','If I am ill'),tab('gone','After I die'))),sheet,
  $('div',{className:'row'},$('button',{type:'button',className:'go',textContent:K?'Save a new copy':'Lock it and save it',onclick(){if(K)save();else go(8)}}),K?$('button',{type:'button',className:'sec',textContent:'Who gets what',onclick(){go(9)}}):null,$('button',{type:'button',className:'sec',textContent:'Print this page',onclick(){print()}}),$('button',{type:'button',className:'sec',textContent:'Change something',onclick(){go(0)}})),
  why('This is not a will, and it is not a legal deed. It helps your people find things and tells them what you want.')]}
const today=()=>new Date().toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric'})
function save(again){if(!again)S.copy=(S.copy||0)+1;S.saved=today()
 const{f,bills,things,agents,done,copy,saved}=S,b=lock({f,bills,things,agents,done,copy,saved},K.key,K.salt)
 const html=shell(document.getElementById('css').textContent,document.getElementById('code').textContent,JSON.stringify(b))
 const u=URL.createObjectURL(new Blob([html],{type:'text/html'})),a=$('a',{href:u,download:`Deed-of-Life-copy-${S.copy}.html`});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),60000)
 dirty=true;go(10)}
// The page cannot see whether the browser really kept the file, so it asks the person before it says "saved".
function checkPage(){return[$('h1',{textContent:'Is the file there?'}),$('p',{textContent:'This page cannot see for itself. Please look in your Downloads folder for:'}),
 $('section',{className:'sheet'},$('b',{textContent:`Deed-of-Life-copy-${S.copy}.html`})),
 $('div',{className:'row'},$('button',{type:'button',className:'go',textContent:'Yes, it is there',onclick(){dirty=false;go(9)}}),$('button',{type:'button',className:'sec',textContent:'No, save it again',onclick(){save(true)}})),
 why('Not there after two tries? Keep this page open, and look for a message from your browser about a blocked download.')]}
const wrongWords=w=>w.length!==6?`That is ${w.length} word${w.length===1?'':'s'}. There should be six.`:(x=>x.length?`Check the spelling of: ${x.join(', ')}.`:'')(w.filter(x=>!WORDS.includes(x)))
const typed=(label,button,then)=>{const m=$('p',{className:'msg',role:'status'}),i=$('input',{className:'long',id:'six','aria-label':label,placeholder:label,autocomplete:'off',autocapitalize:'none',spellcheck:false})
 const f=$('form',{onsubmit(e){e.preventDefault();if(busy)return;const w=tidy(i.value),bad=wrongWords(w);if(bad){m.textContent=bad;return}then(w,m)}},i,$('div',{className:'row'},$('button',{className:'go',textContent:button})),m);return f}
async function work(w,salt,m){busy='y';m.textContent='Working, please wait. This takes a few seconds.';await new Promise(r=>setTimeout(r,60));try{return await keyFrom(w,salt)}finally{busy=''}}
function lockPage(){if(!fresh)fresh={w:Array.from({length:6},word),seen:false}
 const back=$('button',{type:'button',className:'sec',textContent:'Back',onclick(){fresh=null;go(7)}})
 if(!fresh.seen)return[$('h1',{textContent:'Write these six words on paper'}),$('p',{textContent:'They open your Deed on any computer. Take your time.'}),
  $('ol',{className:'words'},...fresh.w.map((x,i)=>$('li',{},$('span',{textContent:i+1}),x))),
  why('Write them by hand, in this order. Please do not photograph them or save them on a computer.','If the words are lost, nobody can open your Deed. Not you, not your family, not AT1C.'),
  $('div',{className:'row'},$('button',{type:'button',className:'go',textContent:'I have written them down',onclick(){fresh.seen=true;draw(true)}}),back)]
 return[$('h1',{textContent:'Now type them from your paper'}),$('p',{textContent:'This checks that what you wrote will really open it.'}),
  typed('your six words','Lock it and save it',async(w,m)=>{if(w.join(' ')!==fresh.w.join(' ')){m.textContent='Those are not the same six words, or not in the same order. Look at them again.';return}
   const salt=rnd(16);try{K={key:await work(w,salt,m),salt}}catch{m.textContent='This computer could not lock it. Nothing was saved. Please try another browser.';return}fresh=null;save()}),
  $('div',{className:'row'},$('button',{type:'button',className:'sec',textContent:'Show me the words again',onclick(){fresh.seen=false;draw(true)}}),back)]}
function openPage(){return[$('h1',{textContent:'This Deed of Life is locked'}),$('p',{textContent:'Type the six words that open it. They may be on paper, in an envelope kept with the will.'}),
 typed('the six words','Open it',async(w,m)=>{const salt=un(LOCKED.salt);let key;try{key=await work(w,salt,m)}catch{m.textContent='This computer could not open it. Please try another browser or another computer.';return}
  let d;try{d=unlock(LOCKED,key)}catch{m.textContent='Those words do not open this file. Check each word, and the order.';return}
  S={...blank(),...d,at:7};K={key,salt};LOCKED=null;draw(true)})]}
function handPage(){const f=S.f,a=(f.standin||'').trim(),b=(f.executor||'').trim(),same=a&&a.toLowerCase()===b.toLowerCase()
 const A=a||'the person who steps in',B=same?'somebody else you trust':b||'the person who looks after everything'
 const step=(h,...k)=>$('section',{className:'step'},$('h2',{textContent:h}),...k),P=t=>$('p',{textContent:t}),X=(f.extra||'').trim()
 return[$('h1',{textContent:'Saved. Now give each person their part.'}),$('p',{textContent:'Your Deed is locked in the file you just found. Now other people need their part of it.'}),
  step('1. Write the family card',P('Copy this onto a card by hand, or print it. Give one to '+A+' and keep one where people will look, such as inside a kitchen cupboard. It needs no computer.'),
   $('section',{className:'sheet'},$('h2',{textContent:'Family card for '+(f.name||'...')}),$('ul',{},li('Call ',T(f.ring),' on ',T(f.phone)),li('Doctor: ',T(f.doctor)),li('Medicines: ',T(f.meds)),li('Allergies: ',T(f.allergy)),li('Papers: ',T(f.papers)),li('My Deed of Life: '+A+' has the file. '+(X?'A spare copy of it is with '+X+'. ':'')+B[0].toUpperCase()+B.slice(1)+' has the six words. It takes both to open.'))),
   $('div',{className:'row'},$('button',{type:'button',className:'sec',textContent:'Print the card',onclick(){print()}}))),
  step('2. Give the file to '+A,P('Put it on a memory stick, or send it. It is locked, so nobody can read it without the six words.')),
  step('3. Give the same file to '+(X||'somebody outside your home'),P('This is the spare. It is locked too. Do not give them the words. A solicitor is a good choice, beside your will.')),
  step('4. Give the six words to '+B,P('Put the paper in a sealed envelope. Never send the words with the file.'),same?P('You chose the same person for both jobs. It is safer if somebody else holds the words.'):null),
  step('Keep your own copy of both',P('Keep the words and the file in different places, and tell '+B+' where your words are. When you change your Deed, give everybody who has the file the new one. The six words stay the same.')),
  why('While you are ill: '+A+' uses the card, and opens the Deed with '+B+' if more is needed.','After you die: '+(b||'the person who looks after everything')+' opens it with '+(same?'the person who holds the words':A)+', and tells each person in the family what is theirs.','If something happens to both you and '+A+': '+B+' opens the spare copy.','Anyone who has both the file and the words can read all of it, at any time. Choose two people you trust.'),
  $('div',{className:'row'},$('button',{type:'button',className:'sec',textContent:'Back to my Deed',onclick(){go(7)}}))]}
function start(){return[$('h1',{textContent:'Whatever happens, your people know what to do.'}),
 $('p',{textContent:'Seven stepping stones. On each one you fill in a few blanks, in plain words. At the other side you lock it and save it as one file.'}),
 $('p',{textContent:'It is a letter to your people. It is not a will or a legal deed, and it gives nothing away.'}),
 $('p',{textContent:'It is saved only when you press Save at the end. If you close this page before then, what you typed is gone.'}),
 $('div',{className:'row'},$('button',{type:'button',className:'go',textContent:'Take the first step',onclick(){go(0)}}))]}
function draw(move){n=0
 const cross=document.getElementById('cross'),home=document.getElementById('home');cross.querySelectorAll('.st').forEach(e=>e.remove())
 NAMES.forEach((x,i)=>{const now=S.at===i,b=$('button',{type:'button',disabled:!!LOCKED,className:'st'+(S.done[i]?' done':'')+(now?' now':''),'aria-label':`Stone ${i+1}: ${x}${S.done[i]?', done':''}${now?', you are here':''}`,title:x,onclick(){fresh=null;go(i)}},$('i',{textContent:S.done[i]?'✓':i+1}))
  if(now)b.insertAdjacentHTML('beforeend','<svg viewBox="0 0 30 56" aria-hidden="true"><circle cx="15" cy="9" r="8" fill="#f3d9bd"/><path d="M5 40V28q0-9 10-9t10 9v12z" fill="#e4572e"/><path d="M9 40h5v15H9zM16 40h5v15h-5z" fill="#e8e8e8"/></svg>')
  cross.insertBefore(b,home)})
 home.classList.toggle('lit',S.at>=7)
 const main=document.getElementById('main');let k
 if(LOCKED)k=openPage();else if(S.at<0)k=start();else if(S.at===7)k=deed();else if(S.at===8)k=lockPage();else if(S.at===9)k=handPage();else if(S.at===10)k=checkPage();else{const[h,p,...r]=STONES[S.at]();k=[$('h1',{textContent:h}),$('p',{textContent:p}),...r,$('div',{className:'row'},$('button',{type:'button',className:'go',textContent:S.at===6?'Reach the other side':'Next stone',onclick(){S.done[S.at]=true;go(S.at+1)}}),$('button',{type:'button',className:'sec',textContent:'Back',onclick(){go(S.at-1)}}),$('button',{type:'button',className:'sec',textContent:'Skip for now',onclick(){S.done[S.at]=false;go(S.at+1)}}))]}
 main.replaceChildren(...k.filter(Boolean))
 if(move){scrollTo(0,0);main.focus({preventScroll:true})}}
addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue=''}})
draw(false)
