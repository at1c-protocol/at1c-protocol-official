/*! AT1C, one question at a time. Practice version. MIT licence, https://github.com/at1c-protocol/at1c-protocol-official
 * Includes @noble/hashes, @noble/ciphers, @noble/curves and @noble/post-quantum, MIT licence, (c) Paul Miller (https://paulmillr.com). */
import * as C from './circle.mjs'
const m=document.getElementById('m'),$=(t,p={},...k)=>{const e=document.createElement(t);for(const[a,v]of Object.entries(p))a in e?e[a]=v:e.setAttribute(a,v);e.append(...k.filter(x=>x!=null&&x!==''));return e},P=(t,c='')=>$('p',{className:c,textContent:t}),H=t=>$('h1',{textContent:t}),H2=t=>$('h2',{textContent:t}),B=(t,f,go)=>$('button',{type:'button',className:go?'go':'',textContent:t,onclick:f}),row=(...k)=>$('div',{className:'row'},...k),yn=(...k)=>$('div',{className:'row yn'},...k),card=(...k)=>$('div',{className:'card'},...k)
let view='',note='',busy=false,arrived=null,reach=true,back=null
/** Every screen says where Back goes. The browser's own Back button goes there too. */
const show=(v,bk,...k)=>{const same=view===v;view=v;back=bk;if(bk&&!history.state?.in)try{history.pushState({in:1},'')}catch{}
 const says=$('p',{id:'note',role:'status',textContent:note}),top=v==='home';m.replaceChildren(...[top?says:'',bk?$('button',{type:'button',className:'back',textContent:'← Back',onclick:()=>{if(!busy)bk()}}):'',...k,top?'':says].filter(x=>x!=null&&x!==''));note='';if(!same){scrollTo(0,0);m.focus({preventScroll:true})}}
addEventListener('popstate',()=>{if(busy||!back)return;back()})
const tell=t=>{const n=document.getElementById('note');if(n)n.textContent=t}
const free=()=>m.querySelectorAll('button,input,textarea').forEach(b=>b.disabled=false)
async function work(f,msg='One moment.'){if(busy)return;busy=true;m.querySelectorAll('button,input,textarea').forEach(b=>b.disabled=true);tell(msg);await new Promise(r=>setTimeout(r,30));try{await f()}catch(e){free();tell(e.message==='NO_DEVICE_KEY'?'This browser has lost its half of your lock, so it cannot sign for you any more.':'That did not work. Please try again.')}finally{busy=false}}

// ── What this browser keeps. One change at a time, even with two tabs open. ──
const KEY='at1c-ask/v2',load=()=>{try{return JSON.parse(localStorage.getItem(KEY))}catch{return null}},keep=()=>localStorage.setItem(KEY,JSON.stringify(S))
let S=load()
const lockd=f=>navigator.locks?navigator.locks.request(KEY,f):f()
const change=f=>lockd(async()=>{S=load()||S;const r=await f(S);keep();return r})
const person=id=>S.people.find(p=>p.id===id)
const db=(mode,f)=>new Promise((ok,no)=>{const r=indexedDB.open('at1c-ask',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onerror=()=>no(r.error);r.onsuccess=()=>{const t=r.result.transaction('k',mode),q=f(t.objectStore('k'));t.oncomplete=()=>{r.result.close();ok(q.result)};t.onerror=t.onabort=()=>no(t.error)}})
/** A key this browser will use but never hand over. Some private windows cannot keep one. */
async function deviceKey(make){try{const had=await db('readonly',s=>s.get('device'));if(had||!make)return had||null;const k=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);await db('readwrite',s=>s.put(k,'device'));return await db('readonly',s=>s.get('device'))||null}catch{return null}}
/** Starts keeping things here: an everyday key, and nothing asked of anybody. */
async function begin(name,kept){if(S)return;const k=C.keyFrom(C.rnd(32)),lock=await C.lockKey(k.seed,'',await deviceKey(true));S={name,pub:k.pub,id:k.id,lock,big:null,always:false,kept,people:[],invites:[],waiting:[],asked:[],outbox:[],chain:[]};keep();if(!load())throw new Error('kept nothing')}

// ── The sorting station ──
const STATION='./at1c-station.php'
async function station(q){const r=await fetch(STATION,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(q),credentials:'omit',referrerPolicy:'no-referrer'}),o=await r.json();if(!o.ok)throw new Error(o.why||'station');return o}
const post=(st,p,o)=>{st.outbox.push({to:p.box,parcel:C.seal(C.un(p.out),{...o,n:++p.sent})})}
let going=null
/** Sends what is waiting, then collects. Nothing is deleted at the station until it is safely kept here. */
const sync=()=>going||(going=(async()=>{if(!S)return false;let moved=false;try{
  moved=await change(async st=>{let mv=false
   while(st.outbox.length){await station({do:'drop',...st.outbox[0]});st.outbox.shift()}
   const boxes=[...st.invites.map(i=>({k:i.box,i})),...st.people.filter(p=>!p.gone).map(p=>({k:p.mybox,p}))];if(!boxes.length)return false
   const got=(await station({do:'collect',keys:boxes.map(b=>b.k)})).parcels,done={}
   for(const g of got){let b=boxes[g.box];if(!b)continue;if(b.i&&!st.invites.includes(b.i)){const p=st.people.find(q=>q.mybox===b.k);if(!p)continue;b={k:b.k,p}}(done[b.k]=done[b.k]||[]).push(g.id);try{if(take(st,b,g.parcel))mv=true}catch{}}
   while(st.outbox.length){keep();await station({do:'drop',...st.outbox[0]});st.outbox.shift()}
   keep();for(const[key,ids]of Object.entries(done))await station({do:'done',key,ids});return mv});reach=true}catch{reach=false}return moved})().finally(()=>{going=null}))
/** Somebody new, or somebody known who came by a new link: a new link always starts unchecked. */
const meet=(st,p)=>{st.people=st.people.filter(x=>x.id!==p.id);const q={...p,sent:0,got:0,since:new Date().toISOString(),checked:null,big:null,check:null};st.people.push(q);return q}
function take(st,b,parcel){
 if(b.i){const p=C.readAnswer(b.i,parcel);if(!p||p.key===st.pub)return false;const q=meet(st,p);st.invites=st.invites.filter(x=>x!==b.i);st.asked.push({r:C.first(b.i.card,q.id),name:q.name,when:b.i.when});return true}
 const p=b.p,o=C.open(C.un(p.in),parcel);if(!o||!Number.isInteger(o.n)||o.n<=p.got)return false;if(o.n>p.got+1)p.missing=true;p.got=o.n
 if(o.t==='ask'&&C.requestOk(o.r,p.id,st.id)&&!st.waiting.some(w=>w.r.id===o.r.id)){st.waiting.push({r:o.r,from:p.id});return true}
 if(o.t==='answer'){const a=st.asked.find(x=>x.r.id===o.id&&x.r.to===p.id&&!x.answer);if(!a)return false;const y=C.answered(a.r,a.r.big?p.checked&&p.big:p.key,o);if(!y)return false;Object.assign(a,{answer:y,fresh:true,checked:!!p.checked});return true}
 if(o.t==='bye'){p.gone=true;return true}
 return checking(st,p,o)}

// ── The check. The one who starts commits first. The other answers only when the human presses the button, once for each start. ──
const settle=p=>{const c=p.check;if(c&&c.mine&&c.theirs){p.checked=new Date().toISOString();p.big=c.big;p.check=null}}
function reply(st,p){const c=p.check;c.n=C.b64(C.rnd(32));c.pressed=true;post(st,p,{t:'c2',part:c.n,big:st.big.pub})}
function checking(st,p,o){const c=p.check
 if(o.t==='c1'&&typeof o.promise==='string'&&C.bigOk(o.big)){if(c&&c.first&&!c.pics){if(st.id<p.id)return false;p.check={promise:o.promise,big:o.big};reply(st,p);return true}p.check={promise:o.promise,big:o.big};return true}
 if(!c)return false
 if(o.t==='c2'&&c.first&&!c.pics&&C.nonceOk(o.part)&&C.bigOk(o.big)){c.big=o.big;c.pics=C.pictures(p,st.big.pub,o.big,c.n,o.part);post(st,p,{t:'c3',part:c.n});return true}
 if(o.t==='c3'&&!c.first&&c.pressed&&!c.pics&&C.nonceOk(o.part)){if(C.promise(p,c.big,o.part)!==c.promise){p.check={bad:true};return true}c.pics=C.pictures(p,c.big,st.big.pub,o.part,c.n);return true}
 if(o.t==='joined'&&c.pics&&!c.theirs&&C.joinOk(st,p,c.big,o)){c.theirs=true;settle(p);return true}
 return false}

// ── Six digits, only for what matters ──
function six(label,then){const l=Array.from({length:6},(_,i)=>$('input',{type:'text',inputMode:'numeric',autocomplete:'off',maxLength:6,'aria-label':`${label}, digit ${i+1} of 6`,
  oninput(){const d=this.value.replace(/\D/g,'');this.value=d.slice(0,1);if(d.length>1)[...d].slice(0,6-i).forEach((c,j)=>{l[i+j].value=c});const n=l.findIndex(x=>!x.value);if(n<0)then(l.map(x=>x.value).join(''),()=>{l.forEach(x=>{x.value='';x.disabled=false});l[0].focus()});else if(d)l[n].focus()},
  onkeydown(e){if(e.key==='Backspace'&&!this.value&&i)l[i-1].focus()}}));setTimeout(()=>l[0].focus(),30);return $('div',{className:'six'},...l)}
/** Asks for the code, then hands over the key it opens. Wrong tries slow down. */
function code(what,lock,f,bk){show('code',bk,H('Your code, please'),P(what),six('Your code',(d,again)=>work(async()=>{const wait=(S.wrong||0)>=5?S.until-Date.now():0;if(wait>0){tell(`Too many wrong tries. Please wait ${Math.ceil(wait/1000)} seconds.`);again();return}
  const k=await C.unlockKey(lock(),d,await deviceKey());if(!k){await change(st=>{st.wrong=(st.wrong||0)+1;st.until=Date.now()+30000*2**Math.max(0,st.wrong-5)});tell('That is not your code. Please try again.');free();again();return}
  await change(st=>{st.wrong=0});await f(k,d)},'Checking.')))}
let hot=null
/** The key for what matters. Made the first time it is needed; ready for five minutes while a check is going on. */
function withBig(what,f,bk){if(hot&&hot.until>Date.now())return work(()=>f(hot.k));const go=async(k,d)=>{hot={k,until:Date.now()+300000};await f(k,d)};S.big?code(what,()=>S.big.lock,go,bk):choose(go,bk)}
function choose(f,bk,one){show(one?'choose2':'choose',one?()=>choose(f,bk):bk,H(one?'Once more':'Make sure only you can say yes'),P(one?'Type the same code again.':'Make up a 6-digit code, like the one that opens your phone. It is asked for only when something matters, such as money.'),one?'':P('It is not a phone number or a bank card number. Nobody from AT1C will ever ask you for it.'),one?'':P('This is practice, so please do not use a code that opens something real.'),six(one?'The same code':'New code',(d,again)=>{
  if(!one){if(/^(\d)\1{5}$/.test(d)||'01234567890 09876543210'.includes(d)){tell('That one is easy to guess. Please make up another.');again();return}choose(f,bk,d);return}
  if(d!==one){note='Those were different. Please choose again.';choose(f,bk);return}
  work(async()=>{const k=C.keyFrom(C.rnd(32)),lock=await C.lockKey(k.seed,d,await deviceKey(true));await change(st=>{st.big={pub:k.pub,lock}});await f(k,d)},'Locking it. This takes a few seconds.')}))}
/** The everyday key: no code, unless you asked for one every time. */
const withSmall=(what,f,bk)=>S.always?code(what,()=>S.lock,f,bk):work(async()=>f(await C.unlockKey(S.lock,'',await deviceKey())))

// ── Somebody nobody has asked anything yet ──
const practice=()=>$('details',{},$('summary',{textContent:'Practice version. How does it work?'}),P('Each question is locked on the asker’s device and opened on yours. A sorting station passes it on, then deletes it. It cannot open it. It can see that something came, when, and from which internet address.'),P('Please do not use this for anything real yet. It has not had an outside review. What you keep stays in this browser only, so clearing the browser removes it. Anyone who can use this browser can read it and give small answers. What matters needs your code.'))
function start(){show('start',null,H('Could somebody say yes in your name?'),P('A voice can be copied. So can a signature. AT1C lets people ask you, lets you answer, and shows who really said yes.'),row(B('Show me',demo,true),B('Ask somebody a question',()=>ask(null))),P('Free. No sign-up, no phone number, no card.','small'),practice())}
function demo(){const b=start;show('demo1',b,H('You get a call'),P('It sounds just like your daughter. She has lost her purse and needs £500 now.'),P('Is it her?'),yn(B('Yes, it is her',()=>two('It might be. But a copied voice can sound just like her.'),true),B('I cannot tell',()=>two('Nobody can. A copied voice can sound just like her.'))))
 function two(t){show('demo2',demo,H(t),P('So you say: “Ask me on AT1C.” If a stranger is calling, this is what you see:'),card($('b',{textContent:'“Your daughter” asks: send me £500?'}),P('✗ Not checked. You have never checked this person.','mark')),P('And if it really is her:'),card($('b',{textContent:'Your daughter asks: send me £500?'}),P('✓ Checked. You both saw the same pictures on a call last month.','mark')),row(B('How do I set that up?',three,true)))}
 function three(){show('demo3',()=>two('Nobody can tell by voice.'),H('Start with one person you trust'),P('1. Send them a small question. They tap yes or no.'),P('2. On a call, check that you both see the same four pictures. You do this once.'),P('3. From then on, you can tell when it is them.'),row(B('Ask somebody a question',()=>ask(null),true)),P('Free. No sign-up, no phone number, no card.','small'))}}

// ── Home ──
const longDay=d=>new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',hour:'2-digit',minute:'2-digit'}).format(new Date(d)),day=d=>new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',year:'numeric'}).format(new Date(d))
const item=(t,sub,f)=>$('button',{type:'button',className:'wait',onclick:f},$('b',{textContent:t}),sub),mark=p=>p.gone?'Did not stay. Send a new link to ask again.':p.checked?`✓ Checked on ${day(p.checked)}`:'Not checked yet'
function home(){if(!S)return start();if(!S.kept)return offer();const h=new Date().getHours(),g=h<12?'Good morning':h<18?'Good afternoon':'Good evening',calls=S.people.filter(p=>p.check&&!p.checked),fresh=S.asked.filter(a=>a.fresh),n=S.waiting.length+fresh.length+calls.length;document.title=(n?`(${n}) `:'')+'AT1C'
 show('home',null,H(`${g}, ${S.name}`),P(n?n===1?'One thing is waiting for you.':`${n} things are waiting for you.`:'Nothing is waiting. Enjoy your day.'),reach?'':P('No connection just now. Nothing is lost, and this page keeps trying.'),
  ...S.waiting.map(w=>item(`${person(w.from)?.name} asks: ${w.r.what}`,'Read it, then say yes or no',()=>look(w.r.id))),
  ...calls.map(p=>item(p.check.bad?`The check with ${p.name} went wrong`:p.check.first||p.check.pressed?`You are checking with ${p.name}`:`${p.name} wants to check it is really you`,'One call, once',()=>check(p.id))),
  ...fresh.map(a=>item(`${a.name} said ${a.answer}`,a.r.what,()=>answer(a.r.id))),
  ...S.invites.map(i=>item(`Waiting for ${i.card.to}`,i.card.ask.what,()=>sent(i.s))),
  row(B('Ask somebody a question',()=>ask(null),true)),
  H2('People you know here'),S.people.length?'':P('Nobody yet. People appear here once they have answered you, or asked you.'),...S.people.map(p=>item(p.name,mark(p),()=>friend(p.id))),
  H2('Your answers'),C.chainOk(S.chain)?'':P('Something in this list has been altered.'),S.chain.length?$('ol',{},...[...S.chain].reverse().map(c=>$('li',{},c.said,$('small',{textContent:longDay(c.when)})))):P('What you say yes or no to is kept here.'),
  H2('More you can do'),$('a',{className:'wait',href:'./AT1C-Royalty-practice.html',target:'_blank',rel:'noopener'},$('b',{textContent:'Be paid for what you made'}),'Songs, books, ideas: a share for you, for as long as you agree. Practice.'),$('a',{className:'wait',href:'./Keys-of-Life.html',target:'_blank',rel:'noopener'},$('b',{textContent:'Help your family know what to do'}),'If you are ill, and after you are gone. Keys of Life.'),
  $('details',{},$('summary',{textContent:'Settings'}),P(S.always?'Your code is asked for every time you say yes.':'Your code is asked for only when something matters, such as money.'),row(B(S.always?'Ask only when it matters':'Ask for my code every time',always)),P('Your name, as others see it: '+S.name),row(B('Change my name',rename),B('Remove everything from this browser',leaving))),practice())}
function always(){const on=!S.always;withFresh('To change this setting.',async(k,d)=>{const dk=await deviceKey(),small=await C.unlockKey(S.lock,d,dk);const lock=await C.lockKey(small.seed,on?d:'',dk);await change(st=>{st.lock=lock;st.always=on});hot=null;busy=false;note=on?'Done. Your code is now asked for every time.':'Done. Your code is asked for only when it matters.';home()},home)}
const withFresh=(what,f,bk)=>{hot=null;withBig(what,f,bk)}
function rename(){const[l,i]=field('Your name, as others see it',{maxLength:60,value:S.name});show('rename',home,H('Change your name'),form('Save',()=>{const n=clean(i);if(!n||!C.text(n,60))return tell('Please type a name.');work(async()=>{await change(st=>{st.name=n});busy=false;home()})},l,i),P('People you already know keep seeing the name they have.'))}
function leaving(){show('leaving',home,H('Remove everything?'),P('Your answers, the people you know and your keys are removed from this browser. This cannot be undone.'),yn(B('Remove it all',()=>leave(true),true),B('Keep it',home)))}
/** Tells the people here, then forgets. */
const leave=all=>work(async()=>{await change(st=>{for(const p of st.people)if(!p.gone)post(st,p,{t:'bye'})});await sync();if(!reach){note='No connection just now, so your answer is still on its way. Please leave this page open a moment.';busy=false;return all?home():offer()}
 await lockd(async()=>{localStorage.removeItem(KEY);S=null});try{await db('readwrite',s=>s.delete('device'))}catch{}busy=false;document.title='AT1C';show('bye',null,H('All done'),P(all?'Everything has been removed from this browser.':'Your answer is with them. Nothing is kept here. You can close this page.'),row(B('What is AT1C?',start)))})

// ── Asking ──
const field=(label,p={},area)=>{const id='f'+label.replace(/\W/g,''),i=$(area?'textarea':'input',{autocomplete:'off',id,...p});return[$('label',{htmlFor:id,textContent:label}),i]},tick=label=>{const i=$('input',{type:'checkbox'});return[$('label',{className:'tick'},i,label),i]},clean=x=>x.value.trim().replace(/\s+/g,' ')
const form=(go,f,...k)=>$('form',{onsubmit(e){e.preventDefault();if(!busy)f()}},...k,row($('button',{className:'go',textContent:go})))
const MONEY='This looks like it is about money, or something else that matters. Those wait until you have checked each other. Start with something small, like “Tea on Saturday?”'
/** A question to somebody new travels inside the link. To somebody known, it goes straight to them. */
function ask(id){const p=id&&person(id),[l0,w]=field('Who are you asking?',{maxLength:60}),[l1,a]=field('Your question',{maxLength:140,placeholder:'Tea on Saturday?'}),[l2,b]=field('Anything they should know (if you like)',{rows:2,maxLength:400},true),[l3,me]=field('Your name, so they know who is asking',{maxLength:60}),[l4,pv]=tick('Private: keep the question out of the message I send'),[l5,bg]=tick('This matters: money, an agreement, or something private')
 show('ask',()=>id?friend(id):home(),H(p?`Ask ${p.name}`:'Ask somebody a question'),P('They answer yes or no.'),form(p?'Send it':'Make the message',()=>{const to=clean(w),t=clean(a),y=clean(b),n=S?S.name:clean(me)
  if(!p&&(!to||!C.text(to,60)))return tell('Who are you asking? A first name will do.');if(!t)return tell('Please write your question.');if(!n||!C.text(n,60))return tell('Please type your name.');if(!C.text(t,140)||!C.text(y,400))return tell('Please use plain words.')
  if(!p&&C.looksBig(t+' '+y))return tell(MONEY)
  if(p)return work(async()=>{let big;await change(st=>{const q=st.people.find(x=>x.id===id),r=C.request(st,q,t,y,bg.checked);big=r.big;st.asked.push({r,name:q.name,when:new Date().toISOString()});post(st,q,{t:'ask',r})});await sync();busy=false;note=!reach?'It will be sent when there is a connection.':big&&!p.checked?`Sent. This one matters, so ${p.name} will be asked to check with you first. A call is the quickest way.`:`Sent. The answer comes here.`;home()})
  work(async()=>{await begin(n,true);const v=C.invite(S,to,t,y);await change(st=>{st.kept=true;st.invites.push({...v.keep,priv:pv.checked,when:new Date().toISOString()});st.outbox.push(v.drop)});await sync();busy=false;sent(v.s)})},
  ...(p?[]:[l0,w]),l1,a,l2,b,...(S?[]:[l3,me]),...(p?[l5]:[l4])));(p?a:w).focus()}
function sent(s){const v=S.invites.find(x=>x.s===s);if(!v)return home();const c=v.card,url=location.href.split('#')[0]+'#q.'+s,msg=`Hi ${c.to}, it's ${c.name}. ${v.priv?'I have a question for you, just between us. Tap to read it and':`“${c.ask.what}” Tap to`} say yes or no. No sign-up, no phone number, no card: ${url}`
 const copy=async()=>{let ok=true;try{await navigator.clipboard.writeText(msg)}catch{const a=$('textarea',{value:msg});document.body.append(a);a.select();try{ok=document.execCommand('copy')}catch{ok=false}a.remove()}tell(ok?`✓ Copied. Paste it into a message to ${c.to}.`:'Your browser did not allow it. Please select the message and copy it.')}
 show('sent:'+s,home,H(`Send this to ${c.to}`),card(P(msg,'linkbox')),reach?'':P('No connection just now. Please leave this page open until there is, then send it.'),row(B('Copy the message',copy,true)),P(`Send it any way you like. When ${c.to} answers, it shows here by itself. The link works for one answer.`),row(B('Take it back',()=>work(async()=>{await change(st=>{st.invites=st.invites.filter(x=>x.s!==s)});try{const key=C.inviteBox(s);await station({do:'collect',keys:[key]}).then(o=>station({do:'done',key,ids:o.parcels.map(p=>p.id)}))}catch{}busy=false;note='Taken back. The link no longer works.';home()}))))}

// ── Somebody opened a link: the question comes first ──
function opened(){const s=arrived;show('opening',null,P('Opening your question.'));work(async()=>{const key=C.inviteBox(s);let got;try{got=(await station({do:'collect',keys:[key]})).parcels}catch{busy=false;show('noline',null,H('No connection just now'),P('Your question is safe. Please try again in a moment.'),row(B('Try again',opened,true)));return}
  const g=got.map(x=>[x,C.readInvite(s,x.parcel)]).find(x=>x[1]);busy=false
  if(!g){arrived=null;show('ended',null,H('This question has ended'),P('It has already been answered, taken back, or is too old. If it was not you who answered it, tell the person who sent it.'),row(B('What is AT1C?',S?home:start)));return}
  const c=g[1],big=C.looksBig(c.ask.what+' '+c.ask.why);if(S&&c.key===S.pub){arrived=null;note='That is your own question. Send the message to somebody else.';home();return}
  const say=yes=>work(async()=>{const send=async k=>{await change(async st=>{const a=C.answerInvite(st,s,c),q=meet(st,a.person),r=C.first(c,st.id);st.outbox.push(a.drop);post(st,q,yes?await C.yes(k,r,C.head(st.chain)):C.no(r));st.chain=C.link(st.chain,`You said ${yes?'yes':'no'} to ${c.name}: ${c.ask.what}`,C.hash(r))});try{await station({do:'done',key,ids:got.map(x=>x.id)})}catch{}arrived=null;await sync();busy=false;S.kept?(note=`${c.name} has your ${yes?'yes':'no'}.`,home()):yes?offer():offer(true)}
    const old=!!S;await begin(c.to,false);if(yes&&old&&S.always){busy=false;code(`You are saying yes to: ${c.ask.what}`,()=>S.lock,send,opened);return}await send(yes?await C.unlockKey(S.lock,'',await deviceKey()):null)},'Sending your answer.')
  show('question',null,P(`${c.name} asks you`,'who'),H(c.ask.what),c.ask.why?P(`“${c.ask.why}”`):'',big?P('This looks like it is about money. Please do not agree to that from a link. Call them first, on a number you already have.','mark'):'',yn(big?'':B('Yes',()=>say(true),true),B('No',()=>say(false))),row(B('Not now',()=>show('later',opened,H('No hurry'),P('Your link still works. Open it again when it suits you.')))),P(`You are seeing this because ${c.name} sent you a link. No sign-up, no phone number, no card.`,'small'))},'')}
/** After the first answer, and never before it. */
function offer(no){const p=S.people.at(-1),nm=p?p.name:'They';show('offer',null,H(no?`${nm} has your no`:`✓ ${nm} has your answer`),P(no?'You do not have to say why. That is all. You can close this page.':'It is signed, so any change to it would show. That is all. You can close this page.'),reach?'':P('No connection just now. Your answer goes by itself if you leave this page open a moment.'),
 card($('b',{textContent:'Next time, know who is really asking'}),P('People can copy a voice, a photo or a message. Keep this page, and you can check who is asking before you say yes to anything that matters.'),P('Free. No phone number, no email.')),row(B('Yes, keep this for me',()=>work(async()=>{await change(st=>{st.kept=true});busy=false;note='Kept in this browser. To come back, save this page as a bookmark.';home()}),true),B('No thanks, finish',()=>leave(false))))}

// ── People ──
function friend(id){const p=person(id);if(!p)return home();const l=S.asked.filter(a=>a.r.to===id).slice().reverse();show('friend:'+id,home,H(p.name),P(mark(p)),p.missing?P('A message between you went missing. Ask them if they are waiting for something.'):'',p.gone?row(B('Ask with a new link',()=>ask(null),true)):row(B(`Ask ${p.name} a question`,()=>ask(id),true),p.checked?'':B(`Check it is really ${p.name}`,()=>check(id))),p.checked||p.gone?'':P(`Until you check, all you know is that this person ${S.asked.some(a=>a.r.to===id)?'opened your link':'calls themselves '+p.name}.`),
  l.length?H2('What you have asked'):'',...l.map(a=>item(a.r.what,a.answer?`${p.name} said ${a.answer}`:'Not answered yet',()=>answer(a.r.id))),
  $('details',{},$('summary',{textContent:`Remove ${p.name}`}),P(`${p.name} can no longer ask you anything, and is not told. Your past answers stay.`),row(B('Remove',()=>work(async()=>{await change(st=>drop(st,id,`You removed ${p.name}`));busy=false;home()})))))}
const drop=(st,id,said)=>{st.people=st.people.filter(x=>x.id!==id);st.waiting=st.waiting.filter(w=>w.from!==id);st.chain=C.link(st.chain,said,'')}
let after=null
function check(id){const p=person(id);if(!p)return home();if(p.checked){const f=after?.id===id?after.f:null;after=null;show('checked:'+id,home,H(`✓ It is really ${p.name}`),P(`You will not need to do this again. From now on you can both ask about things that matter.`),row(B(f?'Back to the question':'Done',()=>f?f():home(),true)));return}
 const c=p.check,v='check:'+id,nm=p.name
 if(c&&c.bad)return show(v,home,H('Stopped'),P(`The check with ${nm} did not add up. Nothing was agreed. You can start again on a new call.`),row(B('Start again',()=>work(async()=>{await change(st=>{st.people.find(x=>x.id===id).check=null});busy=false;check(id)}),true)))
 if(c&&c.pics&&c.mine)return show(v,home,H(`Waiting for ${nm}`),P(`You said the pictures are the same. ${nm} has to press the button too.`))
 if(c&&c.pics)return show(v,home,H(`Do you and ${nm} see the same?`),$('div',{className:'pics'},...c.pics.map(x=>{const[e,w]=x.split(' ');return $('div',{},$('span',{textContent:e,'aria-hidden':'true'}),w)})),P(`Say them aloud to each other, in this order. The same four mean that nobody is pretending to be ${nm}.`),
  yn(B('The same',()=>withBig(`You are saying it is really ${nm}.`,async k=>{await change(async st=>{const q=st.people.find(x=>x.id===id);if(!q.check?.pics||q.check.mine||k.pub!==st.big.pub)return;post(st,q,await C.join(k,q));q.check.mine=true;st.chain=C.link(st.chain,`You checked that it is really ${nm}`,q.meeting);settle(q)});await sync();busy=false;check(id)},()=>check(id)),true),B('Different',()=>work(async()=>{await change(st=>drop(st,id,`You stopped: the pictures with ${nm} were different`));busy=false;show('stopped',home,H('Stopped. You did the right thing'),P(`Somebody may be pretending to be ${nm}. Nothing was agreed. Tell ${nm}, and start again with a new link.`),row(B('Done',home,true)))}))))
 if(c&&(c.first||c.pressed))return show(v,home,H(`Stay on the call`),P(`Ask ${nm} to open AT1C and press “I am on the call”. The pictures then appear here by themselves.`),row(B('Start again',()=>work(async()=>{await change(st=>{st.people.find(x=>x.id===id).check=null});busy=false;check(id)}))))
 show(v,home,H(`Call ${nm} now`),P(`Use a number you already have. You will both see four pictures. If they are the same, it is really ${nm}. You do this once.`),row(B('I am on the call',()=>withBig('To check with '+nm+'.',async()=>{await change(st=>{const q=st.people.find(x=>x.id===id);if(q.check&&q.check.promise&&!q.check.pressed)reply(st,q);else if(!q.check){const n=C.b64(C.rnd(32));q.check={first:true,n};post(st,q,{t:'c1',promise:C.promise(q,st.big.pub,n),big:st.big.pub})}});await sync();busy=false;check(id)},()=>check(id)),true),B('Not now',home)))}

// ── Answering ──
function look(rid){const w=S.waiting.find(x=>x.r.id===rid),p=w&&person(w.from);if(!p)return home();const r=w.r,big=r.big||C.looksBig(r.what+' '+r.why)
 const finish=async(st,o,yes)=>{const q=st.people.find(x=>x.id===p.id);post(st,q,o);st.waiting=st.waiting.filter(x=>x.r.id!==rid);st.chain=C.link(st.chain,`You said ${yes?'yes':'no'} to ${p.name}: ${r.what}`,C.hash(r))},done=async t=>{await sync();busy=false;note=t;home()}
 const sign=async k=>{await change(async st=>{if(st.waiting.some(x=>x.r.id===rid))await finish(st,await C.yes(k,r,C.head(st.chain)),true)});await done(`${p.name} has your yes.`)},what=`You are saying yes to: ${r.what}`
 show('look:'+rid,home,P(`${p.name} asks you`,'who'),H(r.what),r.why?P(`“${r.why}”`):'',P(mark(p),'mark'),
  big&&!p.checked?P(`This one matters. Before you can say yes, make sure it is really ${p.name}.`):big?P('This one matters, so your yes needs your code.'):'',
  yn(big&&!p.checked?B(`Check it is really ${p.name}`,()=>{after={id:p.id,f:()=>look(rid)};check(p.id)},true):B('Yes',()=>big?withFresh(what,sign,()=>look(rid)):withSmall(what,sign,()=>look(rid)),true),B('No',()=>work(async()=>{await change(st=>finish(st,C.no(r),false));await done(`${p.name} has your no.`)}))),row(B('Not now',home)))}
function answer(rid){const a=S.asked.find(x=>x.r.id===rid);if(!a)return home();if(a.fresh)change(st=>{const x=st.asked.find(y=>y.r.id===rid);if(x)delete x.fresh})
 const p=person(a.r.to);show('answer:'+rid,home,H(a.answer?`${a.name} said ${a.answer}`:'Not answered yet'),card($('b',{textContent:a.r.what}),a.r.why?P(a.r.why):'',P('You asked on '+longDay(a.when))),a.answer==='yes'?P(a.checked?`✓ Signed by ${a.name}, whom you have checked.`:`Not checked yet. Whoever opened your link said yes. For tea that is plenty. For anything that matters, check it is really ${a.name} first.`,'mark'):'',row(B('Done',home,true),a.answer&&p&&!p.checked&&!p.gone?B(`Check it is really ${a.name}`,()=>check(p.id)):''))}

// ── Going ──
const link=/^#q\.([A-Za-z0-9_-]+)$/
function fromLink(){const h=location.hash,x=link.exec(h);if(!h)return;try{history.replaceState(null,'',location.href.split('#')[0])}catch{}if(!x){note=/^#[qc]\./.test(h)?'That link is not complete, or is from an older version. Please ask for a new one.':'';return}if(!C.isInvite(x[1])){note='That link is not complete. Please ask for a new one, or copy the whole of it.';return}arrived=x[1]}
function go(){fromLink();if(arrived)opened();else{home();if(S)sync().then(x=>{if((x||!reach)&&view==='home')home()})}}
addEventListener('hashchange',()=>{if(!busy&&location.hash)go()})
// While the page is in front, look for new things. Quicker while somebody is expected.
let last=0;setInterval(async()=>{if(document.hidden||busy||!S)return;const quick=S.invites.length||S.people.some(p=>p.check),d=Date.now();if(d-last<(quick?3000:6000))return;last=d;const was=reach,x=await sync();if(busy||!S)return;if((x||was!==reach)&&(view==='home'||view==='offer'))home();else if(x){const id=view.slice(view.indexOf(':')+1);if(view.startsWith('check:'))check(id);else if(view.startsWith('sent:')&&!S.invites.some(i=>i.s===id)){const a=S.asked.filter(a=>a.fresh).at(-1);a?answer(a.r.id):home()}}},1000)
addEventListener('storage',e=>{if(e.key===KEY&&!busy){S=load();if(view==='home')home()}})
go()
