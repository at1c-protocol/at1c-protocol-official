/*! AT1C door, practice version. MIT licence, https://github.com/at1c-protocol/at1c-protocol-official
 * Includes @noble/hashes, @noble/ciphers, @noble/curves and @noble/post-quantum, MIT licence, (c) Paul Miller (https://paulmillr.com). */
import * as C from './circle.mjs'
const m=document.getElementById('m'),$=(t,p={},...k)=>{const e=document.createElement(t);for(const[a,v]of Object.entries(p))a in e?e[a]=v:e.setAttribute(a,v);e.append(...k.filter(x=>x!=null&&x!==''));return e},P=(t,c='')=>$('p',{className:c,textContent:t}),H=t=>$('h1',{textContent:t}),H2=t=>$('h2',{textContent:t}),B=(t,f,go)=>$('button',{type:'button',className:go?'go':'',textContent:t,onclick:f}),row=(...k)=>$('div',{className:'row'},...k),yn=(...k)=>$('div',{className:'row yn'},...k),card=(...k)=>$('div',{className:'card'},...k)
const facts=l=>card($('dl',{},...l.filter(x=>x[1]).flatMap(([a,b])=>[$('dt',{textContent:a}),$('dd',{textContent:b})])))
let view='',note='',busy=false,arrived=null,reach=true
const show=(v,...k)=>{const same=view===v;view=v;m.replaceChildren(...k.filter(x=>x!=null&&x!==''),$('p',{id:'note',role:'status',textContent:note}));note='';if(!same){scrollTo(0,0);m.focus({preventScroll:true})}}
const tell=t=>{const n=document.getElementById('note');if(n)n.textContent=t}
async function work(f,msg='One moment.'){if(busy)return;busy=true;m.querySelectorAll('button,input,textarea').forEach(b=>b.disabled=true);tell(msg);await new Promise(r=>setTimeout(r,30));try{await f()}catch(e){m.querySelectorAll('button,input,textarea').forEach(b=>b.disabled=false);tell(e.message==='NO_DEVICE_KEY'?'This browser has lost its half of your lock, so your door cannot sign here any more.':'That did not work. Please try again.')}finally{busy=false}}

// ── What this browser keeps. One change at a time, even with two tabs open. ──
const KEY='at1c-door/v1',load=()=>{try{return JSON.parse(localStorage.getItem(KEY))}catch{return null}}
let S=load()
const lockd=f=>navigator.locks?navigator.locks.request(KEY,f):f()
const change=f=>lockd(async()=>{S=load()||S;const r=await f(S);localStorage.setItem(KEY,JSON.stringify(S));return r})
const person=id=>S.people.find(p=>p.id===id)
const db=(mode,f)=>new Promise((ok,no)=>{const r=indexedDB.open('at1c-door',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onerror=()=>no(r.error);r.onsuccess=()=>{const t=r.result.transaction('k',mode),q=f(t.objectStore('k'));t.oncomplete=()=>{r.result.close();ok(q.result)};t.onerror=t.onabort=()=>no(t.error)}})
/** A key this browser will use but never hand over. Some private windows cannot keep one; then the six digits stand alone. */
async function deviceKey(make){try{if(make){const k=await crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']);await db('readwrite',s=>s.put(k,'device'));return await db('readonly',s=>s.get('device'))||null}return await db('readonly',s=>s.get('device'))||null}catch{return null}}

// ── The sorting station ──
const STATION='./at1c-station.php'
async function station(q){const r=await fetch(STATION,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(q),credentials:'omit',referrerPolicy:'no-referrer'}),o=await r.json();if(!o.ok)throw new Error(o.why||'station');return o}
const post=(st,p,o)=>{st.outbox.push({to:p.box,parcel:C.seal(C.un(p.out),{...o,n:++p.sent})})}
let going=null
/** Sends what is waiting, then collects. Nothing is deleted at the station until it is safely kept here. */
const sync=()=>going||(going=(async()=>{if(!S||!S.pub)return false;let moved=false;try{
  moved=await change(async st=>{let mv=false
   while(st.outbox.length){await station({do:'drop',...st.outbox[0]});st.outbox.shift()}
   const boxes=[...st.invites.map(i=>({k:i.box,i})),...st.people.map(p=>({k:p.mybox,p}))];if(!boxes.length)return false
   const got=(await station({do:'collect',keys:boxes.map(b=>b.k)})).parcels,done={}
   for(const g of got){let b=boxes[g.box];if(!b)continue;if(b.i&&!st.invites.includes(b.i)){const p=st.people.find(q=>q.mybox===b.k);if(!p)continue;b={k:b.k,p}}(done[b.k]=done[b.k]||[]).push(g.id);try{if(take(st,b,g.parcel))mv=true}catch{}}
   localStorage.setItem(KEY,JSON.stringify(st));for(const[key,ids]of Object.entries(done))await station({do:'done',key,ids});return mv});reach=true}catch{reach=false}return moved})().finally(()=>{going=null}))
function take(st,b,parcel){
 if(b.i){const p=C.readAnswer(b.i,parcel);if(!p||st.people.some(x=>x.key===p.key))return false;st.invites=st.invites.filter(x=>x!==b.i);st.people.push({...p,sent:0,got:0,state:'meet',mine:false,theirs:null});return true}
 const p=b.p,o=C.open(C.un(p.in),parcel);if(!o||!Number.isInteger(o.n)||o.n<=p.got)return false;if(o.n>p.got+1)p.missing=true;p.got=o.n
 if(o.t==='joined'&&p.state==='meet'){if(!C.joinOk(st,p,o))return false;p.theirs=o.proof;settle(st,p);return true}
 if(p.state!=='on')return false
 if(o.t==='ask'&&C.requestOk(o.r,p.id,st.id)&&!st.waiting.some(w=>w.r.id===o.r.id)){st.waiting.push({r:o.r,from:p.id,when:new Date().toISOString()});return true}
 if(o.t==='answer'){const a=st.asked.find(x=>x.r.id===o.id&&x.r.to===p.id&&!x.answer);if(!a)return false;const y=C.answered(a.r,p.key,o);if(!y)return false;a.answer=y;a.proof=o.proof;a.chain=o.chain;a.fresh=true;return true}
 return false}
function settle(st,p){if(p.mine&&p.theirs&&p.state==='meet'){p.state='on';p.since=new Date().toISOString()}}

// ── Six digits ──
function six(label,then){const l=Array.from({length:6},(_,i)=>$('input',{type:'text',inputMode:'numeric',autocomplete:'off',maxLength:6,'aria-label':`${label}, digit ${i+1} of 6`,
  oninput(){const d=this.value.replace(/\D/g,'');this.value=d.slice(0,1);if(d.length>1)[...d].slice(0,6-i).forEach((c,j)=>{l[i+j].value=c});const n=l.findIndex(x=>!x.value);if(n<0)then(l.map(x=>x.value).join(''),()=>{l.forEach(x=>{x.value='';x.disabled=false});l[0].focus()});else if(d)l[n].focus()},
  onkeydown(e){if(e.key==='Backspace'&&!this.value&&i)l[i-1].focus()}}));setTimeout(()=>l[0].focus(),30);return $('div',{className:'six'},...l)}
/** Asks for the six digits, then does one thing with my key. The key is not kept afterwards. */
function isItYou(what,f,back){show('digits',H('Is it you?'),P(what),six('Your six digits',(d,again)=>work(async()=>{const wait=(S.wrong||0)>=5?S.until-Date.now():0;if(wait>0){tell(`Too many wrong tries. Please wait ${Math.ceil(wait/1000)} seconds.`);again();return}
  const k=await C.unlockKey(S.lock,d,await deviceKey());if(!k||k.pub!==S.pub){await change(st=>{st.wrong=(st.wrong||0)+1;st.until=Date.now()+30000*2**Math.max(0,st.wrong-5)});tell('Those are not your six digits. Please try again.');m.querySelectorAll('button').forEach(b=>b.disabled=false);again();return}
  k.name=S.name;await change(st=>{st.wrong=0;return f(st,k)});busy=false;await after()},'Checking.')),row(B('Back',back)))}
async function after(){door();if(await sync()||!reach)if(view==='door')door()}

// ── Joining ──
function start(){show('start',H('Your choice. Your terms.'),arrived?P('Somebody has invited you to connect. First, make a door of your own. It takes a minute.'):P('One place that belongs to you. Whatever is done in your name waits here for your yes.'),arrived?'':P('What would your terms be? For example:'),
 arrived?'':$('ul',{className:'eg'},...['My AI agent may spend up to £50 a week. For anything more, ask me.','My song pays me £20 from every £100 it earns.','If I am ill, my sister looks after the bills.','When I am gone, my songs go on paying my children.'].map(t=>$('li',{textContent:t}))),row(B('Start here',who,true)),practice())}
const field=(label,p={},area)=>{const i=$(area?'textarea':'input',{autocomplete:'off',id:'f'+label.length,...p});return[$('label',{htmlFor:'f'+label.length,textContent:label}),i]}
function who(){const i=$('input',{autocomplete:'off',maxLength:60,'aria-label':'your name'});show('who',H('What should people call you?'),$('form',{onsubmit(e){e.preventDefault();const n=i.value.trim();if(n&&C.text(n,60))pick(n);else tell('Please type a name.')}},i,$('button',{className:'go',textContent:'Continue'})));i.focus()}
function pick(name,first){show(first?'pick2':'pick',H(first?'Once more':'Lock it to this device'),P(first?'Type the same six digits again.':'Choose six digits. From then on, only you can say yes. You do this once.'),first?'':P('This is practice, so please choose new ones. Never use digits that open something real.'),six(first?'The same six digits':'Six digits',(d,again)=>{if(!first){if(/^(\d)\1{5}$/.test(d)||'01234567890 09876543210'.includes(d)){tell('Those are easy to guess. Please choose others.');again();return}pick(name,d);return}
  if(d!==first){note='Those were different. Please choose again.';pick(name);return}
  work(async()=>{const k=C.keyFrom(C.rnd(32)),lock=await C.lockKey(k.seed,d,await deviceKey(true));S={name,pub:k.pub,id:k.id,lock,people:[],invites:[],waiting:[],asked:[],outbox:[],chain:C.link([],'You joined AT1C. The keys to your life are in your hands.','')};localStorage.setItem(KEY,JSON.stringify(S));if(!load())throw new Error('kept nothing');busy=false;arrived?opened():door()},'Making your key. This takes a few seconds.')}))}

// ── The door ──
const longDay=d=>new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',hour:'2-digit',minute:'2-digit'}).format(new Date(d)),since=p=>new Intl.DateTimeFormat('en-GB',{day:'numeric',month:'long',year:'numeric'}).format(new Date(p.since))
const item=(t,sub,f)=>$('button',{type:'button',className:'wait',onclick:f},$('b',{textContent:t}),sub)
const practice=()=>$('details',{},$('summary',{textContent:'Practice version. How does it work?'}),P('Each thing you send is locked on your device. A sorting station passes it on to the one person it is for, then deletes it. It cannot open it. It can see that a parcel came, and when.'),P('Please do not use this for anything real yet. It has not had an outside review. Your door is kept in this browser only, so clearing the browser removes it. Anyone who can use this browser can read what is waiting, but needs your six digits to say yes.'))
function door(){const h=new Date().getHours(),g=h<12?'Good morning':h<18?'Good afternoon':'Good evening',meet=S.people.filter(p=>p.state==='meet'),on=S.people.filter(p=>p.state==='on'),fresh=S.asked.filter(a=>a.fresh),n=S.waiting.length+meet.filter(p=>!p.mine).length
 show('door',H(`${g}, ${S.name}`),P(n?n===1?'One thing is waiting for you.':`${n} things are waiting for you.`:'Nothing is waiting. Enjoy your day.'),reach?'':P('The sorting station cannot be reached just now. Nothing is lost, and this page keeps trying.'),
  ...S.waiting.map(w=>item(`${person(w.from)?.name} asks: ${w.r.what}`,'Read it, then say yes or no',()=>look(w.r.id))),
  ...meet.map(p=>p.mine?item(`Waiting for ${p.name}`,`You said it matches. ${p.name} still has to say so.`,()=>meeting(p.id)):item(`${p.name} would like to connect`,'One call, once',()=>meeting(p.id))),
  ...fresh.map(a=>item(`${person(a.r.to)?.name||'They'} said ${a.answer}`,a.r.what,()=>answer(a.r.id))),
  H2('Your circle'),on.length?'':P('Nobody yet. Nobody can knock at your door until you connect with them.'),...on.map(p=>item(p.name,`Connected since ${since(p)}`,()=>friend(p.id))),
  ...S.invites.map(i=>item('An invitation is out',i.card.note||'Not answered yet',()=>invited(i.s))),row(B('Invite somebody',inviting,true)),
  H2('Your rooms'),$('a',{className:'wait',href:'./AT1C-Royalty-practice.html',target:'_blank',rel:'noopener'},$('b',{textContent:'Your work'}),'What you made, and what it earns. Opens the Royalty practice page.'),$('a',{className:'wait',href:'./Keys-of-Life.html',target:'_blank',rel:'noopener'},$('b',{textContent:'Your legacy'}),'What happens if you are ill, and after you are gone. Opens Keys of Life.'),P('Your AI agents will have a room here too.'),
  H2('Everything you have said'),C.chainOk(S.chain)?'':P('A link in this chain has been altered.'),$('ol',{},...[...S.chain].reverse().map(c=>$('li',{},c.said,$('small',{textContent:longDay(c.when)})))),practice())}

// ── Inviting ──
function inviting(){const[l,i]=field('A few words, so they know it is you',{rows:3,maxLength:300},true);show('inviting',H('Invite somebody'),P('You will get one short link to give them, any way you like.'),$('form',{onsubmit(e){e.preventDefault();const t=i.value.trim().replace(/\s+/g,' ');if(!C.text(t,300)){tell('Please use plain words.');return}
  work(async()=>{const v=C.invite(S,t);await change(st=>{st.invites.push(v.keep);st.outbox.push(v.drop)});await sync();busy=false;invited(v.s)})}},l,i,row($('button',{className:'go',textContent:'Make the link'}),B('Back',door))))}
function invited(s){const v=S.invites.find(x=>x.s===s);if(!v)return door();const url=location.href.split('#')[0]+'#c.'+s
 show('invited:'+s,H('Give them this link'),P('Send it to one person. It opens once.'),card(P(url,'linkbox')),row(B('Copy the link',async e=>{let ok=true;try{await navigator.clipboard.writeText(url)}catch{const a=$('textarea',{value:url});document.body.append(a);a.select();try{ok=document.execCommand('copy')}catch{ok=false}a.remove()}tell(ok?'✓ Copied. Paste it into a message to them.':'Your browser did not allow it. Please select the link and copy it.')},true),B('Back to my door',door)),P('When they answer, it waits at your door.'),row(B('Take the link back',()=>work(async()=>{await change(st=>{st.invites=st.invites.filter(x=>x.s!==s)});try{await station({do:'collect',keys:[C.inviteBox(s)]}).then(o=>station({do:'done',key:C.inviteBox(s),ids:o.parcels.map(p=>p.id)}))}catch{}busy=false;door()}))))}

// ── Being invited ──
function opened(){const s=arrived;work(async()=>{const key=C.inviteBox(s),got=(await station({do:'collect',keys:[key]})).parcels,g=got.map(x=>[x,C.readInvite(s,x.parcel)]).find(x=>x[1]);busy=false
  if(!g){arrived=null;show('noinvite',H('This invitation has ended'),P('Each link opens once. It may have been used, taken back, or be too old. Ask them for a new one. If you did not open it before, tell them so.'),row(B('My door',door,true)));return}
  const c=g[1];if(c.key===S.pub){arrived=null;note='That is your own invitation. Give the link to somebody else.';door();return}
  show('opened',H(`${c.name} would like to connect`),facts([['Who is asking',`Somebody who calls themselves ${c.name}. You check that it is really them on a call.`],['Their message',c.note?`“${c.note}”`:''],['How they found you','They gave you this link.'],['If you say yes','You can each send the other requests, and answer each one yes or no. They see nothing else of yours.']]),
   yn(B('Yes, I will call them',()=>work(async()=>{const a=C.answerInvite(S,s,c);await change(st=>{if(!st.people.some(p=>p.key===a.person.key)){st.people.push({...a.person,sent:0,got:0,state:'meet',mine:false,theirs:null});st.outbox.push(a.drop)}});await station({do:'done',key,ids:got.map(x=>x.id)});arrived=null;await sync();busy=false;meeting(a.person.id)}),true),B('No, thank you',()=>{arrived=null;door()})),row(B('Decide later',()=>{note='The link still works. Open it again when you are ready.';arrived=null;door()})))},'Opening your invitation.')}
function meeting(id){const p=person(id);if(!p||p.state!=='meet')return door();if(p.mine)return show('meeting:'+id,H(`Waiting for ${p.name}`),P(`You said the number matches. When ${p.name} says so too, you are connected.`),row(B('Back to my door',door,true)))
 const n=$('p',{className:'num',textContent:'Working it out...'}),go=B('It matches',()=>isItYou(`You are connecting with ${p.name}.`,async(st,k)=>{const q=st.people.find(x=>x.id===id);post(st,q,await C.join(k,q));q.mine=true;st.chain=C.link(st.chain,`You connected with ${q.name}`,q.meeting);settle(st,q)},()=>meeting(id)),true);go.disabled=true
 C.number(p).then(x=>{n.textContent=x.match(/.{4}/g).join(' ');go.disabled=false})
 show('meeting:'+id,H(`Call ${p.name}`),P(`Use a number you already have for them. Ask ${p.name} to read out the number on their screen.`),card(P('It should be exactly this:'),n),P('The call tells you it is them. The number tells you nobody has slipped in between you. You do this once with each person.'),
  yn(go,B('It is different',()=>work(async()=>{await change(st=>{st.people=st.people.filter(x=>x.id!==id)});busy=false;show('stop',H('Stopped'),P(`You are not connected with ${p.name}. Somebody may be in between you, or it may be a simple mistake. Nothing has been shared.`),row(B('Back to my door',door,true)))}))),row(B('Decide later',door)))}

// ── Asking and answering ──
function friend(id){const p=person(id);if(!p)return door();const l=S.asked.filter(a=>a.r.to===id).slice().reverse();show('friend:'+id,H(p.name),P(`In your circle since ${since(p)}.`),p.missing?P('A message between you went missing. Ask them if they are waiting for something.'):'',row(B(`Ask ${p.name} for a yes`,()=>asking(id),true),B('Back to my door',door)),
  l.length?H2('What you have asked'):'',...l.map(a=>item(a.r.what,a.answer?`${p.name} said ${a.answer}`:'Not answered yet',()=>answer(a.r.id))),
  $('details',{},$('summary',{textContent:`Take ${p.name} out of my circle`}),P(`${p.name} can no longer reach you, and is not told. What you have both said stays on record.`),row(B('Take them out',()=>work(async()=>{await change(st=>{st.people=st.people.filter(x=>x.id!==id);st.waiting=st.waiting.filter(w=>w.from!==id);st.chain=C.link(st.chain,`You took ${p.name} out of your circle`,'')});busy=false;door()})))))}
function asking(id){const p=person(id),[l1,a]=field('What are you asking?',{maxLength:140}),[l2,b]=field('Why? They will want to know.',{rows:3,maxLength:400},true);show('asking',H(`Ask ${p.name} for a yes`),$('form',{onsubmit(e){e.preventDefault();const t=x=>x.value.trim().replace(/\s+/g,' ');if(!t(a)){tell('Please say what you are asking.');return}
  work(async()=>{await change(st=>{const q=st.people.find(x=>x.id===id),r=C.request(st,q,t(a),t(b));st.asked.push({r,when:new Date().toISOString()});post(st,q,{t:'ask',r})});await sync();busy=false;note=reach?`Sent. The answer comes to your door.`:'It will be sent when the sorting station can be reached.';door()})}},l1,a,l2,b,row($('button',{className:'go',textContent:'Send it'}),B('Back',()=>friend(id)))))}
function look(rid){const w=S.waiting.find(x=>x.r.id===rid),p=w&&person(w.from);if(!p)return door();const r=w.r,finish=async(st,o,said)=>{const q=st.people.find(x=>x.id===p.id);post(st,q,o);st.waiting=st.waiting.filter(x=>x.r.id!==rid);st.chain=C.link(st.chain,said,C.hash(r))}
 show('look:'+rid,H(r.what),facts([['Who is asking',`${p.name}, in your circle since ${since(p)}.`],['Why',r.why?`“${r.why}”`:`${p.name} did not say.`],['If you say yes',`You sign exactly these words, and ${p.name} gets your signed yes. It gives them nothing else.`]]),
  yn(B('Yes',()=>isItYou(`You are saying yes to: ${r.what}`,async(st,k)=>{if(st.waiting.some(x=>x.r.id===rid))await finish(st,await C.yes(k,r,C.head(st.chain)),`You said yes to ${p.name}: ${r.what}`)},()=>look(rid)),true),B('No',()=>work(async()=>{await change(st=>finish(st,C.no(r),`You said no to ${p.name}: ${r.what}`));busy=false;await after()}))),row(B('Decide later',door)))}
function answer(rid){const a=S.asked.find(x=>x.r.id===rid);if(!a)return door();const p=person(a.r.to),nm=p?p.name:'They';if(a.fresh)change(st=>{const x=st.asked.find(y=>y.r.id===rid);if(x)delete x.fresh})
 show('answer:'+rid,H(a.answer?`${nm} said ${a.answer}`:'Not answered yet'),facts([['You asked',a.r.what],['Why',a.r.why],['When',longDay(a.when)]]),a.answer==='yes'?P(p&&C.answered(a.r,p.key,{id:rid,yes:true,chain:a.chain,proof:a.proof})==='yes'?`Checked: ${nm}'s own key signed exactly these words.`:'This yes could not be checked again here.'):'',row(B('Back to my door',door,true)))}

// ── Going ──
const h=/^#c\.([A-Za-z0-9_-]+)$/
function fromLink(){const x=h.exec(location.hash);if(!x)return false;try{history.replaceState(null,'',location.href.split('#')[0])}catch{}if(!C.isInvite(x[1])){note='That link is not complete. Please copy the whole of it.';return false}arrived=x[1];return true}
function go(){fromLink();if(!S||!S.pub)start();else if(arrived)opened();else{door();sync().then(x=>{if((x||!reach)&&view==='door')door()})}}
addEventListener('hashchange',()=>{if(!busy&&!/^pick|who|digits/.test(view))go()})
// While the page is in front, look for new parcels. Quicker while two people are meeting.
let last=0;setInterval(async()=>{if(document.hidden||busy||!S||!S.pub)return;const quick=S.invites.length||S.people.some(p=>p.state==='meet'),d=Date.now();if(d-last<(quick?3000:6000))return;last=d;const was=reach,x=await sync();if(busy)return;if((x||was!==reach)&&view==='door')door();else if(x&&/^(meeting|invited)/.test(view)){const id=view.slice(view.indexOf(':')+1);if(view.startsWith('invited')?!S.invites.some(i=>i.s===id):person(id)?.state==='on')door()}},1000)
addEventListener('storage',e=>{if(e.key===KEY&&!busy){S=load();if(view==='door')door()}})
go()
