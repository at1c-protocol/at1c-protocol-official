/*! AT1C Keys of Life. MIT licence, https://github.com/at1c-protocol/at1c-protocol-official
 * Includes @noble/hashes, @noble/ciphers, @noble/curves and @noble/post-quantum, MIT licence, (c) Paul Miller (https://paulmillr.com).
 * Includes the EFF large word list, (c) 2016 Electronic Frontier Foundation, CC BY 3.0 US, with four words left out. */
// One file, any computer with a browser, no internet connection. The format is described in keys-of-life/README.md.
import { scryptAsync } from '@noble/hashes/scrypt.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { gcm } from '@noble/ciphers/aes.js'
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js'
import { WORDS } from '../../packages/sdk/src/wordlist'
import { LocalKeyApprover, renderRequest } from '../../packages/sdk/src/approver'
import { verifyReceiptV3, attachmentHashOf, jcs } from '../../packages/sdk/src/verify'
import { shell } from './shell.mjs'
import { ownKey, makeCard, cardOk } from './home.js'

// ---------------------------------------------------------------- encryption
const LABEL='AT1C/keys/v1',DEED1='AT1C/deed/v1',OLD='AT1C/deed/v0',KDF={N:131072,r:8,p:1,dkLen:32},enc=new TextEncoder(),dec=new TextDecoder()
const rnd=k=>crypto.getRandomValues(new Uint8Array(k))
const b64=u=>{let s='';for(const c of u)s+=String.fromCharCode(c);return btoa(s)},un=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0))
const b64url=s=>b64(un(s)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'')
const hex=u=>Array.from(u,x=>x.toString(16).padStart(2,'0')).join('')
const same=(a,b)=>a.length===b.length&&a.every((x,i)=>x===b[i])
const tidy=p=>p.normalize('NFKC').toLowerCase().trim().split(/[\s,.]+/).filter(Boolean)
const word=()=>{const top=Math.floor(4294967296/WORDS.length)*WORDS.length;let x;do x=crypto.getRandomValues(new Uint32Array(1))[0];while(x>=top);return WORDS[x%WORDS.length]}
const phrase=()=>Array.from({length:6},word)
const keyFrom=(w,salt)=>scryptAsync(enc.encode(w.join(' ')),salt,{...KDF,asyncTick:20})
const PAD=4096 // the size of the encrypted part says little about how much it holds
const pack=o=>{const j=enc.encode(JSON.stringify(o)),p=new Uint8Array(Math.ceil((j.length+4)/PAD)*PAD);new DataView(p.buffer).setUint32(0,j.length);p.set(j,4);return p}
const unpack=p=>JSON.parse(dec.decode(p.subarray(4,4+new DataView(p.buffer,p.byteOffset).getUint32(0))))
// The record has two parts, each encrypted under its own random key: `care` (incapacity) and `estate` (after death).
// Four phrases, three slots:
//   sign    Signing Phrase                                  both keys and the signing seed
//   care    Continuity Phrase                               the care key alone
//   estate  Executor's Phrase + Custodian's Phrase together both keys
// AES-GCM does not tie a box to one key, so `bind` holds a mark of each part's key, checked on opening.
// An optional third part, `own`, holds the owner's private things: today, the card that ties this record's key to the owner's
// home key. Its key comes from the signing seed, so only the Signing Phrase opens it. Older pages ignore it.
// The product was first named Deed of Life. The 'deed' in these inner labels stays, so files made under that name still open.
const mark=(part,key)=>b64(sha256.create().update(enc.encode('AT1C/deed-key/v1/'+part)).update(key).digest())
const ROLES={sign:96,care:32,estate:64},aad=(r,what)=>enc.encode([r.file,what,r.salt,r.bind.care,r.bind.estate,r.key].join('|'))
const seal=(key,bytes,ad)=>{const nonce=rnd(12);return{nonce:b64(nonce),box:b64(gcm(key,nonce,ad).encrypt(bytes))}}
const unseal=(key,x,ad)=>gcm(key,un(x.nonce),ad).decrypt(un(x.box))
const cat=(...a)=>{const u=new Uint8Array(a.reduce((n,x)=>n+x.length,0));let i=0;for(const x of a){u.set(x,i);i+=x.length}return u}
const lock=(care,estate)=>({...K.head,care:seal(K.care,pack(care),aad(K.head,'care')),estate:seal(K.estate,pack(estate),aad(K.head,'estate')),...(K.card?{own:seal(ownKey(K.seed),pack({v:1,cards:[K.card]}),aad(K.head,'own'))}:{})})
async function newKeys([sign,cont,exec,cust],seed){const care=rnd(32),estate=rnd(32),salt=b64(rnd(16)),h={file:LABEL,salt,bind:{care:mark('care',care),estate:mark('estate',estate)},key:b64(ml_dsa65.keygen(seed).publicKey)},kek=w=>keyFrom(w,un(salt))
 const slots={sign:seal(await kek(sign),cat(care,estate,seed),aad(h,'slot sign')),care:seal(await kek(cont),care,aad(h,'slot care')),estate:seal(await kek([...exec,...cust]),cat(care,estate),aad(h,'slot estate'))}
 return{care,estate,seed,head:{...h,slots}}}
function open(r,kek,roles){for(const role of roles){let p;try{p=unseal(kek,r.slots[role],aad(r,'slot '+role))}catch{continue}
  const care=p.slice(0,32),estate=role==='care'?null:p.slice(32,64),seed=role==='sign'?p.slice(64):null
  if(mark('care',care)!==r.bind.care||(estate&&mark('estate',estate)!==r.bind.estate)||(seed&&b64(ml_dsa65.keygen(seed).publicKey)!==r.key))return null
  const{file,salt,bind,key,slots}=r
  let card=null;if(seed&&r.own)try{card=unpack(unseal(ownKey(seed),r.own,aad(r,'own'))).cards[0]||null}catch{}
  if(card&&!cardOk(card,b64url(r.key),new Date()))card=null
  return{role,care:unpack(unseal(care,r.care,aad(r,'care'))),estate:estate?unpack(unseal(estate,r.estate,aad(r,'estate'))):null,keys:seed?{care,estate,seed,card,head:{file,salt,bind,key,slots}}:null}}return null}
// What goes in which part. Nothing about beneficiaries, the will or a trust is ever placed in `care`.
const CARE=['name','where','standin','executor','extra','t1','t2','ring','phone','doctor','meds','allergy','papers','cap','poa','poaAt'],some=(o,ks)=>Object.fromEntries(ks.filter(k=>o[k]!==undefined).map(k=>[k,o[k]]))
const split=({f,bills,things,agents,done},copy,saved)=>[{f:some(f,CARE),bills,agents:agents.map(a=>some(a,['n','j','at','reg','lim','state','ill'])),copy,saved},{f:some(f,Object.keys(f).filter(k=>!CARE.includes(k))),things,agents:agents.map(a=>some(a,['own','ent','share','shareTo','gone','to'])),done}]
const join=(c,e)=>({f:{...c.f,...(e?e.f:{})},bills:c.bills,things:e?e.things:[],agents:c.agents.map((a,i)=>({...a,...(e?e.agents[i]:{})})),done:e?e.done:[],copy:c.copy,saved:c.saved})
// Files made with the first release (23 Dec 2026) had one phrase and no signature. They still open.
const openOld=(b,key)=>unpack(gcm(key,un(b.nonce),enc.encode(OLD+b.salt)).decrypt(un(b.box)))

// ---------------------------------------------------------------- signature: an AT1C receipt, format 3, made and checked by the SDK's own code
const NAMES_IN={[LABEL]:{audience:'AT1C Keys of Life',agent:'keys-of-life',type:'keys.execute',resource:'Keys of Life, copy ',id:'keys#',statement:'I have reviewed these instructions and adopt them as my recorded wishes and consent.'},
 [DEED1]:{audience:'AT1C Deed of Life',agent:'deed-of-life',type:'deed.execute',resource:'Deed of Life, copy ',id:'deed#',statement:'I have reviewed this Deed of Life and adopt it as my recorded instructions and consent.'}}
const recordHash=r=>'sha256:'+hex(sha256(enc.encode(jcs(r))))
const authorityOf=r=>NAMES_IN[r.file].id+hex(sha256(un(r.key))).slice(0,32)
const request=(r,copy)=>{const x=NAMES_IN[r.file];return{audience:x.audience,agent_id:x.agent,agent_public_key:'',type:x.type,class:'compensable',resource:x.resource+copy,payload:{copy,record:recordHash(r),statement:x.statement}}}
function signatureOk(d){try{const r=d.record,{receipt,attachment}=d,p=attachment.payload,x=NAMES_IN[r.file],want=request(r,p.copy).payload
 if(!Number.isSafeInteger(p.copy)||jcs(p)!==jcs(want))return false
 // Checked as an archive record: valid at the moment it was made. The key comes from the file, so the fingerprint on the Record of Execution is what ties it to a person.
 const at=new Date(receipt.issued_at),day=864e5
 return verifyReceiptV3(receipt,{now:at,pinned:{[authorityOf(r)]:{alg:'ML-DSA-65',public_key:b64url(r.key),valid_from:new Date(+at-day).toISOString(),valid_until:new Date(+at+day).toISOString(),revoked:false}},allowedAlgs:['ML-DSA-65'],
  expected:{audience:x.audience,agent_id:x.agent,type:x.type,resource:x.resource+p.copy,payload_hash:attachmentHashOf(attachment)},nonces:{checkAndRecord:()=>true},revoked:new Set()}).ok}catch{return false}}

// ---------------------------------------------------------------- document fingerprint: 40 digits covering the encrypted record, the key and the receipt
// SHA-256, then scrypt so that each attempt to find a second file with the same fingerprint is slow, then 40 decimal digits.
async function fingerprint(d){const h=await scryptAsync(sha256(enc.encode(jcs(d))),enc.encode('AT1C/deed-check/v1'),{...KDF,asyncTick:20});let x=0n;for(const c of h)x=x*256n+BigInt(c);return(x%10n**40n).toString().padStart(40,'0')}
const groups=t=>t.match(/.{1,5}/g).join(' ')
let DOC=null,NUM='',SIGNED=false
function setDoc(d){DOC=d;NUM='';SIGNED=!!d&&signatureOk(d);if(!d)return
 const put=t=>document.querySelectorAll('.num').forEach(e=>{e.textContent=t});fingerprint(d).then(x=>{if(DOC===d){NUM=x;put(groups(x))}},()=>put('Unavailable in this browser'))}
const numEl=()=>$('b',{className:'num',textContent:NUM?groups(NUM):'Calculating...'})
// Reading a saved file: only the data is taken from it. Nothing in the chosen file is ever run.
const isB64=(s,len)=>typeof s==='string'&&/^[A-Za-z0-9+/]+={0,2}$/.test(s)&&s.length%4===0&&(!len||un(s).length===len)
const isOld=b=>!!b&&b.file===OLD&&isB64(b.salt,16)&&isB64(b.nonce,12)&&isB64(b.box)
const boxOk=(x,len)=>!!x&&typeof x==='object'&&isB64(x.nonce,12)&&isB64(x.box,len)
const isDoc=d=>{const r=d&&d.record;return!!r&&(r.file===LABEL||r.file===DEED1)&&isB64(r.salt,16)&&!!r.bind&&isB64(r.bind.care,32)&&isB64(r.bind.estate,32)&&isB64(r.key,1952)&&!!r.slots&&Object.entries(ROLES).every(([k,n])=>boxOk(r.slots[k],n+16))&&boxOk(r.care)&&boxOk(r.estate)&&(r.own===undefined||boxOk(r.own))&&!!d.receipt&&!!d.attachment}
const parse=t=>{try{const b=JSON.parse(t);return isOld(b)||isDoc(b)?b:null}catch{return null}}
function docIn(html){const all=[...html.matchAll(/<script type="application\/json" id="box">([^<]*)<\/script>/g)];return all.length===1?parse(all[0][1]):null}
let K=null,dirty=false,busy=false,issue=null,pending=null,reading='',LOCKED=parse(document.getElementById('box').textContent||'null')
const DAMAGED=!LOCKED&&!['','null'].includes(document.getElementById('box').textContent.trim())
if(LOCKED&&!isOld(LOCKED))setDoc(LOCKED)

// ---------------------------------------------------------------- content
const LAW={
 ni:['Northern Ireland','£','Enduring Power of Attorney',['Electronic signatures are admissible as evidence under the Electronic Communications Act 2000.','A will is signed on paper before two witnesses present together. A beneficiary should not act as a witness.','An Enduring Power of Attorney covers property and finance and is made while you have capacity.']],
 ew:['England and Wales','£','Lasting Power of Attorney',['Electronic signatures are admissible as evidence, and the Law Commission has confirmed they can execute documents, including deeds, where formalities such as witnessing are met.','A will is signed on paper before two witnesses. The Law Commission recommended electronic wills in 2025, and legislation is awaited.','Lasting Powers of Attorney cover finance and health separately and are made while you have capacity.']],
 ie:['Ireland','€','Enduring Power of Attorney',['Electronic signatures have legal recognition under EU Regulation 910/2014 (eIDAS).','A will is signed on paper before two witnesses. An Enduring Power of Attorney is made while you have capacity.']],
 eu:['European Union','€','Power of attorney for incapacity',['Electronic signatures have legal recognition across the EU under Regulation 910/2014 (eIDAS).','Each member state sets its own form for wills. A local notary can confirm the requirements.']],
 us:['United States','$','Durable power of attorney',['Electronic signatures have legal recognition under the federal ESIGN Act and state law.','Electronic wills are recognised in a growing number of states. Others require paper and witnesses.','Consent for a fiduciary to access your digital accounts can be recorded in a will, trust or power of attorney.']],
 ca:['Canada','$','Power of attorney',['Electronic signatures have legal recognition at federal and provincial level.','British Columbia recognises electronic wills. Requirements in other provinces vary.']],
 xx:['Other','','Power of attorney for incapacity',['Most countries now recognise electronic transactions in law. A local lawyer or notary can confirm the requirements for wills.']]}
const NOW=['ni','ew','ie','us','ca']
const EURO='Austria,Belgium,Bulgaria,Croatia,Cyprus,Estonia,Finland,France,Germany,Greece,Italy,Latvia,Lithuania,Luxembourg,Malta,Netherlands,Portugal,Slovakia,Slovenia,Spain'.split(',')
const EU=[...EURO,'Czechia','Denmark','Hungary','Poland','Romania','Sweden'].sort()
const SOON={Scotland:'£',Australia:'$','New Zealand':'$',India:'₹',Japan:'¥',Brazil:'R$','South Africa':'R',Norway:'',Switzerland:'',Iceland:''}
const COMING=[...EU,...Object.keys(SOON)].sort()
const NAMES=['Your details','Representatives','Emergency information','Essential payments','Assets and beneficiaries','AI agents and systems','Legal instruments']
const blank=()=>({at:-1,done:[],view:'ill',copy:0,saved:'',f:{},bills:[{}],things:[{}],agents:[{}]})
let S=blank()
const $=(t,p={},...k)=>{const e=document.createElement(t);for(const[a,v]of Object.entries(p))a in e&&a!=='list'?e[a]=v:e.setAttribute(a,v);e.append(...k.filter(x=>x!=null));return e}
const P=t=>$('p',{textContent:t}),btn=(t,onclick,main)=>$('button',{type:'button',className:main?'go':'sec',textContent:t,onclick}),row=(...k)=>$('div',{className:'row'},...k)
const nudge=(el,k)=>{const bad=k!=='phone'&&k!=='reg'&&/(\d[ -]?){8,}/.test(el.value);let m=el.nextElementSibling;if(!m||!m.classList.contains('nudge'))m=null
 if(bad&&!m)el.after($('span',{className:'nudge',role:'status',textContent:'This resembles an account number. Record where it is held instead.'}));if(!bad&&m)m.remove()}
let n=0
const inp=(o,k,label,cls='')=>$('input',{id:'i'+n++,className:cls,value:o[k]||'',placeholder:label,'aria-label':label,autocomplete:'off',spellcheck:false,oninput(){o[k]=this.value;dirty=true;nudge(this,k)}})
const pick=(o,k,label,opts,again)=>{const g=$('span',{className:'pick',role:'group','aria-label':label});for(const[v,t]of opts)g.append($('button',{type:'button',textContent:t,'aria-pressed':String(o[k]===v),onclick(){o[k]=v;dirty=true;if(again)draw(false);else for(const b of g.children)b.setAttribute('aria-pressed',String(b===this))}}));return g}
const say=(...k)=>$('p',{className:'fill'},...k)
const law=()=>{const w=S.f.where;if(LAW[w])return LAW[w];if(!COMING.includes(w))return LAW.xx
 const base=EU.includes(w)?LAW.eu:LAW.xx;return[w,EURO.includes(w)?'€':SOON[w]||'',base[2],base[3]]}
const more=(list,text)=>btn(text,()=>{list.push({});draw(false)})
const why=(...t)=>$('div',{className:'why'},...t.map(P))
const STONES=[
 ()=>['Your details','Your record is prepared in your name and adapts to where you live.',
  say('Full name: ',inp(S.f,'name','your full name','l')),
  say('Country of residence: ',$('select',{id:'where','aria-label':'country of residence',onchange(){S.f.where=this.value;dirty=true}},$('option',{value:'',textContent:'select'}),$('optgroup',{label:'Local guidance available'},...NOW.map(v=>$('option',{value:v,textContent:LAW[v][0],selected:S.f.where===v}))),$('optgroup',{label:'Regional guidance, local detail to follow'},...COMING.map(v=>$('option',{value:v,textContent:v,selected:S.f.where===v}))),$('option',{value:'xx',textContent:LAW.xx[0],selected:S.f.where==='xx'}))),
  why('Your country of residence usually determines the rules for wills and powers of attorney. The final step shows the guidance that applies to you.')],
 ()=>['Nominate your representatives','Name the people you trust to act. One person may hold more than one role.',
  say('During incapacity, my affairs are to be managed by ',inp(S.f,'standin','representative'),'.'),
  say('After my death, my executor is ',inp(S.f,'executor','executor'),'.'),
  say('A sealed copy is to be held by my custodian, ',inp(S.f,'extra','custodian, such as your solicitor','l'),'.'),
  say('In the event of a dispute, consult my protectors, ',inp(S.f,'t1','first protector'),' and ',inp(S.f,'t2','second protector'),'.'),
  why('Couples complete one record each, and may name one another and the same executor.','Your custodian keeps a spare copy of your sealed file. Choose someone at a different address, such as your solicitor, so that a copy is safe if your home is damaged by fire or flood.','Your will and power of attorney give these roles their legal authority. You record both in the final step.')],
 ()=>['Emergency information','The first page your representatives will need, available within minutes.',
  say('Primary contact: ',inp(S.f,'ring','contact name'),' Telephone: ',inp(S.f,'phone','telephone number')),
  say('Medical practice: ',inp(S.f,'doctor','doctor or practice','l')),
  say('Current medication: ',inp(S.f,'meds','medication, or none','l')),
  say('Allergies: ',inp(S.f,'allergy','allergies, or none','l')),
  say('Documents are kept at: ',inp(S.f,'papers','location of documents','l')),
  why('These details also appear on your Emergency Information Card, which can be read without a computer.')],
 ()=>['Essential payments','Keep your home and commitments secure while you recover.',
  ...S.bills.map(b=>say(inp(b,'n','payee or purpose'),' approximately '+law()[1],inp(b,'a','amount','s'),' per month')),
  more(S.bills,'Add a payment'),
  say('Monthly limit for all payments: '+law()[1],inp(S.f,'cap','limit','s')),
  why('Your representative receives a clear schedule and a firm limit from the first day. Your power of attorney authorises them to pay on your behalf.')],
 ()=>['Assets and beneficiaries','Property, savings, shares, royalties, photographs, digital assets: decide what happens to each.',
  ...S.things.map(t=>$('div',{className:'item'},say('Asset: ',inp(t,'n','asset'),' Held at: ',inp(t,'w','location or provider','l')),
   $('p',{},pick(t,'c','instruction for this asset',[['pass','Transfer'],['see','Share access'],['end','Destroy unread']],true)),
   t.c==='pass'||t.c==='see'?say(t.c==='pass'?'Transfer to ':'Share with ',inp(t,'to','beneficiary')):null)),
  more(S.things,'Add an asset'),
  why('Beneficiaries stay confidential: this part is sealed until after your death.','Record where each asset is held, so nothing is lost or overlooked.','Keep passwords, PINs and full account numbers separate from this record, in a place you control. The choice is yours: on paper in a safe, on a hardware key, or in a password manager that you hold yourself.','Your will is what makes each gift legally binding. Check that your will and this record say the same thing.')],
 ()=>['AI agents and systems','An agent is anything that acts for you: an AI assistant, a trading or booking system, a smart home, a robot. Decide who takes responsibility for each one, and which should stop.',
  ...S.agents.map((a,i)=>$('div',{className:'item'},H(`Agent ${i+1}`),
   say('Name: ',inp(a,'n','agent name'),' Its work for me: ',inp(a,'j','what it does for you','l')),
   say('It runs on: ',inp(a,'at','provider, device or location','l'),' Registration: ',inp(a,'reg','reference, if any','l')),
   say('Its limits: ',inp(a,'lim','amount or scope','l')),
   say('Status today: ',pick(a,'state','status today',[['on','Active'],['off','Paused']])),
   say('During incapacity: ',pick(a,'ill','during incapacity',[['on','Continue'],['off','Suspend']])),
   say('Ownership: ',pick(a,'own','ownership',[['me','Mine'],['co','Held through a business']],true)),
   a.own==='co'?say('Business: ',inp(a,'ent','company or partnership','l'),' My share: ',inp(a,'share','share, such as 25%','s')):null,
   a.own==='co'?say('After death, my share passes to ',inp(a,'shareTo','new shareholder'),' and my approval role passes to ',inp(a,'to','new approver'),'.'):null,
   a.own==='co'?null:say('After death: ',pick(a,'gone','after death',[['pass','Transfer'],['stop','Terminate']],true)),
   a.own!=='co'&&a.gone==='pass'?say('Transfer to ',inp(a,'to','new owner')):null)),
  more(S.agents,'Add an agent'),
  why('Every agent should answer to a named person. When an agent is transferred, the new owner approves its work with their own key and sets new limits, and your authority over it ends.','An agent owned by a business stays with that business. What passes on is your share and your role in approving its work, so check the shareholder or partnership agreement.','Some agents run under a provider\'s account or licence. Record the provider, so your representatives can ask how it is transferred.','Your choice of new owner is sealed until after your death.')],
 ()=>{const L=law();return['Legal instruments','Your Keys of Life work beside these documents and help your representatives act on them without delay.',
  say('Will: ',pick(S.f,'will','will',[['yes','In place'],['no','To be made']],true)),
  S.f.will==='yes'?say('Held at ',inp(S.f,'willAt','where the will is held','l')):null,
  say(L[2]+': ',pick(S.f,'poa','power of attorney',[['yes','In place'],['no','To be made']],true)),
  S.f.poa==='yes'?say('Held at ',inp(S.f,'poaAt','where the power of attorney is held','l')):null,
  say('Trust: ',pick(S.f,'trust','trust',[['yes','In place'],['no','Not applicable']],true)),
  S.f.trust==='yes'?say('Held at ',inp(S.f,'trustAt','where the trust deed is held','l')):null,
  $('div',{className:'why'},$('h2',{textContent:S.f.where?'Guidance: '+L[0]:'Select your country of residence in step 1'}),...L[3].map(P),P('General information, reviewed December 2026.'))]}]
const go=i=>{S.at=i;draw(true)}
const T=(v,g='not yet provided')=>v&&v.trim()?$('b',{textContent:v.trim()}):$('span',{className:'gap',textContent:g})
const li=(...k)=>$('li',{},...k),money=v=>v&&v.trim()?law()[1]+v.trim():'',H=t=>$('h2',{textContent:t})
const notice=()=>$('p',{className:'legal'},$('b',{textContent:'Legal notice. '}),'AT1C Keys of Life is a record of your instructions and consent. It supports a will, power of attorney or trust, and those instruments take precedence. It does not transfer property. Requirements differ between jurisdictions. Guidance shown is general information, not legal advice. This is an early release and has not yet been independently audited.')

const tidyEnd=t=>t.trim().replace(/[.\s]+$/,'')
const facts=x=>[['j','Purpose'],['at','Runs on'],['reg','Registration'],['lim','Limits']].filter(([k])=>x[k]&&x[k].trim()).map(([k,l])=>` ${l}: ${tidyEnd(x[k])}.`).join('')+(x.state==='off'?' Paused when this record was signed.':'')
const after=x=>x.own==='co'?[': held through ',T(x.ent,'business not yet named'),'. Share',x.share&&x.share.trim()?' ('+x.share.trim()+')':'',' passes to ',T(x.shareTo,'new shareholder not yet named'),'. Approval role passes to ',T(x.to,'new approver not yet named'),'.']:x.gone==='pass'?[': transfer to ',T(x.to,'new owner not yet named'),'.']:[x.gone==='stop'?': terminate.':': not yet decided.']
function deed(){const f=S.f,ill=S.view==='ill'||reading==='care',b=S.bills.filter(x=>x.n),t=S.things.filter(x=>x.n),a=S.agents.filter(x=>x.n)
 const gaps=[],need=(i,ok,x)=>ok||gaps.push([i,x])
 need(0,f.name,'your full name');need(1,f.standin,'representative during incapacity');need(1,f.executor,'executor');need(1,f.extra,'custodian');need(1,f.t1&&f.t2,'two protectors');need(2,f.ring&&f.phone,'primary contact');need(2,f.papers,'location of documents');need(3,b.length,'essential payments');need(6,f.will==='yes','will');need(6,f.poa==='yes',law()[2])
 const who=f.name||'the owner',sheet=$('section',{className:'sheet'})
 if(ill)sheet.append(H('Emergency information'),$('ul',{},li('Call ',T(f.ring),' on ',T(f.phone)),li('Medical practice: ',T(f.doctor)),li('Medication: ',T(f.meds)),li('Allergies: ',T(f.allergy)),li('Documents: ',T(f.papers))),
  H('Representative'),$('p',{},T(f.standin),' manages the affairs of '+who+' until recovery. Protectors: ',T(f.t1),' and ',T(f.t2),'.'),
  H('Essential payments'),b.length?$('ul',{},...b.map(x=>li(x.n+(x.a?', approximately '+money(x.a)+' per month':''))),li('Monthly limit: ',T(money(f.cap)))):$('p',{},T('')),
  H('AI agents and systems'),a.length?$('ul',{},...a.map(x=>li($('b',{textContent:x.n}),x.ill==='on'?': continue':x.ill==='off'?': suspend':': not yet decided','.',facts(x)))):P('None recorded.'))
 else sheet.append(H('Executor'),$('p',{},T(f.executor),'. Will: ',f.will==='yes'?T(f.willAt,'location not yet provided'):$('span',{className:'gap',textContent:'to be made'}),'.',f.trust==='yes'?' Trust: ':null,f.trust==='yes'?T(f.trustAt,'location not yet provided'):null),
  H('Assets and beneficiaries'),t.length?$('ul',{},...t.map(x=>li($('b',{textContent:x.n}),x.c==='end'?': destroy unread':x.c==='see'?': share with ':x.c==='pass'?': transfer to ':': instruction not yet decided',x.c==='pass'||x.c==='see'?T(x.to,'beneficiary not yet named'):null,x.w?'. Held at '+x.w+'.':null))):$('p',{},T('')),
  H('AI agents and systems'),a.length?$('ul',{},...a.map(x=>li($('b',{textContent:x.n}),...after(x)))):P('None recorded.'))
 if(gaps.length&&!reading)sheet.append(H('To complete'),$('ul',{},...gaps.map(([i,x])=>li($('button',{type:'button',textContent:x[0].toUpperCase()+x.slice(1),onclick(){go(i)}})))))
 const tab=(v,x)=>$('button',{type:'button',textContent:x,'aria-pressed':String(S.view===v),onclick(){S.view=v;draw(false)}})
 return[$('h1',{textContent:reading?'Keys of Life: '+who:gaps.length?'Your instructions are taking shape':'Your instructions are complete'}),
  reading==='care'?P('This part covers incapacity. Instructions after death are sealed separately, and open with the Executor\'s and Custodian\'s Phrases together.'):null,
  P(S.saved?`Copy ${S.copy}, executed ${S.saved}${dirty?', with changes not yet signed':''}. The highest copy number is the current one.`:'Review what your representatives will see, then sign it.'),
  reading==='care'?null:$('div',{className:'tabs'},$('span',{className:'pick'},tab('ill','During incapacity'),tab('gone','After death'))),sheet,
  reading?row(btn('Print',()=>printOnly(sheet))):row(btn(K&&DOC?'Sign a new copy':'Sign your instructions',()=>K?execute():go(8),1),K&&DOC?btn('Distribution',()=>go(9)):null,btn('Edit',()=>go(0)),btn('Print',()=>printOnly(sheet))),
  ...(reading?[]:homePanel()),...(DOC?verifyPanel():[]),notice()]}
// Print one sheet, not every sheet on the page.
function printOnly(el){const all=[...document.querySelectorAll('.sheet')];all.forEach(e=>e.classList.toggle('skip',e!==el));addEventListener('afterprint',()=>all.forEach(e=>e.classList.remove('skip')),{once:true});print()}
const longDate=t=>new Date(t).toLocaleDateString('en-GB',{day:'numeric',month:'long',year:'numeric'})
function verifyPanel(){const m=$('p',{className:'msg',role:'status'}),i=$('input',{className:'long',id:'slip','aria-label':'document fingerprint',placeholder:'fingerprint from the Record of Execution',autocomplete:'off',inputMode:'numeric',spellcheck:false})
 return[$('section',{className:'step'},H('Verification'),
  $('p',{className:SIGNED?'good':'bad',id:'sig',textContent:SIGNED?`Signature valid. Copy ${DOC.attachment.payload.copy}, signed ${longDate(DOC.receipt.issued_at)} by the signer's device clock.`:'Signature not valid. This file is not as it was signed. Consult the custodian\'s copy.'}),
  $('p',{},'Document fingerprint: ',numEl()),
  P('To confirm who signed it, enter the fingerprint from the signed Record of Execution.'),
  $('form',{onsubmit(e){e.preventDefault();const t=i.value.replace(/[\s-]/g,'');if(!NUM){m.textContent='The fingerprint is still being calculated. Please try again in a moment.';return}
   if(!/^\d{40}$/.test(t)){m.textContent=/^\d*$/.test(t)?`${t.length} digits entered. A fingerprint has 40.`:'A fingerprint contains digits only.';return}
   const b=NUM.match(/.{5}/g),bad=t.match(/.{5}/g).map((x,k)=>x===b[k]?0:k+1).filter(Boolean)
   m.textContent=!SIGNED?'The signature on this file is not valid.':!bad.length?'Match confirmed. This is the document named in the Record of Execution.':bad.length<=2?`No match. Please check group ${bad.join(' and group ')} of the fingerprint.`:'No match. This is not the document named in that Record of Execution. A newer or older copy may exist.'}},
   i,row($('button',{className:'sec',textContent:'Compare'})),m),
  $('details',{},$('summary',{textContent:'Technical details'}),$('p',{className:'mono',textContent:`AT1C receipt ${DOC.receipt.receipt_id}\nML-DSA-65 (FIPS 204)\nSigning key ${authorityOf(DOC.record)}\nIssued ${DOC.receipt.issued_at}`}),btn('Save the receipt',()=>download(JSON.stringify({receipt:DOC.receipt,attachment:DOC.attachment,public_key:DOC.record.key},null,2),`${DOC.receipt.receipt_id}.json`,'application/json'))))]}
function download(text,name,type){const u=URL.createObjectURL(new Blob([text],{type})),a=$('a',{href:u,download:name});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(u),60000)}

// ---------------------------------------------------------------- home key: made once, beside the page, while the owner copies the phrases
const RENEW=365*864e5
let making=null
function beginHome(seed){if(making&&same(making.seed,seed))return making.done
 const t0=Date.now(),me={seed,done:null,stop:()=>{}};making=me
 const here=()=>new Promise(r=>setTimeout(()=>{try{r(makeCard(seed,new Date()))}catch{r(null)}},60)) // a browser without workers: the page pauses instead
 me.done=new Promise(r=>{let w,u='';const end=c=>{if(w)w.terminate();if(u)URL.revokeObjectURL(u);r(c)};me.stop=()=>end(null)
  try{u=URL.createObjectURL(new Blob([document.getElementById('code').textContent],{type:'text/javascript'}));w=new Worker(u);w.onmessage=e=>end(e.data.card);w.onerror=e=>{e.preventDefault();here().then(end)};w.postMessage({seed,now:Date.now()})}catch{here().then(end)}})
  .then(c=>{me.secs=Math.max(1,Math.round((Date.now()-t0)/1000));return c});return me.done}
const stopHome=()=>{if(making)making.stop();making=null}
const homeId=()=>K&&K.card?cardOk(K.card,b64url(K.head.key),new Date()):''
const needHome=()=>K&&(!K.card||Date.parse(K.card.ends_at)-Date.now()<RENEW)
let waitTick=0
function waitPage(){const s=$('span',{textContent:'0 seconds'}),t0=Date.now();clearInterval(waitTick);waitTick=setInterval(()=>{if(!s.isConnected&&Date.now()-t0>500){clearInterval(waitTick);return}const n=Math.round((Date.now()-t0)/1000);s.textContent=n+(n===1?' second':' seconds')},1000)
 return[$('h1',{textContent:'Making your home key'}),$('div',{className:'working',role:'progressbar','aria-label':'Making your home key'},$('i')),
  $('p',{className:'statement',role:'status',textContent:'This takes a little while, and only happens once. Please keep this page open.'}),
  $('p',{className:'big'},'Working: ',s),P('Your home key is yours alone. It proves that your other AT1C keys belong to you, and it is signed with two kinds of post-quantum mathematics, which is why it takes time.')]}
function homePanel(){const id=homeId();return id?[$('section',{className:'step',id:'homekey'},H('Your home key'),P('Ready, and sealed inside this file. Only your Signing Phrase opens it. As more of AT1C opens, it will let you use one file and one phrase, and prove that your other keys are yours.'),
  P('No other phrase can read it. If you lose every copy of this file, or your Signing Phrase, nobody can replace it.'),
  $('details',{},$('summary',{textContent:'Technical details'}),$('p',{className:'mono',textContent:`Home key ${id}\nML-DSA-65 and SLH-DSA-SHA2-192s\nCard for this record ends ${longDate(K.card.ends_at)}${making&&making.secs?`\nMade on this device in ${making.secs} seconds`:''}`})))]:[]}

// ---------------------------------------------------------------- execution
const fileName=()=>`Keys-of-Life-copy-${S.copy}.html`
async function execute(){if(needHome()){const k=K;S.at=12;draw(true);const c=await beginHome(K.seed);clearInterval(waitTick);if(K!==k)return;if(c&&cardOk(c,b64url(K.head.key),new Date()))K.card=c;if(S.at!==12)return}
 const copy=(S.copy||0)+1,saved=longDate(Date.now()),record=lock(...split(S,copy,saved)),req=request(record,copy)
 pending={copy,saved,record,req,text:renderRequest(req,'')};go(11)}
function executePage(){const m=$('p',{className:'msg',role:'status'})
 return[$('h1',{textContent:'Sign your instructions'}),$('p',{className:'statement',textContent:pending.req.payload.statement}),
  P('Your signature is made on this device with your own post-quantum key. It is issued as an AT1C receipt and travels inside the document.'),
  row(btn('Sign and save',async()=>{if(busy)return;busy=true;const p=pending
   try{const a=new LocalKeyApprover({authority:authorityOf(p.record),seed:K.seed,prompt:async t=>t===p.text}),{receipt,attachment}=await a.approve(p.req),d={record:p.record,receipt,attachment}
    if(receipt.decision!=='approved'||!signatureOk(d))throw new Error('signature check failed');S.copy=p.copy;S.saved=p.saved;setDoc(d);pending=null;dirty=true;saveFile();go(10)}
   catch{m.textContent='The signature could not be completed. Nothing was saved. Please try another browser.'}finally{busy=false}},1),btn('Review again',()=>{pending=null;go(7)})),m,
  $('details',{},$('summary',{textContent:'The exact text you are signing'}),$('p',{className:'mono',textContent:pending.text}))]}
function saveFile(){download(shell(document.getElementById('css').textContent,document.getElementById('code').textContent,JSON.stringify(DOC)),fileName(),'text/html')}
// The page cannot see whether the browser kept the file, so it asks before it says "saved".
function checkPage(){return[$('h1',{textContent:'Confirm your file'}),P('Your signed file has been sent to your Downloads folder. Please confirm that this file is there:'),
 $('section',{className:'sheet'},$('b',{textContent:fileName()})),
 row(btn('Confirmed',()=>{dirty=false;go(9)},1),btn('Save it again',saveFile)),
 why('If the file does not appear, check for a blocked download notice in your browser, and keep this page open.')]}
const wrongWords=w=>w.length!==6?`${w.length} word${w.length===1?'':'s'} entered. A phrase has six.`:(x=>x.length?`Please check the spelling of: ${x.join(', ')}.`:'')(w.filter(x=>!WORDS.includes(x)))
const typed=(label,button,then)=>{const m=$('p',{className:'msg',role:'status'}),i=$('input',{className:'long',id:'six','aria-label':label,placeholder:label,autocomplete:'off',autocapitalize:'none',spellcheck:false})
 return $('form',{async onsubmit(e){e.preventDefault();if(busy)return;const w=tidy(i.value),bad=wrongWords(w);if(bad){m.textContent=bad;return}busy=true;try{await then(w,m)}finally{busy=false}}},i,row($('button',{className:'go',textContent:button})),m)}
const named=k=>(S.f[k]||'').trim()
const PH=()=>[['Signing Phrase',named('name'),'Yours alone. It opens, amends and signs your whole record.','Keep it private. It is the authority behind your signature.'],
 ['Continuity Phrase',named('standin')||'Representative','For your representative. It opens the instructions for incapacity, and nothing about your estate.','Opens the incapacity instructions in the Keys of Life file. Use it if the owner is unable to act.'],
 ['Executor\'s Phrase',named('executor')||'Executor','For your executor. It opens your instructions after death, only together with the Custodian\'s Phrase.','After the owner\'s death, take the death certificate, or a court declaration of presumed death, to the custodian: '+(named('extra')||'the custodian')+'. The two phrases together open the Keys of Life file.'],
 ['Custodian\'s Phrase',named('extra')||'Custodian','For your custodian. It opens nothing alone, and is released to your executor only after death.','Release this phrase only to the executor, '+(named('executor')||'as named by the owner')+', on sight of a death certificate or a court declaration of presumed death.']]
function issuePage(){if(!issue){issue={w:Array.from({length:4},phrase),k:0,seen:false,seed:rnd(32)};beginHome(issue.seed)}
 const{k,w,seen}=issue,[name,who,what,keep]=PH()[k],leave=btn('Cancel',()=>{issue=null;stopHome();go(7)}),count=$('p',{className:'count',textContent:`Phrase ${k+1} of 4`})
 if(!seen){const sheet=$('section',{className:'sheet'},H(name+(who?': '+who:'')),$('ol',{className:'words'},...w[k].map((x,i)=>$('li',{},$('span',{textContent:i+1}),x))),P(keep))
  return[count,$('h1',{textContent:name}),P(what),sheet,
   why('Copy this page by hand, or print it on a printer you trust. Keep the words in order.','Phrases exist only on paper and cannot be reissued, so please store them with care.'),
   row(btn('I have a paper copy',()=>{issue.seen=true;draw(true)},1),btn('Print',()=>printOnly(sheet)),leave)]}
 return[count,$('h1',{textContent:'Confirm: '+name}),P('Enter the six words from your paper copy.'),
  typed(name,'Confirm',async(t,m)=>{if(t.join(' ')!==w[k].join(' ')){m.textContent='The words do not match, or are in a different order. Please check your paper copy.';return}
   if(k<3){issue.k++;issue.seen=false;draw(true);return}
   m.textContent='Preparing your encryption and signing keys. This takes a few seconds.';await new Promise(r=>setTimeout(r,60))
   try{K=await newKeys(w,issue.seed)}catch{m.textContent='This browser could not prepare the keys. Nothing was saved. Please try another browser.';return}issue=null;execute()}),
  row(btn('Show the words again',()=>{issue.seen=false;draw(true)}),leave)]}
function openPage(){const old=isOld(LOCKED),d=LOCKED,salt=un((old?d:d.record).salt)
 const tell=async m=>{m.textContent='Opening. This takes a few seconds.';await new Promise(r=>setTimeout(r,60))}
 const show=(o,m)=>{if(!o){m.textContent='This does not open the file. Please check each word and the order.';return}
  S={...blank(),...o.data,at:7};if(old){S.saved='';S.copy=0;dirty=true}K=o.keys;if(needHome())beginHome(K.seed);reading=old||o.keys?'':o.role;if(reading==='estate')S.view='gone';LOCKED=null;draw(true)}
 const NO='This browser could not open the file. Please try another browser or computer.',got=x=>x&&{...x,data:join(x.care,x.estate)}
 const one=typed(old?'six words':'Continuity Phrase or Signing Phrase','Open',async(w,m)=>{await tell(m);let k;try{k=await keyFrom(w,salt)}catch{m.textContent=NO;return}
  let o=null;try{o=old?{data:openOld(d,k),keys:null}:got(open(d.record,k,['sign','care']))}catch{}show(o,m)})
 if(old)return[$('h1',{textContent:'These Keys of Life are sealed'}),P('Enter the six words to open it.'),one]
 const m=$('p',{className:'msg',role:'status'}),field=(id,l)=>$('input',{className:'long',id,'aria-label':l,placeholder:l,autocomplete:'off',autocapitalize:'none',spellcheck:false}),a=field('exec','Executor\'s Phrase'),b=field('cust','Custodian\'s Phrase')
 return[$('h1',{textContent:'These Keys of Life are sealed'}),
  $('section',{className:'step'},H('During incapacity'),P('Representatives enter the Continuity Phrase. The owner may enter the Signing Phrase.'),one),
  $('section',{className:'step'},H('After death'),P('The executor and the custodian enter their phrases together.'),
   $('form',{async onsubmit(e){e.preventDefault();if(busy)return;const x=tidy(a.value),y=tidy(b.value),bad=[['Executor\'s Phrase',x],['Custodian\'s Phrase',y]].map(([l,w])=>[l,wrongWords(w)]).find(z=>z[1]);if(bad){m.textContent=bad[0]+': '+bad[1];return}
    busy=true;try{await tell(m);let o=null;for(const w of[[...x,...y],[...y,...x]]){let k;try{k=await keyFrom(w,salt)}catch{m.textContent=NO;return}try{o=got(open(d.record,k,['estate']))}catch{}if(o)break}show(o,m)}finally{busy=false}}},a,$('p',{},b),row($('button',{className:'sec',textContent:'Open together'})),m)),
  ...verifyPanel()]}
function handPage(){const f=S.f,a=(f.standin||'').trim(),b=(f.executor||'').trim(),x=(f.extra||'').trim(),A=a||'your representative',B=b||'your executor',X=x||'your custodian',one=a&&a.toLowerCase()===b.toLowerCase()
 const step=(h,...k)=>$('section',{className:'step'},H(h),...k),print1=t=>row(btn(t,e=>printOnly(e.target.closest('.step').querySelector('.sheet')))),line=t=>$('p',{className:'line',textContent:t})
 return[$('h1',{textContent:'Your Keys of Life are signed and sealed'}),P('Six short steps put them in the right hands.'),
  step('1. Emergency Information Card',P('Print it or copy it by hand. Give one to '+A+' and keep one in a prominent place at home.'),
   $('section',{className:'sheet'},H('Emergency Information: '+(f.name||'...')),$('ul',{},li('Call ',T(f.ring),' on ',T(f.phone)),li('Medical practice: ',T(f.doctor)),li('Medication: ',T(f.meds)),li('Allergies: ',T(f.allergy)),li('Documents: ',T(f.papers)),li('Keys of Life: file held by '+(a||'my representative')+(x?' and '+x:'')+'. Executor: '+(b||'to be named')+'.'))),print1('Print the card')),
  step('2. Record of Execution',P('Your handwritten signature confirms that this document, and the key that signed it, are yours.'),
   $('section',{className:'sheet'},H('Record of Execution'),P('AT1C Keys of Life, copy '+S.copy),P('Executed by: '+(f.name||'...')),P('Document fingerprint:'),$('p',{className:'big'},numEl()),line('Signature: ______________________   Date: ______________'),line('Received by custodian: ____________________________'),line('Signature: ______________________   Date: ______________')),print1('Print the record')),
  step('3. Sealed file: '+A,P('Send it or provide it on a memory stick. It is encrypted, and opens only with the right phrase.')),
  step('4. Sealed file and Record of Execution: '+X,P('Your custodian signs and dates the record on receipt, which provides independent evidence that your record existed by that date. They can verify the signature and fingerprint without opening it.')),
  step('5. Four phrases, four envelopes',$('ul',{},li($('b',{textContent:'Continuity Phrase: '}),A),li($('b',{textContent:'Executor\'s Phrase: '}),B),li($('b',{textContent:'Custodian\'s Phrase: '}),X),li($('b',{textContent:'Signing Phrase: '}),'you alone')),P('Seal each one separately, and keep phrases apart from the file.')),
  step('6. Reserve envelope',P('Place a second copy of the Executor\'s and Custodian\'s Phrases in one sealed envelope, and lodge it with someone who holds neither the file nor another role, such as a bank. It safeguards your instructions if either phrase is lost.')),
  why('During incapacity: '+A+' opens the instructions needed to act. Your estate stays sealed.','After death: '+B+' presents the death certificate, or a court declaration of presumed death, to '+X+'. Their two phrases together open your instructions.','When you sign a new copy, replace the files and the Record of Execution. Your phrases stay the same.'),
  row(btn('Return to my instructions',()=>go(7)))]}
function start(){const said=$('p',{className:'msg',role:'status'}),pick=$('input',{type:'file',accept:'.html,text/html',hidden:true,id:'pick','aria-label':'saved file',async onchange(){const f=pick.files[0];pick.value='';if(!f)return
  const b=f.size<2e7?docIn(await f.text()):null;if(!b){said.textContent='No Keys of Life were found in that file.';return}
  stopHome();LOCKED=b;K=null;reading='';S=blank();setDoc(isOld(b)?null:b);draw(true)}})
 const card=(h,t)=>$('div',{className:'card'},H(h),P(t))
 return[$('h1',{textContent:'Your instructions. Your authority. Your continuity.'}),
 P('AT1C Keys of Life records whom you nominate, what you own, and how your affairs and AI agents are to be managed during incapacity and after death.'),
 $('div',{className:'cards'},card('Certainty','The people you choose know whom to call, what to pay and what you decided, from the first hour.'),card('Authority','You sign with your own post-quantum key. Every signed copy carries an AT1C receipt: verifiable evidence of your consent.'),card('Sovereignty','Encrypted on your device and held by you. Free and open source, with no account and no platform.')),
 P('Four phrases act as four keys: yours opens everything, and each person you trust holds only the part they need.'),
 row(btn('Create your Keys of Life',()=>go(0),1),btn('Open or verify a saved file',()=>pick.click())),pick,said,
 $('section',{className:'step'},H('Legal standing'),P('Electronic signatures are recognised in law in the United Kingdom, the European Union, the United States, Canada and most countries worldwide. Your signed record is evidence of your consent and instructions, supporting your will, power of attorney or trust. As jurisdictions adopt electronic wills, Keys of Life is designed to develop with them.')),
 P('Seven guided steps. Your work is saved when you sign, and you can amend and sign again at any time.'),notice()]}
function draw(move){n=0
 const cross=document.getElementById('cross'),home=document.getElementById('home');cross.querySelectorAll('.st').forEach(e=>e.remove())
 NAMES.forEach((x,i)=>{const now=S.at===i,b=$('button',{type:'button',disabled:DAMAGED||!!LOCKED||!!reading,className:'st'+(S.done[i]?' done':'')+(now?' now':''),'aria-label':`Step ${i+1}: ${x}${S.done[i]?', complete':''}${now?', current step':''}`,title:x,onclick(){if(issue)stopHome();issue=null;pending=null;go(i)}},$('i',{textContent:S.done[i]?'✓':i+1}))
  if(now)b.insertAdjacentHTML('beforeend','<svg viewBox="0 0 30 56" aria-hidden="true"><circle cx="15" cy="9" r="8" fill="#E9C9A8"/><path d="M5 40V28q0-9 10-9t10 9v12z" fill="#6F5F8A"/><path d="M9 40h5v15H9zM16 40h5v15h-5z" fill="#3C4A50"/></svg>')
  cross.insertBefore(b,home)})
 home.classList.toggle('lit',S.at>=7)
 const main=document.getElementById('main'),pages={7:deed,8:issuePage,9:handPage,10:checkPage,11:executePage,12:waitPage};let k
 if(DAMAGED)k=[$('h1',{textContent:'This file is damaged'}),P('It contains Keys of Life that can no longer be read. Please open another copy, such as the one held by the custodian.')];else if(LOCKED)k=openPage();else if(S.at<0)k=start();else if(pages[S.at])k=pages[S.at]();else{const[h,p,...r]=STONES[S.at]();k=[$('p',{className:'count',textContent:`Step ${S.at+1} of 7`}),$('h1',{textContent:h}),P(p),...r,row(btn(S.at===6?'Review your instructions':'Continue',()=>{S.done[S.at]=true;go(S.at+1)},1),btn('Back',()=>go(S.at-1)),btn('Complete later',()=>{S.done[S.at]=false;go(S.at+1)}))]}
 main.replaceChildren(...k.filter(Boolean))
 if(move){scrollTo(0,0);main.focus({preventScroll:true})}}
addEventListener('beforeunload',e=>{if(dirty){e.preventDefault();e.returnValue=''}})
draw(false)
