// Run: node royalty/build.mjs --test
import * as E from '../src/deal.mjs'
import { word } from '../../keys-of-life/src/kind-words.js'
let bad=0;const ok=(n,c)=>{console.log((c?'ok   ':'FAIL ')+n);if(!c)bad=process.exitCode=1},copy=o=>structuredClone(o),thr=async f=>{try{await f();return ''}catch(e){return e.message}}
const T={work:'Harbour Lights',creator:'Declan Moore',payer:'Northlight Records',terms:{kind:'percent',rate:2000,of:'sales',vat:'before'},currency:'GBP',every:'month',starts:'2027-01',until:'sells',passes:true}
const K=()=>E.keyFrom(E.rnd(32)),c=K(),p=K(),x=K()
const prop=E.propose(T,'creator',c);ok('a proposal has one key and is not an agreement',E.agreementOk(prop,'payer')&&!E.agreementOk(prop))
let d=E.complete(prop,'payer',p);ok('the returned agreement is the one proposed',E.matches(d.agreement,prop,'payer'))
let y=copy(d.agreement);y.terms.rate=200;ok('a changed rate is noticed on return',!E.matches(y,prop,'payer'));y=copy(d.agreement);y.creator.key=x.pub;ok('a swapped key of mine is noticed on return',!E.matches(y,prop,'payer'))
await E.agree(d,'payer',p);let r=E.check(d);ok('one signature: good so far, not complete',r.ok&&!r.complete);ok('no payment before both sign',await thr(()=>E.pay(d,p,'2027-01',1,1)))
ok('nobody signs for the other side',await thr(()=>E.agree(copy(d),'creator',p)));await E.agree(d,'creator',c);r=E.check(d);ok('two signatures: complete',r.ok&&r.complete&&r.signatures===2)
await E.pay(d,p,'2027-01',400000,80000);await E.pay(d,p,'2027-02',400000,60000);await E.pay(d,p,'2027-04',1,0);r=E.check(d);ok('the payer can go on before the maker confirms, and skip a month',r.ok)
const north=copy(d),dec=copy(d);await E.receive(dec,c,2);await E.receive(dec,c,1);await E.pay(north,p,'2027-05',1000,200)
let m=E.merge(north,dec);ok('work done at the same time joins up',m.payments.length===4&&m.receipts.length===2&&E.confirmed(m,1)&&E.confirmed(m,2)&&!E.confirmed(m,3)&&E.check(m).ok);ok('in either order',E.hash(E.merge(dec,north))===E.hash(m)||E.merge(dec,north).payments.length===4)
const fork=copy(d);await E.pay(fork,p,'2027-05',9,9);ok('two different histories are caught',(await thr(()=>E.merge(north,fork)))==='TWO_HISTORIES')
ok('the same period twice is refused',await thr(()=>E.pay(copy(d),p,'2027-01',1,1)));ok('a period before the start is refused',await thr(()=>E.pay(copy(d),p,'2026-12',1,1)));ok('confirming twice is refused',await thr(()=>E.receive(copy(dec),c,1)))
ok('the payer cannot confirm for the maker',await thr(()=>E.receive(copy(d),p,1)));ok('the maker cannot record a payment',await thr(()=>E.pay(copy(d),c,'2027-06',1,1)))
const atk=(n,f)=>{const z=copy(m);f(z);ok(n,!E.check(z).ok)}
atk('end date slipped in',z=>{z.agreement.until='2027-06'});atk('passing on removed',z=>{z.agreement.passes=false});atk('rate changed',z=>{z.agreement.terms.rate=1});atk('rate changed and ID recalculated',z=>{z.agreement.terms.rate=1;z.id=E.hash(z.agreement)});atk('sum changed',z=>{z.payments[0].body.paid=1});atk('payment removed',z=>{z.payments.splice(1,1)});atk('payments swapped',z=>{z.payments.reverse()})
atk('confirmation removed from the middle',z=>{z.receipts.splice(0,1)});atk('confirmation for another payment',z=>{z.receipts[0].body.payment=E.hash(z.payments[2].body)});atk('signature moved between sides',z=>{z.signed.creator=z.signed.payer});atk('extra field added',z=>{z.note='hi'});atk('extra field in a payment',z=>{z.payments[0].body.note='hi'});atk('payments without both signatures',z=>{delete z.signed.creator})
for(const j of[null,1,[],{},{agreement:null}])if(E.check(j).ok)ok('junk refused',false);ok('junk is refused, never crashes',true)
for(const[n,f]of[['same key both sides',a=>{a.payer.key=a.creator.key}],['hidden direction mark in a name',a=>{a.payer.name='North\u202elight'}],['name too long',a=>{a.work='x'.repeat(121)}],['over 100%',a=>{a.terms.rate=10001}],['unknown currency',a=>{a.currency='XXX'}]]){const a=copy(d.agreement);f(a);ok('refused: '+n,!E.agreementOk(a))}
{const q={...d.agreement,until:'2027-04'};ok('a set end is kept',E.agreementOk(q)&&E.isPeriod(q,'2027-03')&&!E.isPeriod(q,'2027-04')&&E.isPeriod(d.agreement,'2171-06')&&!E.agreementOk({...q,until:'2027-01'})&&!E.agreementOk({...q,until:'x'})&&!E.agreementOk({...q,passes:'yes'}))}
const n1=await E.number(d);ok('check number: 12 digits, same for both copies',/^\d{12}$/.test(n1)&&n1===await E.number(m));const mid=E.complete(prop,'payer',x);ok('a key slipped in between gives another number',n1!==await E.number(mid))
const k=E.rnd(32),J=JSON.stringify
// The whole journey in messages, each found again inside a broken-up email
const mail=l=>'Hello,\n> '+('https://at1c.com/x.html#'+l).match(/.{1,76}/g).join('\r\n> ')+'\n\nBest wishes'
const via=async(to,o)=>{const l=E.wrap('p',await E.sealPart(k,to,o)),u=E.unwrap(mail(l));sizes.push(l.length);return u.kind==='part'&&u.to===to&&u.tag===E.tagOf(k)?E.openPart(k,to,u.body):null},sizes=[]
const w4=E.words('invite'),iv=await E.sealWords('invite',w4,{proposal:prop,from:'creator',k:E.bytes.b64(k)}),il=E.wrap('i',iv);sizes.push(il.length);const iu=E.unwrap(mail(il)),io=await E.openWords('invite',iu.body,w4)
ok('invitation survives a broken-up email',J(io.proposal)===J(prop));ok('wrong words open nothing',await E.openWords('invite',iu.body,['zebra',...w4.slice(1)])===null&&await E.openWords('priv',iu.body,w4)===null)
let B=E.complete(io.proposal,'payer',p);await E.agree(B,'payer',p);let A=E.apply(null,prop,'creator',await via('c0',{t:'reply',key:p.pub,signed:B.signed.payer}));ok('reply joins to the same agreement',A.id===B.id&&E.check(A).ok)
await E.agree(A,'creator',c);B=E.apply(B,prop,'payer',await via('p0',{t:'final',signed:A.signed}));ok('final signature completes it',E.check(B).complete)
await E.pay(B,p,'2027-01',400000,80000);const p1=await via('c0',E.news(B,'payer',0));await E.pay(B,p,'2027-02',400000,60000);const p2=await via('c0',E.news(B,'payer',1))
ok('a missing message is noticed',await thr(()=>E.apply(A,prop,'creator',p2))==='GAP');A=E.apply(A,prop,'creator',p1);A=E.apply(A,prop,'creator',p2);A=E.apply(A,prop,'creator',p1);ok('messages add up, repeats do no harm',A.payments.length===2)
await E.receive(A,c,1);B=E.apply(B,prop,'payer',await via('p0',E.news(A,'creator',0)));ok('confirmation arrives',E.confirmed(B,1)&&J(A.payments)===J(B.payments))
const old=copy(d);old.payments=[];const F=copy(B);F.payments=F.payments.slice(0,1);F.receipts=[];await E.pay(F,p,'2027-02',1,1);ok('two histories caught in a message',await thr(()=>E.apply(A,prop,'creator',E.news(F,'payer',0)))==='TWO_HISTORIES')
const z=copy(p2);z.list[0].body.paid=5;const A1=copy(A);A1.payments.pop();ok('altered record refused',await thr(()=>E.apply({...A1,receipts:A1.receipts},prop,'creator',z))==='ALTERED')
ok('everything again also works',E.apply({...A1},prop,'creator',await via('c0',{t:'all',d:B})).payments.length===2)
const bogus={t:'reply',key:x.pub,signed:B.signed.payer};ok('a reply not signed by its own key is refused',await thr(()=>E.apply(null,prop,'creator',bogus))==='ALTERED');ok('no new reply after I signed',await thr(()=>E.apply(A,prop,'creator',bogus))==='TWO_HISTORIES')
const l=E.wrap('p',await E.sealPart(k,'p0',{t:'x'}));ok('a cut message is named as cut',E.unwrap(l.slice(0,-40)).kind==='cut'&&E.unwrap('x '+l.slice(0,30)).kind==='cut');ok('other text is no message',E.unwrap('hello r2.5').kind===''&&E.unwrap('').kind==='')
ok('damaged letters are refused, never crash',E.unwrap('r2.5.i.x.y.e').kind==='');ok('a message for one side does not open as the other',await E.openPart(k,'c0',E.unwrap(l).body)===null);ok('odd message refused',!!await thr(()=>E.apply(A,prop,'creator',{t:'x'})))
ok('nothing readable',!/Declan|Northlight|Harbour/.test(il+l));const st=await E.sealState(k,'payer',{D:B});ok('state opens for its own role only',(await E.openState(k,'payer',st)).D.id===B.id&&await E.openState(k,'creator',st)===null)
const pv={role:'payer',hop:0,seed:E.bytes.b64(p.seed),k:E.bytes.b64(k),proposal:prop,id:B.id},bk={file:E.BACKUP,role:'payer',hop:0,priv:pv,state:st};ok('spare: plain or locked, right shape only',E.backupOk(bk)&&E.backupOk({...bk,priv:'x.y'})&&!E.backupOk({...bk,role:'creator'})&&!E.backupOk({...bk,priv:{...pv,seed:'x'}})&&!E.backupOk({...bk,priv:{...pv,more:1}})&&!E.backupOk({...bk,priv:null})&&!E.backupOk(null))

// ── Passing it on ──
{const q=K(),h=K(),z=K();let N=copy(m);const mv=await E.take(N,'payer','Kestrel Music',q)
ok('the newcomer signs no terms',!/rate|terms|amount|every/.test(Object.keys(mv.body).join())&&mv.body.agreement===N.id);ok('it is what was offered',E.takeOk(N,'payer','Kestrel Music',mv)&&!E.takeOk(N,'payer','Somebody Else',mv)&&!E.takeOk(N,'creator','Kestrel Music',mv))
ok('only the one leaving can pass it on',await thr(()=>E.passOn(copy(N),'payer','Kestrel Music',c,mv)));ok('the maker cannot pass on the payer side',await thr(()=>E.passOn(copy(N),'payer','Kestrel Music',z,mv)))
const before=copy(N);await E.passOn(N,'payer','Kestrel Music',p,mv);r=E.check(N);ok('passed on: record good, same agreement',r.ok&&N.id===m.id&&E.holder(N,'payer').name==='Kestrel Music')
ok('the old payer can no longer sign',await thr(()=>E.pay(copy(N),p,'2027-06',1,1)));await E.pay(N,q,'2027-06',1000,200);ok('the new payer can, and old payments still count',E.check(N).ok&&N.payments.length===5)
const sneaky=copy(before);await E.pay(sneaky,p,'2027-06',1,1);ok('signing after passing on is caught',await thr(()=>E.merge(N,sneaky))==='TWO_HISTORIES')
ok('the old payer is not let go until the maker accepts',!E.accepted(N,0));ok('nobody accepts for the maker',await thr(()=>E.accept(copy(N),q,0))&&await thr(()=>E.accept(copy(N),p,0)));await E.accept(N,c,0);ok('accepted',E.accepted(N,0)&&E.check(N).ok);ok('not twice',await thr(()=>E.accept(copy(N),c,0)))
await E.receive(N,c,5);const m2=await E.take(N,'creator','Siobhan Moore',h);await E.passOn(N,'creator','Siobhan Moore',c,m2);ok('the maker side passes on too',E.check(N).ok&&E.holder(N,'creator').name==='Siobhan Moore'&&await thr(()=>E.receive(copy(N),c,3)));await E.receive(N,h,3);ok('and the new holder confirms',E.check(N).ok)
const m3=await E.take(N,'payer','Third Owner Ltd',z);await E.passOn(N,'payer','Third Owner Ltd',q,m3);await E.pay(N,z,'2027-07',5,1);ok('sold again: still one record',E.check(N).ok&&E.holder(N,'payer').hop===2&&E.holder(N,'payer',0).name==='Northlight Records'&&E.holder(N,'payer',4).name==='Kestrel Music')
const bad2=(n,f)=>{const y=copy(N);f(y);ok(n,!E.check(y).ok)}
bad2('rate changed on the way',y=>{y.agreement.terms.rate=100;});bad2('a hand-over removed',y=>{y.moves.payer.pop()});bad2('first hand-over removed',y=>{y.moves.payer.shift()});bad2('newcomer name changed',y=>{y.moves.payer[0].body.name='X'});bad2('place in the record moved',y=>{y.moves.payer[0].body.at=0});bad2('sides swapped',y=>{y.moves={creator:y.moves.payer,payer:y.moves.creator}});bad2('leaving signature replaced',y=>{y.moves.payer[0].from=y.moves.payer[0].to});bad2('extra words slipped into a hand-over',y=>{y.moves.payer[0].body.rate=1});bad2('acceptance taken out',y=>{y.receipts=y.receipts.filter(e=>e.body.kind!=='accepted')});bad2('no list of hand-overs',y=>{delete y.moves});bad2('odd hand-over',y=>{y.moves.payer=[null]})
ok('a used key cannot come back',await thr(()=>E.take(N,'payer','Northlight Records',p)));ok('not before both signed',await thr(()=>E.take(E.complete(prop,'payer',p),'payer','X',z)))
ok('the check number covers the newcomer',await E.number(N,mv)!==await E.number(N)&&await E.number(N,mv)!==await E.number(N,{body:{...mv.body,name:'Kestrel Musik'}}))
// a payment that arrives while the maker is passing it on does not break the offer
{const w=copy(before),v=copy(before),nk=K(),o=await E.take(w,'creator','Ann Moore',nk);await E.pay(v,p,'2027-06',10,2);ok('a payment during the offer is no trouble',E.takeOk(v,'creator','Ann Moore',o));await E.passOn(v,'creator','Ann Moore',c,o);const g=E.apply(w,prop,'creator',E.moved(v,'creator'));ok('and the newcomer gets it too',E.check(g).ok&&g.payments.length===5&&E.holder(g,'creator').name==='Ann Moore')}
// in messages
let D2=E.apply(copy(before),prop,'payer',await E.openPart(k,'p1',(await E.sealPart(k,'p1',(()=>{const w=copy(before);w.moves.payer=[N.moves.payer[0]];return E.moved(w,'payer')})()))));ok('newcomer completes from a message',E.check(D2).ok&&E.holder(D2,'payer').key===q.pub);const O=copy(before);await E.passOn(O,'payer','Kestrel Music',p,mv);const D3=E.apply(copy(m),prop,'creator',E.news(O,'payer',O.payments.length));ok('the other side learns of it',E.holder(D3,'payer').name==='Kestrel Music')
const forged=copy(O.moves.payer[0]);forged.from=forged.to;ok('a forged hand-over is refused',await thr(()=>E.apply(copy(m),prop,'creator',{t:'new',from:4,list:[],moves:[forged]}))==='ALTERED')}

// ── After a death ──
{const h=K(),z=K(),N=copy(m),w1=E.words('letter'),w2=E.words('letter');ok('no letter, nothing to open',await E.openLetter(N,w1)===null&&!E.sealed(N))
await E.choose(N,c,'Siobhan Moore',w1);ok('a choice is sealed, and shows no name',E.sealed(N)&&E.check(N).ok&&!/Siobhan/.test(J(N)));ok('nobody chooses for the maker',await thr(()=>E.choose(copy(N),p,'X',w2)))
ok('wrong words open nothing',await E.openLetter(N,w2)===null);const L=await E.openLetter(N,w1);ok('the letter names the heir',L.name==='Siobhan Moore');const cl=await E.claim(N,L,h);ok('claim is good',E.claimOk(N,cl));const I=E.inherit(N,cl);ok('the heir holds it, same agreement',E.check(I).ok&&I.id===m.id&&E.holder(I,'creator').name==='Siobhan Moore')
await E.receive(I,h,3);ok('the heir confirms, the old key cannot',E.check(I).ok&&await thr(()=>E.receive(copy(I),c,4)))
const alive=copy(N);await E.receive(alive,c,3);ok('any signature by the maker ends the claim',!E.claimOk(alive,cl));const L3=await E.openLetter(alive,w1);ok('an ordinary signature keeps the letter good',L3&&L3.name==='Siobhan Moore')
const still=copy(N);await E.here(still,c);ok('"I am here" ends the claim and the letter',!E.claimOk(still,cl)&&await E.openLetter(still,w1)===null&&!E.sealed(still)&&E.check(still).ok)
const two=copy(N);await E.choose(two,c,'Ann Moore',w2);ok('the newest letter counts',await E.openLetter(two,w1)===null&&(await E.openLetter(two,w2)).name==='Ann Moore')
const bad3=(n,f)=>{const y=copy(I);f(y);ok(n,!E.check(y).ok)};bad3('heir name changed',y=>{y.moves.creator[0].body.name='Eve'});bad3('heir key changed',y=>{y.moves.creator[0].body.key=z.pub});bad3('claim shown as an ordinary hand-over',y=>{y.moves.creator[0].body.kind='moved'});bad3('seal removed',y=>{y.receipts=y.receipts.filter(e=>e.body.kind!=='sealed')});bad3('unknown kind of entry',y=>{y.receipts[0].body.kind='toString'})
const eve=K(),fake={...L,letter:{...L.letter,key:eve}};ok('without the letter key there is no claim',!E.claimOk(N,await E.claim(N,fake,z)));ok('the payer cannot be inherited this way',(()=>{const y=copy(N);y.moves.payer.push(cl);return !E.check(y).ok})())
const sib=E.words('letter');await E.choose(I,h,'Finn Moore',sib);const g=K();ok('the heir can choose the next',E.check(E.inherit(I,await E.claim(I,await E.openLetter(I,sib),g))).ok&&await E.openLetter(I,w1)===null)
const o=await E.take(copy(N),'creator','Buyer',z),sold=copy(N);await E.passOn(sold,'creator','Buyer',c,o);ok('a letter from before a sale is dead',await E.openLetter(sold,w1)===null&&E.check(sold).ok)
ok('it merges with the payer\'s copy',E.check(E.merge(m,N)).ok);ok('two outcomes are caught',await thr(()=>E.merge(I,still))==='TWO_HISTORIES')
const no=E.complete(E.propose({...T,passes:false},'creator',c),'payer',p);await E.agree(no,'creator',c);await E.agree(no,'payer',p);ok('no letter when it ends with a lifetime',await thr(()=>E.choose(no,c,'S',w1)))}
{let k=0;for(let i=0;i<60000;i++)if(['skinhead','widow','graves','deceased','grief'].includes(word()))k++;ok('no unkind words are ever given out',k===0&&!E.unknown(['widow']).length)}
console.log('link sizes: invite, reply, final, payment, payment, confirm, all =',sizes.join(', '))
console.log(bad?'SOME FAILED':'all good')
