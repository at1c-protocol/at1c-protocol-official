// Run: node door/build.mjs --test
import * as C from '../src/circle.mjs'
let bad=0,n=0;const ok=(t,c)=>{n++;if(!c){bad++;console.log('FAIL '+t)}},J=JSON.stringify,copy=o=>structuredClone(o)
const who=name=>{const k=C.keyFrom(C.rnd(32));return{...k,name}},A=who('Declan'),B=who('Niamh'),M=who('Declan')
const i=C.invite(A,'We met at the book fair.');ok('the link secret is short',i.s.length===22&&C.isInvite(i.s));ok('the station sees no name',!/Declan|book/.test(J(i.drop)))
const card=C.readInvite(i.s,i.drop.parcel);ok('the card opens with the link',card.name==='Declan');ok('and with nothing else',C.readInvite(C.b64(C.rnd(16)),i.drop.parcel)===null)
const a=C.answerInvite(B,i.s,card),pb=a.person,pa=C.readAnswer(i.keep,a.drop.parcel);ok('both know each other',pa.name==='Niamh'&&pb.name==='Declan'&&pa.key===B.pub&&pb.key===A.pub);ok('keys meet, one each way',pa.out===pb.in&&pa.in===pb.out&&pa.out!==pa.in);ok('boxes meet',C.addressOf(pa.mybox)===pb.box&&C.addressOf(pb.mybox)===pa.box)
const num=await C.number(pa);ok('the same number',/^\d{12}$/.test(num)&&num===await C.number(pb));ok('all parcels are one size',new Set([i.drop.parcel.length,a.drop.parcel.length,C.seal(C.un(pa.out),{t:1}).length]).size===1)
// somebody in between, who has the link
const mi=C.invite(M,card.note),mb=C.answerInvite(B,mi.s,C.readInvite(mi.s,mi.drop.parcel)),ma=C.answerInvite({...M,name:'Niamh'},i.s,card),va=C.readAnswer(i.keep,ma.drop.parcel);ok('somebody in between gives different numbers',await C.number(va)!==await C.number(mb.person))
const ja=await C.join(A,pa),jb=await C.join(B,pb);ok('each proves their key',C.joinOk(B,pb,ja)&&C.joinOk(A,pa,jb));ok('a proof for one is no proof for another',!C.joinOk(A,pa,ja)&&!C.joinOk(M,pa,jb));ok('nobody joins with another key',!C.joinOk(A,pa,await C.join(M,pb)))
const thr=f=>{try{f();return false}catch{return true}};ok('not my own invitation',thr(()=>C.answerInvite(A,i.s,card)))
for(const[t,f]of[['name with a hidden mark',c=>c.name='Dec\u202elan'],['no name',c=>c.name=''],['extra field',c=>c.x=1],['short key',c=>c.key='AAAA'],['long note',c=>c.note='x'.repeat(301)]]){const c=copy(card);f(c);ok('refused: '+t,thr(()=>C.answerInvite(B,i.s,c)))}
const r=C.request(A,pa,'Meet on Saturday at 10?','To choose the cover.');ok('a request holds',C.requestOk(r,A.id,B.id)&&!C.requestOk(r,M.id,B.id)&&!C.requestOk({...r,extra:1},A.id,B.id));ok('it cannot be empty',thr(()=>C.request(A,pa,'','')))
const y=await C.yes(B,r,C.START);ok('a yes is proved',C.answered(r,B.pub,y)==='yes');ok('a no is a no',C.answered(r,B.pub,C.no(r))==='no')
ok('a yes to other words does not hold',C.answered({...r,what:'Give me your house'},B.pub,y)==='');ok('nobody else can say it',C.answered(r,B.pub,await C.yes(M,r,C.START))==='');ok('the chain in it cannot be swapped',C.answered(r,B.pub,{...y,chain:'sha256:'+'1'.repeat(64)})==='');ok('odd answers do not hold',C.answered(r,B.pub,{id:r.id,yes:1})===''&&C.answered(r,B.pub,{id:r.id,yes:true})===''&&C.answered(r,B.pub,{id:'x',yes:false})==='')
const s=C.seal(C.un(pa.out),r);ok('a parcel opens for its reader only',J(C.open(C.un(pb.in),s))===J(r)&&C.open(C.un(pb.out),s)===null&&C.open(C.un(pb.in),s.slice(0,-2)+'AA')===null&&C.open(C.un(pb.in),'x')===null)
let ch=[];for(const t of['joined','yes','no'])ch=C.link(ch,t,'');ok('the chain holds',C.chainOk(ch));for(const f of[c=>c.splice(1,1),c=>c[0].said='x',c=>c.reverse(),c=>c.shift()]){const c=copy(ch);f(c);ok('a torn chain shows',!C.chainOk(c))}
const l=await C.lockKey(A.seed,'204918');ok('six digits open it',(await C.unlockKey(l,'204918')).pub===A.pub&&await C.unlockKey(l,'204919')===null)
const dk=()=>crypto.subtle.generateKey({name:'AES-GCM',length:256},false,['encrypt','decrypt']),d=await dk(),ld=await C.lockKey(A.seed,'204918',d);ok('with a device key',(await C.unlockKey(ld,'204918',d)).pub===A.pub);let w='';try{await C.unlockKey(ld,'204918',await dk())}catch(e){w='no'}ok('not on another device',w==='no')
console.log(bad?`${bad} FAILED of ${n}`:`${n} of ${n} ok`);if(bad)process.exitCode=1
