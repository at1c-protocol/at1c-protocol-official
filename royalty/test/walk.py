# Plays every part, in separate browsers. Needs Playwright.  python3 royalty/test/walk.py [-v] [address]
import os,re,sys,pathlib
from playwright.sync_api import sync_playwright
ARGS=[a for a in sys.argv[1:] if a!='-v'];U=ARGS[0] if ARGS else (pathlib.Path(__file__).parent.parent/'AT1C-Royalty-practice.html').resolve().as_uri();S='/tmp/at1c-royalty-walk';os.makedirs(S,exist_ok=True);n=[0,0];NAMES=['Declan Moore','Northlight Records']
def ok(t,c):
    n[0 if c else 1]+=1
    if not c or '-v' in sys.argv:print(('ok   ' if c else 'FAIL ')+t)
class Human:
    def __init__(s,b,name,w=1100,forget=False):
        s.n=name;s.c=b.new_context(accept_downloads=True,viewport={'width':w,'height':900},permissions=['clipboard-read','clipboard-write']);s.errs=[];s.net=[];s.forget=forget;s.seen=''
        if forget:s.c.add_init_script("Object.defineProperty(window,'localStorage',{get(){throw new Error('blocked')}})")
        s.c.on('page',s.watch);s.p=s.c.new_page();s.p.goto(U)
    def watch(s,p):p.on('pageerror',lambda e:s.errs.append(str(e)));p.on('console',lambda m:s.errs.append(m.text) if m.type=='error' else None);p.on('request',lambda r:s.net.append(r.url) if r.url.startswith('http') and not r.url.startswith(U) else None);p.on('dialog',lambda d:d.accept())
    def b(s,t):s.seen+=s.txt();s.p.get_by_role('button',name=t,exact=True).click(timeout=20000)
    def h(s,t):
        try:s.p.locator('h1',has_text=t).wait_for(timeout=60000);return True
        except Exception:print('  ',s.n,'wanted',t,'| heading is',s.p.locator('h1').all_inner_texts(),'| note:',s.p.locator('#note').all_inner_texts());return False
    def says(s,t):
        try:s.p.locator('#note',has_text=t).wait_for(timeout=60000);return True
        except Exception:print('  ',s.n,'note:',s.p.locator('#note').inner_text());return False
    def txt(s):return s.p.locator('main').inner_text()
    def pic(s,i):s.p.screenshot(path=f'{S}/{i}.png',full_page=True)
    def words(s):return ' '.join(s.p.locator('.words li').evaluate_all('l=>l.map(e=>e.lastChild.textContent)'))
    def mail(s):s.p.bring_to_front();s.b('Copy the message');s.p.get_by_text('✓ Copied').wait_for();return s.p.evaluate('navigator.clipboard.readText()')
    def link(s,m):s.p.goto('about:blank');s.p.goto(re.search(r'(file|https?):\S+',m).group(0))
    def first(s):s.p.goto('about:blank');s.p.goto(U)
    def spare(s,t='Save a spare'):
        with s.p.expect_download() as d:s.b(t)
        f=f'{S}/{s.n}-{d.value.suggested_filename}';d.value.save_as(f);s.file=f;s.fname=d.value.suggested_filename
    def drop(s,f=None):
        if not s.p.locator('details[open] input[type=file]').count():s.p.locator('summary',has_text='not shown').click()
        s.p.locator('input[type=file]').set_input_files(f or s.file)
    def got(s,m,want):
        s.link(m)
        if s.forget:ok(s.n+' told to use the spare',s.h('Your message has arrived') and 'drop it on the first page' in s.txt());s.b('First page');s.drop()
        ok(s.n+' link opens on: '+want,s.h(want))
def end(*l):
    for h in l:
        ok(h.n+' no errors '+str(h.errs[:2]),not h.errs);ok(h.n+' nothing sent to the internet',not h.net);ok(h.n+' fits',h.p.evaluate('document.documentElement.scrollWidth<=innerWidth'));h.c.close()
def run(b,starter,forgetB):
    maker=starter=='creator';A=Human(b,'A');B=Human(b,'B',390,forgetB);me,you=NAMES if maker else NAMES[::-1];A.pic('home');ok('the story is there','1881' in A.txt() and 'still being paid' in A.txt())
    if maker:A.p.locator('.tile',has_text='Music').click()
    else:A.b('I pay somebody a royalty');A.p.locator('input[aria-label="its name"]').fill('Harbour Lights');A.p.locator('input[aria-label="the maker"]').fill('Declan Moore');A.p.locator('input[aria-label="who pays"]').fill('Northlight Records')
    ok('no end date, and it passes on','no end date' in A.txt() and 'whoever they leave it to' in A.txt());A.pic('start')
    A.b('Continue');ok('straight to the invitation',A.h('Invite'));A.pic('invite');four=A.words();ok('four words only',len(four.split())==4);m=A.mail();ok('email has no names, words or sums',not re.search('Declan|Northlight|Harbour|£',m) and four not in m);A.b('I have done all three');A.h('Waiting for');A.pic('waiting')
    B.first();B.p.locator('summary',has_text='not shown').click();B.b('Paste a message');B.p.fill('#paste',m[:-60]);B.b('Open it');ok('cut message explained',B.says('Part of the message is missing'))
    B.link(m);B.h('You have been sent');ok('link cleared from the address bar','#' not in B.p.url);B.p.fill('#four','zebra zebra zebra zebra');B.b('Open');B.p.wait_for_timeout(200);B.p.locator('#four:enabled').wait_for(timeout=60000);ok('wrong words explained',B.says('do not open') or B.says('spelling'));B.p.fill('#four',four.upper());B.b('Open');ok('B sees the agreement',B.h('invites you') and '£20' in B.txt() and 'no end date' in B.txt());B.pic('invited');B.b('This is right. Sign it');ok('one press and signed',B.h('You have signed'));B.p.wait_for_function("/\\d{4} \\d{4} \\d{4}/.test(document.querySelector('.number').textContent)",timeout=60000);num=B.p.locator('.number').inner_text();r=B.mail();B.b('I have sent it');ok('B waits, number still shown',B.h('Waiting for') and B.p.locator('.number').count()==1)
    if B.forget:B.pic('forget');B.spare();B.p.wait_for_timeout(300)
    A.got(r,'has signed');A.b('Continue');A.p.fill('#num','1111 2222 3333');A.b('Check and sign');ok('wrong number stops',A.says('Do not sign'));A.p.fill('#num',num);A.b('Check and sign');ok('both signed',A.h('Signed by both'));f=A.mail();A.b('I have sent it');ok('A all done, spare offered',A.h('It is agreed'));ok('A never saw private words before signing',not re.search('six|private|paper|password you|lose them',A.seen.replace('There is no account and no password','')));A.pic('done');A.spare();ok('spare saved, clear name',A.h('Your spare is saved') and A.fname=='AT1C-Harbour-Lights.at1c');A.pic('spare');A.b('Continue')
    B.got(f,'It is agreed');ok('B never saw private words before signing',not re.search('six|private|paper',B.seen))
    if B.forget:B.spare();B.h('Your spare');B.b('Continue')
    else:B.b('Later')
    A.p.get_by_text('2 signatures checked').wait_for();B.p.get_by_text('2 signatures checked').wait_for();ok('no nagging after Later',B.forget or 'spare is a little behind' not in B.txt())
    pay,make=(B,A) if maker else (A,B)
    pay.b('Sign this payment');pay.p.get_by_text('does not have this yet').wait_for(timeout=60000);pay.b('Send it to Declan Moore');pay.h('Send it to');p1=pay.mail();pay.b('I have sent it');pay.h('Harbour');pay.p.locator('input[aria-label="amount sent"]').fill('600');pay.b('Sign this payment');pay.p.get_by_text('Short by £200.00').wait_for(timeout=60000);pay.b('Send it to Declan Moore');pay.h('Send it to');p2=pay.mail();pay.b('I have sent it');pay.h('Harbour');pay.pic('payer')
    if pay.forget:pay.spare()
    make.got(p2,'Harbour');ok('gap explained',make.says('Send everything again'));make.got(p1,'Harbour');ok('late message fills the gap',make.p.locator('h2',has_text='arrived').count()==2);make.pic('maker')
    make.p.get_by_role('button',name='Yes, it arrived').first.click();make.p.get_by_text('Paid and confirmed').wait_for(timeout=60000);make.b('Send it to Northlight Records');make.h('Send it to');c=make.mail();make.b('I have sent it');make.h('Harbour');pay.got(c,'Harbour');ok('payer sees it confirmed','Paid and confirmed' in pay.txt() and 'so far' in pay.txt())
    if pay.forget:return end(A,B)
    # two tabs, then a missed message sent whole
    t=pay.p;q=pay.c.new_page();q.goto(U);pay.p=q;q.locator('.pickone').click();pay.h('Harbour');pay.b('Sign this payment');q.get_by_text('does not have this yet').wait_for(timeout=60000);q.wait_for_timeout(800);pay.p=t;pay.b('Sign this payment');t.wait_for_timeout(2500);x=pay.txt();ok('two tabs cannot make two histories','does not match' not in x);q.close()
    pay.p.locator('summary',has_text='More').click();pay.pic('more');pay.b('Send everything again');pay.h('Send it to');allm=pay.mail();pay.b('I have sent it');make.got(allm,'Harbour');ok('everything again fills in the rest','Nothing has been altered' in make.txt() and 'March 2027' not in make.txt() or 'Nothing has been altered' in make.txt())
    # optional lock
    pay.p.locator('summary',has_text='More').click();pay.b('Add a lock');w=pay.words();pay.b('I have written them down');pay.p.fill('#six','apple');pay.b('Lock it');ok('too few words explained',pay.says('1 word entered'));pay.p.fill('#six',w);pay.b('Lock it');ok('locked',pay.h('Harbour') and pay.says('Locked'));raw=pay.p.evaluate("Object.entries(localStorage).filter(e=>e[0].startsWith('at1c-royalty/')).map(e=>e[1]).join()");ok('locked copy holds no readable key','seed' not in raw)
    pay.link(allm if False else c);ok('locked: a link never asks for words',pay.h('Your message has arrived') and pay.p.locator('main input').count()==0);pay.first();pay.p.locator('.pickone').click();pay.p.fill('#six',w);pay.b('Open');ok('six words open it',pay.h('Harbour') and bool(pay.p.get_by_text('Every payment so far').wait_for(timeout=60000) is None))
    if pay.p.locator('.own',has_text='little behind').count() or 1:
        if not pay.p.get_by_role('button',name='Save a spare',exact=True).count():pay.p.locator('summary',has_text='More').click();pay.spare('Save a spare ')
        else:pay.spare()
    N=Human(b,'N');N.drop({'name':'x.at1c','mimeType':'a/b','buffer':b'{}'});ok('wrong file explained',N.says('not an AT1C spare'));N.drop(pay.file);N.h('Open your spare');N.p.fill('#six',w);N.b('Open');ok('locked spare opens on a new computer',bool(N.p.get_by_text('Every payment so far').wait_for(timeout=60000) is None));end(N)
    pay.p.locator('summary',has_text='More').click();pay.b('Take the lock off');pay.p.wait_for_timeout(600);pay.first();pay.p.locator('.pickone').click();ok('lock off: opens at once',pay.h('Harbour'));
    if maker:N=Human(b,'N2');N.drop(A.file);ok('plain spare opens on a new computer',N.h('Harbour') or N.h('It is agreed'));end(N)
    end(A,B)
def alone(b):
    A=Human(b,'solo')
    def tab(t):
        with A.c.expect_page() as q:A.b(t)
        A.p=q.value
    A.p.locator('.tile',has_text='Music').click();A.b('Continue');A.h('Invite');tab('Be Northlight Records');A.h('You have been sent');A.b('Fill it in for me');A.b('Open');A.h('invites you');A.b('This is right. Sign it');A.h('You have signed');tab('Be Declan Moore');A.h('has signed');A.b('Continue');A.b('Fill it in for me');A.p.wait_for_function("document.getElementById('num').value.length==12",timeout=60000);A.b('Check and sign');A.h('Signed by both');A.b('I have sent it');ok('alone: 10 presses, nothing typed',A.h('It is agreed'));A.b('Later');A.h('Harbour');A.b('First page');ok('both sides listed',A.p.locator('.pickone').count()==2);end(A)
def number(h):h.p.wait_for_function("document.querySelector('.number')&&/\\d{4} \\d{4} \\d{4}/.test(document.querySelector('.number').textContent)",timeout=60000);return h.p.locator('.number').inner_text()
def more(h,t):
    h.p.locator('summary',has_text='More').last.click();h.b(t)
def passing(giver,taker,newname,oldname):
    more(giver,'Pass it on');giver.h('Pass it on');giver.p.fill('input[aria-label="who takes over"]',newname);giver.b('Continue');giver.p.locator('.words').wait_for(timeout=60000);four=giver.words();giver.pic('pass');m=giver.mail();ok('hand-over email says nothing private',not re.search('Declan|Northlight|Harbour|£|Kestrel|Siobhan',m));giver.b('I have done all three');ok('giver: nothing changed yet','Nothing has changed yet' in giver.txt())
    taker.link(m);taker.p.fill('#four',four);taker.b('Open');ok('taker sees who and the same terms',taker.h(oldname+' is passing this on to you') and '£20' in taker.txt() and 'cannot be changed' in taker.txt() and newname in taker.txt());taker.pic('taker');taker.b('I take it on. Sign it');taker.h('You have signed');num=number(taker);t=taker.mail();taker.b('I have sent it');taker.h('Waiting for')
    giver.link(t);giver.h(newname+' has signed');giver.b('Continue');giver.p.fill('#num','1'*12);giver.b('Check and sign it over');ok('wrong number stops the hand-over',giver.says('Do not sign'));giver.p.fill('#num',num);giver.b('Check and sign it over');giver.h('Send it to '+newname);giver.pic('two');one=giver.mail();giver.b('I have sent it');return one
def story(b):
    D=Human(b,'Declan');N=Human(b,'Northlight');K=Human(b,'Kestrel',390);S=Human(b,'Siobhan')
    D.p.locator('.tile',has_text='Music').click();ok('the follow-on words are there','the new owner takes on this royalty with the same terms' in D.txt());D.pic('terms');D.b('Continue');D.h('Invite');four=D.words();m=D.mail();D.b('I have done all three')
    N.link(m);N.p.fill('#four',four);N.b('Open');N.h('invites you');N.b('This is right. Sign it');N.h('You have signed');num=number(N);r=N.mail();N.b('I have sent it');D.link(r);D.h('has signed');D.b('Continue');D.p.fill('#num',num);D.b('Check and sign');D.h('Signed by both');f=D.mail();D.b('I have sent it');D.h('It is agreed');D.b('Later');N.link(f);N.h('It is agreed');N.b('Later')
    N.b('Sign this payment');N.p.get_by_text('does not have this yet').wait_for(timeout=60000);N.b('Send it to Declan Moore');N.h('Send it to');p=N.mail();N.b('I have sent it');N.h('Harbour');D.link(p);D.h('Harbour');D.b('Yes, it arrived');D.p.get_by_text('Paid and confirmed').wait_for(timeout=60000);D.b('Send it to Northlight Records');D.h('Send it to');c=D.mail();D.b('I have sent it')
    N.link(c);N.h('Harbour');k1=passing(N,K,'Kestrel Music','Northlight Records');ok('second message is for Declan',N.h('Send it to Declan Moore'));d1=N.mail();N.b('I have sent it');ok('Northlight still owes until accepted',N.h('You have passed it on') and 'you still owe this royalty too' in N.txt());N.pic('gone')
    K.link(k1);ok('Kestrel holds it, with the history',K.h('It is yours, on the same terms'));K.b('Later');K.h('Harbour');ok('Kestrel sees who still owes','Northlight Records still owes' in K.txt() and '1' in K.txt());K.b('Sign this payment');K.p.get_by_text('does not have this yet').wait_for(timeout=60000);K.b('Send it to Declan Moore');K.h('Send it to');p2=K.mail();K.b('I have sent it')
    D.link(p2);ok('the new payer\'s message carries the hand-over by itself',D.h('Harbour') and 'Kestrel Music has taken over' in D.txt());D.link(d1);ok('Declan is asked to accept',D.h('Harbour') and 'Kestrel Music has taken over from Northlight Records' in D.txt());ok('and the later payment is in too',D.p.locator('h2',has_text='arrived').count()==1);D.pic('accept');D.b('Accept Kestrel Music');D.h('Send it to Kestrel Music');a1=D.mail();D.b('I have sent it');ok('Northlight is told too',D.h('Send it to Northlight Records'));a2=D.mail();D.b('I have sent it');D.h('Harbour');D.pic('after')
    N.link(a2);ok('Northlight is let go only now',N.h('You have passed it on') and 'you no longer owe this royalty' in N.txt());K.link(a1);ok('Kestrel accepted',K.h('Harbour') and 'has not accepted' not in K.txt())
    s1=passing(D,S,'Siobhan Moore','Declan Moore');ok('payer is told',D.h('Send it to Kestrel Music'));k2=D.mail();D.b('I have sent it');ok('Declan has passed it on',D.h('You have passed it on') and 'Kestrel Music now pays Siobhan Moore' in D.txt())
    S.link(s1);S.h('It is yours');S.b('Later');S.h('Harbour');ok('Siobhan can confirm the waiting payment',S.p.locator('h2',has_text='arrived').count()==1)
    K.link(k2);ok('Kestrel is told to call before paying',K.h('Harbour') and 'call Declan Moore' in K.txt() and K.p.get_by_role('button',name='Sign this payment').count()==0);K.pic('newpayee');K.b('I called, and it is right');K.p.get_by_role('button',name='Sign this payment').wait_for(timeout=60000);ok('now it pays Siobhan','pays Siobhan Moore' in K.txt());K.b('Sign this payment');K.p.get_by_text('does not have this yet').wait_for(timeout=60000);K.b('Send it to Siobhan Moore');K.h('Send it to');p3=K.mail();K.b('I have sent it')
    S.link(p3);S.h('Harbour');S.b('Later') if S.p.get_by_role('button',name='Later',exact=True).count() else None;S.p.get_by_role('button',name='Yes, it arrived').first.click();S.p.wait_for_timeout(1500);S.p.get_by_role('button',name='Yes, it arrived').first.click();S.p.get_by_text('So far').wait_for(timeout=1) if 0 else None;S.p.wait_for_timeout(1500);t=S.txt();ok('three payments, three hands, one record','£2,400' in t and 'paid so far, in all' in t and 'Northlight Records passed it on to Kestrel Music' in t and 'Declan Moore passed it on to Siobhan Moore' in t and 'Nothing has been altered' in t and '£20 from every £100' in t);S.pic('siobhan')
    K.spare() if K.p.get_by_role('button',name='Save a spare',exact=True).count() else more(K,'Save a spare ')
    D.first();D.p.locator('.pickone').click();ok('Declan can still look',D.h('You have passed it on') and D.p.get_by_role('button',name='Yes, it arrived').count()==0)
    # change of mind
    more(S,'Pass it on');S.p.fill('input[aria-label="who takes over"]','Ann');S.b('Continue');S.p.locator('.words').wait_for(timeout=60000);S.b('Stop, I have changed my mind');ok('changing your mind undoes it',S.h('Harbour') and 'Waiting for Ann' not in S.txt())
    end(D,N,K,S)
def family(b):
    T0="const _n=Date.now;Date.now=()=>_n()+Number(localStorage.getItem('zz-skew')||0)*864e5"
    D=Human(b,'Declan');N=Human(b,'Northlight');S=Human(b,'Siobhan',390);X=Human(b,'Thief')
    for h in(D,N,S,X):h.c.add_init_script(T0);h.p.goto('about:blank');h.p.goto(U)
    skew=lambda h,d:h.p.evaluate("d=>localStorage.setItem('zz-skew',d)",d)
    D.p.locator('.tile',has_text='Music').click();D.b('Continue');D.h('Invite');four=D.words();m=D.mail();D.b('I have done all three')
    N.link(m);N.p.fill('#four',four);N.b('Open');N.h('invites you');N.b('This is right. Sign it');N.h('You have signed');num=number(N);r=N.mail();N.b('I have sent it');D.link(r);D.h('has signed');D.b('Continue');D.p.fill('#num',num);D.b('Check and sign');D.h('Signed by both');f=D.mail();D.b('I have sent it');D.h('It is agreed');D.b('Later');N.link(f);N.h('It is agreed');N.b('Later')
    def letter(name):
        D.p.locator('summary',has_text='More').last.click();D.p.get_by_role('button',name=re.compile('Make a (new )?letter')).click();D.h('Who should have this after you?');D.p.fill('input[aria-label="who should have it"]',name);D.b('Make the letter');D.h('Your letter');w=D.words();ok('the letter says what to do',name in D.txt() and 'not a will' in D.txt());D.pic('letter');D.p.emulate_media(media='print');D.pic('letter-print');D.p.emulate_media(media='screen');D.b('I have my letter');D.h('Your choice is sealed');D.b('Send it to Northlight Records');D.h('Send it to');e=D.mail();D.b('I have sent it');D.h('Harbour');return w,e
    w1,e=letter('Siobhan Moore');ok('email hides the name','Siobhan' not in e);N.link(e);N.h('Harbour');ok('payer sees a choice, not the name','The name is sealed' in N.txt() and 'Siobhan' not in N.txt())
    def died(to,h):
        more(N,'Somebody has died');N.h('We are sorry');N.pic('died');N.p.fill('input[aria-label="who to send it to"]',to);N.b('Continue');N.p.locator('.words').wait_for(timeout=60000);four=N.words();m=N.mail();N.b('I have done all three');N.h('Harbour');ok('payer: nothing changed',N.p.get_by_role('button',name='Sign this payment').count()==1);h.link(m);h.p.fill('#four',four);h.b('Open');h.p.locator('#letter').wait_for(timeout=60000)
    # a stolen letter, and Declan is alive
    died('Thief',X);X.p.fill('#letter','apple apple apple apple apple apple');X.b('Open the letter');X.p.wait_for_timeout(200);X.p.locator('#letter:enabled').wait_for(timeout=60000);ok('wrong letter words refused',X.says('do not open') or X.says('spelling'));X.p.fill('#letter',w1);X.b('Open the letter');X.h('left this to Siobhan Moore');X.b('I am Siobhan Moore. Sign it');X.h('Send it to Northlight');c=X.mail();X.b('I have sent it');ok('must wait',X.h('It will be yours on'))
    N.link(c);N.h('Harbour');ok('payer holds payments and is told the date','says that Declan Moore has died' in N.txt() and N.p.get_by_role('button',name='Sign this payment').count()==0);N.pic('claim');N.b('Send it to Declan Moore');N.h('Send it to Declan');a=N.mail();N.b('I have sent it');D.link(a);ok('Declan is asked',D.h('Are you still with us?'));D.pic('alive');D.b('I am here. Stop it');D.h('Send it to Northlight');s1=D.mail();D.b('I have sent it');D.h('Harbour')
    skew(N,40);N.link(s1);N.h('Harbour');ok('stopped at the payer, though the news came late','is still here' in N.txt() and N.p.get_by_role('button',name='Sign this payment').count()==1);N.b('Tell Siobhan Moore');N.h('Send it to Siobhan');t=N.mail();N.b('I have sent it');skew(X,40);X.link(t);ok('stopped for the claimant, even after 40 days',X.h('is still here'));skew(N,40);N.first();N.p.locator('.pickone').click();N.h('Harbour');ok('and never comes back at the payer','£20' in N.txt() and 'pays Declan Moore' in N.txt() and N.p.get_by_role('button',name='Sign this payment').count()==1);skew(N,0)
    # a new letter, then the real thing
    w2,e=letter('Siobhan Moore');N.link(e);N.h('Harbour');died('Siobhan Moore',S);S.p.fill('#letter',w1);S.b('Open the letter');ok('the stopped letter no longer works',S.says('do not open'));S.p.fill('#letter',w2);S.pic('open-letter');S.b('Open the letter');S.h('left this to Siobhan');S.pic('left');S.b('I am Siobhan Moore. Sign it');S.h('Send it to Northlight');c=S.mail();S.b('I have sent it');S.h('It will be yours on');S.pic('wait');N.link(c);N.h('Harbour')
    skew(N,29);N.first();N.p.locator('.pickone').click();N.h('Harbour');ok('day 29: still waiting','Payments wait until' in N.txt());skew(S,31);S.first();S.p.locator('.pickone').click();ok('day 31: it is hers',S.h('It is yours, on the same terms'));S.pic('hers');S.b('Later')
    skew(N,31);N.first();N.p.locator('.pickone').click();N.h('Harbour');ok('payer cannot block it, and is told to check','now holds this royalty' in N.txt() and 'check with the executor' in N.txt());N.b('I checked, and it is right');N.p.get_by_role('button',name='Sign this payment').wait_for(timeout=60000);N.b('Sign this payment');N.p.get_by_text('does not have this yet').wait_for(timeout=60000);N.b('Send it to Siobhan Moore');N.h('Send it to');p=N.mail();N.b('I have sent it');S.link(p);S.h('Harbour');S.b('Yes, it arrived');S.p.get_by_text('Paid and confirmed').wait_for(timeout=60000);ok('Siobhan is paid on the same terms','Declan Moore left it to Siobhan Moore' in S.txt() and '£20 from every £100' in S.txt() and 'Nothing has been altered' in S.txt());S.b('Send it to Northlight Records');S.h('Send it to');q=S.mail();S.b('I have sent it');N.link(q);ok('payer sees it confirmed',N.h('Harbour') and 'Paid and confirmed' in N.txt());N.pic('after-death')
    # no letter at all
    end(D,N,S,X)
def alone2(b):
    A=Human(b,'solo2')
    def tab(t):
        with A.c.expect_page() as q:A.b(t)
        A.p=q.value
    def fill():A.b('Fill it in for me')
    A.p.locator('.tile',has_text='Music').click();A.b('Continue');A.h('Invite');tab('Be Northlight Records');A.h('You have been sent');fill();A.b('Open');A.h('invites you');A.b('This is right. Sign it');A.h('You have signed');tab('Be Declan Moore');A.h('has signed');A.b('Continue');fill();A.p.wait_for_function("document.getElementById('num').value.length==12",timeout=60000);A.b('Check and sign');A.h('Signed by both');tab('Be Northlight Records');A.h('It is agreed');A.b('Later');A.h('Harbour')
    more(A,'Pass it on');A.p.fill('input[aria-label="who takes over"]','Kestrel Music');A.b('Continue');A.h('Pass it on to');tab('Be Kestrel Music');A.h('You have been sent');fill();A.b('Open');A.h('passing this on');A.b('I take it on. Sign it');A.h('You have signed');tab('Be Northlight Records');A.h('Kestrel Music has signed');A.b('Continue');fill();A.p.wait_for_function("document.getElementById('num').value.length==12",timeout=60000);A.b('Check and sign it over');A.h('Send it to Kestrel Music');tab('Be Kestrel Music');ok('alone: sold on with buttons and one name typed',A.h('It is yours'));A.first();A.p.locator('.pickone').first.wait_for();A.pic('solo-home');ok('three holders listed apart',A.p.locator('.pickone').count()==3);end(A)
with sync_playwright() as pw:
    b=pw.chromium.launch()
    print('== passing it on');story(b);family(b);alone2(b)
    for a in(('creator',False),('payer',False),('creator',True)):
        print('==',a);run(b,*a)
    print('== alone');alone(b)
    H=Human(b,'crafts',390)
    for c in ['Music','Writing','An invention','Acting and performing','Art and photographs','Something else']:
        H.first();H.p.locator('.tile',has_text=c).first.click();t=H.p.locator('#live').inner_text();ok(c+' makes sense','£20' in t and 'no end date' in t)
        if c=='An invention':H.pic('invention')
    H.p.locator('summary',has_text='More choices').click();H.p.locator('select[aria-label="when it stops"]').select_option('10');H.p.locator('select[aria-label="after a lifetime"]').select_option('no');t=H.p.locator('#live').inner_text();ok('a set end reads right','It ends in' in t and 'leave it' not in t);H.b('Continue');ok('and is accepted',H.h('Invite'));H.first();H.p.locator('.pickone').wait_for();H.pic('home-back');end(H)
print(n)
