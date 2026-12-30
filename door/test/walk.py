# Two people in separate browsers and a real sorting station. Needs PHP and Playwright.  python3 door/test/walk.py [-v]
import json,os,re,subprocess,sys,tempfile,time,urllib.request,urllib.error,pathlib,hashlib,shutil,glob
from playwright.sync_api import sync_playwright
HERE=pathlib.Path(__file__).resolve().parent.parent;ROOT=tempfile.mkdtemp();WEB=ROOT+'/public';BOX=ROOT+'/at1c-station';PORT=8199;U=f'http://127.0.0.1:{PORT}/AT1C-Door-practice.html';S='/tmp/at1c-door-walk';os.makedirs(S,exist_ok=True);os.makedirs(WEB)
for f in('AT1C-Door-practice.html','at1c-station.php'):shutil.copy(HERE/f,WEB)
def serve():
    p=subprocess.Popen(['php','-S',f'127.0.0.1:{PORT}','-t',WEB],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:urllib.request.urlopen(U).read();return p
        except Exception:time.sleep(.1)
srv=serve();n=[0,0]
def ok(t,c):
    n[0 if c else 1]+=1
    if not c or '-v' in sys.argv:print(('ok   ' if c else 'FAIL ')+t)
def ask(q,raw=None):
    r=urllib.request.Request(f'http://127.0.0.1:{PORT}/at1c-station.php',data=raw if raw is not None else json.dumps(q).encode(),headers={'Content-Type':'application/json'})
    try:
        with urllib.request.urlopen(r) as x:return x.status,json.load(x)
    except urllib.error.HTTPError as e:return e.code,json.load(e)
# ── The station alone ──
k='a'*64;ad=hashlib.sha256(b'AT1C/box/v1 '+k.encode()).hexdigest()
ok('drop',ask({'do':'drop','to':ad,'parcel':'one'})[0]==200 and ask({'do':'drop','to':ad,'parcel':'two'})[0]==200);c=ask({'do':'collect','keys':['b'*64,k]})[1]['parcels'];ok('collect, in order',[(x['box'],x['parcel']) for x in c]==[(1,'one'),(1,'two')])
ok('the address does not open the box',ask({'do':'collect','keys':[ad]})[1]['parcels']==[]);ask({'do':'done','key':ad,'ids':[x['id'] for x in c]});ok('nor empty it',len(ask({'do':'collect','keys':[k]})[1]['parcels'])==2);ask({'do':'done','key':k,'ids':[c[0]['id'],'../../x',5]});ok('only what is named is deleted',[x['parcel'] for x in ask({'do':'collect','keys':[k]})[1]['parcels']]==['two'])
for t,q in[('path in address',{'do':'drop','to':'../'+'a'*61,'parcel':'x'}),('capital letters',{'do':'drop','to':'A'*64,'parcel':'x'}),('newline',{'do':'drop','to':'a'*64+'\n','parcel':'x'}),('html parcel',{'do':'drop','to':ad,'parcel':'<b>'}),('empty',{'do':'drop','to':ad,'parcel':''}),('huge',{'do':'drop','to':ad,'parcel':'x'*70001}),('no such thing',{'do':'list'}),('odd keys',{'do':'collect','keys':['x']}),('too many keys',{'do':'collect','keys':[k]*201}),('nothing',[])]:ok('refused: '+t,ask(q)[0]==400)
ok('unreadable refused',ask(0,b'{')[0]==400 and ask(0,b'x'*200000)[0]==400);full='c'*64;ok('a box can be full',[ask({'do':'drop','to':full,'parcel':'x'})[0] for _ in range(61)].count(200)==60);shutil.rmtree(BOX+'/'+full)
try:urllib.request.urlopen(U.replace('AT1C-Door-practice.html','at1c-station.php'));got=200
except urllib.error.HTTPError as e:got=e.code
ok('looking at it shows nothing',got==405);old=f'{BOX}/{"d"*64}';os.makedirs(old);f=f'{old}/{int(time.time())-31*86400}0000000-{"0"*16}';open(f,'w').write('x');os.utime(BOX+'/count',(1,1));ask({'do':'collect','keys':[]});ok('old parcels go after 30 days',not os.path.exists(old));ok('kept outside the public folder',not os.path.exists(WEB+'/at1c-station'))
ask({'do':'done','key':k,'ids':[c[1]['id']]})
# ── Two people ──
class Human:
    def __init__(s,b,name,digits,w=1000):
        s.n=name;s.d=digits;s.c=b.new_context(viewport={'width':w,'height':850},permissions=['clipboard-read','clipboard-write']);s.p=s.c.new_page();s.err=[];s.out=set();s.p.on('pageerror',lambda e:s.err.append(str(e)));s.p.on('request',lambda r:s.out.add(re.sub('[?#].*','',r.url)));s.p.goto(U)
    def b(s,t):s.p.get_by_role('button',name=t,exact=True).click(timeout=20000)
    def h(s,t,ms=40000):
        try:s.p.locator('h1',has_text=t).wait_for(timeout=ms);return True
        except Exception:print('  ',s.n,'wanted',t,'| has',s.p.locator('h1').all_inner_texts(),s.p.locator('#note').all_inner_texts());return False
    def says(s,t):
        try:s.p.locator('#note',has_text=t).wait_for(timeout=20000);return True
        except Exception:print('  ',s.n,'note:',s.p.locator('#note').all_inner_texts());return False
    def see(s,t,ms=40000):
        try:s.p.locator('main').get_by_text(t).first.wait_for(timeout=ms);return True
        except Exception:print('  ',s.n,'did not see',t);return False
    def six(s,d=None):s.p.locator('.six input:enabled').first.wait_for();s.p.locator('.six input').first.click();s.p.keyboard.type(d or s.d)
    def txt(s):return s.p.locator('main').inner_text()
    def pic(s,i):s.p.screenshot(path=f'{S}/{i}.png',full_page=True)
    def join(s):s.b('Start here');s.p.fill('input',s.n);s.b('Continue');s.h('Lock it');s.six();s.h('Once more');s.six()
    def item(s,t):s.p.locator('.wait',has_text=t).first.click()
with sync_playwright() as pw:
    b=pw.chromium.launch();D=Human(b,'Declan','204918');N=Human(b,'Niamh','771305',390)
    D.b('Start here');D.p.fill('input','Declan');D.b('Continue');D.six('111111');ok('easy digits refused',D.says('easy to guess'));D.six();D.h('Once more');D.six('204919');ok('a slip is caught',D.h('Lock it') and D.says('different'));D.six();D.h('Once more');D.six();ok('joined',D.h(', Declan') and 'The keys to your life are in your hands' in D.txt());D.pic('door')
    D.b('Invite somebody');D.p.fill('textarea','We met at the book fair.');D.b('Make the link');D.h('Give them this link');D.b('Copy the link');D.says('Copied');link=D.p.evaluate('navigator.clipboard.readText()');ok(f'the link is short: {len(link)-len(U)} characters',len(link)-len(U)==25);D.pic('link')
    N.p.goto('about:blank');N.p.goto(link);ok('the newcomer is told why',N.see('Somebody has invited you'));ok('the link leaves the address bar','#' not in N.p.url);N.join();ok('who, why, how, and what a yes does',N.h('Declan would like to connect') and all(x in N.txt() for x in('book fair','They gave you this link','see nothing else')));N.pic('invited');N.b('Yes, I will call them');ok('call',N.h('Call Declan'));ok('and at the other door, by itself',D.h(', Declan') and D.see('Niamh would like to connect'));D.item('Niamh would like')
    num=lambda h:(h.p.wait_for_function("/\\d{4} \\d{4} \\d{4}/.test(document.querySelector('.num')?.textContent||'')",timeout=40000),h.p.locator('.num').inner_text())[1];a,c=num(D),num(N);ok('both see one number',a==c);N.pic('number')
    D.b('It matches');D.h('Is it you?');D.six('000001');ok('wrong digits refused',D.says('not your six digits'));D.six();ok('waits for the other side',D.see('Waiting for Niamh'));N.b('It matches');N.six();ok('connected at both',N.see('Connected since') and D.see('Connected since'))
    D.item('Connected since');D.b('Ask Niamh for a yes');D.p.fill('input','Meet on Saturday at ten?');D.p.fill('textarea','To choose the cover.');D.b('Send it');D.h(', Declan');t=time.time();ok('it arrives with nobody copying anything',N.see('Declan asks: Meet on Saturday at ten?'));print('   seconds to arrive:',round(time.time()-t,1));N.pic('waiting');N.item('Declan asks');ok('who and why',N.h('Meet on Saturday') and 'To choose the cover.' in N.txt() and 'in your circle since' in N.txt());N.pic('look');N.b('Yes');N.six();ok('it joins the chain',N.see('You said yes to Declan: Meet on Saturday at ten?'));N.pic('chain')
    ok('the yes comes back',D.see('Niamh said yes'));D.item('Niamh said yes');ok('and is checked',D.see("Niamh's own key signed exactly these words"));D.pic('yes');D.b('Back to my door')
    # the other way, and a no
    N.item('Connected since');N.b('Ask Declan for a yes');N.p.fill('input','May I use your photograph?');N.b('Send it');D.see('Declan')and D.see('Niamh asks: May I use');D.item('Niamh asks');ok('a missing why is said',"did not say" in D.txt());D.b('No');ok('no needs no digits',D.see('You said no to Niamh'));ok('the no arrives',N.see('Declan said no'))
    # the station sees nothing, and holds nothing afterwards
    time.sleep(1);left=[x for x in glob.glob(BOX+'/**',recursive=True) if os.path.isfile(x) and not x.endswith('count')];ok('nothing left behind',left==[])
    srv.terminate();srv.wait();D.item('Connected since');D.b('Ask Niamh for a yes');D.p.fill('input','Are you there?');D.b('Send it');ok('station away: nothing lost, and it says so',D.says('when the sorting station can be reached') and D.see('Nothing is lost'));srv=serve();ok('it goes when the station is back',N.see('Declan asks: Are you there?'))
    time.sleep(.5)
    D.item('Connected since');D.b('Ask Niamh for a yes');D.p.fill('input','Secret words here');srvfiles=[];D.p.route('**/at1c-station.php',lambda r:(srvfiles.append(r.request.post_data),r.continue_())[1]);D.b('Send it');D.h(', Declan');time.sleep(1);x=' '.join(srvfiles);ok('the station is given no names or words',not re.search('Declan|Niamh|Secret|at1c#',x) and '"drop"' in x)
    # an invitation opens once; two tabs; a stranger; taking somebody out
    X=Human(b,'Eve','918273');X.p.goto('about:blank');X.p.goto(link);X.join();ok('a used link is dead',X.h('This invitation has ended'))
    q=D.c.new_page();q.goto(U);q.locator('.wait',has_text='Connected since').wait_for();ok('a second tab shows the same door',q.locator('ol li').count()==D.p.locator('ol li').count());q.close()
    N.p.goto('about:blank');N.p.goto(U);ok('still there on coming back',N.h(', Niamh') and N.see('Secret words here'));N.item('Connected since');N.p.locator('summary',has_text='out of my circle').click();N.b('Take them out');ok('taken out',N.see('Nobody yet') and N.see('You took Declan out') and 'Declan asks' not in N.txt())
    raw=D.p.evaluate("localStorage.getItem('at1c-door/v1')");ok('my key is kept locked, with a device key too','"device"' in raw and '"seed"' not in raw)
    D.b('Invite somebody');D.p.fill('textarea','x');D.b('Make the link');D.h('Give them');D.b('Copy the link');D.says('Copied');l2=D.p.evaluate('navigator.clipboard.readText()');D.b('Take the link back');D.h(', Declan');X.b('My door');X.h(', Eve');X.p.goto('about:blank');X.p.goto(l2);ok('a link taken back is dead',X.h('This invitation has ended'))
    for z in(D,N,X):ok(z.n+' no errors '+str(z.err[:2]),not z.err);ok(z.n+' talks only to its own site',all(u.startswith(f'http://127.0.0.1:{PORT}/') for u in z.out));ok(z.n+' fits',z.p.evaluate('document.documentElement.scrollWidth<=innerWidth'))
srv.terminate();shutil.rmtree(ROOT);print(n);sys.exit(1 if n[1] else 0)
