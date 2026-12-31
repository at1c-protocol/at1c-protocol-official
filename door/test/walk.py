# Two people in separate browsers and a real sorting station. Needs PHP and Playwright.  python3 door/test/walk.py [-v]
import atexit,json,os,re,subprocess,sys,tempfile,time,urllib.request,urllib.error,pathlib,hashlib,shutil,glob
from playwright.sync_api import sync_playwright
HERE=pathlib.Path(__file__).resolve().parent.parent;ROOT=tempfile.mkdtemp();WEB=ROOT+'/public';BOX=ROOT+'/at1c-station';PORT=8199;U=f'http://127.0.0.1:{PORT}/ask.html';S='/tmp/at1c-ask-walk';os.makedirs(S,exist_ok=True);os.makedirs(WEB)
for f in('ask.html','at1c-station.php'):shutil.copy(HERE/f,WEB)
def serve():
    p=subprocess.Popen(['php','-S',f'127.0.0.1:{PORT}','-t',WEB],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:urllib.request.urlopen(U).read();return p
        except Exception:time.sleep(.1)
srv=serve();n=[0,0];atexit.register(lambda:srv.kill())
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
try:urllib.request.urlopen(U.replace('ask.html','at1c-station.php'));got=200
except urllib.error.HTTPError as e:got=e.code
ok('looking at it shows nothing',got==405);old=f'{BOX}/{"d"*64}';os.makedirs(old);f=f'{old}/{int(time.time())-31*86400}0000000-{"0"*16}';open(f,'w').write('x');os.utime(BOX+'/count',(1,1));ask({'do':'collect','keys':[]});ok('old parcels go after 30 days',not os.path.exists(old));ok('kept outside the public folder',not os.path.exists(WEB+'/at1c-station'))
ask({'do':'done','key':k,'ids':[c[1]['id']]})
# ── Two people ──
class Human:
    def __init__(s,b,name,w=1000):
        s.n=name;s.c=b.new_context(viewport={'width':w,'height':850},permissions=['clipboard-read','clipboard-write']);s.p=s.c.new_page();s.err=[];s.out=set();s.sent=[];s.seen='';s.p.on('pageerror',lambda e:s.err.append(str(e)));s.p.on('request',lambda r:(s.out.add(re.sub('[?#].*','',r.url)),s.sent.append(r.post_data or '')))
    def go(s,u=U):s.p.goto('about:blank');s.p.goto(u)
    def b(s,t):s.p.get_by_role('button',name=t,exact=True).click(timeout=20000)
    def h(s,t,ms=30000):
        try:s.p.locator('h1',has_text=t).wait_for(timeout=ms);s.seen+=s.p.inner_text('body');s.fit();return True
        except Exception:print('  ',s.n,'wanted',t,'| has',s.p.locator('h1').all_inner_texts(),s.p.locator('#note').all_inner_texts());return False
    def see(s,t,ms=30000):
        try:s.p.locator('main').get_by_text(t).first.wait_for(timeout=ms);return True
        except Exception:print('  ',s.n,'did not see',t,'| has',s.p.locator('h1').all_inner_texts(),s.p.locator('#note').all_inner_texts());return False
    def fit(s):
        if not s.p.evaluate('document.documentElement.scrollWidth<=innerWidth'):ok(s.n+' fits: '+s.p.inner_text('h1'),False)
    def six(s,d):s.h('');s.p.locator('.six input:enabled').first.wait_for();s.p.locator('.six input').first.click();s.p.keyboard.type(d)
    def new(s,d):s.h('Make sure only you');s.six(d);s.h('Once more');s.six(d)
    def fill(s,l,t):s.p.get_by_label(l,exact=True).fill(t)
    def txt(s):return s.p.inner_text('main')
    def pic(s,i):s.p.screenshot(path=f'{S}/{i}.png',full_page=True)
    def item(s,t):
        try:s.p.locator('.wait',has_text=t).first.click(timeout=30000)
        except Exception:print('  ',s.n,'no item',t,'| has',s.txt()[:900]);raise
    def msg(s):s.b('Copy the message');s.see('Copied');t=s.p.evaluate('navigator.clipboard.readText()');return t,re.search(r'http\S+',t)[0]
    def ask(s,q,why='',big=False):
        s.fill('Your question',q);s.fill('Anything they should know (if you like)',why)
        if big:s.p.get_by_label('This matters: money').check()
        s.b('Send it');s.h('Good')
    def pics(s):s.h('see the same?');return s.p.locator('.pics div').all_inner_texts()
Q='Your question';W='Who are you asking?';ME='Your name, so they know who is asking'
with sync_playwright() as pw:
    b=pw.chromium.launch();D=Human(b,'Declan');N=Human(b,'Niamh',390)
    # a stranger
    D.go();ok('a stranger is asked something that matters',D.h('Could somebody say yes in your name?'));D.pic('1start');D.b('Show me');D.h('You get a call');D.b('Yes, it is her');D.h('copied voice');D.pic('2demo');D.p.go_back();ok('the browser’s own Back works',D.h('You get a call'));D.b('I cannot tell');D.h('Nobody can');D.b('How do I set that up?');D.h('Start with one person');D.b('← Back');ok('and ours',D.h('Nobody can tell'));D.b('How do I set that up?');D.h('Start with');D.b('Ask somebody a question')
    D.h('Ask somebody');D.b('Make the message');ok('a gentle word when something is missing',D.see('Who are you asking? A first'));D.fill(W,'Niamh');D.fill(Q,'Lend me £500?');D.fill(ME,'Declan');D.b('Make the message');ok('money cannot travel in a link',D.see('Start with something small'));D.fill(Q,'Tea on Saturday?');D.fill('Anything they should know (if you like)','Eleven, usual place.');D.pic('3ask');D.b('Make the message');D.h('Send this to Niamh');msg,link=D.msg();ok('the message says who, what and that nothing is needed',msg.startswith("Hi Niamh, it's Declan. “Tea on Saturday?” Tap to say yes or no. No sign-up, no phone number, no card: http"));D.pic('4message')
    # the friend
    N.go(link);t=time.time();ok('the question comes first',N.h('Tea on Saturday?') and 'Declan asks you' in N.txt() and 'Eleven' in N.txt());ok('nothing is asked of them',N.p.locator('input,textarea').count()==0);ok('the link leaves the address bar','#' not in N.p.url);N.pic('5question')
    N.b('Not now');N.h('No hurry');N.b('← Back');ok('Not now, and back again',N.h('Tea on Saturday?'));N.go(link);N.h('Tea on');N.b('Yes');ok('one tap',N.h('Declan has your answer'));N.pic('6offer')
    ok('the yes arrives by itself',D.h('Niamh said yes'));ok('and is honest about what it proves','Not checked yet. Whoever opened your link said yes.' in D.txt());D.pic('7yes');D.b('Done');N.b('Yes, keep this for me');ok('kept',N.h(', Niamh') and N.see('You said yes to Declan: Tea on Saturday?'));N.pic('8home')
    # small things need no code; the other way too
    N.item('Declan');N.b('Ask Declan a question');N.ask('Shall I bring cake?');D.item('Niamh asks: Shall I bring cake?');D.h('Shall I');D.b('Yes');ok('small answers need no code',D.see('Niamh has your yes.'));ok('it arrives',N.see('Declan said yes'));N.item('Declan said yes');N.b('Done')
    # something that matters
    D.item('Niamh');D.b('Ask Niamh a question');D.ask('Share the royalties, half each?','For the song.');ok('told that a check comes first',D.see('check with you first'));N.item('Declan asks: Share the royalties');N.h('Share the');ok('no Yes until checked',N.p.get_by_role('button',name='Yes',exact=True).count()==0);N.pic('9matters');N.b('Check it is really Declan');N.h('Call Declan now');N.b('I am on the call');N.h('Make sure only you');N.six('111111');ok('easy codes refused',N.see('easy to guess'));N.pic('a0code');N.six('771305');N.h('Once more');N.six('771306');ok('a slip is caught',N.see('Those were different'));N.new('771305');N.h('Stay on the call')
    D.item('Niamh wants to check');D.h('Call Niamh');D.b('I am on the call');D.new('204918');a,c=D.pics(),N.pics();ok('both see the same four: '+' '.join(a).replace('\n',' '),a==c and len(a)==4);N.pic('a1pictures');D.b('The same');ok('one side is not enough',D.h('Waiting for Niamh'));N.b('The same');ok('checked at both',N.h('It is really Declan') and D.h('It is really Niamh'));N.b('Back to the question');N.h('Share the');N.pic('a2checked');N.b('Yes');N.six('000001');ok('wrong code refused',N.see('That is not your code'));N.six('771305');ok('yes to what matters',N.see('Declan has your yes'));D.b('Done');D.item('Niamh said yes');ok('it says who',D.see('Signed by Niamh, whom you have checked'));D.pic('a3yes');D.b('Done')
    # a known person asks for money now: straight to the code
    N.item('Declan');N.b('Ask Declan a question');N.ask('Mind my house key?','',True);D.item('Niamh asks: Mind my house key');D.h('Mind');D.b('Yes');ok('marked as mattering by hand: code asked',D.h('Your code, please'));D.b('← Back');D.b('No');ok('no needs no code',D.see('Niamh has your no'));ok('the no arrives',N.see('Declan said no'));N.item('Declan said no');N.b('Done')
    # code every time, for those who want it
    N.p.locator('summary',has_text='Settings').click();N.b('Ask for my code every time');N.six('771305');ok('a setting for the careful',N.see('now asked for every time'));D.item('Niamh');D.b('Ask Niamh a question');D.ask('Walk at noon?');N.item('Declan asks: Walk');N.b('Yes');N.six('771305');ok('and it still counts',D.see('Niamh said yes'));D.p.wait_for_timeout(8000);ok('and the station holds nothing',[x for x in glob.glob(BOX+'/**',recursive=True) if os.path.isfile(x) and not x.endswith('count')]==[])
    raw=N.p.evaluate("localStorage.getItem('at1c-ask/v2')");ok('keys are kept locked','"device"' in raw and '"salt"' in raw and 'seed' not in raw)
    # no connection
    srv.terminate();srv.wait();D.item('Niamh said yes');D.b('Done');D.item('Niamh');D.b('Ask Niamh a question');D.ask('Are you there?');ok('no connection: nothing lost',D.see('when there is a connection'));srv=serve();ok('it goes by itself later',N.see('Declan asks: Are you there?'))
    N.go();ok('still there on coming back',N.h(', Niamh') and N.see('Are you there?'));q=N.c.new_page();q.goto(U);q.locator('h1').wait_for();ok('two tabs agree',q.locator('ol li').count()==N.p.locator('ol li').count());q.close()
    # used, private, taken back, no, finish, own, broken, old
    E=Human(b,'Eve');E.go(link);ok('a used link is dead',E.h('This question has ended'));E.b('What is AT1C?');ok('and leads somewhere',E.h('Could somebody'))
    def mk(h,to,q,priv=False):
        h.go();h.h('');h.b('Ask somebody a question');h.fill(W,to);h.fill(Q,q)
        if priv:h.p.get_by_label('Private: keep').check()
        h.b('Make the message');h.h('Send this to');return h.msg()
    msg,l2=mk(D,'Eve','Meet me at the lake?',True);ok('a private question stays out of the message','lake' not in msg and 'just between us' in msg);E.go(l2);E.h('Meet me at the lake?');E.b('No');ok('no is as easy as yes',E.h('Declan has your no'));E.b('No thanks, finish');ok('leaving leaves nothing',E.h('All done') and E.p.evaluate('localStorage.length')==0);ok('the no arrived',D.h('Eve said no'));D.b('Done');ok('and they are shown as gone',D.see('Did not stay'))
    _,l3=mk(D,'Eve','Another?');D.b('Take it back');D.see('Taken back');E.go(l3);ok('taken back is dead',E.h('This question has ended'));_,l4=mk(D,'Eve','Mine?');D.go(l4);ok('not my own question',D.see('your own question'));E.go(U+'#q.abc');ok('a torn link says so',E.see('not complete'));E.go(U+'#c.'+'A'*22);ok('so does an old one',E.see('older version'))
    # somebody in between: Mallory opens the link meant for Eve, and passes a question of her own to Eve
    M=Human(b,'Mallory');M.go(l4);M.h('Mine?');M.b('Yes');M.h('has your answer');M.b('Yes, keep this for me');M.h(', Eve');M.p.locator('summary',has_text='Settings').click();M.b('Change my name');M.fill('Your name, as others see it','Declan');M.b('Save');M.h(', Declan');_,l5=mk(M,'Eve','Mine?');E.go(l5);E.h('Mine?');E.b('Yes');E.h('has your answer');E.b('Yes, keep this for me');D.go();D.h(', Declan')
    D.item('Eve said yes');D.b('Done')
    D.p.locator('.wait',has=D.p.locator('b',has_text=re.compile('^Eve$'))).last.click();D.b('Check it is really Eve');D.b('I am on the call');D.h('');D.p.wait_for_timeout(1500)
    if 'Your code' in D.txt():D.six('204918')
    D.h('Stay on the call');M.go();M.item('Declan wants to check');M.b('I am on the call');M.new('918273');pd=D.pics();M.go();M.item('Eve');M.b('Check it is really Eve');M.b('I am on the call');M.six('918273');M.h('Stay on');E.go();E.item('Declan wants to check');E.b('I am on the call');E.new('564738');pe=E.pics();ok('somebody in between: the pictures differ',pd!=pe);D.b('Different');ok('and the human stops it',D.h('Stopped. You did the right thing'));D.pic('a4stopped')
    allsent=' '.join(D.sent+N.sent+E.sent+M.sent);ok('the station is given no names or words',not re.search('Declan|Niamh|Saturday|royalties|at1c#',allsent) and '"drop"' in allsent)
    for z in(D,N,E,M):ok(z.n+' no errors '+str(z.err[:2]),not z.err);ok(z.n+' talks only to its own site',all(u.startswith(f'http://127.0.0.1:{PORT}/') for u in z.out));ok(z.n+' never sees the word door',not re.search(r'\bdoors?\b',z.seen))
srv.terminate();shutil.rmtree(ROOT);print(n);sys.exit(1 if n[1] else 0)
