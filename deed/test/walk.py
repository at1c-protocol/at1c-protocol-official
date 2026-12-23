# Walks the Deed as an owner, then as a family on another computer, and tries to break the lock.
# python3 deed/test/walk.py   (needs Python Playwright and Chrome; set CHROME to its path)
from playwright.sync_api import sync_playwright
import os,re,tempfile
DEED=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),'Deed-of-Life.html')
os.chdir(tempfile.mkdtemp());os.mkdir('out');HERE='file://'+os.getcwd()
fails=0
def ok(n,c):
    global fails;fails+=not c;print(('ok   ' if c else 'FAIL ')+n)
F='file://'+DEED
with sync_playwright() as p:
    b=p.chromium.launch(executable_path=os.environ.get('CHROME','/usr/bin/google-chrome'),args=['--no-sandbox']);err=[];net=[]
    def page(w=900,h=900):
        c=b.new_context(viewport={'width':w,'height':h},accept_downloads=True);g=c.new_page()
        g.on('pageerror',lambda x:err.append(str(x)));g.on('console',lambda m:m.type=='error' and err.append(m.text));g.on('request',lambda r:net.append(r.url) if not r.url.startswith(('file','blob')) else 0);return g
    g=page();g.goto(F);g.screenshot(path='out/0.png');ok('says it is not a will or deed','not a will or a legal deed' in g.inner_text('main'));g.click('text=Take the first step')
    fill=lambda l,v,i=0:g.get_by_label(l,exact=True).nth(i).fill(v)
    nxt=lambda:g.locator('.go').click()
    fill('your name','Rose </script><b>Example');g.select_option('#where','ni');nxt()
    fill('name','Tom',0);fill('name','Anna',1);fill('name','Tom',2);fill('name','Anna',3);fill('a solicitor, for example','Mill Street Solicitors');nxt()
    fill('name','Tom');fill('phone number','01632 960 123');fill('doctor or practice','Dr Patel');fill('medicines, or nothing','nothing');fill('where to look','blue box, hall cupboard');ok('phone not nudged',g.locator('.nudge').count()==0);nxt()
    fill('what for','Electric');fill('amount','95');nxt()
    fill('what is it?','savings');fill('where to look','12345678 at the bank');ok('account number nudged',g.locator('.nudge').count()==1);fill('where to look','the bank on Mill Street é€');ok('nudge goes',g.locator('.nudge').count()==0);g.click('text=Pass it on');fill('who?','Anna');nxt();nxt()
    g.click('text=Not yet >> nth=0');nxt();g.screenshot(path='out/7.png',full_page=True)
    nxt();words=[x.split('\n')[-1].strip() if '\n' in x else re.sub(r'^\d','',x) for x in g.locator('.words li').all_inner_texts()]
    ok('six words',len(words)==6);g.screenshot(path='out/8.png',full_page=True);nxt()
    g.fill('#six',' '.join(words[:5]));nxt();ok('five words refused','should be six' in g.inner_text('.msg'))
    g.fill('#six',' '.join(words[:5]+['zzqq']));nxt();ok('misspelt named','zzqq' in g.inner_text('.msg'))
    sw=words[1:]+words[:1];g.fill('#six',' '.join(sw));nxt();ok('wrong order refused','not in the same order' in g.inner_text('.msg'))
    with g.expect_download(timeout=60000) as d: g.fill('#six','  '+' '.join(words).upper()+' ');nxt()
    d.value.save_as('out/c1.html');ok('name',d.value.suggested_filename=='Deed-of-Life-copy-1.html');g.wait_for_selector('text=Is the file there?');ok('does not claim saved',g.get_by_text('Saved.').count()==0);g.screenshot(path='out/10.png')
    with g.expect_download() as d2: g.click('text=No, save it again')
    ok('saving again keeps the number',d2.value.suggested_filename=='Deed-of-Life-copy-1.html');g.click('text=Yes, it is there');g.wait_for_selector('text=Saved. Now give');c=g.inner_text('.sheet');ok('card: call, spare, both',all(x in c for x in['Call Tom','spare copy of it is with Mill Street','takes both']));g.screenshot(path='out/9.png',full_page=True);g.pdf(path='out/card.pdf')
    t=open('out/c1.html').read();ok('nothing readable in file',not any(x in t for x in ['Patel','Mill Street','Anna','01632',' '.join(words)]))
    # another computer, narrow
    g=page(360,740);g.goto(HERE+'/out/c1.html');g.screenshot(path='out/locked.png');ok('locked page is plain','999' not in g.inner_text('main'))
    g.fill('#six',' '.join(sw));nxt();g.wait_for_selector('text=Those words do not open',timeout=60000);ok('wrong words stay locked',g.locator('.sheet').count()==0)
    g.fill('#six',' '.join(words));nxt();g.wait_for_selector('.sheet',timeout=60000);ok('opens elsewhere','Dr Patel' in g.inner_text('.sheet') and 'Rose </script><b>Example' in g.inner_text('.sheet'))
    g.click('text=After I die');ok('accents kept','é€' in g.inner_text('.sheet'));g.screenshot(path='out/m7.png',full_page=True);ok('no sideways scroll',g.evaluate('document.documentElement.scrollWidth')<=360)
    g.click('text=Change something');fill('your name','Rose Two')
    g.locator('.st').nth(6).click();nxt()
    with g.expect_download() as d: g.click('text=Save a new copy')
    d.value.save_as('out/c2.html');ok('second copy',d.value.suggested_filename=='Deed-of-Life-copy-2.html');ok('no sideways scroll, hand page',g.evaluate('document.documentElement.scrollWidth')<=360)
    g=page();g.goto(HERE+'/out/c2.html');g.fill('#six',' '.join(words));nxt();g.wait_for_selector('.sheet',timeout=60000);ok('copy 2 opens, same words','Copy 2'.lower() in g.inner_text('main').lower() and 'Rose Two' in g.inner_text('main'))
    x=open('out/c1.html').read();m=re.search(r'"box":"(.{50})(.)',x);open('out/bad.html','w').write(x[:m.start(2)]+('A' if m[2]!='A' else 'B')+x[m.end(2):])
    g=page();g.goto(HERE+'/out/bad.html');g.fill('#six',' '.join(words));nxt();g.wait_for_selector('text=Those words do not open',timeout=60000);ok('changed box refused',True)
    strip=lambda s:re.sub(r'(id="box">).*?(</script>)',r'\1\2',s,flags=re.S)
    ok('the app inside each copy is the same',strip(t)==strip(open(DEED).read())==strip(open('out/c2.html').read()))
    ok('no network',not net)
    ok('no page errors',not err);b.close()
raise SystemExit(1 if fails else 0)
