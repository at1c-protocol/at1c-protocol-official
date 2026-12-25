# Walks the Deed of Life as its owner, then as an executor on another computer, and tries to break it.
# The receipt is also checked by the AT1C SDK in Node, and the fingerprint by Python, neither using the page's code.
# (cd packages/sdk && npm ci && npm run build) then: python3 keys-of-life/test/walk.py
# Needs Python Playwright and Chrome (set CHROME to its path). OLD_APP: path of the first release, to test that its Deeds still open.
from playwright.sync_api import sync_playwright
import os,re,tempfile,json,hashlib,base64,shutil,subprocess
ROOT=os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))));DEED=os.path.join(ROOT,'keys-of-life','Keys-of-Life.html')
os.chdir(os.environ.get('WALK_DIR') or tempfile.mkdtemp());os.makedirs('out',exist_ok=True);HERE='file://'+os.getcwd()
F='file://'+DEED;fails=0
def ok(n,c):
    global fails;fails+=not c;print(('ok   ' if c else 'FAIL ')+n,flush=True)
BOX=re.compile(r'(<script type="application/json" id="box">)([^<]*)(</script>)')
read=lambda f:open(f,encoding='utf8').read()
doc=lambda f:json.loads(BOX.search(read(f))[2])
def write(src,d,out):open(out,'w',encoding='utf8').write(BOX.sub(lambda m:m[1]+json.dumps(d)+m[3],read(src),count=1))
jcs=lambda o:json.dumps(o,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode()
def number(d):
    n=str(int.from_bytes(hashlib.scrypt(hashlib.sha256(jcs(d)).digest(),salt=b'AT1C/deed-check/v1',n=131072,r=8,p=1,maxmem=2**28,dklen=32),'big')%10**40).zfill(40)
    return ' '.join(n[i:i+5] for i in range(0,40,5))
def sdk(d): # verify with the SDK's compiled package
    js='''const {verifyReceiptV3,attachmentHashOf}=await import(process.argv[1]);const d=JSON.parse(require("fs").readFileSync(0));const r=d.receipt,a=d.attachment,at=new Date(r.issued_at),N=d.record.file==="AT1C/deed/v1"?"Deed":"Keys";
    const x=verifyReceiptV3(r,{now:at,pinned:{[r.approval.authority]:{alg:"ML-DSA-65",public_key:Buffer.from(d.record.key,"base64").toString("base64url"),valid_from:"2000-01-01T00:00:00Z",valid_until:"2100-01-01T00:00:00Z",revoked:false}},allowedAlgs:["ML-DSA-65"],
    expected:{audience:"AT1C "+N+" of Life",agent_id:N.toLowerCase()+"-of-life",type:N.toLowerCase()+".execute",resource:N+" of Life, copy "+a.payload.copy,payload_hash:attachmentHashOf(a)},nonces:{checkAndRecord:()=>true},revoked:new Set()});console.log(x.code)'''
    return subprocess.run(['node','-e','(async()=>{'+js+'})()',os.path.join(ROOT,'packages/sdk/dist/src/verify.js')],input=json.dumps(d),capture_output=True,text=True).stdout.strip()
def part(d,role,words,name): # unlock one part with one phrase, using Node's own crypto and none of the page's code
    js='''const c=require("crypto"),[d,role,words,name]=JSON.parse(require("fs").readFileSync(0)),r=d.record,ad=w=>Buffer.from([r.file,w,r.salt,r.bind.care,r.bind.estate,r.key].join("|")),B=x=>Buffer.from(x,"base64");
    const un=(k,x,a)=>{const b=B(x.box),g=c.createDecipheriv("aes-256-gcm",k,B(x.nonce));g.setAAD(a);g.setAuthTag(b.subarray(-16));return Buffer.concat([g.update(b.subarray(0,-16)),g.final()])};
    try{const k=c.scryptSync(words.join(" "),B(r.salt),32,{N:131072,r:8,p:1,maxmem:3e8}),s=un(k,r.slots[role],ad("slot "+role)),key=name==="care"?s.subarray(0,32):s.subarray(32,64),o=un(key,r[name],ad(name));console.log(o.subarray(4,4+o.readUInt32BE(0)).toString())}catch(e){console.log("REFUSED")}'''
    return subprocess.run(['node','-e',js],input=json.dumps([d,role,words,name]),capture_output=True,text=True).stdout.strip()
with sync_playwright() as p:
    b=p.chromium.launch(executable_path=os.environ.get('CHROME','/usr/bin/google-chrome'),args=['--no-sandbox']);err=[];net=[]
    def page(w=900,h=900):
        c=b.new_context(viewport={'width':w,'height':h},accept_downloads=True);g=c.new_page()
        g.on('pageerror',lambda x:err.append(str(x)));g.on('console',lambda m:m.type=='error' and err.append(m.text));g.on('request',lambda r:net.append(r.url) if not r.url.startswith(('file','blob')) else 0);g.on('dialog',lambda d:d.accept());return g
    main=lambda:g.inner_text('main')
    nxt=lambda:g.locator('.go').first.click()
    fill=lambda l,v,i=0:g.get_by_label(l,exact=True).nth(i).fill(v)
    done=lambda:g.wait_for_function("/\\d{5} \\d{5}/.test(document.querySelector('.num').textContent)",timeout=60000)
    def opens(w,sel='.sheet'):g.fill('#six',' '.join(w));g.click('text="Open"');g.wait_for_selector(sel,timeout=60000)
    REFUSED='text=This does not open the file'
    def both(a,c,sel='.sheet'):g.fill('#exec',' '.join(a));g.fill('#cust',' '.join(c));g.click('text="Open together"');g.wait_for_selector(sel,timeout=60000)
    def words():return [re.sub(r'^\d\s*','',x) for x in g.locator('.words li').all_inner_texts()]
    def issue(k,shot=None): # copy phrase k of 4 to paper and type it back
        g.wait_for_selector(f'text=Phrase {k} of 4');w=words()
        if shot:g.screenshot(path=shot,full_page=True)
        g.click('text=I have a paper copy');g.fill('#six',' '.join(w));return w
    g=page();g.goto(F);g.screenshot(path='out/0.png',full_page=True)
    m=main();ok('opens with the benefits; the legal notice comes last',m.index('Your instructions')<m.index('Certainty')<m.index('Legal standing')<m.index('Legal notice'))
    g.click('text=Create your Keys of Life');fill('your full name','Rose </script><b>Example');g.select_option('#where','ni');nxt()
    for l,v in(('representative','Thomas Example'),('executor','Maureen Example'),('custodian, such as your solicitor','Mill Street Solicitors'),('first protector','A. Green'),('second protector','B. Brown')):fill(l,v)
    g.screenshot(path='out/2.png',full_page=True);nxt()
    for l,v in(('contact name','Thomas Example'),('telephone number','01632 960 123'),('doctor or practice','Dr Patel'),('medication, or none','none'),('allergies, or none','penicillin'),('location of documents','blue box, study')):fill(l,v)
    ok('telephone number accepted',g.locator('.nudge').count()==0);nxt()
    fill('payee or purpose','Electricity');fill('amount','95');fill('limit','900');nxt()
    fill('asset','Savings');fill('location or provider','12345678');ok('account number flagged',g.locator('.nudge').count()==1);fill('location or provider','Mill Street branch é€');ok('flag clears',g.locator('.nudge').count()==0);g.click('text="Transfer"');fill('beneficiary','Anna');nxt()
    fill('agent name','House Agent');fill('what it does for you','orders heating oil');fill('reference, if any','AT1C 1234567890');ok('a registration number is not flagged',g.locator('.nudge').count()==0);fill('amount or scope','£310 a month')
    G=lambda l,i=0:g.get_by_role('group',name=l,exact=True).nth(i);G('during incapacity').get_by_text('Continue').click();G('ownership').get_by_text('Mine').click();G('after death').get_by_text('Transfer').click();fill('new owner','Anna')
    g.click('text=Add an agent');fill('agent name','Trading Agent',1);G('during incapacity',1).get_by_text('Suspend').click();G('ownership',1).get_by_text('Held through a business').click()
    for l,v in(('company or partnership','Harbour Ltd'),('share, such as 25%','25%'),('new shareholder','Declan'),('new approver','Siobhan')):fill(l,v)
    ok('a business agent offers share and approval, not transfer',G('after death').count()==1 and g.get_by_role('group',name='after death',exact=True).count()==1)
    g.screenshot(path='out/6.png',full_page=True);nxt()
    for i in(0,1):g.click(f'text="In place" >> nth={i}')
    fill('where the will is held','Mill Street Solicitors');fill('where the power of attorney is held','Mill Street Solicitors');g.screenshot(path='out/7.png',full_page=True);nxt()
    ok('a complete record says so','Your instructions are complete' in main());g.screenshot(path='out/8.png',full_page=True)
    g.click('text=Sign your instructions');sign=words();g.click('text=I have a paper copy')
    say=lambda t:(g.fill('#six',t),nxt(),g.inner_text('.msg'))[2]
    ok('five words refused','has six' in say(' '.join(sign[:5])));ok('misspelling named','zzqq' in say(' '.join(sign[:5]+['zzqq'])));ok('wrong order refused','different order' in say(' '.join(sign[1:]+sign[:1])))
    g.fill('#six','  '+' '.join(sign).upper()+' ');nxt();cont=issue(2);nxt();exe=issue(3);nxt();cus=issue(4,'out/9.png');nxt()
    ok('four different phrases',len({tuple(x) for x in(sign,cont,exe,cus)})==4 and all(len(x)==6 for x in(sign,cont,exe,cus)))
    g.wait_for_selector('text=Sign and save',timeout=60000);g.screenshot(path='out/10.png',full_page=True)
    with g.expect_download(timeout=60000) as d:g.click('text=Sign and save')
    d.value.save_as('out/c1.html');g.wait_for_selector('text=Confirm your file');ok('asks before saying it is saved',d.value.suggested_filename=='Keys-of-Life-copy-1.html')
    with g.expect_download() as d2:g.click('text=Save it again')
    ok('saving again gives the same file',read(d2.value.path())==read('out/c1.html'));g.click('text=Confirmed');g.wait_for_selector('text=signed and sealed');done();g.screenshot(path='out/11.png',full_page=True)
    d1=doc('out/c1.html');n1=number(d1)
    ok('Python reaches the same fingerprint',n1 in main())
    ok('the SDK in Node accepts the receipt',sdk(d1)=='OK')
    ok('the receipt names this exact encrypted record',d1['attachment']['payload']['record']=='sha256:'+hashlib.sha256(jcs(d1['record'])).hexdigest())
    g.evaluate("window.print=()=>0");g.click('text=Print the record');g.emulate_media(media='print');v=g.locator('.sheet').evaluate_all('a=>a.map(e=>getComputedStyle(e).display)');ok('prints only the record',v[0]=='none' and v[1]!='none');g.pdf(path='out/record.pdf')
    t=read('out/c1.html');ok('no personal detail is readable in the file',not any(x in t for x in['Patel','Mill Street','Maureen','01632','penicillin','Rose <','Anna','House Agent','Harbour','Declan','Siobhan',' '.join(sign),' '.join(cont),' '.join(exe),' '.join(cus)]))
    # the parts, checked without the page's code
    care=part(d1,'care',cont,'care');ok('Continuity Phrase opens the incapacity part','Dr Patel' in care and 'House Agent' in care)
    ok('that part holds nothing about the estate',not any(x in care for x in['Anna','Harbour','Declan','Siobhan','25%','Savings','Mill Street branch','willAt','things','"gone"','"to"']))
    ok('Continuity Phrase cannot reach the estate',part(d1,'care',cont,'estate')==part(d1,'estate',cont,'estate')=='REFUSED')
    ok('Executor alone cannot',part(d1,'estate',exe,'estate')=='REFUSED');ok('Custodian alone cannot',part(d1,'estate',cus,'estate')=='REFUSED')
    ok('representative with executor cannot',part(d1,'estate',exe+cont,'estate')==part(d1,'estate',cont+exe,'estate')=='REFUSED');ok('representative with custodian cannot',part(d1,'estate',cont+cus,'estate')==part(d1,'estate',cus+cont,'estate')=='REFUSED')
    ok('executor and custodian together can','Anna' in part(d1,'estate',exe+cus,'estate'))
    # a representative, on another computer, narrow screen
    g=page(360,740);g.goto(HERE+'/out/c1.html');done();ok('signature shown valid while sealed','Signature valid. Copy 1' in main());g.screenshot(path='out/sealed.png',full_page=True)
    cmp_=lambda v:(g.fill('#slip',v),g.click('text="Compare"'),g.inner_text('form:has(#slip) .msg'))[2]
    ok('fingerprint matches while sealed','Match confirmed' in cmp_(n1));ok('without spaces too','Match confirmed' in cmp_(n1.replace(' ','')))
    ok('one wrong digit names its group','group 3' in cmp_(n1[:12]+str((int(n1[12])+1)%10)+n1[13:]));ok('39 digits refused','39 digits' in cmp_(n1[:-1]));ok('another fingerprint refused','No match' in cmp_('1'*40))
    opens(cont[1:]+cont[:1],REFUSED);opens(exe,REFUSED);opens(cus,REFUSED);ok('wrong or lone phrases stay sealed',g.locator('.sheet').count()==0)
    ro=lambda:g.locator('text="Edit"').count()==0 and g.locator('text=Sign a new copy').count()==0 and g.locator('.st:not([disabled])').count()==0
    opens(cont);ok('representative sees what is needed to act','Dr Patel' in main() and 'Rose </script><b>Example' in main() and 'House Agent: continue. Purpose: orders heating oil. Registration: AT1C 1234567890. Limits: £310 a month.' in main() and 'Trading Agent: suspend.' in main());ok('and nothing about beneficiaries',not any(x in g.content().split('<main')[1].split('</main')[0] for x in['Anna','Savings','After death','Harbour','Declan','Siobhan']));ok('and cannot edit or sign',ro());g.screenshot(path='out/care.png',full_page=True)
    # after death
    g=page(360,740);g.goto(HERE+'/out/c1.html');both(exe,cont,REFUSED);ok('executor with representative stays sealed',g.locator('.sheet').count()==0)
    both(exe,cus);ok('a share and its approval role are passed on','held through Harbour Ltd. Share (25%) passes to Declan. Approval role passes to Siobhan.' in main());ok('executor and custodian open the estate','Savings: transfer to Anna' in main() and 'House Agent: transfer to Anna.' in main() and 'é€' in main());ok('and cannot edit or sign',ro());g.click('text="During incapacity"');ok('and see both parts','Dr Patel' in main());ok('no sideways scroll',g.evaluate('document.documentElement.scrollWidth')<=360)
    g=page();g.goto(HERE+'/out/c1.html');both(cus,exe);ok('the two phrases work in either order','Anna' in main());g.screenshot(path='out/estate.png',full_page=True)
    # the owner amends
    g=page(360,740);g.goto(HERE+'/out/c1.html');opens(sign);g.click('text="Edit"');fill('your full name','Rose Two')
    g.locator('.st').nth(6).click();nxt();g.click('text=Sign a new copy')
    with g.expect_download() as d:g.click('text=Sign and save')
    d.value.save_as('out/c2.html');g.click('text=Confirmed');done();ok('no sideways scroll, distribution',g.evaluate('document.documentElement.scrollWidth')<=360);d2=doc('out/c2.html')
    ok('copy 2: same key, new receipt, new fingerprint, SDK accepts',d2['record']['key']==d1['record']['key'] and d2['receipt']['receipt_id']!=d1['receipt']['receipt_id'] and number(d2)!=n1 and sdk(d2)=='OK')
    g=page();g.goto(HERE+'/out/c2.html');opens(cont);ok('the same phrases open copy 2','Rose Two' in main() and 'Copy 2' in main())
    # attacks
    def attack(name,d,src='out/c1.html'):
        global g
        write(src,d,'out/x.html');g=page();g.goto(HERE+'/out/x.html');g.wait_for_selector('#sig');ok(name,'Signature not valid' in main())
    c=lambda x:json.loads(json.dumps(x));flip=lambda s,i=60:s[:i]+('A' if s[i]!='A' else 'B')+s[i+1:]
    x=c(d1);x['record']['estate']['box']=flip(x['record']['estate']['box']);attack('altered estate: signature fails',x);both(exe,cus,REFUSED);ok('altered estate: will not open',True)
    x=c(d1);x['record']['care']['box']=flip(x['record']['care']['box']);attack('altered incapacity part: signature fails',x);opens(cont,REFUSED);ok('altered incapacity part: will not open',True)
    x=c(d1);x['record']['estate']=c(d2['record']['estate']);attack('estate taken from another copy: fails',x)
    x=c(d1);x['record']=c(d2['record']);attack('receipt moved to another Deed: fails',x)
    x=c(d1);x['attachment']['payload']['copy']=9;attack('copy number altered: fails',x)
    x=c(d1);x['receipt']['issued_at']='2020-01-01T00:00:00Z';attack('date altered: fails',x)
    x=c(d1);x['record']['key']=base64.b64encode(os.urandom(1952)).decode();attack('key swapped: fails',x);opens(sign,REFUSED);ok('key swapped: will not open',True)
    x=c(d1);x['record']['slots']['sign']=c(x['record']['slots']['care']);write('out/c1.html',x,'out/x.html');g=page();g.goto(HERE+'/out/x.html');ok('a damaged file says so, and never looks like a new Deed','This file is damaged' in main() and g.locator('text=Create your Keys of Life').count()==0)
    # a clean page reads a file it did not make
    g=page();g.goto(F);g.set_input_files('#pick',DEED);g.wait_for_selector('text=No Keys of Life were found');ok('an empty Deed is refused',True)
    open('out/evil.html','w',encoding='utf8').write(read('out/c1.html').replace('<script id="code">','<script>window.name="ran"</script><script id="code">'))
    g.set_input_files('#pick','out/evil.html');g.wait_for_selector('text=are sealed');done();ok('a clean page verifies it and runs nothing from the file',n1 in main() and 'Signature valid' in main() and g.evaluate('window.name')=='')
    opens(cont);ok('a clean page opens it','Dr Patel' in main())
    if os.environ.get('OLD_APP'):
        g=page();g.goto('file://'+os.environ['OLD_APP']);g.click('text=Take the first step');g.get_by_label('your name').fill('Old Rose')
        for _ in range(7):nxt()
        nxt();ow=[re.sub(r'^\d\s*','',x) for x in g.locator('.words li').all_inner_texts()];nxt()
        with g.expect_download(timeout=60000) as d:g.fill('#six',' '.join(ow));nxt()
        d.value.save_as('out/old.html');g=page();g.goto(F);g.set_input_files('#pick','out/old.html');g.wait_for_selector('text=are sealed');opens(ow);ok('a Deed from the first release opens','Old Rose' in main())
        g.click('text=Sign your instructions');[(issue(k),nxt()) for k in(1,2,3,4)];g.wait_for_selector('text=Sign and save',timeout=60000)
        with g.expect_download(timeout=60000) as d:g.click('text=Sign and save')
        d.value.save_as('out/new.html');ok('and can be signed',sdk(doc('out/new.html'))=='OK')
    if os.environ.get('DEED_APP'): # a file made under the first name, 24 Dec 2026
        g=page();g.goto('file://'+os.environ['DEED_APP']);g.click('text=Create your Deed');fill('your full name','Early Rose')
        for _ in range(7):nxt()
        g.click('text=Sign your Deed');pw=[(issue(k),nxt())[0] for k in(1,2,3,4)];g.wait_for_selector('text=Sign and save',timeout=60000)
        with g.expect_download(timeout=60000) as d:g.click('text=Sign and save')
        d.value.save_as('out/deed1.html');g=page();g.goto(F);g.set_input_files('#pick','out/deed1.html');g.wait_for_selector('text=are sealed');done();ok('a signed Deed of Life still verifies','Signature valid' in main() and sdk(doc('out/deed1.html'))=='OK')
        opens(pw[0]);ok('and opens','Early Rose' in main());g.click('text=Sign a new copy')
        with g.expect_download(timeout=60000) as d:g.click('text=Sign and save')
        d.value.save_as('out/deed2.html');ok('and signs a new copy',sdk(doc('out/deed2.html'))=='OK');g=page();g.goto(HERE+'/out/deed2.html');both(pw[2],pw[3]);ok('with its phrases unchanged','Early Rose' in main())
    strip=lambda f:BOX.sub(r'\1\3',read(f),count=1);ok('the program inside every copy is identical',strip('out/c1.html')==strip('out/c2.html')==strip(DEED).replace('id="box">null','id="box">'))
    ok('no network requests',not net);ok('no page errors',not err);print(err[:3]) if err else 0;b.close()
raise SystemExit(1 if fails else 0)
