"""One-shot installed-only hosted GNU14.3 CMake research. Not a product route."""
from __future__ import annotations
import base64, hashlib, json, os, re, resource, shlex, signal, stat, struct, subprocess, sys, tempfile, time
from pathlib import Path
import xml.etree.ElementTree as ET

PARENT = '23013dea82685afcaee4e8a9d5e376d3243d0a569c4193e27e5fd82c10a089c5'
IMAGE_PROFILES = {'20261214.36.1': {'cmake': '4.5.1', 'ctest': '4.5.1', 'ninja': '1.13.2', 'gnu': '14.3.0'}, '20261220.41.1': {'cmake': '4.5.2', 'ctest': '4.5.2', 'ninja': '1.13.2', 'gnu': '14.3.0'}}
IMAGE = os.environ.get('ImageVersion','')
PROFILE = IMAGE_PROFILES.get(IMAGE)
PY = '/usr/bin/python3.14'
CMAKE = '/usr/local/bin/cmake'
CTEST = '/usr/local/bin/ctest'
NINJA = '/usr/local/bin/ninja'
GXX = '/usr/bin/x86_64-linux-gnu-g++-14'
GCC = '/usr/bin/x86_64-linux-gnu-gcc-14'
LD = '/usr/bin/x86_64-linux-gnu-ld.bfd'
AR = '/usr/bin/x86_64-linux-gnu-ar'
RANLIB = '/usr/bin/x86_64-linux-gnu-ranlib'
AS = '/usr/bin/x86_64-linux-gnu-as'
CC1 = '/usr/lib/gcc/x86_64-linux-gnu/14/cc1plus'
COLLECT = '/usr/lib/gcc/x86_64-linux-gnu/14/collect2'
GIT = '/usr/bin/git'
SHARE = '/usr/local/share/cmake-4.5'
STOCK_LIB = '/usr/lib/x86_64-linux-gnu'
SEC = STOCK_LIB + '/libseccomp.so.2'
HOST = 'FLITZ_RAM_COMMON_CPU_BLOCK_CODEC_V1_GNU_14_3_HOSTED_EVAL'
RAW = 'FLITZ_RAM_ENABLE_PRIVATE_V1_STORE_RAW_EXACT_OWNER_MOVE_DEV'
MIB = 1024**2
MAX_FILE = 64*MIB
MAX_STOCK = 512*MIB
MIN_FREE = 13*(1024**3)//4
PHASE = 'ENTRY'
START = time.monotonic()
OWNED_ROOT = None
STOCK = {}
SHARE_ROWS = None
SOURCE = {}
CAPTURE_COUNT = 0
LAUNCH = None
ENV = None
MARKER = 'FLITZ_RAM_HOSTED_CMAKE_RESEARCH_V1 '
PREFIX = b'network syscall deny filter loaded; 2 socket controls refused\n'

class Hold(RuntimeError): pass
class Unknown(RuntimeError): pass

def need(ok,reason):
    if ok is not True: raise Hold(reason)

def certain(ok,reason):
    if ok is not True: raise Unknown(reason)

def pin(b):
    h=b'blob '+str(len(b)).encode()+b'\0'+b
    return [len(b),hashlib.sha256(b).hexdigest(),hashlib.sha1(h).hexdigest(),hashlib.sha256(h).hexdigest()]

def canonical(v): return (json.dumps(v,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False)+'\n').encode()

def unique(rows):
    d={}
    for k,v in rows:
        need(k not in d,'JSON_DUPLICATE'); d[k]=v
    return d

def decode(b): return json.loads(b.decode('utf-8','strict'),object_pairs_hook=unique,parse_constant=lambda _:(_ for _ in ()).throw(Hold('JSON_NUMBER')))

def mark(s): return tuple(getattr(s,k) for k in ('st_dev','st_ino','st_mode','st_nlink','st_uid','st_gid','st_size','st_ctime_ns','st_mtime_ns'))

def close(fd):
    try:
        os.close(fd)
        try: os.fstat(fd)
        except OSError as e: certain(e.errno==9,'CLOSE')
        else: raise Unknown('CLOSE')
    except Unknown: raise
    except BaseException: raise Unknown('CLOSE') from None

def read_held(path,cap,protected=False):
    p=Path(path); need(p.resolve(strict=True)==p,'PATH'); m=mark(p.lstat());need(stat.S_ISREG(m[2]) and m[3]>=1 and 0<=m[6]<=cap,'FILE_SHAPE')
    if protected:
        need(m[4]==m[5]==0 and not m[2]&0o7022 and not os.access(p,os.W_OK,effective_ids=True),'STOCK_WRITABLE')
    try: fd=os.open(p,os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|os.O_NONBLOCK)
    except BaseException: raise Unknown('OPEN') from None
    certain(type(fd)is int and fd>=3 and not os.get_inheritable(fd) and mark(os.fstat(fd))==m,'OPEN_MARK')
    try:
        def once():
            left=m[6]; parts=[]; attempts=0; os.lseek(fd,0,os.SEEK_SET)
            while left:
                attempts+=1; certain(attempts<=(m[6]+65535)//65536+8,'READ_CAP'); b=os.read(fd,min(left,65536));certain(type(b)is bytes and 0<len(b)<=left,'READ');parts.append(b);left-=len(b)
            certain(os.read(fd,1)==b'','EOF');return b''.join(parts)
        a=once(); certain(once()==a and mark(os.fstat(fd))==m==mark(p.lstat()),'REJOIN')
    except BaseException: raise Unknown('READ_OWNER') from None
    close(fd); certain(mark(p.lstat())==m,'POST_CLOSE'); return a,m

def write_new(p,b):
    p=Path(p); fd=None
    try:
        fd=os.open(p,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
        n=os.write(fd,b);certain(n==len(b),'WRITE');os.fsync(fd);close(fd);fd=None
    except BaseException: raise Unknown('WRITE_OWNER') from None
    q,m=read_held(p,len(b));certain(q==b,'WRITE_REPEAT');return m

def guarded_parent(p,root):
    need(p.is_relative_to(root),'SOURCE_PATH')
    for q in (p.parent,*p.parent.parents):
        if q==root.parent: break
        need(q.resolve(strict=True)==q and stat.S_ISDIR(q.lstat().st_mode),'SOURCE_PARENT')

def budget():
    need(time.monotonic()-START<4800,'TIME_GATE')
    s=os.statvfs(OWNED_ROOT);need(s.f_bavail*s.f_frsize>=MIN_FREE,'DISK_GATE')
    with open('/proc/meminfo','rb') as f: b=f.read(16385)
    need(len(b)<=16384,'MEMINFO');m=re.findall(rb'^MemAvailable:\s*([0-9]+)\s+kB$',b,re.M)
    need(len(m)==1 and int(m[0])>=6291456 and os.getloadavg()[0]<=2.0,'CAPACITY_GATE')

def safe_root():
    need(PROFILE is not None,'IMAGE_PROFILE')
    need(sys.executable==PY and tuple(sys.version_info[:3])==(3,14,4) and sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0,'PYTHON')
    e=os.environ; need(os.getuid()==os.geteuid()>0 and os.getgid()==os.getegid()>0 and not any(k.startswith('LD_')or k in ('GH_TOKEN','GITHUB_TOKEN') for k in e),'ENV')
    expected={'GITHUB_ACTIONS':'true','RUNNER_ENVIRONMENT':'github-hosted','RUNNER_OS':'Linux','RUNNER_ARCH':'X64','ImageOS':'ubuntu26','ImageVersion':IMAGE,'GITHUB_REPOSITORY':'strmt7/FlitzRAM','GITHUB_REF':'refs/heads/main','GITHUB_EVENT_NAME':'push','GITHUB_RUN_ATTEMPT':'1','GITHUB_ACTOR':'strmt7','GITHUB_TRIGGERING_ACTOR':'strmt7','GITHUB_WORKFLOW_REF':'strmt7/FlitzRAM/.github/workflows/flitz-ram-hosted-raw-owner-cmake-research.yml@refs/heads/main','GITHUB_JOB':'research','RESEARCH_PARENT':PARENT,'RESEARCH_PUBLIC':'true'}
    need(all(e.get(k)==v for k,v in expected.items()),'EVENT')
    head=e.get('GITHUB_SHA','');need(re.fullmatch(r'[0-9a-f]{64}',head)is not None and head!=PARENT and e.get('GITHUB_WORKFLOW_SHA')==head and e.get('RESEARCH_AFTER')==head and e.get('RESEARCH_HEAD_COMMIT')==head,'HEAD')
    need(e.get('RESEARCH_CREATED')==e.get('RESEARCH_DELETED')==e.get('RESEARCH_FORCED')=='false','EVENT_SHAPE')
    ws=Path(e['GITHUB_WORKSPACE']);need(ws==Path('/home/runner/work/FlitzRAM/FlitzRAM') and ws.resolve(strict=True)==ws,'WORKSPACE')
    return ws,head

def stock_path(alias):
    p=Path(alias); q=p.resolve(strict=True); need(q.is_absolute() and q.resolve(strict=True)==q,'STOCK_ALIAS')
    if alias.startswith(STOCK_LIB+'/') or alias.startswith('/lib64/'):
        need(q.parent==Path(STOCK_LIB),'LIB_ALIAS')
    else: need(q==p,'STOCK_ALIAS')
    for parent in (q.parent,*q.parent.parents):
        m=mark(parent.lstat());need(stat.S_ISDIR(m[2]) and m[4]==m[5]==0 and not m[2]&0o7022 and not os.access(parent,os.W_OK,effective_ids=True),'STOCK_PARENT')
    return q,mark(p.lstat())

def elf_deps(b):
    need(len(b)>=64 and b[:7]==b'\x7fELF\x02\x01\x01','ELF')
    et,em,ev,entry,phoff,shoff,flags,ehsize,phents,phnum,*_=struct.unpack_from('<HHIQQQIHHHHHH',b,16)
    need(et in (2,3) and em==62 and ev==1 and ehsize==64 and phents==56 and 1<=phnum<=128 and phoff+56*phnum<=len(b),'ELF_HEADER')
    loads=[]; dynamic=[];interps=[]
    for i in range(phnum):
        t,fl,off,va,pa,fs,ms,align=struct.unpack_from('<IIQQQQQQ',b,phoff+56*i)
        need(off<=len(b) and fs<=len(b)-off,'ELF_SEGMENT')
        if t==1: need(fs<=ms,'ELF_LOAD');loads.append((off,va,fs))
        elif t==2: dynamic.append((off,va,fs,ms))
        elif t==3: need(1<=fs<=128 and b[off+fs-1]==0,'ELF_INTERP');interps.append(b[off:off+fs-1].decode('ascii'))
    need(len(dynamic)<=1 and len(interps)<=1 and all(v=='/lib64/ld-linux-x86-64.so.2' for v in interps),'ELF_INTERP')
    if not dynamic: return interps,[]
    off,va,fs,ms=dynamic[0];need(fs<=ms and 0<fs<=65536 and fs%16==0,'ELF_DYNAMIC');need(sum(1 for o,v,z in loads if v<=va and va+fs<=v+z and o+va-v==off)==1,'ELF_DYNAMIC_MAP')
    vals={};deps=[]; ended=False
    for k in range(off,off+fs,16):
        tag,val=struct.unpack_from('<qQ',b,k)
        if ended: need(tag==0 and val==0,'ELF_NULL_TAIL');continue
        if tag==0: need(val==0,'ELF_NULL');ended=True;continue
        need(tag not in (15,22,29,0x6ffffefb,0x6ffffefc) and not (tag==30 and val&4),'ELF_SEARCH_PATH')
        if tag==1: deps.append(val)
        elif tag in (5,10):need(tag not in vals,'ELF_DYNSTR');vals[tag]=val
    need(ended and set(vals)=={5,10} and 1<=vals[10]<=MIB and len(deps)<=32,'ELF_DYNSTR')
    maps=[o+vals[5]-v for o,v,z in loads if v<=vals[5] and vals[5]+vals[10]<=v+z];need(len(maps)==1,'ELF_DYNSTR_MAP'); raw=b[maps[0]:maps[0]+vals[10]]; names=[]
    for d in deps:
        need(0<=d<len(raw),'ELF_NAME');end=raw.find(b'\0',d,min(len(raw),d+129));need(end>d,'ELF_NAME');name=raw[d:end].decode('ascii');need(re.fullmatch(r'[A-Za-z0-9_+.-]+\.so(?:\.[A-Za-z0-9_.-]+)?',name)is not None and name not in names,'ELF_NAME');names.append(name)
    return interps,names

# The finite permitted SONAMEs are candidates, not claimed observations.
SONAMES=frozenset(('ld-linux-x86-64.so.2','libc.so.6','libm.so.6','libpthread.so.0','librt.so.1','libdl.so.2','libgcc_s.so.1','libstdc++.so.6','libz.so.1','libzstd.so.1','libpcre2-8.so.0','libexpat.so.1','libseccomp.so.2','libffi.so.8','libbz2.so.1.0','liblzma.so.5','libssl.so.3','libcrypto.so.3','libcurl.so.4','libnghttp2.so.14','libnghttp3.so.9','libssh2.so.1','libssh.so.4','libidn2.so.0','libpsl.so.5','libunistring.so.5','libbrotlidec.so.1','libbrotlicommon.so.1','libkrb5.so.3','libk5crypto.so.3','libcom_err.so.2','libkrb5support.so.0','libkeyutils.so.1','libresolv.so.2','libselinux.so.1','libgssapi_krb5.so.2','libmpfr.so.6','libmpc.so.3','libgmp.so.10','libisl.so.23','libctf.so.0','libsframe.so.3','libsframe.so.2','libbfd-2.46-system.so','libopcodes-2.46-system.so','libasan.so.8','libubsan.so.1','libquadmath.so.0','libgomp.so.1','libtinfo.so.6','libncursesw.so.6','libuuid.so.1','libcap.so.2','libreadline.so.8','libaudit.so.1','libcap-ng.so.0','libsystemd.so.0','libcrypt.so.1','liblz4.so.1','libacl.so.1','libattr.so.1','libxml2.so.2','libicuuc.so.76','libicudata.so.76'))

def observe_stock():
    queue=[PY,CMAKE,CTEST,NINJA,GXX,GCC,LD,AR,RANLIB,AS,CC1,COLLECT,GIT,SEC,STOCK_LIB+'/libasan.so.8',STOCK_LIB+'/libubsan.so.1']; seen=set();total=0
    while queue:
        alias=queue.pop(0)
        if alias in seen:continue
        seen.add(alias);need(len(seen)<=96,'STOCK_ROSTER');q,am=stock_path(alias)
        b,m=read_held(q,MAX_FILE,True);total+=len(b);need(total<=MAX_STOCK,'STOCK_BYTES');ip,deps=elf_deps(b)
        need(all(k in SONAMES for k in deps),'STOCK_NEEDED');STOCK[alias]=(str(q),am,m,pin(b),deps,ip)
        for k in deps:queue.append(STOCK_LIB+'/'+k)
        queue.extend(ip)
    return total

def walk_refuse(_):
    raise Hold('DIRECTORY_TRAVERSAL')

def share_census(root):
    out=[];total=0
    for d,dirs,files in os.walk(root,followlinks=False,onerror=walk_refuse):
        p=Path(d);m=mark(p.lstat());need(p.resolve(strict=True)==p and stat.S_ISDIR(m[2]) and m[4]==m[5]==0 and not m[2]&0o7022 and not os.access(p,os.W_OK,effective_ids=True),'SHARE_DIR');dirs.sort();files.sort();need(len(dirs)+len(files)<=8192 and len(out)<10240 and len(p.relative_to(root).parts)<=12,'SHARE_DEPTH');out.append([str(p.relative_to(root)),list(m),None])
        for name in dirs:
            q=p/name;dm=mark(q.lstat());need(q.resolve(strict=True)==q and stat.S_ISDIR(dm[2]) and dm[4]==dm[5]==0 and not dm[2]&0o7022 and not os.access(q,os.W_OK,effective_ids=True),'SHARE_DIR')
        for name in files:
            q=p/name;rel=q.relative_to(root).as_posix();need(rel.isascii() and len(rel)<=512 and len(out)<10240,'SHARE_ROSTER');b,m=read_held(q,8*MIB,True);total+=len(b);need(total<=128*MIB,'SHARE_BYTES');out.append([rel,list(m),pin(b)])
    need(any(z[0]=='Modules/CMakeCXXInformation.cmake'for z in out) and any(z[0]=='Modules/Platform/Linux-GNU-CXX.cmake'for z in out),'SHARE_REQUIRED');return out,total

def adjacent():
    for alias,(name,am,m,pi,deps,ip)in STOCK.items():
        q,a=stock_path(alias);certain(str(q)==name and a==am and mark(q.lstat())==m,'STOCK_CHANGED')
    for p,m in SOURCE.items():certain(mark(Path(p).lstat())==m,'SOURCE_CHANGED')
    for rel,m,pi in SHARE_ROWS:certain(mark((Path(SHARE)/rel).lstat())==tuple(m),'SHARE_CHANGED')

def child_caps(strict_as):
    limits=((resource.RLIMIT_CORE,0),(resource.RLIMIT_CPU,7200),(resource.RLIMIT_FSIZE,MAX_FILE),(resource.RLIMIT_NOFILE,512))
    if strict_as:limits+=((resource.RLIMIT_AS,3*1024**3),)
    for key,cap in limits:
        soft,hard=resource.getrlimit(key);v=min([cap]+[x for x in (soft,hard) if x!=resource.RLIM_INFINITY]);resource.setrlimit(key,(v,v))

def run(argv,seconds,expect=0,reason=None,*,strict_as=True):
    global CAPTURE_COUNT
    budget();adjacent();need(len(argv)<=128 and all(type(a)is str and len(a)<=4096 and '\0' not in a for a in argv),'ARGV'); CAPTURE_COUNT+=1;need(CAPTURE_COUNT<=64,'CHILD_CAP')
    files=[];fds=[]
    try:
        for kind in ('out','err'):
            path=OWNED_ROOT/'captures'/f'{CAPTURE_COUNT:03d}.{kind}'; fd=os.open(path,os.O_WRONLY|os.O_NOFOLLOW|os.O_CREAT|os.O_EXCL|os.O_CLOEXEC,0o600);fds.append(fd);files.append(path)
        p=subprocess.Popen([PY,'-I','-S','-B',str(LAUNCH),*argv],stdin=subprocess.DEVNULL,stdout=fds[0],stderr=fds[1],cwd=OWNED_ROOT,env=ENV,close_fds=True,start_new_session=True,preexec_fn=lambda:child_caps(strict_as))
        for fd in fds:close(fd)
        try: rc=p.wait(timeout=min(seconds,4800-(time.monotonic()-START)))
        except subprocess.TimeoutExpired:
            os.killpg(p.pid,signal.SIGKILL);p.wait(timeout=5);raise Unknown('TIMEOUT')
        try: os.killpg(p.pid,0)
        except ProcessLookupError: pass
        else: raise Unknown('CHILD_GROUP_REMAINS')
        certain(rc>=0,'CHILD_SIGNAL')
    except BaseException: raise Unknown('CHILD_OWNER') from None
    for file in files:need(file.lstat().st_size<=2*MIB,'CAPTURE_BOUND')
    out,_=read_held(files[0],2*MIB);err,_=read_held(files[1],2*MIB);certain(out.startswith(PREFIX),'SECCOMP_PREFIX');adjacent()
    if expect==0:need(rc==0,'CHILD_NONZERO')
    else:
        literal=reason.encode('ascii');need(expect==1 and rc==1 and err.count(literal)==1 and re.search(rb'^CMake Error at CMakeLists[.]txt:[1-9][0-9]{0,5} \(message\):\n  '+re.escape(literal)+rb'(?:\n|$)',err,re.M)is not None,'REFUSAL')
    return out[len(PREFIX):],err

def roles(ws,data):
    for name,row in data['roles'].items():
        need(re.fullmatch(r'research/[A-Za-z0-9_.+/-]+',name)is not None and all(x not in ('','.','..')for x in name.split('/')),'SOURCE_ROLE');p=ws/name;target=OWNED_ROOT/'source'/name
        if row['old'] is None:need(not os.path.lexists(p),'SOURCE_NEW_EXISTS');b=b''
        else:guarded_parent(p,ws);b,m=read_held(p,2*MIB);need(pin(b)==row['old'],'SOURCE_PIN');SOURCE[str(p)]=m
        for off,old64,new64 in row['edits']:
            old=base64.b64decode(old64,validate=True);new=base64.b64decode(new64,validate=True);need(0<=off<=len(b) and b[off:off+len(old)]==old,'PATCH');b=b[:off]+new+b[off+len(old):]
        need(pin(b)==row['selected'],'SELECTED_PIN');target.parent.mkdir(parents=True,exist_ok=True);SOURCE[str(target)]=write_new(target,b)
    need(len(data['roles'])==43 and sum(z['selected'][0]for z in data['roles'].values())==631568,'SOURCE_TOTAL')

def bounded_json(path,cap=8*MIB):return decode(read_held(path,cap)[0])

def output_size(root):
    total=0;count=0
    for d,dirs,files in os.walk(root,followlinks=False):
        need(len(dirs)+len(files)<=8192 and stat.S_ISDIR(Path(d).lstat().st_mode) and all(stat.S_ISDIR((Path(d)/x).lstat().st_mode)for x in dirs),'BUILD_FANOUT')
        for name in files:
            s=(Path(d)/name).lstat();need(stat.S_ISREG(s.st_mode),'BUILD_ROLE');total+=s.st_size;count+=1;need(count<=8192 and total<=1024*MIB,'BUILD_CAP')
    return total

def fileapi(build,arm,opts):
    rd=build/'.cmake/api/v1/reply';idx=list(rd.glob('index-*.json'));need(len(idx)==1,'API_INDEX');index=bounded_json(idx[0]);reply=index['reply']
    def obj(k):
        n=reply[k]['jsonFile'];need(re.fullmatch(r'[A-Za-z0-9_.-]+[.]json',n)is not None,'API_NAME');return bounded_json(rd/n)
    cod=obj('codemodel-v2');cache=obj('cache-v2');tc=obj('toolchains-v1');obj('cmakeFiles-v1')
    need(cod['version']['major']==2 and cod['version']['minor']>=9 and cache['version']['major']==2 and tc['version']['major']==1,'API_VERSION')
    configs=cod['configurations'];need(len(configs)==1 and configs[0]['name']=='','CONFIGURATION')
    targets=configs[0]['targets'];graph=arm['expectedTargetGraph'];names={z['name']for z in graph};prep={'test_prep/all'}|{'test_prep/'+n for n in arm['expectedCTestNames']}
    actual={z['name']for z in targets};ids={z['id']:z['name']for z in targets}
    need(len(targets)==len(actual)==len(ids) and actual in (names,names|prep),'TARGET_ROSTER')
    source=OWNED_ROOT/'source';base=source/'research/common_cpu_block'
    private={str(base),str(source),str(source/'research/decimal_lane/context_rank'),str(source/'research/decimal_lane/adaptive_context'),str(source/'research/decimal_lane/distance_class'),str(source/'research/private_app_cpu/owned_clean_phrase')}
    def deps(t,k):
        rows=t.get(k,[]);need(all(type(z)is dict and 'id'in z and z['id']in ids for z in rows),'TARGET_ID')
        out={ids[z['id']]for z in rows};need(len(out)==len(rows),'TARGET_ID');return out
    def transitive(g):
        result=set(g['targetLinkEdges']+g['targetObjects']); todo=list(result)
        while todo:
            k=todo.pop();old=next(z for z in graph if z['name']==k)
            for x in old['targetLinkEdges']+old['targetObjects']:
                if x not in result:result.add(x);todo.append(x)
        return result
    for z in targets:
        n=z['jsonFile'];need(re.fullmatch(r'[A-Za-z0-9_.-]+[.]json',n)is not None,'TARGET_JSON')
        t=bounded_json(rd/n);need(t['id']==z['id'] and t['name']==z['name'],'TARGET_ID')
        if z['name']in prep:
            need(t['type']=='UTILITY' and not t.get('compileGroups') and not t.get('artifacts') and not t.get('linkLibraries') and not t.get('objectDependencies'),'PREP_UTILITY')
            if z['name']=='test_prep/all':
                direct=prep-{'test_prep/all'};executables=[q for q in graph if q['CTestName'] is not None];closure=direct|{q['name']for q in executables}
                for q in executables:closure|=transitive(q)
            else:
                q=next(g for g in graph if 'test_prep/'+str(g['CTestName'])==z['name']);direct={q['name']};closure=direct|transitive(q)
            need(deps(t,'dependencies') in (direct,closure) and deps(t,'orderDependencies') in (set(),direct) and not t.get('compileDependencies') and not t.get('interfaceCompileDependencies'),'PREP_DEPENDENCIES');continue
        g=next(q for q in graph if q['name']==z['name']);need(t['type']==g['kind'],'TARGET_KIND')
        direct=set(g['targetLinkEdges']+g['targetObjects'])
        need(deps(t,'linkLibraries')==set(g['targetLinkEdges']) and deps(t,'objectDependencies')==set(g['targetObjects']) and direct<=deps(t,'dependencies')<=transitive(g) and deps(t,'orderDependencies')<=transitive(g) and deps(t,'compileDependencies')<=transitive(g),'TARGET_EDGES')
        cgs=t['compileGroups'];need(len(cgs)==1 and cgs[0]['language']=='CXX','COMPILE_GROUP');cg=cgs[0]
        defs={d['define']for d in cg.get('defines',[])};need(defs==set(g['exactProjectMacros']),'TARGET_MACROS')
        flags=[a for f in cg.get('compileCommandFragments',[])for a in shlex.split(f['fragment'])];need(sorted(flags)==sorted(arm['compilerProfileFlags']+['-std=c++20']),'TARGET_FLAGS')
        expected_inc=private if 'FLITZ_RAM_CLEAN_PHRASE_PROFILE=1'in defs else {str(base)}
        includes=cg.get('includes',[]);need({q['path']for q in includes}==expected_inc and len(includes)==len(expected_inc) and all(not q.get('isSystem',False)for q in includes),'TARGET_INCLUDES')
        srcs=[q['path']for q in t['sources']if q.get('compileGroupIndex')==0];need(len(srcs)==1 and str((base/srcs[0]).resolve(strict=True))==str(source/g['translationUnit']),'TARGET_TU')
        if g['kind']=='EXECUTABLE':
            need([x['path']for x in t['artifacts']]==[g['artifact']],'TARGET_ARTIFACT')
            linkflags=[a for f in t['link']['commandFragments']if f['role']=='flags'for a in shlex.split(f['fragment'])]
            need(sorted(linkflags)==sorted(arm['linkProfileFlags']),'LINK_FLAGS')
        elif g['kind']=='STATIC_LIBRARY':need([x['path']for x in t['artifacts']]==[g['artifact']],'TARGET_ARTIFACT')
        else:need(len(t.get('artifacts',[]))<=1,'OBJECT_ARTIFACT')
    rows=cache['entries'];entries={z['name']:z for z in rows};need(len(entries)==len(rows),'CACHE_DUPLICATE')
    optnames={k for k in entries if k.startswith('FLITZ_RAM_')};expectedopts=dict(opts);expectedopts[RAW]=arm['expectedCacheRawOptValue'];need(len(optnames)==21 and optnames==set(expectedopts) and all(entries[k]['type']=='BOOL' and entries[k]['value']==v for k,v in expectedopts.items()),'CACHE_OPTIONS')
    fixed={'CMAKE_CXX_COMPILER':GXX,'CMAKE_MAKE_PROGRAM':NINJA,'CMAKE_LINKER':LD,'CMAKE_AR':AR,'CMAKE_RANLIB':RANLIB,'CMAKE_BUILD_TYPE':'','CMAKE_CXX_FLAGS':'','CMAKE_EXE_LINKER_FLAGS':'','CMAKE_INTERPROCEDURAL_OPTIMIZATION':'OFF'}
    need(all(entries.get(k,{}).get('value')==v for k,v in fixed.items()) and all(not entries.get(k,{}).get('value','')for k in ('CMAKE_TOOLCHAIN_FILE','CMAKE_CXX_COMPILER_LAUNCHER','CMAKE_CXX_LINKER_LAUNCHER','CMAKE_RULE_LAUNCH_COMPILE','CMAKE_RULE_LAUNCH_LINK','CMAKE_CXX_COMPILER_ARG1','CMAKE_SYSROOT','CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN')),'CACHE_TOOLS')
    need(len(tc['toolchains'])==1 and tc['toolchains'][0]['language']=='CXX' and tc['toolchains'][0]['compiler']['id']=='GNU' and tc['toolchains'][0]['compiler']['version']=='14.3.0' and tc['toolchains'][0]['compiler']['path']==GXX and not tc['toolchains'][0]['compiler'].get('commandFragment'),'TOOLCHAIN')
    cmds=bounded_json(build/'compile_commands.json');need(type(cmds)is list and len(cmds)==len(graph),'COMPILE_COMMANDS');seen=set()
    for cmd in cmds:
        path=cmd['file'];argv=cmd.get('arguments') if 'arguments'in cmd else shlex.split(cmd['command']);need(type(argv)is list and argv[0]==GXX and cmd['directory']==str(build),'COMPILE_ARGV')
        taken=[g for g in graph if path==str(source/g['translationUnit']) and any('CMakeFiles/'+g['name']+'.dir/'in a for a in argv)];need(len(taken)==1 and taken[0]['name']not in seen,'COMPILE_ROLE');g=taken[0];seen.add(g['name'])
        flags=[];incs=[];defs=[];out=None;inp=None;i=1
        while i<len(argv):
            a=argv[i];i+=1
            if a=='-o':need(out is None and i<len(argv),'COMPILE_OUTPUT');out=argv[i];i+=1
            elif a=='-c':need(inp is None and i<len(argv),'COMPILE_INPUT');inp=argv[i];i+=1
            elif a.startswith('-I'):need(len(a)>2,'COMPILE_INCLUDE');incs.append(a[2:])
            elif a.startswith('-D'):defs.append(a[2:])
            else:flags.append(a)
        expected_inc=private if 'FLITZ_RAM_CLEAN_PHRASE_PROFILE=1'in defs else {str(base)}
        need(out is not None and out.startswith('CMakeFiles/'+g['name']+'.dir/') and out.endswith('.o') and inp==path and len(incs)==len(expected_inc) and set(incs)==expected_inc and sorted(defs)==sorted(g['exactProjectMacros']) and sorted(flags)==sorted(arm['compilerProfileFlags']+['-std=c++20']),'COMPILE_FLAGS')
    need(seen==names,'COMPILE_ROSTER');return pin(canonical({'targets':graph,'cacheOptions':expectedopts,'commands':len(cmds),'compiler':'GNU14.3.0','prepTargets':sorted(actual-names)}))

def config_argv(build,opts):
    return [CMAKE,'-S',str(OWNED_ROOT/'source/research/common_cpu_block'),'-B',str(build),'-G','Ninja','-DCMAKE_MAKE_PROGRAM:FILEPATH='+NINJA,'-DCMAKE_CXX_COMPILER:FILEPATH='+GXX,'-DCMAKE_LINKER:FILEPATH='+LD,'-DCMAKE_AR:FILEPATH='+AR,'-DCMAKE_RANLIB:FILEPATH='+RANLIB,'-DCMAKE_BUILD_TYPE:STRING=','-DCMAKE_CXX_FLAGS:STRING=','-DCMAKE_EXE_LINKER_FLAGS:STRING=','-DCMAKE_INTERPROCEDURAL_OPTIMIZATION:BOOL=OFF']+['-D'+k+':BOOL='+v for k,v in sorted(opts.items())]

def refused_before_project(root):
    allowed_dirs={'.','CMakeFiles','CMakeFiles/pkgRedirects','CMakeFiles/'+PROFILE['cmake']};allowed_files={'CMakeCache.txt','CMakeFiles/cmake.check_cache','CMakeFiles/CMakeConfigureLog.yaml'};count=0
    for d,dirs,files in os.walk(root,followlinks=False,onerror=walk_refuse):
        p=Path(d);rel=p.relative_to(root).as_posix();need(rel in allowed_dirs and p.resolve(strict=True)==p and stat.S_ISDIR(p.lstat().st_mode),'REFUSAL_DIR');need(len(dirs)+len(files)<=8,'REFUSAL_ROSTER')
        for n in dirs:
            q=p/n;need(q.relative_to(root).as_posix()in allowed_dirs and q.resolve(strict=True)==q and stat.S_ISDIR(q.lstat().st_mode),'REFUSAL_DIR')
        for n in files:
            q=p/n;m=q.lstat();count+=1;need(count<=len(allowed_files) and q.relative_to(root).as_posix()in allowed_files and q.resolve(strict=True)==q and stat.S_ISREG(m.st_mode) and not m.st_mode&0o111 and 0<=m.st_size<=MIB,'REFUSAL_ARTIFACT')

def one_arm(name,arm):
    global PHASE
    build=OWNED_ROOT/'build'/name;build.mkdir(mode=0o700);query=build/'.cmake/api/v1/query';query.mkdir(parents=True)
    for role in arm['fileAPIQueriesEmptyExact']:write_new(query/role,b'')
    opts=dict(arm['explicitOptionValues']);opts[HOST]='ON';need((RAW in opts)==arm['selectedRawOptIn'],'RAW_OPTION')
    strict_as=name.startswith('strict-');need(strict_as or name.startswith('san-'),'ARM_MODE')
    PHASE=name+':CONFIGURE';run(config_argv(build,opts),180,strict_as=strict_as);q=fileapi(build,arm,opts);output_size(build)
    PHASE=name+':BUILD'
    for t in arm['expectedTargetGraph']:
        run([CMAKE,'--build',str(build),'--parallel','1','--target',t['name']],1080,strict_as=strict_as);output_size(build)
    PHASE=name+':CTEST_ROSTER';out,_=run([CTEST,'--test-dir',str(build),'--show-only=json-v1'],120,strict_as=strict_as);doc=decode(out);tests=doc['tests'];expected=arm['expectedCTestNames'];need(doc['kind']=='ctestInfo' and doc['version']['major']==1 and [v['name']for v in tests]==expected,'CTEST_ROSTER')
    for test in tests:
        g=next(t for t in arm['expectedTargetGraph'] if t['CTestName']==test['name']);need(test['command']==[str(build/g['artifact'])],'CTEST_COMMAND');props={p['name']:p['value']for p in test['properties']};need(len(props)==len(test['properties']) and props.get('WORKING_DIRECTORY')==str(build) and props.get('TIMEOUT')==300.0 and props.get('LABELS')==['correctness'] and props.get('ENVIRONMENT',[])==arm['expectedCTestProperties']['ENVIRONMENT'],'CTEST_PROPERTY')
    PHASE=name+':CTEST';xml=build/'ctest-results.xml';need(not os.path.lexists(xml),'CTEST_OUTPUT');run([CTEST,'--test-dir',str(build),'--parallel','1','--no-tests=error','--stop-on-failure','--output-on-failure','--test-output-size-passed','8192','--test-output-size-failed','8192','--output-junit',str(xml)],1920,strict_as=strict_as);raw,_=read_held(xml,2*MIB);need(b'<!DOCTYPE'not in raw.upper() and b'<!ENTITY'not in raw.upper(),'XML');root=ET.fromstring(raw);cases=list(root.iter('testcase'));need(len(cases)==len(expected) and [v.attrib['name']for v in cases]==expected and all(not any(ch.tag in ('failure','error','skipped')for ch in v)for v in cases),'CTEST_RESULT');sz=output_size(build)
    print(MARKER+canonical({'arm':name,'state':'NATURAL_PASS','configure':True,'graphPin':q,'targets':len(arm['expectedTargetGraph']),'compileCommands':len(arm['expectedTargetGraph']),'tests':len(expected),'skips':0,'failures':0,'retainedBytes':sz,'junitPin':pin(raw)}).decode().strip(),flush=True)
    return sz

def main():
    global OWNED_ROOT,LAUNCH,ENV,SHARE_ROWS,PHASE
    ws,head=safe_root();p=ws/'tools/ci/ram_hosted_raw_owner_research_authority.json';authority_raw,authority_mark=read_held(p,2*MIB);data=decode(authority_raw);need(canonical(data)==authority_raw and pin(authority_raw)==AUTHORITY_PIN,'AUTHORITY');SOURCE[str(p)]=authority_mark;actor_path=ws/'tools/ci/ram_hosted_raw_owner_research.py';SOURCE[str(actor_path)]=mark(actor_path.lstat());need(data['schema']=='flitz-ram-hosted-gnu143-research-authority-v2' and data['parent']==PARENT and data['imageProfiles']==IMAGE_PROFILES,'AUTHORITY');OWNED_ROOT=Path(tempfile.mkdtemp(prefix='flitz-ram-hosted-gnu143-',dir='/tmp'));need(OWNED_ROOT.resolve(strict=True)==OWNED_ROOT,'ROOT');(OWNED_ROOT/'captures').mkdir(mode=0o700);(OWNED_ROOT/'home').mkdir(mode=0o700);(OWNED_ROOT/'tmp').mkdir(mode=0o700);(OWNED_ROOT/'build').mkdir(mode=0o700);ENV={'PATH':'/usr/bin:/bin:/usr/local/bin','HOME':str(OWNED_ROOT/'home'),'TMPDIR':str(OWNED_ROOT/'tmp'),'LANG':'C.UTF-8','LC_ALL':'C.UTF-8','CMAKE_BUILD_PARALLEL_LEVEL':'1','PYTHONDONTWRITEBYTECODE':'1','GIT_CONFIG_NOSYSTEM':'1','GIT_CONFIG_GLOBAL':'/dev/null','GIT_OPTIONAL_LOCKS':'0'}
    PHASE='STOCK';total=observe_stock();rows,sharebytes=share_census(Path(SHARE));rows2,sharebytes2=share_census(Path(SHARE));certain(rows==rows2 and sharebytes==sharebytes2,'SHARE_REPEAT');SHARE_ROWS=rows
    LAUNCH=OWNED_ROOT/'launch.py';b=base64.b64decode(data['launcherB64'],validate=True);need(pin(b)==data['launcherPin'],'LAUNCHER');SOURCE[str(LAUNCH)]=write_new(LAUNCH,b)
    PHASE='VERSIONS';
    for argv,want in [([CMAKE,'--version'],('cmake version '+PROFILE['cmake']).encode()),([CTEST,'--version'],('ctest version '+PROFILE['ctest']).encode()),([NINJA,'--version'],PROFILE['ninja'].encode()),([GXX,'-dumpfullversion'],PROFILE['gnu'].encode())]:
        out,err=run(argv,60);need(out.splitlines()[0]==want and err==b'','VERSION')
    print(MARKER+canonical({'state':'STOCK_OBSERVED','head':head,'image':IMAGE,'cmake':PROFILE['cmake'],'ctest':PROFILE['ctest'],'ninja':PROFILE['ninja'],'gnu':PROFILE['gnu'],'stockRoles':len(STOCK),'stockBytes':total,'stockProfilePin':pin(canonical(STOCK)),'shareBytes':sharebytes,'sharePin':pin(canonical(rows)),'supplierAcquisition':False,'fullNativeIOClosure':False}).decode().strip(),flush=True)
    PHASE='HEAD';
    for argv,want in [([GIT,'-C',str(ws),'rev-parse','--show-object-format'],b'sha256'),([GIT,'-C',str(ws),'rev-parse','--verify','HEAD'],head.encode()),([GIT,'-C',str(ws),'rev-parse','--verify','HEAD^'],PARENT.encode())]:
        out,err=run(argv,60);need(out==want+b'\n' and err==b'','GIT_HEAD')
    PHASE='SOURCE';roles(ws,data);budget()
    for r in data['refusals']:
        PHASE='REFUSE:'+r['id'];d=OWNED_ROOT/'build'/r['id'];d.mkdir();opts=dict(r['explicitOptions']);opts[HOST]='ON';run(config_argv(d,opts),180,expect=1,reason=r['firstSourceErrorLiteral']);refused_before_project(d)
    sizes=[]
    for name in ('strict-default-off','strict-opt-in','san-default-off','san-opt-in'):sizes.append(one_arm(name,data['arms'][name]));need(sum(sizes)<=4*1024*MIB,'TOTAL_BUILD_CAP')
    PHASE='FINAL';adjacent();need(CAPTURE_COUNT==59,'CHILD_COUNT');print(MARKER+canonical({'state':'NATURAL_PASS','head':head,'image':IMAGE,'cmake':PROFILE['cmake'],'ninja':PROFILE['ninja'],'gnu':PROFILE['gnu'],'sourceRoles':43,'configure':4,'preProjectRefusal':2,'compileCommands':38,'tests':18,'failures':0,'skips':0,'builds':4,'childCalls':CAPTURE_COUNT,'rawDefaultOFF':True,'noProductActivation':True,'original142Claim':False,'supplierAcquisition':False,'nativeGPU':False,'fullNativeIOClosure':False}).decode().strip(),flush=True)

AUTHORITY_PIN = [85204, '9a2f308fb37a1ab42d99d5c10d6b6752e4d0bbb8090b8de18b9758bf9ad10553', 'd3b3137a3ecd89ac221a4e999daca1ae5b251251', 'e72d07a3ace17a2faa9c7bb7a28fb2cc281bd32eebf747d38dc9cd0cf2457a73']
if __name__=='__main__':
    try: main()
    except Hold as e:
        print(MARKER+canonical({'state':'HOLD','phase':PHASE,'reason':str(e),'successor':False}).decode().strip(),flush=True);raise SystemExit(78)
    except BaseException:
        print(MARKER+canonical({'state':'UNKNOWN','phase':PHASE,'successor':False}).decode().strip(),flush=True);raise SystemExit(79)
