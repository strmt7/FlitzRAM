"""Exact same-event RAM supplemental CPython 3.14.4 measured parent.

Never imports ordinary target/test source in this owner. Only a fresh
tokenless child executes each of three reviewed whole ordinary scripts.
No SQLite artifacts, arbitrary test selection, kernel-sandbox claims,
source relabels, provider upload, or cross-runtime arithmetic here.
"""
import __future__
import ast
import base64
import csv
import datetime
import hashlib
import importlib
import importlib.util
import io
import json
import os
from pathlib import Path
import pathlib
import re
import resource
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import time
import types
import urllib.request
import zipfile

ACTORS={"flitz_python_coverage_projection.py":[9372,"c2e20d9bef89818d633c6e0a69213d5446b461827017a38b0ee4bbf5132de4fe","62336bf928c3e5e5b8220a3e202326ccca5db73f","5d142aca62f39484494522d0ff0015aeeda34e3ed31f2a89a3e3c6e2e472d39a"],"flitz_python_hosted_normalized_union.py":[27275,"89fb3b42078403a1dcf75e918b66a4f5f41ff215e882bef697ab677eea06464a","9a72eed8457ccffe492deb8fd4aef1440aac88b0","51ff3e0502ded1127d9164f7bfde172493a162e7bce30eccaf63279fbf1030fe"],"flitz_python_measured_existing.py":[34650,"93b24cf024f90c43b0003d5c833e6e77cb648f92a0356ceafe442f3c4c6b408b","93045c5a88381ee123be119ab883b7c7e86d3e0f","6178c0f66a65d074d388fdc25d0039c7f6ba6d9e514c52b2f409adedce69bd9c"],"flitz_python_static_analyzer.py":[38715,"b5d49369e2137e5daf202cfec6a6083d720585be2e1f52289b99f148e1dfdaac","45ed62255fa115c755fc1a6667068d528bc1d816","8670a4b7ba3a3f426bfa522e51d93f9dcf259aed85e3f27cf45b5426556ee07f"],"flitz_python_unittest_ledger.py":[12788,"8643e90abf17ea3b459ce1d9665f8bcf3f668ebb803486d28f57321640ee7183","778da4b588a5810b9aaabd8c9c562f8386af9b31","7aba7e57eec515ecf276d71dd25a33d86f65f138992953678cdb95fb276a658f"],"flitz_ram_hosted_measured_authority.py":[44824,"f34ec22d46e70e5b0c627cbd0eec928ad0488787a2e0c3f735c58b900b8331e7","abdebf629e430ebccde5d3e5b798ceb8307797e4","84e2206fc71d6fafafae7717c7adc95a64628b9b45a0be0ad9845bf1045af239"],"flitz_ram_hosted_measured_child_entry.py":[34626,"63eb1ab1870527d287e67eb77c0ff36091456c3ce52e29bb257f0c6d1dddc3d4","0a7374511d515f70d93eab0cadd97b3e33058b2c","9f921b239bdc43ce206587c1b86ff695ea9aaf7fb63e39e2366482d5363b9e3f"],"flitz_ram_hosted_measured_runtime.py":[20441,"2d69cffccf4b99cc16cc73b5b68459c3cd1137466ebca9e69c1ca33d5521dcde","473feb5b181f160464b168c213118522e6582ab7","0b00cfea50bfcd5024670b54856eeec2dc29032a3258386a2200b4f52d5d7220"]}
STATIC_HELPERS={
    "flitz_python_static_coverage.py":[38890,"bb3b4c927746a733d3604e9f191339700900a4b135be81123be32b7bb1496424","7195dc129667c8da45e86523d6c38e83d1c7fd49","12f1cda21fd34ae1967a4fd30a8bbe2d17c76f8558ed62ff5a29e538587d7539"],
    "flitz_python_static_wheel.py":[20823,"fc5de66d87ff973c68b7f4889f894c90c76879ff933bbad389ae779060d8655d","34203f66c7bce1f4c9ba39b9353f95f56d466908","7baf86528d2606cf0057b24632b5b08a8fda3740df87ed66376e2c545d959f37"],
}
ROUTE_REVIEW="tools/ci/flitz_ram_hosted_measured_routes.json"
ROUTE_REVIEW_PIN=[30274,"e37097d31be558ebfa48d36c4fe19fd6d565c2f77926124562a4c73316755e82","10c11ac6ffc356acf629aba0f2199ef70a246a4c","39eac0d1e6cd091e30e1363e7ef9867d2fc2ec4d6c22eee8156937b796572376"]
STATIC_FILES=("authority.json","baseline.json","coverage.lcov","coverage.receipt.json")
MAX=16*1024*1024
MUTATED=False
PHASE="EVENT"
DIAG_GATE="NONE"
POSTCHILD_GATES=frozenset(("NONE","PRE_CHILD_REJOIN","CAPTURE_BIRTH","PROGRESS_BIRTH","CHILD_LAUNCH","CHILD_PROGRESS","CHILD_TERMINAL","GROUP_CLOSE","PIPE_CLOSE","CAPTURE_CLOSE","SOURCE_REJOIN","CAPACITY_AFTER","CHILD_KNOWN_HOLD","RESULT_ROSTER","RESULT_HELD","RESULT_MARKER","CHILD_ACCEPTED","ROUTE_RESULT_PARSE","ROUTE_RESULT_SCHEMA","ROUTE_SOURCE_SNAPSHOT","ROUTE_BASELINE_MEMORY","ROUTE_SLOT","ROUTE_LEDGER_COUNTS","ROUTE_LEDGER_CASES","ROUTE_LEDGER_AUX","ROUTE_IMPORTS","ROUTE_ROWS","ROUTE_PROCESS","ROUTE_COMPACT","ROUTE_ACCEPTED","NEUTRAL_STAGE","NEUTRAL_RESULT","ROUTE_STAGE"))
HERE=Path(__file__).resolve().parent
PROGRESS_LABELS={"A":"CONTEXT","B":"ACTORS","C":"EFFECT_AND_WHEEL","D":"MEMORY_READY","E":"STATIC_ANALYSIS",
                 "F":"STATIC_RETIRED","G":"TRACE_ENTRY","H":"SCRIPT_RUNNING","I":"TRACE_RETIRED","J":"REPORTER",
                 "K":"MEMORY_RETIRED","L":"RESULT_READY","M":"RESULT_PUBLISHED",
                 "N":"POST_MEMORY_SOURCE_BEGIN","O":"POST_MEMORY_SOURCE_CLOSED","P":"RUNTIME_RESULT_SELECTED",
                 "Q":"CHILD_RESULT_SERIALIZED","R":"CHILD_EFFECTS_CLOSED","S":"CHILD_INPUTS_REJOINED",
                 "T":"POST_MEMORY_SOURCE_SCAN_RETURNED","U":"POST_MEMORY_SOURCE_IDENTITY_EQUAL","V":"POST_MEMORY_TRACE_HOOKS_CLOSED",
                 "W":"POST_MEMORY_SOURCE_ROOT_ADMITTED","X":"POST_MEMORY_SOURCE_TREE_ADMITTED","Y":"POST_MEMORY_SOURCE_ALL_ROLES_ADMITTED",
                 "a":"POST_MEMORY_SOURCE_ROLE_BEGIN","b":"POST_MEMORY_SOURCE_ROLE_HELD","c":"POST_MEMORY_SOURCE_ROLE_CLOSED",
                 "0":"POST_MEMORY_CPU_LT90","1":"POST_MEMORY_CPU_90_LT120","2":"POST_MEMORY_CPU_120_LT140",
                 "3":"POST_MEMORY_CPU_140_LT160","4":"POST_MEMORY_CPU_160_LT170","5":"POST_MEMORY_CPU_170_LT175",
                 "6":"POST_MEMORY_CPU_175_LT178","7":"POST_MEMORY_CPU_178_LT180","8":"POST_MEMORY_CPU_GE180"}
VALIDATOR_MARK_PROGRESS_LABELS={"N":"POST_MEMORY_SOURCE_MARK_BEGIN","W":"POST_MEMORY_SOURCE_MARK_ROOT_ADMITTED",
                                "X":"POST_MEMORY_SOURCE_MARK_TREE_ADMITTED","a":"POST_MEMORY_SOURCE_MARK_ROLE_BEGIN",
                                "b":"POST_MEMORY_SOURCE_MARK_ROLE_METADATA_ADMITTED","c":"POST_MEMORY_SOURCE_MARK_ROLE_EQUAL",
                                "Y":"POST_MEMORY_SOURCE_MARK_ALL_ROLES_EQUAL","T":"POST_MEMORY_SOURCE_MARK_SCAN_RETURNED",
                                "U":"POST_MEMORY_SOURCE_MARK_SNAPSHOT_EQUAL","O":"POST_MEMORY_SOURCE_MARK_BOUNDARY_CLOSED"}
CPU_BUCKETS="012345678"
PROGRESS_SEQUENCES={"neutral":"ABCDEFGHIJKLM","route":"ABCDEFGKNTUVOPQRSLM",
                    "validator":"ABCDEFGKN?WX"+"abc"*161+"YTUVOPQRSLM"}


def need(ok):
    if ok is not True:raise ValueError("fixed-RAM-measured-parent-authority")


def wire(d):
    return (json.dumps(d,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode()


def pin(b):
    h=b"blob "+str(len(b)).encode()+b"\0"+b
    return [len(b),hashlib.sha256(b).hexdigest(),hashlib.sha1(h,usedforsecurity=False).hexdigest(),hashlib.sha256(h).hexdigest()]


def parse(b):
    d=json.loads(b);need(wire(d)==b);return d


def stamp(st):
    return [st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_ctime_ns,st.st_mtime_ns]


def owned(path,want=None,cap=MAX,mode=None):
    need(path.is_absolute() and path.resolve(strict=True)==path)
    s=path.lstat();m=stamp(s)
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and 0<s.st_size<=cap and
         (mode is None or stat.S_IMODE(s.st_mode)==mode))
    if want is not None:need(type(want) is list and len(want)==4 and type(want[0]) is int and s.st_size==want[0])
    fd=os.open(path,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY|os.O_CLOEXEC)
    try:
        need(stamp(os.fstat(fd))==m==stamp(path.lstat()))
        b=os.pread(fd,m[6]+1,0)
        need(len(b)==m[6] and os.pread(fd,m[6]+1,0)==b and not os.pread(fd,1,m[6]) and
             stamp(os.fstat(fd))==m==stamp(path.lstat()))
    finally:os.close(fd)
    need(stamp(path.lstat())==m and (want is None or pin(b)==want))
    return b,{"path":str(path),"mark":m,"pin4":pin(b)}


# Only this separately observed hosted image may use same-event immutable
# supplier-byte identity. It must not invoke or inspect the .36 GH executable.
TLS36_SERVICE=Path("/run/systemd/resolve")
TLS36_ALIAS=Path("/etc/resolv.conf")
TLS36_CA=Path("/etc/ssl/certs/ca-certificates.crt")
TLS36_ROOT_DIRS=tuple(map(Path,("/","/etc","/etc/ssl","/etc/ssl/certs","/run","/run/systemd")))
TLS36_ROOT_FILES=tuple(map(Path,("/etc/passwd","/etc/group","/etc/hosts","/etc/nsswitch.conf")))
TLS36_STUB=TLS36_SERVICE/"stub-resolv.conf"
TLS36_TARGETS={str(TLS36_STUB):("stub",TLS36_STUB)}


def tls36_account_identity(passwd,group):
    # Local bounded files, not NSS. No account data enters the result.
    def rows(raw,count):
        need(type(raw) is bytes and 0<len(raw)<=65536 and raw.endswith(b"\n") and b"\r" not in raw and b"\0" not in raw)
        records=[line.split(b":") for line in raw[:-1].split(b"\n")]
        need(0<len(records)<=2048 and all(len(r)==count and r[0] for r in records))
        return records
    def number(field):
        need(re.fullmatch(rb"(?:0|[1-9][0-9]{0,9})",field) is not None)
        value=int(field);need(0<=value<2**32-1);return value
    users=rows(passwd,7);groups=rows(group,4)
    name=b"systemd-resolve"
    user=[r for r in users if r[0]==name];matched=[r for r in groups if r[0]==name]
    need(len(user)==len(matched)==1)
    uid,gid=number(user[0][2]),number(user[0][3])
    need(number(matched[0][2])==gid and (uid,gid)==(989,989))
    need(sum(number(r[2])==uid for r in users)==1 and sum(number(r[2])==gid for r in groups)==1)
    return uid,gid


def tls36_target(link):
    need(type(link) is str)
    if link.startswith("../run/"): link=link[2:]
    need(link in TLS36_TARGETS)
    return TLS36_TARGETS[link]


def tls36_shape(path,m,directory,cap,service):
    # stamp(): dev, ino, mode, uid, gid, nlink, extent, ctime, mtime.
    need(type(m) is tuple and len(m)==9 and all(type(x) is int for x in m))
    need(type(directory) is bool and path.is_absolute())
    if directory:
        need(path in TLS36_ROOT_DIRS or path==TLS36_SERVICE)
        need(stat.S_ISDIR(m[2]))
    else:
        need(path in (*TLS36_ROOT_FILES,TLS36_CA,*(x[1] for x in TLS36_TARGETS.values())))
        need(stat.S_ISREG(m[2]) and m[5]==1 and type(cap) is int and 0<m[6]<=cap)
    if path==TLS36_SERVICE:
        need(directory and service==(989,989) and type(service) is tuple and all(type(x) is int for x in service))
        need(m[3:5]==service and stat.S_IMODE(m[2])==0o755 and m[5]==2)
    elif path==TLS36_STUB:
        need(not directory and service==(989,989) and type(service) is tuple and
             all(type(x) is int for x in service) and m[3:5]==service and
             stat.S_IMODE(m[2])==0o644 and m[5]==1 and 0<m[6]<=min(cap,65536))
    else:
        need(m[3]==m[4]==0 and not m[2]&0o7022)
    return True


def tls36_stub_phase(m):
    # Finite metadata-only labels and no raw owner, path, inode or resolver data.
    prefix="WHEEL36_RESOLVER_STUB_META_"
    if type(m) is not tuple or len(m)!=9 or not all(type(x) is int for x in m):
        return prefix+"INVALID"
    if m[3:5]==(0,0):return prefix+"ROOT"
    if m[3:5]!=(989,989):return prefix+"OTHER_OWNER"
    if not stat.S_ISREG(m[2]):return prefix+"SERVICE_TYPE"
    if stat.S_IMODE(m[2])!=0o644:return prefix+"SERVICE_MODE"
    if m[5]!=1:return prefix+"SERVICE_LINK"
    if not 0<m[6]<=65536:return prefix+"SERVICE_EXTENT"
    return prefix+"SERVICE_ELIGIBLE"


def tls36_ancestor_rejoin(path,held,named,descriptor):
    # Original held roles only; each parent named and FD identity must join
    # before the next deeper path is even observed.
    need(path in (*TLS36_ROOT_DIRS,TLS36_SERVICE,*TLS36_ROOT_FILES,TLS36_CA,TLS36_ALIAS,TLS36_STUB))
    for ancestor in reversed(path.parents):
        need(ancestor in held)
        fd,mark,_digest=held[ancestor]
        need(type(mark) is tuple and len(mark)==9 and all(type(x) is int for x in mark))
        need(named(ancestor)==mark)
        need(descriptor(fd)==mark)


def tls36_ancestor_controls():
    # Fake named/FD observations only. No raw file, os.fstat or resolver calls.
    chain=tuple(reversed(TLS36_STUB.parents))
    marks={path:(1,100+i,stat.S_IFDIR|0o755,989 if path==TLS36_SERVICE else 0,
                 989 if path==TLS36_SERVICE else 0,2,4096,1,1) for i,path in enumerate(chain)}
    held={path:(10+i,marks[path],None) for i,path in enumerate(chain)}
    byfd={row[0]:row[1] for row in held.values()}
    observed=[]
    def named(path):
        observed.append(("name",path));return marks[path]
    def descriptor(fd):
        observed.append(("fd",fd));return byfd[fd]
    tls36_ancestor_rejoin(TLS36_STUB,held,named,descriptor)
    need(observed==[item for path in chain for item in (("name",path),("fd",held[path][0]))])
    count=1
    for how in ("root-name","root-fd","missing-intermediate"):
        observed=[]
        changed=dict(held)
        if how=="missing-intermediate":changed.pop(chain[1])
        def bad_named(path):
            if path!=chain[0]:raise AssertionError("deeper ancestor contact after refusal")
            observed.append(("name",path))
            mark=marks[path]
            return (*mark[:-1],mark[-1]+1) if how=="root-name" else mark
        def bad_descriptor(fd):
            if fd!=held[chain[0]][0] or how=="root-name":
                raise AssertionError("descriptor contact after refusal")
            observed.append(("fd",fd))
            mark=byfd[fd]
            return (*mark[:-1],mark[-1]+1) if how=="root-fd" else mark
        try:tls36_ancestor_rejoin(TLS36_STUB,changed,bad_named,bad_descriptor)
        except ValueError:
            expected=[("name",chain[0])]
            if how!="root-name":expected.append(("fd",held[chain[0]][0]))
            need(observed==expected);count+=1
        else:need(False)
    return count


def tls36_retire_role(path,held,named,descriptor,ancestors,closer):
    # Rejoin the original leaf immediately before retiring this one FD. Pop
    # only after the known named/FD identity; a failed closer is sticky.
    ancestors(path)
    need(path in held)
    fd,mark,digest=held[path]
    need(named(path)==mark)
    need(descriptor(fd)==mark)
    need(held.pop(path)==(fd,mark,digest))
    closer(fd)
    ancestors(path)
    need(named(path)==mark)
    return 1


def tls36_retirement_controls():
    # Entirely invented owner role and close observations. No OS calls.
    path=TLS36_STUB;mark=(1,3,stat.S_IFREG|0o644,989,989,1,20,1,1)
    drift=(*mark[:-1],mark[-1]+1)
    count=0
    for how in ("positive","named-drift","fd-drift","close-unknown","postclose-drift"):
        held={path:(7,mark,"invented")};events=[]
        def ancestors(candidate):
            if candidate!=path or (how=="close-unknown" and not held):
                raise AssertionError("unexpected ancestor after close uncertainty")
            events.append("ancestors")
        def named(candidate):
            if candidate!=path:raise AssertionError("foreign name")
            events.append("name")
            return drift if how=="named-drift" or (how=="postclose-drift" and not held) else mark
        def descriptor(fd):
            if fd!=7 or how=="named-drift" or path not in held:
                raise AssertionError("FD contacted after prior mark refusal")
            events.append("fd")
            return drift if how=="fd-drift" else mark
        def closer(fd):
            if fd!=7 or how in ("named-drift","fd-drift") or path in held:
                raise AssertionError("close after refusal or before retirement")
            events.append("close")
            if how=="close-unknown":raise OSError("invented close uncertainty")
        try:result=tls36_retire_role(path,held,named,descriptor,ancestors,closer)
        except (ValueError,OSError):
            need(how!="positive")
            expected={"named-drift":["ancestors","name"],
                      "fd-drift":["ancestors","name","fd"],
                      "close-unknown":["ancestors","name","fd","close"],
                      "postclose-drift":["ancestors","name","fd","close","ancestors","name"]}
            need(events==expected[how] and ((path in held)==(how in ("named-drift","fd-drift"))));count+=1
        else:
            need(how=="positive" and result==1 and not held and
                 events==["ancestors","name","fd","close","ancestors","name"]);count+=1
    return count


def tls36_controls():
    # Entirely invented metadata. No file, network, certificate or GH contact.
    p=b"root:x:0:0:root:/root:/bin/sh\nsystemd-resolve:x:989:989::/run/systemd:/usr/sbin/nologin\n"
    g=b"root:x:0:\nsystemd-resolve:x:989:\n"
    need(tls36_account_identity(p,g)==(989,989))
    cases=[(p.replace(b":989:989:",b":988:989:"),g),(p,g.replace(b":989:",b":988:")),
           (p+p.splitlines(keepends=True)[1],g),(p,g+b"other:x:989:\n"),(p[:-1],g),
           (p.replace(b":989:989:",b":0989:989:"),g)]
    count=1
    for pp,gg in cases:
        try: tls36_account_identity(pp,gg)
        except ValueError:count+=1
        else:need(False)
    target=TLS36_STUB
    for link in (str(target),".."+str(target)):
        need(tls36_target(link)==("stub",target));count+=1
    uplink=TLS36_SERVICE/"resolv.conf"
    for link in ("/foreign/stub-resolv.conf","../run/systemd/resolve/../resolv.conf","resolv.conf",None,
                 str(uplink),".."+str(uplink)):
        try:tls36_target(link)
        except ValueError:count+=1
        else:need(False)
    directory=(1,2,stat.S_IFDIR|0o755,989,989,2,4096,1,1)
    regular=(1,3,stat.S_IFREG|0o644,989,989,1,20,1,1)
    root_file=regular[:3]+(0,0)+regular[5:]
    need(tls36_shape(TLS36_SERVICE,directory,True,0,(989,989)) and
         tls36_shape(target,regular,False,65536,(989,989)) and
         tls36_shape(Path("/etc/hosts"),root_file,False,65536,(989,989)));count+=3
    for path,mark,isdir,cap,owner in (
        (TLS36_SERVICE,directory,True,0,(988,989)),
        (TLS36_SERVICE,directory[:5]+(3,)+directory[6:],True,0,(989,989)),
        (TLS36_SERVICE,directory[:2]+(stat.S_IFDIR|0o775,)+directory[3:],True,0,(989,989)),
        (Path("/run/systemd"),directory,True,0,(989,989)),
        (target,root_file,False,65536,(989,989)),
        (target,regular[:3]+(989,0)+regular[5:],False,65536,(989,989)),
        (target,regular,False,65536,(988,989)),
        (target,regular[:2]+(stat.S_IFLNK|0o777,)+regular[3:],False,65536,(989,989)),
        (target,regular[:2]+(stat.S_IFREG|0o664,)+regular[3:],False,65536,(989,989)),
        (target,regular[:2]+(stat.S_IFREG|0o4644,)+regular[3:],False,65536,(989,989)),
        (target,regular[:5]+(2,)+regular[6:],False,65536,(989,989)),
        (target,regular[:6]+(0,)+regular[7:],False,65536,(989,989)),
        (target,regular[:6]+(65537,)+regular[7:],False,131072,(989,989)),
        (target,regular,False,19,(989,989)),
        (Path("/etc/hosts"),regular,False,65536,(989,989)),
        (uplink,regular,False,65536,(989,989)),
        (Path("/etc/shadow"),root_file,False,65536,(989,989)),
        (target,regular[:5]+(True,)+regular[6:],False,65536,(989,989)),
    ):
        try:tls36_shape(path,mark,isdir,cap,owner)
        except ValueError:count+=1
        else:need(False)
    for mark,label in (
        (None,"INVALID"), (root_file,"ROOT"),
        (regular[:3]+(989,0)+regular[5:],"OTHER_OWNER"),
        (regular[:2]+(stat.S_IFLNK|0o777,)+regular[3:],"SERVICE_TYPE"),
        (regular[:2]+(stat.S_IFREG|0o664,)+regular[3:],"SERVICE_MODE"),
        (regular[:5]+(2,)+regular[6:],"SERVICE_LINK"),
        (regular[:6]+(65537,)+regular[7:],"SERVICE_EXTENT"),
        (regular,"SERVICE_ELIGIBLE"),
    ):
        need(tls36_stub_phase(mark)=="WHEEL36_RESOLVER_STUB_META_"+label);count+=1
    return count


class Profile36TLS:
    """Single-use owned root-role custody around the exact wheel-byte fetch."""
    def __init__(self):
        self.held={}
        self.alias=None
        self.service=None
        self.phase="NEW"

    def mark(self,path):
        return tuple(stamp(path.lstat()))

    def ancestors(self,path):
        tls36_ancestor_rejoin(path,self.held,self.mark,lambda fd:tuple(stamp(os.fstat(fd))))

    def node(self,path,directory,cap=0,expected_mark=None):
        self.ancestors(path)
        m=self.mark(path)
        need(expected_mark is None or m==expected_mark)
        tls36_shape(path,m,directory,cap,self.service)
        if path in self.held:
            fd,first,_digest=self.held[path]
            need(m==first==tuple(stamp(os.fstat(fd))))
        else:
            need(path==Path("/") or path.parent in self.held)
        need(os.access in os.supports_effective_ids and os.access in os.supports_follow_symlinks and
             not os.access(path,os.W_OK,effective_ids=True,follow_symlinks=False) and path.resolve(strict=True)==path)
        self.ancestors(path);need(self.mark(path)==m)
        if path in self.held:
            need(tuple(stamp(os.fstat(fd)))==m)
            return fd,m
        flags=os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC|(os.O_DIRECTORY if directory else os.O_NONBLOCK)
        if path==Path("/"):
            fd=os.open(path,flags)
        else:
            fd=os.open(path.name,flags,dir_fd=self.held[path.parent][0])
        self.held[path]=(fd,m,None)
        self.ancestors(path)
        need(tuple(stamp(os.fstat(fd)))==m==self.mark(path))
        return fd,m

    def body(self,path,fd,m):
        self.ancestors(path)
        need(self.mark(path)==m==tuple(stamp(os.fstat(fd))))
        raw=os.pread(fd,m[6]+1,0)
        need(len(raw)==m[6] and os.pread(fd,m[6]+1,0)==raw and os.pread(fd,1,m[6])==b"")
        self.ancestors(path)
        need(self.mark(path)==m==tuple(stamp(os.fstat(fd))))
        return raw

    def file(self,path,cap,expected=None):
        fd,m=self.node(path,False,cap)
        need(expected is None or m[6]==expected[0])
        raw=self.body(path,fd,m);h=hashlib.sha256(raw).hexdigest()
        need(expected is None or (m[6],h)==expected)
        self.held[path]=(fd,m,h)
        return raw

    def alias_join(self,m,link,target,canonical):
        need(target==TLS36_STUB and type(canonical) is bool)
        self.ancestors(TLS36_ALIAS)
        parent_fd=self.held[TLS36_ALIAS.parent][0]
        need(self.mark(TLS36_ALIAS)==m and os.readlink(TLS36_ALIAS.name,dir_fd=parent_fd)==link)
        self.ancestors(TLS36_ALIAS);need(self.mark(TLS36_ALIAS)==m)
        if canonical:
            self.ancestors(target)
            fd,first,_digest=self.held[target]
            need(self.mark(target)==first==tuple(stamp(os.fstat(fd))))
            self.ancestors(TLS36_ALIAS)
            need(self.mark(TLS36_ALIAS)==m and os.readlink(TLS36_ALIAS.name,dir_fd=parent_fd)==link)
            need(TLS36_ALIAS.resolve(strict=True)==target)
            self.ancestors(TLS36_ALIAS)
            need(self.mark(TLS36_ALIAS)==m and os.readlink(TLS36_ALIAS.name,dir_fd=parent_fd)==link)
            self.ancestors(target)
            need(self.mark(target)==first==tuple(stamp(os.fstat(fd))))

    def resolver(self):
        global PHASE
        PHASE="WHEEL36_RESOLVER_ALIAS_ANCESTORS"
        self.ancestors(TLS36_ALIAS)
        PHASE="WHEEL36_RESOLVER_ALIAS_MARK"
        m=self.mark(TLS36_ALIAS)
        need(stat.S_ISLNK(m[2]) and m[3]==m[4]==0 and m[5]==1)
        PHASE="WHEEL36_RESOLVER_ALIAS_LINK"
        link=os.readlink(TLS36_ALIAS.name,dir_fd=self.held[TLS36_ALIAS.parent][0]);kind,target=tls36_target(link)
        PHASE="WHEEL36_RESOLVER_ALIAS_ORIGINAL_REJOIN"
        self.alias_join(m,link,target,False)
        PHASE="WHEEL36_RESOLVER_STUB_ANCESTORS"
        self.ancestors(target)
        PHASE="WHEEL36_RESOLVER_STUB_MARK"
        target_mark=self.mark(target)
        PHASE=tls36_stub_phase(target_mark)
        tls36_shape(target,target_mark,False,65536,self.service)
        PHASE="WHEEL36_RESOLVER_STUB_NODE"
        self.node(target,False,65536,expected_mark=target_mark)
        PHASE="WHEEL36_RESOLVER_ALIAS_CANONICAL_REJOIN"
        self.alias_join(m,link,target,True)
        self.alias=(m,link,target,kind)
        PHASE="WHEEL36_RESOLVER_STUB_BODY"
        self.file(target,65536)
        PHASE="WHEEL36_RESOLVER_STUB_BODY_REJOIN"
        self.alias_join(m,link,target,True)

    def rejoin(self):
        need(self.phase=="ACTIVE")
        for path,(fd,m,digest) in self.held.items():
            self.ancestors(path)
            need(self.mark(path)==m==tuple(stamp(os.fstat(fd))) and path.resolve(strict=True)==path)
            self.ancestors(path);need(self.mark(path)==m==tuple(stamp(os.fstat(fd))))
            if digest is not None:need(hashlib.sha256(self.body(path,fd,m)).hexdigest()==digest)
        if self.alias is not None:
            m,link,target,_kind=self.alias
            self.alias_join(m,link,target,True)

    def start(self,adapter):
        global PHASE
        need(self.phase=="NEW" and not self.held and self.alias is None)
        self.phase="ACTIVE"
        PHASE="WHEEL36_ROOT_ANCESTORS"
        for path in TLS36_ROOT_DIRS:self.node(path,True)
        PHASE="WHEEL36_ACCOUNT"
        passwd=self.file(Path("/etc/passwd"),65536);group=self.file(Path("/etc/group"),65536)
        self.service=tls36_account_identity(passwd,group)
        self.node(TLS36_SERVICE,True)
        PHASE="WHEEL36_CA"
        ca=self.file(TLS36_CA,2*1024**2,adapter.CA36)
        PHASE="WHEEL36_RESOLVER_HOSTS"
        self.file(Path("/etc/hosts"),65536)
        PHASE="WHEEL36_RESOLVER_NSSWITCH"
        self.file(Path("/etc/nsswitch.conf"),65536)
        self.resolver()
        PHASE="WHEEL36_RESOLVER_ROSTER"
        need(len(self.held)==13)
        PHASE="WHEEL36_RESOLVER_REJOIN"
        self.rejoin()
        PHASE="WHEEL36_CONTEXT"
        need(not any(os.environ.get(k) for k in ("SSL_CERT_FILE","SSL_CERT_DIR","SSLKEYLOGFILE","PYTHONHTTPSVERIFY",
                                                 "REQUESTS_CA_BUNDLE","CURL_CA_BUNDLE")))
        context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.load_verify_locations(cadata=ca.decode("ascii","strict"))
        need(context.check_hostname is True and context.verify_mode==ssl.CERT_REQUIRED and context.cert_store_stats()["x509"]>0)
        self.rejoin();return context

    def retire(self,adapter):
        global PHASE
        PHASE="WHEEL36_RETIRE"
        need(self.phase=="ACTIVE" and len(self.held)==13 and self.alias is not None)
        self.rejoin()
        self.phase="UNKNOWN"
        kind=self.alias[3];closed=0
        target=self.alias[2];need(kind=="stub" and target==TLS36_STUB)
        _fd,target_mark,target_digest=self.held[target]
        need(type(target_digest) is str and tls36_shape(target,target_mark,False,65536,self.service))
        for path in reversed(tuple(self.held)):
            closed+=tls36_retire_role(path,self.held,self.mark,lambda fd:tuple(stamp(os.fstat(fd))),
                                      self.ancestors,os.close)
            if path==TLS36_STUB:
                self.alias_join(self.alias[0],self.alias[1],target,False)
        need(closed==13 and not self.held)
        self.phase="RETIRED"
        return adapter.verify_tls36({"schema":adapter.TLS36,"ca_bytes":adapter.CA36[0],"ca_sha256":adapter.CA36[1],
                                     "resolver_kind":kind,"service_uid":self.service[0],"service_gid":self.service[1],
                                     "resolver_uid":target_mark[3],"resolver_gid":target_mark[4],
                                     "resolver_mode":stat.S_IMODE(target_mark[2]),"resolver_nlink":target_mark[5],
                                     "resolver_bytes":target_mark[6],"held_root_roles":13,"closed_root_roles":closed,
                                     "before_after_rejoin":True,"proxy_used":False,"gh_contact":False})


def qualify_profile36(prod,normal,adapter,work):
    # The same-run .41 static receipt must already be verified by main().
    # Its attestation qualifies only the immutable byte identity, never this
    # runner, runtime, network, test execution or neutral observation.
    global PHASE
    gate=Profile36TLS();context=gate.start(adapter)
    url="https://files.pythonhosted.org/packages/e4/2d/27ee839feb643c61e1c836a1f259e7e8189368a27dfdd10729c4c1d8296e/coverage-7.18.1-py3-none-any.whl"
    need(prod.tool.WHEEL_URL==url and prod.tool.NAME=="coverage-7.18.1-py3-none-any.whl" and
         prod.tool.WHEEL_SHA==normal.WHEEL_PIN4[1] and normal.WHEEL_PIN4[0]==222806)
    request=urllib.request.Request(url,headers={"Accept-Encoding":"identity","User-Agent":"Flitz-coverage-qualification"})
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=context),prod.tool.NoRedirect())
    PHASE="WHEEL36_FETCH"
    gate.rejoin()
    def expired(_signum,_frame):raise TimeoutError("fixed-wheel36-deadline")
    need(signal.getitimer(signal.ITIMER_REAL)==(0.0,0.0))
    previous=signal.signal(signal.SIGALRM,expired)
    deadline=time.monotonic()+40;signal.setitimer(signal.ITIMER_REAL,40)
    try:
        with opener.open(request,timeout=10) as response:
            need(response.geturl()==url and response.status==200 and response.headers.get("Content-Encoding","identity")=="identity")
            need(response.headers.get_all("Content-Length")==["222806"])
            parts=[];remaining=222806
            while remaining:
                need(time.monotonic()<deadline)
                part=response.read(min(remaining,65536));need(0<len(part)<=remaining)
                parts.append(part);remaining-=len(part)
            need(time.monotonic()<deadline and response.read(1)==b"" and time.monotonic()<deadline)
            raw=b"".join(parts)
    finally:
        signal.setitimer(signal.ITIMER_REAL,0);signal.signal(signal.SIGALRM,previous)
    PHASE="WHEEL36_REJOIN"
    gate.rejoin()
    need(pin(raw)==normal.WHEEL_PIN4)
    prod.tool.inert_wheel(raw)
    wheel=work/prod.tool.NAME;prod.tool.exclusive(wheel,raw)
    need(owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)[0]==raw)
    proof=gate.retire(adapter)
    return wheel,proof


def identity_env(mode="MEASURE"):
    need(type(mode) is str and mode in ("MEASURE","VERIFY_UPLOAD","PROVIDER_UPLOAD"))
    job,args={"MEASURE":("python-measured-cp314",1),"VERIFY_UPLOAD":("python-measured-verify",2),
              "PROVIDER_UPLOAD":("python-measured-upload",2)}[mode]
    e=dict(os.environ)
    need(sys.executable=="/usr/bin/python3.14" and sys.version_info[:3]==(3,14,4) and sys.platform=="linux" and
         sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0 and len(sys.argv)==args)
    need(e.get("CI")==e.get("GITHUB_ACTIONS")=="true" and e.get("RUNNER_ENVIRONMENT")=="github-hosted" and
         e.get("RUNNER_OS")=="Linux" and e.get("RUNNER_ARCH")=="X64" and e.get("ImageOS")=="ubuntu26" and
         e.get("ImageVersion") in ("20261220.41.1","20261214.36.1") and e.get("GITHUB_JOB")==job)
    need(e.get("GITHUB_REPOSITORY")=="strmt7/FlitzRAM" and e.get("GITHUB_REPOSITORY_ID")=="1519938174" and
         e.get("GITHUB_REPOSITORY_OWNER_ID")=="28989754" and e.get("GITHUB_ACTOR")==e.get("GITHUB_TRIGGERING_ACTOR")=="strmt7" and
         e.get("GITHUB_EVENT_NAME")=="push" and e.get("GITHUB_REF")=="refs/heads/main" and e.get("GITHUB_RUN_ATTEMPT")=="1")
    need(not any(k.startswith(("COVERAGE_","ACTIONS_ID_TOKEN_REQUEST_")) or
                 k in ("GITHUB_TOKEN","GH_TOKEN","CODECOV_TOKEN") for k in e))
    if mode=="PROVIDER_UPLOAD":
        need(not any(k in e for k in ("CC_TOKEN","CC_OIDC_TOKEN","INPUT_TOKEN","INPUT_CODECOV_TOKEN")))
    head=e.get("GITHUB_SHA","");run=e.get("GITHUB_RUN_ID","")
    need(re.fullmatch(r"[a-f0-9]{40}",head) is not None and head!="0"*40 and e.get("GITHUB_WORKFLOW_SHA")==head and
         re.fullmatch(r"[1-9][0-9]{0,18}",run) is not None)
    root=Path(e["GITHUB_WORKSPACE"]);tmp=Path(e["RUNNER_TEMP"])
    need(root.is_absolute() and root.resolve(strict=True)==root==Path.cwd() and tmp.is_absolute() and
         tmp.resolve(strict=True)==tmp and root not in tmp.parents and tmp not in root.parents and HERE==root/"tools/ci")
    ep=Path(e["GITHUB_EVENT_PATH"]);raw,evref=owned(ep,cap=1024*1024);event=json.loads(raw)
    parent=event["before"];need(type(parent) is str and re.fullmatch(r"[a-f0-9]{40}",parent) is not None and parent not in (head,"0"*40))
    need(event["after"]==head and event["ref"]=="refs/heads/main" and event["forced"] is False and
         event["repository"]["private"] is False and event["repository"]["full_name"]=="strmt7/FlitzRAM" and
         type(event["repository"]["id"]) is int and event["repository"]["id"]==1519938174 and
         type(event["repository"]["owner"]["id"]) is int and event["repository"]["owner"]["id"]==28989754 and
         event["sender"]["login"]=="strmt7" and type(event["sender"]["id"]) is int and event["sender"]["id"]==28989754)
    return {"repo":"FlitzRAM","repository_id":"1519938174","head":head,"run_id":run,"run_attempt":"1"},root,tmp,parent,raw,evref,e["ImageVersion"]


def bootstrap_modules(importer, registry, here):
    # The previously imported pair did not load projection.  Admit each
    # exact module explicitly, and prove that the name actually registered
    # by the interpreter is the very module returned at the approved path.
    names=("flitz_python_coverage_projection","flitz_python_hosted_normalized_union",
           "flitz_ram_hosted_measured_authority")
    loaded=tuple(importer(name) for name in names)
    need(all(type(m) is types.ModuleType and m.__name__==name and
             getattr(m,"__file__",None)==str(here/(name+".py")) and registry.get(name) is m
             for name,m in zip(names,loaded,strict=True)))
    return loaded


def bootstrap_import_controls():
    # Entirely invented modules and paths; no filesystem or import effects.
    names=("flitz_python_coverage_projection","flitz_python_hosted_normalized_union",
           "flitz_ram_hosted_measured_authority")
    here=Path("/invented/roles")
    def trial(fault):
        registry={};calls=[]
        def fake(name):
            calls.append(name);m=types.ModuleType(name);m.__file__=str(here/(name+".py"))
            if name==names[0] and fault=="name": m.__name__="foreign_projection"
            if name==names[0] and fault=="path": m.__file__="/invented/elsewhere/"+name+".py"
            if not (name==names[0] and fault=="absent"):
                registry[name]=types.ModuleType(name) if name==names[0] and fault=="identity" else m
            return m
        try: result=bootstrap_modules(fake,registry,here)
        except ValueError:
            need(fault!="none" and tuple(calls)==names);return False
        need(fault=="none" and tuple(calls)==names and all(result[i] is registry[n] for i,n in enumerate(names)))
        return True
    need(trial("none") and all(not trial(fault) for fault in ("absent","identity","path","name")))
    return 5


def boot(root):
    global PHASE
    PHASE="BOOTSTRAP_SOURCE"
    # Shell preflight independently checks this parent and every named tracked
    # source against the exact Git tree before invoking Python with -I -S -B.
    refs={k:owned(HERE/k,v) for k,v in {**ACTORS,**STATIC_HELPERS}.items()}
    review=owned(root/ROUTE_REVIEW,ROUTE_REVIEW_PIN)
    preload=(__future__,ast,base64,csv,datetime,hashlib,importlib,io,json,os,pathlib,re,resource,signal,ssl,stat,
             subprocess,sys,tempfile,time,types,urllib.request,zipfile)
    need(str(HERE) not in sys.path and all(sys.modules.get(m.__name__) is m for m in preload))
    PHASE="BOOTSTRAP_STATIC"
    name="flitz_python_static_coverage";need(name not in sys.modules)
    spec=importlib.util.spec_from_file_location(name,HERE/(name+".py"));need(spec is not None and spec.loader is not None)
    prod=importlib.util.module_from_spec(spec);sys.modules[name]=prod
    exec(compile(refs[name+".py"][0],str(HERE/(name+".py")),"exec",dont_inherit=True,optimize=0),prod.__dict__)
    need(prod.__file__==str(HERE/(name+".py")) and prod.analyzer.__file__==str(HERE/"flitz_python_static_analyzer.py") and
         prod.tool.__file__==str(HERE/"flitz_python_static_wheel.py"))
    PHASE="BOOTSTRAP_IMPORT"
    path=tuple(sys.path);sys.path.insert(0,str(HERE))
    try:
        projection,normal,adapter=bootstrap_modules(importlib.import_module,sys.modules,HERE)
    finally:need(sys.path.pop(0)==str(HERE) and tuple(sys.path)==path)
    PHASE="BOOTSTRAP_POST"
    need(all(sys.modules.get(m.__name__) is m for m in preload) and normal.__file__==str(HERE/"flitz_python_hosted_normalized_union.py") and
         adapter.__file__==str(HERE/"flitz_ram_hosted_measured_authority.py") and
         sys.modules.get("flitz_python_coverage_projection") is projection and projection.__file__==str(HERE/"flitz_python_coverage_projection.py") and
         all(owned(HERE/n,p)==refs[n] for n,p in {**ACTORS,**STATIC_HELPERS}.items()))
    return prod,normal,adapter,refs,review


def template_for(normal,adapter,event,doc,manifest_pin,workflow,review):
    need(type(review) is dict and set(review)=={"schema","repo","historicalSourceHead","workflow","workflow_pin4","fixedDirectRoles","slots","intent"} and
         review["schema"]=="flitz-RAM-hosted-supplemental-fixed-direct-route-review-v1" and review["repo"]=="strmt7/FlitzRAM" and
         review["workflow"]==".github/workflows/flitz-coverage.yml" and pin(workflow)==review["workflow_pin4"])
    need(doc["metadata_only"]==[] and doc["repo"]==event["repo"] and doc["head"]==event["head"] and doc["tree"]==event["tree"])
    inventory=[{**v,"role":"MAINTAINED" if v["class"]=="maintained" else "ENTRY"} for v in doc["roles"]]
    roles=normal.validate_inventory(inventory)
    slots=[];direct=set()
    for old in review["slots"]:
        p=old["entry_path"];need(p in roles and roles[p]["class"]=="test")
        slots.append({**old,"entry_pin4":roles[p]["pin4"]})
        if old["slot_id"] in adapter.DIRECT:
            direct.update((p,*old["source_dependencies"]))
    need(direct==set(review["fixedDirectRoles"]) and all(roles[p]["pin4"]==review["fixedDirectRoles"][p] for p in direct))
    need(len(slots)==66 and len({x["entry_path"] for x in slots})==66 and
         {x["entry_path"] for x in slots}=={p for p,v in roles.items() if v["class"]=="test"})
    t={"schema":adapter.TEMPLATE,"repo":"strmt7/FlitzRAM","head":event["head"],"tree":event["tree"],
       "native_pin4":doc["native_pin4"],"manifest_pin4":manifest_pin,"workflow":review["workflow"],"workflow_pin4":pin(workflow),
       "inventory":inventory,"slots":slots,"neutral_fixture_pin4":pin(normal.wire(adapter.neutral_fixture(normal))),
       "source_scope":"CURRENT_COMPLETE_TRACKED_PYTHON_WITH_EXPLICIT_SEPARATE_SLOTS"}
    raw=normal.wire(t);adapter.verify_template(normal,raw,pin(raw),workflow)
    return t,raw


def exact_baseline(normal,plan,reviewed,static):
    need(len(static["files"])==len(plan["inventory"]))
    files=[]
    for r,s in zip(plan["inventory"],static["files"],strict=True):
        need({k:r[k] for k in ("path","class","pin4","physical_lines")}=={k:s[k] for k in ("path","class","pin4","physical_lines")})
        files.append({**r,"statements":s["statements"],"branch_arcs":s["possible_branch_arcs"],"no_branch":s["reporter_no_branch"]})
    b={"schema":normal.BASELINE,"identity":plan["identity"],"plan_sha256":normal.digest(normal.wire(plan)),"files":files}
    normal.validate_baseline(plan,b,reviewed)
    return b


def capacity_checks(free,disk,load):
    return (type(free) is int and free>=6*1024*1024,
            type(disk) is int and disk>=2*1024*1024*1024,
            type(load) is float and 0<=load<=2.0)


def intake_capacity_phase(stage,part):
    need(type(stage) is str and stage in ("PREBIRTH","POSTBIRTH") and type(part) is str and
         part in ("MEMINFO","STATVFS","LOAD","BOUND_MEMORY","BOUND_DISK","BOUND_LOAD"))
    return "BOOTSTRAP_INTAKE_"+stage+"_"+part


def capacity_controls():
    # Entirely invented typed numeric boundaries and fixed enum labels.
    mem=6*1024*1024;disk=2*1024*1024*1024
    need(capacity_checks(mem,disk,2.0)==(True,True,True))
    need(capacity_checks(mem+1,disk+1,0.0)==(True,True,True))
    cases=((mem-1,disk,2.0,(False,True,True)),(mem,disk-1,2.0,(True,False,True)),
           (mem,disk,2.00001,(True,True,False)),(mem,disk,-0.01,(True,True,False)),
           (True,disk,2.0,(False,True,True)),(mem,True,2.0,(True,False,True)),
           (mem,disk,True,(True,True,False)),(mem,disk,2,(True,True,False)),
           (mem,disk,float("nan"),(True,True,False)),(float(mem),disk,2.0,(False,True,True)))
    need(all(capacity_checks(f,d,l)==expected for f,d,l,expected in cases))
    stages=("PREBIRTH","POSTBIRTH");parts=("MEMINFO","STATVFS","LOAD","BOUND_MEMORY","BOUND_DISK","BOUND_LOAD")
    need({intake_capacity_phase(s,p) for s in stages for p in parts}==
         {"BOOTSTRAP_INTAKE_"+s+"_"+p for s in stages for p in parts})
    faults=((None,"LOAD"),("OTHER","LOAD"),("PREBIRTH",None),("POSTBIRTH","FOREIGN"),("PREBIRTH",True))
    for stage,part in faults:
        try:intake_capacity_phase(stage,part)
        except ValueError:pass
        else:need(False)
    return 2+len(cases)+len(stages)*len(parts)+len(faults)


def capacity_observation(work,intake=None):
    global PHASE
    if intake is not None:PHASE=intake_capacity_phase(intake,"MEMINFO")
    s=next(x for x in Path("/proc/meminfo").read_text().splitlines() if x.startswith("MemAvailable:"))
    free=int(s.split()[1])
    if intake is not None:PHASE=intake_capacity_phase(intake,"STATVFS")
    st=os.statvfs(work);disk=st.f_bavail*st.f_frsize
    if intake is not None:PHASE=intake_capacity_phase(intake,"LOAD")
    load=os.getloadavg()[0]
    return free,disk,load


def typed_capacity(work,intake=None):
    global PHASE
    free,disk,load=capacity_observation(work,intake)
    checks=capacity_checks(free,disk,load)
    if intake is None:
        need(all(checks))
    else:
        for part,ok in zip(("BOUND_MEMORY","BOUND_DISK","BOUND_LOAD"),checks,strict=True):
            PHASE=intake_capacity_phase(intake,part)
            need(ok)
    return {"memAvailableKiB":free,"freeDiskBytes":disk,"load1":load}


def prebirth_clock(clock,lower=None):
    global PHASE
    PHASE="BOOTSTRAP_INTAKE_PREBIRTH_WAIT_CLOCK"
    now=clock()
    need(type(now)is float and 0<=now<float("inf") and (lower is None or now>=lower))
    return now


def prebirth_capacity_wait(sample,clock,pause):
    """Same exact existing capacity thresholds; only finite high load waits."""
    global PHASE
    start=prebirth_clock(clock);deadline=start+30.0
    need(start<deadline<float("inf"))
    previous=start
    for attempt in range(7):
        row=sample()
        PHASE=intake_capacity_phase("PREBIRTH","LOAD")
        need(type(row)is tuple and len(row)==3)
        free,disk,load=row
        checks=capacity_checks(free,disk,load)
        PHASE=intake_capacity_phase("PREBIRTH","BOUND_MEMORY");need(checks[0])
        PHASE=intake_capacity_phase("PREBIRTH","BOUND_DISK");need(checks[1])
        PHASE=intake_capacity_phase("PREBIRTH","BOUND_LOAD")
        # A nonfinite, negative, Boolean, integer or other unknown reading
        # is a known refusal, not an eligible transient-load retry.
        if not checks[2]:need(type(load)is float and 2.0<load<float("inf"))
        now=prebirth_clock(clock,previous)
        need(now<=deadline)
        if checks[2]:
            PHASE=intake_capacity_phase("PREBIRTH","BOUND_LOAD")
            return {"memAvailableKiB":free,"freeDiskBytes":disk,"load1":load},attempt
        PHASE=intake_capacity_phase("PREBIRTH","BOUND_LOAD")
        need(attempt<6 and deadline-now>=5.0)
        PHASE="BOOTSTRAP_INTAKE_PREBIRTH_LOAD_WAIT"
        pause(5)
        previous=prebirth_clock(clock,now)
        need(now+5.0<=previous<=deadline)
    need(False)


def prebirth_capacity(work):
    need(MUTATED is False)
    result,waits=prebirth_capacity_wait(lambda:capacity_observation(work,"PREBIRTH"),time.monotonic,time.sleep)
    need(type(waits)is int and 0<=waits<=6 and MUTATED is False)
    if waits:
        print("FLITZ_RAM_PREBIRTH_CAPACITY_WAIT PASS waits="+str(waits)+" capacity_only=YES",flush=True)
    return result


def prebirth_wait_controls():
    # Entire invented finite numeric observations, monotonic clock and
    # sleep callbacks. No path, stock, process, real wait or metadata read.
    mem=6*1024*1024;disk=2*1024*1024*1024
    good=(mem,disk,2.0);high=(mem,disk,2.01)
    def trial(rows,clock_fault=None,pause_fault=None,advance_on_sample=None):
        calls=[];at=0.0;clock_calls=0
        def sample():
            nonlocal at
            index=calls.count("read")
            calls.append("read")
            if index>=len(rows):raise AssertionError("unexpected capacity sample")
            if advance_on_sample is not None and index==0:at+=advance_on_sample
            value=rows[index]
            if isinstance(value,ValueError):raise value
            return value
        def clock():
            nonlocal at,clock_calls
            clock_calls+=1
            if clock_fault is not None and clock_calls==clock_fault[0]:return clock_fault[1]
            return at
        def pause(seconds):
            nonlocal at
            calls.append("sleep")
            if type(seconds)is not int or seconds!=5:raise AssertionError("unexpected pause argument")
            if pause_fault=="raise":raise ValueError("invented pause refusal")
            at+=31.0 if pause_fault=="oversleep" else float(seconds)
        try:value=prebirth_capacity_wait(sample,clock,pause)
        except ValueError:return None,calls
        return value,calls
    expected={"memAvailableKiB":mem,"freeDiskBytes":disk,"load1":2.0}
    need(trial([good])==((expected,0),["read"]))
    need(trial([high,good])==((expected,1),["read","sleep","read"]))
    need(trial([high]*6+[good])==((expected,6),["read","sleep"]*6+["read"]))
    need(trial([high]*7)==(None,["read","sleep"]*6+["read"]))
    for row in ((mem-1,disk,2.1),(mem,disk-1,2.1),(mem,disk,True),(mem,disk,3),
                (mem,disk,-1.0),(mem,disk,float("nan")),(mem,disk,float("inf")),
                [mem,disk,2.1],ValueError("invented sample refusal")):
        need(trial([row])==(None,["read"]))
    need(trial([high],advance_on_sample=26.0)==(None,["read"]))
    need(trial([good],advance_on_sample=30.01)==(None,["read"]))
    need(trial([high],pause_fault="oversleep")== (None,["read","sleep"]))
    need(trial([high],pause_fault="raise")== (None,["read","sleep"]))
    need(trial([high],clock_fault=(2,-1.0))==(None,["read"]))
    need(trial([good],clock_fault=(1,True))==(None,[]))
    return 19


def prove_prebirth_wait_controls():
    global PHASE
    owner_phase=PHASE
    try:need(prebirth_wait_controls()==19)
    finally:PHASE=owner_phase
    print("FLITZ_RAM_PREBIRTH_WAIT_CONTROLS PASS controls=19 scope=INVENTED",flush=True)


def capture(path):
    fd=os.open(path,os.O_RDWR|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW|os.O_CLOEXEC,0o400)
    m=stamp(os.fstat(fd))
    need(m==stamp(path.lstat()) and stat.S_ISREG(m[2]) and stat.S_IMODE(m[2])==0o400 and m[5]==1 and m[6]==0)
    return [path,fd,m]


def captures_close(caps):
    final=[]
    for p,fd,born in caps:
        m=stamp(os.fstat(fd));need(m[:6]==born[:6] and m==stamp(p.lstat()) and 0<=m[6]<=1024*1024)
        final.append(m)
    need(final[0][:2]!=final[1][:2])
    raw=[]
    for (p,fd,_),m in zip(caps,final,strict=True):
        need(stamp(os.fstat(fd))==m==stamp(p.lstat()))
        b=os.pread(fd,m[6]+1,0);need(len(b)==m[6] and os.pread(fd,m[6]+1,0)==b and not os.pread(fd,1,m[6]) and
                                      stamp(os.fstat(fd))==m==stamp(p.lstat()))
        raw.append(b)
    for i,((p,fd,born),m) in enumerate(zip(caps,final,strict=True)):
        caps[i]=[p,None,born];os.close(fd);need(stamp(p.lstat())==m)
    return raw,[{"path":str(p),"mark":m,"pin4":pin(b)} for (p,_,_),m,b in zip(caps,final,raw,strict=True)]


def postchild_gate_label(value):
    return value if type(value) is str and value in POSTCHILD_GATES else "UNCLASSIFIED"


def postchild_gate_controls():
    need(len(POSTCHILD_GATES)==33 and all(postchild_gate_label(x)==x for x in POSTCHILD_GATES))
    need(postchild_gate_label("CAPTURE_CLOSE")=="CAPTURE_CLOSE" and postchild_gate_label("ROUTE_ACCEPTED")=="ROUTE_ACCEPTED")
    adverse=("invented path",None,True,["RESULT_HELD"])
    need(all(postchild_gate_label(x)=="UNCLASSIFIED" for x in adverse))
    return 6


def hard_unknown():
    try:print("FLITZ_HOSTED_RAM_MEASURED_UNKNOWN phase="+PHASE+" gate="+postchild_gate_label(DIAG_GATE)+" successor=NO",flush=True)
    finally:os._exit(79)


def progress_prefix(expected,seen):
    return (type(expected) is str and expected in PROGRESS_SEQUENCES.values() and type(seen) is str and
            len(seen)<=len(expected) and all(ch==want if want!="?" else ch in CPU_BUCKETS for want,ch in zip(expected,seen)))


def progress_extension(expected,seen,incoming):
    need(progress_prefix(expected,seen) and type(incoming) is bytes and len(incoming)<=len(expected)-len(seen))
    more=incoming.decode("ascii","strict")
    need(progress_prefix(expected,seen+more))
    return seen+more


def progress_terminal_shape(expected,seen,rc):
    if not progress_prefix(expected,seen) or type(rc) is not int:return False
    if rc==0:return len(seen)==len(expected)
    # Known refusal before progress birth or the exact route-only nonzero
    # branch after S and before L/M. No result/profile acceptance from this.
    if rc==78:return seen=="" or (expected in (PROGRESS_SEQUENCES["route"],PROGRESS_SEQUENCES["validator"]) and len(seen)==len(expected)-2)
    return False


def validator_role_ordinal(expected,position,code):
    need(expected==PROGRESS_SEQUENCES["validator"] and type(position) is int and 13<=position<=495 and
         type(code) is str and code=="abc"[(position-13)%3])
    return (position-13)//3+1


def validator_progress_controls():
    expected=PROGRESS_SEQUENCES["validator"];actual=expected.replace("?","7")
    need(len(expected)==506 and len(actual)==506)
    good=(progress_extension(expected,"",actual.encode())==actual,
          progress_extension(expected,actual[:9],b"7WX")==actual[:12],
          progress_extension(expected,actual[:12],b"abc")==actual[:15],
          progress_terminal_shape(expected,actual,0),progress_terminal_shape(expected,actual[:-2],78),
          progress_terminal_shape(expected,"",78),
          validator_role_ordinal(expected,13,"a")==1,validator_role_ordinal(expected,14,"b")==1,
          validator_role_ordinal(expected,493,"a")==161,validator_role_ordinal(expected,495,"c")==161)
    need(all(good));n=len(good)
    extension_bad=((expected,actual[:9],b"9"),(expected,actual[:9],b"?"),(expected,actual[:10],b"XW"),
                   (expected,actual[:12],b"acb"),(expected,actual[:12],b"aa"),(expected,actual,b"M"),
                   (expected,actual[:9],b"\xff"),(PROGRESS_SEQUENCES["route"],"ABCDEFGKN",b"7"))
    for args in extension_bad:
        try:progress_extension(*args)
        except (ValueError,TypeError):n+=1
        else:raise ValueError("validator-progress-negative-unrefused")
    terminal_bad=((expected,actual[:-1],0),(expected,actual[:15],78),(expected,actual,79),
                  (expected,actual,True),(expected,actual.replace("7","?"),0))
    need(all(not progress_terminal_shape(*args) for args in terminal_bad));n+=len(terminal_bad)
    for args in ((expected,12,"a"),(expected,496,"a"),(expected,13,"b"),(PROGRESS_SEQUENCES["route"],13,"a")):
        try:validator_role_ordinal(*args)
        except (ValueError,TypeError):n+=1
        else:raise ValueError("validator-role-ordinal-negative-unrefused")
    return n


def progress_terminal_controls():
    neutral=PROGRESS_SEQUENCES["neutral"];route=PROGRESS_SEQUENCES["route"]
    good=((neutral,neutral,0),(route,route,0),(neutral,"",78),(route,"",78),(route,route[:-2],78))
    adverse=((route,route[:-1],0),(route,"ABCDEFGK",78),(neutral,neutral[:-2],78),
             (route,"ABCDEFGKO",78),(route,route,79),(route,route,True),(route,route+"M",0),("invented", "",78),
             (route,"ABCDEFGKNT",78),(route,"ABCDEFGKNTU",0),(route,"ABCDEFGKNTUV",78))
    need(all(progress_terminal_shape(*x) for x in good) and all(not progress_terminal_shape(*x) for x in adverse))
    return 16


def progress_controls():
    neutral=PROGRESS_SEQUENCES["neutral"];route=PROGRESS_SEQUENCES["route"]
    need(progress_extension(neutral,"",neutral.encode())==neutral and
         progress_extension(route,"ABC",route[3:].encode())==route and
         progress_extension(route,"",b"")=="" and
         progress_extension(route,"ABCDEFGK",b"NTUVOPQRSLM")==route and
         progress_extension(route,"ABCDEFGKNTUVOP",b"QRS")==route[:-2] and
         progress_extension(route,"ABCDEFGKN",b"TUV")==route[:12])
    n=6
    for args in ((neutral,"A",b"A"),(route,"",bytearray(b"A")),
                 (neutral,"",b"X"),(neutral,neutral,b"A"),
                 (route,"ABCDEFG",b"H"),(neutral,"X",b"A"),
                 (neutral,"",b"\xff"),("ABC","",b"A"),
                 (route,"ABCDEFGK",b"O"),(route,"ABCDEFGKNTUVOP",b"RS"),(route,route[:-1],b"MM"),
                 (route,"ABCDEFGKN",b"U"),(route,"ABCDEFGKNT",b"V"),(route,"ABCDEFGKNTU",b"O")):
        try:progress_extension(*args)
        except (ValueError,TypeError):n+=1
        else:raise ValueError("progress-negative-unrefused")
    return n


def expected_child_prefix(label):
    need(type(label) is str and label in ("neutral","ordinary-coverage-producer","ordinary-coverage-validator","ordinary-coverage-summary"))
    if label!="ordinary-coverage-producer":
        return b""
    # Exact current ordinary producer test invokes the three graph refusal
    # paths on its invented excluded.cpp fixture, without suppressing their
    # intentional canonical diagnostics. No arbitrary prefixes or output.
    h=hashlib.sha256(b"excluded").hexdigest()
    statuses=("nondefault-registered-target","default-artifact-missing","nondefault-artifact-present")
    return b"".join(b"COVERAGE_GRAPH_DIAGNOSTIC "+wire({"artifact_count":1,"source_roles":["excluded.cpp"],
                      "status":status,"target_sha256":h}) for status in statuses)


def child_stdout_matches(label,actual,marker):
    if (type(label) is not str or label not in ("neutral","ordinary-coverage-producer","ordinary-coverage-validator","ordinary-coverage-summary") or
            type(actual) is not bytes or type(marker) is not bytes or not 0<len(marker)<=1024 or len(actual)>1024*1024):
        return False
    return actual==expected_child_prefix(label)+marker


def fixture_link_counts(slot,controls,links):
    return (type(slot) is str and type(controls) is int and controls==35 and type(links) is int and
            links==(2 if slot=="ordinary-coverage-validator" else 0))


def fixture_link_count_controls():
    validator="ordinary-coverage-validator"
    ordinary=("neutral","ordinary-coverage-producer","ordinary-coverage-summary")
    need(fixture_link_counts(validator,35,2) and all(fixture_link_counts(x,35,0) for x in ordinary))
    adverse=((validator,35,0),(validator,35,1),(validator,35,3),(validator,True,2),
             (validator,34,2),(validator,35,True),(validator,35,"2"),("neutral",35,2),
             ("ordinary-coverage-producer",35,2),("ordinary-coverage-summary",35,2))
    need(all(not fixture_link_counts(*x) for x in adverse))
    return 4+len(adverse)


def child_stdout_controls():
    producer="ordinary-coverage-producer"
    others=("neutral","ordinary-coverage-validator","ordinary-coverage-summary")
    prefix=expected_child_prefix(producer);parts=prefix.splitlines(keepends=True)
    need(pin(prefix)==[601,"44a584c2d71c2f8707c5ecba2127a692aae190a28e0cfd6345342a9c0586aed0",
                       "857a6223cae0ec4635966c7cc3c8a468aeeb4deb","d3ad628e232569831ac2ad2443aa3b044d7291bbddac123d286e5b86f91f5db9"] and
         [len(v) for v in parts]==[202,198,201])
    marker=b"FLITZ_HOSTED_MEASURED_CHILD_COMPLETE bytes=8 sha256="+hashlib.sha256(b"invented").hexdigest().encode()+b" memory=RETIRED trace=CLOSED no_sqlite_file=YES effects_controls=0 fixture_controls=35 fixture_links=0\n"
    validator="ordinary-coverage-validator";vm=marker.replace(b"fixture_links=0",b"fixture_links=2")
    need(child_stdout_matches(producer,prefix+marker,marker) and child_stdout_matches(validator,vm,vm) and
         all(child_stdout_matches(k,marker,marker) for k in others if k!=validator))
    adverse=((producer,marker,marker),(producer,b"".join(parts[1:])+marker,marker),
             (producer,prefix.replace(b"excluded.cpp",b"modified.cpp",1)+marker,marker),
             (producer,parts[1]+parts[0]+parts[2]+marker,marker),
             (producer,b"unexpected\n"+prefix+marker,marker),(producer,prefix+marker+b"extra\n",marker),
             (producer,prefix,marker),(producer,prefix+marker.replace(b"bytes=8",b"bytes=9",1),marker),
             *((k,prefix+marker,marker) for k in others),("unreviewed-route",marker,marker),
             (producer,bytearray(prefix+marker),marker),(producer,prefix+marker,marker.decode()))
    need(len(adverse)==14 and all(not child_stdout_matches(*args) for args in adverse))
    wrong=((validator,marker,vm),(producer,prefix+vm,marker),(validator,vm.replace(b"fixture_controls=35",b"fixture_controls=34"),vm),
           ("neutral",marker.replace(b" fixture_links=0",b""),marker))
    need(all(not child_stdout_matches(*args) for args in wrong))
    return 22


def validator_mark_tuple(value):
    return type(value) is tuple and len(value)==9 and all(type(x) is int and x>=0 for x in value)


def validator_snapshot_pin(normal,snapshot,paths,expected_count):
    # This is a typed identity of observed marks, not a content hash.
    # Actual validator calls require all161 exact ordered source paths.
    need(type(expected_count) is int and 1<=expected_count<=161 and type(paths) is list and
         len(paths)==expected_count and all(type(p) is str and 0<len(p)<=512 and p.endswith(".py") and
         all(part not in ("",".","..") for part in p.split("/")) for p in paths) and
         paths==sorted(set(paths)) and type(snapshot) is tuple and len(snapshot)==2)
    root,marks=snapshot
    need(validator_mark_tuple(root) and type(marks) is dict and list(marks)==paths and
         all(validator_mark_tuple(marks[p]) for p in paths))
    return normal.pin4(normal.wire({"schema":"flitz-RAM-validator-source-mark-snapshot-v1",
                                    "root":list(root),"roles":[[p,list(marks[p])] for p in paths]}))


def validator_snapshot_controls(normal):
    # Invented scalar marks only, no source path/contact/profile.
    paths=["a.py","z.py"];root=tuple(range(1,10));a=tuple(range(11,20));b=tuple(range(21,30))
    marks={"a.py":a,"z.py":b};original=(root,marks)
    first=validator_snapshot_pin(normal,original,paths,2)
    need(first==validator_snapshot_pin(normal,(tuple(root),dict(marks)),list(paths),2))
    other={**marks,"z.py":(*b[:-1],b[-1]+1)}
    need(first!=validator_snapshot_pin(normal,(root,other),paths,2))
    need(first!=validator_snapshot_pin(normal,((*root[:-1],root[-1]+1),marks),paths,2))
    bad=((original,paths,True),(original,paths,0),(original,paths,162),(original,paths,3),
         (original,list(reversed(paths)),2),(original,["a.py","a.py"],2),(original,["a.py","../z.py"],2),
         (list(original),paths,2),((list(root),marks),paths,2),((root[:-1],marks),paths,2),
         (((True,*root[1:]),marks),paths,2),(((-1,*root[1:]),marks),paths,2),
         ((root,list(marks.items())),paths,2),((root,{"a.py":a}),paths,2),
         ((root,{**marks,"extra.py":b}),paths,2),((root,{"z.py":b,"a.py":a}),paths,2),
         ((root,{**marks,"z.py":(True,*b[1:])}),paths,2),
         ((root,{**marks,"z.py":(-1,*b[1:])}),paths,2),
         ((root,{**marks,"z.py":b[:-1]}),paths,2),
         ((root,{**marks,"z.py":list(b)}),paths,2))
    for args in bad:
        try:validator_snapshot_pin(normal,*args)
        except (ValueError,TypeError):pass
        else:raise ValueError("validator-snapshot-control")
    return 3+len(bad)


def validator_snapshot_pin_shape(value):
    return (type(value) is list and len(value)==4 and type(value[0]) is int and 0<value[0]<=2*1024*1024 and
            all(type(value[i]) is str and re.fullmatch(r"[0-9a-f]{"+str(n)+"}",value[i]) is not None
                for i,n in ((1,64),(2,40),(3,64))))


def validator_snapshot_binding(slot,document,process):
    child_key="validator_source_mark_snapshot_pin4";parent_key="validator_parent_full_source_snapshot_pin4"
    if type(document) is not dict or type(process) is not dict:return False
    if slot!="ordinary-coverage-validator":return child_key not in document and parent_key not in process
    child=document.get(child_key);parent=process.get(parent_key)
    return (validator_snapshot_pin_shape(child) and validator_snapshot_pin_shape(parent) and wire(child)==wire(parent)
            and process.get("source_closed") is process.get("group_closed") is process.get("captures_closed") is True)


def validator_snapshot_binding_controls(normal):
    # Invented scalar source mark identity only, no source or process contact.
    paths=["a.py","z.py"];root=tuple(range(1,10));a=tuple(range(11,20));b=tuple(range(21,30))
    pin0=validator_snapshot_pin(normal,(root,{"a.py":a,"z.py":b}),paths,2)
    pin1=validator_snapshot_pin(normal,(root,{"a.py":a,"z.py":(*b[:-1],b[-1]+1)}),paths,2)
    slot="ordinary-coverage-validator";other="ordinary-coverage-producer"
    child="validator_source_mark_snapshot_pin4";parent="validator_parent_full_source_snapshot_pin4"
    d={child:pin0};p={parent:pin0,"source_closed":True,"group_closed":True,"captures_closed":True}
    need(validator_snapshot_binding(slot,d,p) and validator_snapshot_binding(other,{},{}))
    bad=((slot,{},p),(slot,d,{}),(slot,{child:pin1},p),(slot,{child:[True,*pin0[1:]]},p),
         (slot,{child:[pin0[0],pin0[1],"bad",pin0[3]]},p),(slot,{child:tuple(pin0)},p),
         (slot,d,{**p,"source_closed":False}),(slot,d,{**p,"group_closed":False}),
         (slot,d,{**p,"captures_closed":False}),(other,d,{}),(other,{},p),(slot,None,p),(slot,d,None))
    need(all(not validator_snapshot_binding(*args) for args in bad))
    return 2+len(bad)


def measured_progress_label(label,code):
    need(type(code) is str and code in PROGRESS_LABELS)
    if label=="ordinary-coverage-validator" and code in VALIDATOR_MARK_PROGRESS_LABELS:
        return VALIDATOR_MARK_PROGRESS_LABELS[code]
    return PROGRESS_LABELS[code]


def validator_mark_progress_labels_controls():
    mark="ordinary-coverage-validator";other=("neutral","ordinary-coverage-producer","ordinary-coverage-summary")
    need(all(measured_progress_label(mark,c)==v for c,v in VALIDATOR_MARK_PROGRESS_LABELS.items()))
    need(all(measured_progress_label(label,c)==v for label in other for c,v in PROGRESS_LABELS.items()))
    need(measured_progress_label(mark,"b")=="POST_MEMORY_SOURCE_MARK_ROLE_METADATA_ADMITTED" and
         "HELD" not in measured_progress_label(mark,"b"))
    need(measured_progress_label(mark,"O")=="POST_MEMORY_SOURCE_MARK_BOUNDARY_CLOSED")
    need(measured_progress_label(mark,"M")==PROGRESS_LABELS["M"])
    need(measured_progress_label(mark,"0")==PROGRESS_LABELS["0"])
    return 6


def child_run(stage,wheel,context,work,label,rejoin):
    global DIAG_GATE
    # One direct original child; no profile/capture/result touch while live or unknown.
    # A separate inherited pipe carries only a bounded enum prefix, never data,
    # errors, source text, profile information, or acceptance evidence.
    need(label in ("neutral","ordinary-coverage-producer","ordinary-coverage-validator","ordinary-coverage-summary"))
    expected=PROGRESS_SEQUENCES["neutral" if label=="neutral" else "validator" if label=="ordinary-coverage-validator" else "route"]
    caps=[];proc=None;rc=None;closed=False;read_fd=None;write_fd=None;stop_attempted=False
    seen="";progress_eof=False
    DIAG_GATE="PRE_CHILD_REJOIN"
    cap0=typed_capacity(work)
    if label=="ordinary-coverage-validator":
        before_snapshot=rejoin();need(validator_snapshot_pin_shape(before_snapshot))
    else:rejoin()
    def one_progress():
        nonlocal seen,progress_eof
        if progress_eof:return
        try:b=os.read(read_fd,len(expected)-len(seen)+1)
        except BlockingIOError:return
        if not b:
            progress_eof=True;return
        before=len(seen);seen=progress_extension(expected,seen,b)
        for i,ch in enumerate(seen[before:],before+1):
            suffix=(" source_role_ordinal="+str(validator_role_ordinal(expected,i,ch))) if ch in "abc" else ""
            print("FLITZ_HOSTED_RAM_MEASURED_PROGRESS route="+label+" stage="+measured_progress_label(label,ch)+
                  " ordinal="+str(i)+suffix,flush=True)
    def stop_original():
        nonlocal stop_attempted
        if stop_attempted:return
        stop_attempted=True
        if proc is not None and proc.poll() is None:
            try:
                if os.getpgid(proc.pid)==proc.pid:
                    os.killpg(proc.pid,signal.SIGKILL)
                    try:proc.wait(timeout=5)
                    except subprocess.TimeoutExpired:pass
            except ProcessLookupError:pass
    try:
        DIAG_GATE="CAPTURE_BIRTH"
        for name in ("stdout","stderr"):caps.append(capture(work/(label+"-"+name)))
        DIAG_GATE="PROGRESS_BIRTH"
        read_fd,write_fd=os.pipe2(os.O_NONBLOCK|os.O_CLOEXEC)
        left=os.fstat(read_fd);right=os.fstat(write_fd)
        need(stat.S_ISFIFO(left.st_mode) and stat.S_ISFIFO(right.st_mode) and
             (left.st_dev,left.st_ino)==(right.st_dev,right.st_ino) and not os.get_blocking(read_fd) and
             not os.get_blocking(write_fd) and read_fd!=write_fd and min(read_fd,write_fd)>=3)
        argv=["/usr/bin/python3.14","-I","-S","-B",str(stage/"actor/flitz_ram_hosted_measured_child_entry.py"),str(stage),str(wheel),str(len(context)),pin(context)[1],str(write_fd)]
        env={"PATH":"/usr/bin:/bin","LANG":"C.UTF-8","LC_ALL":"C.UTF-8","HOME":str(stage/"tmp"),"TMPDIR":str(stage/"tmp")}
        t0=time.monotonic();deadline=t0+240
        DIAG_GATE="CHILD_LAUNCH"
        proc=subprocess.Popen(argv,cwd=stage/"source",env=env,stdin=subprocess.DEVNULL,stdout=caps[0][1],stderr=caps[1][1],
                              start_new_session=True,close_fds=True,pass_fds=(write_fd,))
        fd=write_fd;write_fd=None;os.close(fd)
        # Observe only the diagnostic pipe while the original direct child is
        # positively live. Once an unadmitted terminal is observed, no read.
        DIAG_GATE="CHILD_PROGRESS"
        while True:
            status=proc.poll()
            if status is not None:
                rc=status;break
            one_progress()
            if time.monotonic()>=deadline:
                stop_original();raise RuntimeError("child-timeout")
            time.sleep(0.025)
        DIAG_GATE="CHILD_TERMINAL"
        need(type(rc) is int and 0<=rc<=255 and rc!=79)
        DIAG_GATE="GROUP_CLOSE"
        try:os.killpg(proc.pid,0)
        except ProcessLookupError:closed=True
        need(closed is True)
        # Known closed process group: retire the finite diagnostic pipe.
        # Its prefix is merely a diagnosis, never a successful-test proof.
        DIAG_GATE="PIPE_CLOSE"
        if not progress_eof:one_progress()
        if not progress_eof:one_progress()
        need(progress_eof is True and progress_terminal_shape(expected,seen,rc))
        fd=read_fd;read_fd=None;os.close(fd)
        DIAG_GATE="CAPTURE_CLOSE"
        raw,caprefs=captures_close(caps);caps=[]
        DIAG_GATE="SOURCE_REJOIN"
        if label=="ordinary-coverage-validator":
            # Existing full raw source_check is inside rejoin(), not the
            # child's mark-only boundary. It occurs only after known group
            # and capture closure, and before any result body is opened.
            after_snapshot=rejoin()
            need(validator_snapshot_pin_shape(after_snapshot) and wire(after_snapshot)==wire(before_snapshot))
        else:rejoin()
        DIAG_GATE="CAPACITY_AFTER"
        cap1=typed_capacity(work)
        proof={"natural_rc":rc,"group_closed":True,"captures_closed":True,"source_closed":True,"fixture_closed":True,
               "argv_pin4":pin(wire(argv)),"argv_shape":["/usr/bin/python3.14","-I","-S","-B","{actor}/flitz_ram_hosted_measured_child_entry.py","{stage}","{wheel}","{contextBytes}","{contextSha256}","{parentProgressFd}"],
               "capture_pins":[x["pin4"] for x in caprefs],"capacity_before":cap0,"capacity_after":cap1,
               "elapsed_seconds":time.monotonic()-t0,"no_sqlite_file":True,
               "diagnostic_count":len(seen),"diagnostic_last_stage":measured_progress_label(label,seen[-1]) if seen else None,
               "diagnostic_pipe_closed":True,"diagnostic_only":True}
        if label=="ordinary-coverage-validator":
            proof["validator_parent_full_source_snapshot_pin4"]=after_snapshot
        if rc!=0:
            DIAG_GATE="CHILD_KNOWN_HOLD"
            need(rc==78 and not list((stage/"out").iterdir()) and not raw[1] and
                 re.fullmatch(rb"FLITZ_HOSTED_MEASURED_CHILD_(?:PRELAUNCH_HOLD successor=NO|KNOWN_HOLD natural=[0-9]+ no_profile=YES)\n",raw[0]) is not None)
            return None,proof
        DIAG_GATE="RESULT_ROSTER"
        need(not raw[1] and [p.name for p in (stage/"out").iterdir()]==["result.json"])
        DIAG_GATE="RESULT_HELD"
        result,ref=owned(stage/"out/result.json",mode=0o400)
        DIAG_GATE="RESULT_MARKER"
        expected_controls=18 if label=="neutral" else 0
        link_controls=35;links=2 if label=="ordinary-coverage-validator" else 0
        need(fixture_link_counts(label,link_controls,links))
        marker=(f"FLITZ_HOSTED_MEASURED_CHILD_COMPLETE bytes={len(result)} sha256={pin(result)[1]} memory=RETIRED trace=CLOSED no_sqlite_file=YES effects_controls={expected_controls} fixture_controls={link_controls} fixture_links={links}\n").encode()
        need(child_stdout_matches(label,raw[0],marker) and not list((stage/"tmp").iterdir()))
        proof.update({"result_pin4":ref["pin4"],"effect_controls":expected_controls,
                      "fixture_link_controls":link_controls,"private_fixture_links":links})
        DIAG_GATE="CHILD_ACCEPTED"
        return result,proof
    except BaseException:
        # Stop positively live original at most once before publishing UNKNOWN;
        # never query an already unadmitted terminal, inspect captures or contact
        # any successor. Close only still-owned original descriptors once.
        if rc is None and not stop_attempted:
            try:stop_original()
            except BaseException:pass
        for fd in (read_fd,write_fd):
            if fd is not None:
                try:os.close(fd)
                except OSError:pass
        for p,fd,born in caps:
            if fd is not None:
                try:os.close(fd)
                except OSError:pass
        hard_unknown()


def stage_child(prod,normal,adapter,workspace,work,wheel,actor_refs,identity,doc,tree,native,manifest_pin,
                mode,slot,inputs,global_rejoin):
    # Fresh independent child source/actor/fixture roots. No host repo writable
    # bind, inherited token, wheel install, or cross-route SQLite/contact.
    name="neutral" if mode=="NEUTRAL" else slot
    need(name=="neutral" or name in adapter.DIRECT)
    stage=work/name;source=prod.stage(stage)
    for n in ("inputs","tmp"):(stage/n).mkdir(mode=0o700)
    if mode=="NEUTRAL":
        need(slot is None and inputs=={})
        fixture=adapter.neutral_fixture(normal)
        fixture_bytes={"sample.py":adapter.SAMPLE,"test_sample.py":adapter.SAMPLE_TEST}
        inv={}
        for v in fixture["source"]:
            body=fixture_bytes[v["path"]];need(pin(body)==v["pin4"])
            prod.tool.exclusive(source/v["path"],body)
            inv[v["path"]]={**v,"bytes":v["pin4"][0],"sha256":v["pin4"][1]}
    else:
        d,m=prod.authority(identity,workspace,tree,native,source)
        need((d,m)==(doc,manifest_pin))
        inv={r["path"]:{**r,"bytes":r["pin4"][0],"sha256":r["pin4"][1]} for r in d["roles"]}
    for n in sorted(ACTORS):
        b,_=actor_refs[n];need(pin(b)==ACTORS[n]);prod.tool.exclusive(stage/"actor"/n,b)
    for n,b in sorted(inputs.items()):prod.tool.exclusive(stage/"inputs"/n,b)
    event=dict(identity,tree=tree)
    context=wire({"schema":"flitz-hosted-CP3144-measured-child-context-v1","mode":mode,"event":event,"slot":slot,
                  "actors":ACTORS,"inputs":{n:pin(b) for n,b in inputs.items()},"wheel_pin4":normal.WHEEL_PIN4})
    prod.tool.exclusive(stage/"inputs/context.json",context)
    for n in ("source","actor","inputs"):prod.freeze(stage/n)
    marks={n:stamp((stage/n).lstat()) for n in ("source","actor","inputs","out","tmp")}
    ars={n:owned(stage/"actor"/n,ACTORS[n],mode=0o400) for n in ACTORS}
    irs={n:owned(stage/"inputs"/n,pin(b),mode=0o400) for n,b in {**inputs,"context.json":context}.items()}
    prod.analyzer.ROOT=source;before=prod.analyzer.source_check(inv)
    wr=owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)
    def rejoin():
        need(all(stamp((stage/n).lstat())==marks[n] for n in ("source","actor","inputs")) and
             all(stamp((stage/n).lstat())[:6]==marks[n][:6] for n in ("out","tmp")) and
             sorted(p.name for p in (stage/"actor").iterdir())==sorted(ars) and
             sorted(p.name for p in (stage/"inputs").iterdir())==sorted(irs) and
             not list((stage/"tmp").iterdir()))
        if slot=="ordinary-coverage-validator":
            # Preserve the original full body/tree/ancestor check, in its
            # original ordering after actor/input admission, and retain the
            # returned exact mark snapshot from THAT full raw check.
            need(all(owned(stage/"actor"/n,ACTORS[n],mode=0o400)==v for n,v in ars.items()) and
                 all(owned(stage/"inputs"/n,v[1]["pin4"],mode=0o400)==v for n,v in irs.items()))
            actual_source=prod.analyzer.source_check(inv)
            need(actual_source==before and owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)==wr)
            global_rejoin()
            return validator_snapshot_pin(normal,actual_source,list(inv),161)
        need(all(owned(stage/"actor"/n,ACTORS[n],mode=0o400)==v for n,v in ars.items()) and
             all(owned(stage/"inputs"/n,v[1]["pin4"],mode=0o400)==v for n,v in irs.items()) and
             prod.analyzer.source_check(inv)==before and owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)==wr)
        global_rejoin()
    return stage,context,rejoin


def ledger_auxiliary_ok(subtests,callbacks,n):
    # Exact inherited ParentLedger counts subtests as callbacks, never as
    # independent registered methods. A successful whole route has no skipped,
    # failed or errored subcase and the original finite callback bound applies.
    return (type(n) is int and 0<n<=32768 and type(subtests) is dict and
            set(subtests)=={"passed","skipped","failed","error"} and
            all(type(v) is int and 0<=v<=1048576 for v in subtests.values()) and
            all(subtests[k]==0 for k in ("skipped","failed","error")) and
            type(callbacks) is int and 3*n+subtests["passed"]<=callbacks<=1048576)


def ledger_auxiliary_controls():
    good={"passed":2,"skipped":0,"failed":0,"error":0}
    zero={"passed":0,"skipped":0,"failed":0,"error":0}
    need(ledger_auxiliary_ok(good,11,3) and ledger_auxiliary_ok(zero,3,1))
    adverse=[
        ([],11,3),({"passed":2,"skipped":0,"failed":0},11,3),
        ({**good,"unknown":0},11,3),({**good,"passed":True},11,3),
        ({**good,"passed":-1},11,3),({**good,"passed":1048577},1048576,3),
        ({**good,"skipped":1},12,3),({**good,"failed":1},12,3),({**good,"error":1},12,3),
        (good,True,3),(good,10,3),(good,1048577,3),(good,11,True),
    ]
    need(all(not ledger_auxiliary_ok(*row) for row in adverse))
    return 2+len(adverse)


def parent_route_proof(normal,plan,baseline,reviewed,slot,contract_raw,result_raw,process):
    global DIAG_GATE
    # Independently validate the generated safe typed observation and whole
    # case ledger only AFTER the parent's original child/capture/source closes.
    DIAG_GATE="ROUTE_RESULT_PARSE"
    d=normal.parse(result_raw,normal.MAX_DOCUMENT_BYTES)
    DIAG_GATE="ROUTE_RESULT_SCHEMA"
    if slot=="ordinary-coverage-validator":
        need(type(d) is dict and set(d)=={"natural_rc","ledger","observation","normalized_baseline","memory_guard",
                                        "final_source_import_snapshot","validator_source_mark_snapshot_pin4"})
        DIAG_GATE="ROUTE_SOURCE_SNAPSHOT"
        need(validator_snapshot_binding(slot,d,process))
    else:
        need(type(d) is dict and set(d)=={"natural_rc","ledger","observation","normalized_baseline","memory_guard","final_source_import_snapshot"})
        need(validator_snapshot_binding(slot,d,process))
    DIAG_GATE="ROUTE_BASELINE_MEMORY"
    need(type(d["natural_rc"]) is int and d["natural_rc"]==0 and normal.wire(d["normalized_baseline"])==normal.wire(baseline) and
         normal.wire(d["memory_guard"])==normal.wire({"registered":2,"opens":2,"handles":2,"retired":2,"denied":0,
                                                     "active":False,"pending":False,"disk_profile":False}))
    DIAG_GATE="ROUTE_SLOT"
    slots=normal.validate_plan(plan,reviewed);s=slots[slot];route=normal.parse(contract_raw,normal.MAX_RECORD_BYTES)
    need(route["slot_id"]==slot and s["entry_contract_pin4"]==pin(contract_raw) and route["entry"]==s["entry_path"])
    DIAG_GATE="ROUTE_LEDGER_COUNTS"
    case=d["ledger"];counts=case["counts"];n=s["expected_registered"]
    need(type(case) is dict and set(case)=={"schema","cases","case_ledger_sha256","counts","subtests_not_independent_cases",
         "fixture_events","callbacks","state","line_attribution"} and case["schema"]=="flitz-python-unittest-parent-ledger-v1" and
         case["state"]=="PASS" and case["line_attribution"]=="NONE_ROUTE_ONLY" and case["fixture_events"]==[] and
         type(counts) is dict and set(counts)==normal.COUNTS and all(type(v) is int and 0<=v<=32768 for v in counts.values()) and
         counts["registered"]==counts["started"]==counts["passed"]==n and counts["skipped"]==s["expected_skipped"]==0 and
         all(counts[k]==0 for k in ("failed","error","expected_failure","unexpected_success","not_run")))
    DIAG_GATE="ROUTE_LEDGER_CASES"
    cases=case["cases"];need(type(cases) is list and len(cases)==n and
         all(type(x) is dict and set(x)=={"entry_path","id_sha256","started","state","detail_sha256"} and
             x["entry_path"]==s["entry_path"] and x["started"] is True and x["state"]=="PASS" and x["detail_sha256"] is None for x in cases))
    expected={hashlib.sha256(("__main__."+m).encode("ascii")).hexdigest() for m in route["tests"]}
    need([x["id_sha256"] for x in cases]==sorted(expected) and len(expected)==n and
         case["case_ledger_sha256"]==normal.digest(normal.wire(cases)))
    DIAG_GATE="ROUTE_LEDGER_AUX"
    need(ledger_auxiliary_ok(case["subtests_not_independent_cases"],case["callbacks"],n))
    DIAG_GATE="ROUTE_IMPORTS"
    allowed={route["entry"],*route["source_dependencies"]};seen=d["final_source_import_snapshot"]
    need(type(seen) is list and seen==sorted(set(seen)) and set(seen)<=allowed)
    DIAG_GATE="ROUTE_ROWS"
    obs=d["observation"];need(type(obs) is dict and obs["slot_id"]==slot and
         len(obs["files"])==len(baseline["files"]))
    for b,row in zip(baseline["files"],obs["files"],strict=True):
        hit,arc,_=normal.verify_row(b,row)
        need(row["path"] in allowed or not (hit or arc or row["raw_arcs"] or row["trace"]))
    DIAG_GATE="ROUTE_PROCESS"
    obs_raw=normal.wire(obs)
    need(process["natural_rc"]==0 and process["group_closed"] is process["captures_closed"] is process["source_closed"] is
         process["fixture_closed"] is process["no_sqlite_file"] is True and process["result_pin4"]==pin(result_raw) and
         process["effect_controls"]==0 and fixture_link_counts(slot,process["fixture_link_controls"],process["private_fixture_links"]))
    proof={"schema":normal.PROOF,"identity":plan["identity"],"slot_id":slot,"entry_path":s["entry_path"],
           "entry_contract_pin4":s["entry_contract_pin4"],"fixture_contract_pin4":s["fixture_contract_pin4"],"natural_rc":0,
           "group_closed":True,"source_closed":True,"fixture_closed":True,"complete_entry":True,
           "counts":counts,"marker":None,"observation_pin4":pin(obs_raw),"provider":False}
    DIAG_GATE="ROUTE_COMPACT"
    pr=normal.wire(proof)
    compact=normal.compact_profile(plan,baseline,reviewed,obs_raw,pr,pin(pr))
    DIAG_GATE="ROUTE_ACCEPTED"
    if slot=="ordinary-coverage-validator":
        return compact,{"case_ledger_sha256":case["case_ledger_sha256"],"parent_proof_pin4":pin(pr),
                        "normalized_observation_pin4":pin(obs_raw),
                        "validator_child_source_mark_snapshot_pin4":d["validator_source_mark_snapshot_pin4"],
                        "validator_parent_full_source_snapshot_pin4":process["validator_parent_full_source_snapshot_pin4"]}
    return compact,{"case_ledger_sha256":case["case_ledger_sha256"],"parent_proof_pin4":pin(pr),"normalized_observation_pin4":pin(obs_raw)}


def parent_proof_controls(normal):
    # Invented full normalized route document, never an actual source,
    # fixture, process, provider or qualification for the current event.
    global DIAG_GATE
    slot="invented-one";entry="tests/test_one.py";allowed="src/allowed.py";other="src/not_allowed.py"
    identity={"repo":"strmt7/FlitzRAM","head":"a"*40,"tree":"b"*40,"run_id":321,"run_attempt":1,
              "runner_image":"invented.1","python":"cpython-3.14.4","wheel_pin4":normal.WHEEL_PIN4,
              "mode":normal.MODE,"tool_qualification_sha256":"c"*64}
    inventory=[{"path":p,"class":c,"role":r,"physical_lines":n,"pin4":normal.pin4(("invented-only:"+p).encode())}
               for p,c,r,n in ((allowed,"maintained","MAINTAINED",16000),(other,"maintained","MAINTAINED",2),(entry,"test","ENTRY",2))]
    tests=["Example.test_one"]
    contract={"schema":"flitz-hosted-existing-ordinary-direct-script-contract-v1","identity":identity,
              "slot_id":slot,"entry":entry,"entry_pin4":inventory[2]["pin4"],"argv":[],"tests":tests,
              "expected_skipped":0,"workflow":".github/workflows/invented.yml","workflow_pin4":normal.pin4(b"invented workflow"),
              "ordinary_command":"invented never executed","ordinary_job":"invented","ordinary_line":1,
              "source_contract_pin4":normal.pin4(b"invented source authority"),"source_dependencies":[allowed]}
    cr=normal.wire(contract)
    row={"slot_id":slot,"entry_path":entry,"helper_paths":[],"kind":"UNITTEST_SCRIPT","source_route_id":"invented-route",
         "entry_contract_pin4":normal.pin4(cr),"fixture_contract_pin4":normal.pin4(b"invented fixture"),
         "expected_registered":1,"expected_skipped":0,"expected_custom_checks":None,"expected_marker_sha256":None}
    plan={"schema":normal.PLAN,"identity":identity,"inventory":inventory,"slots":[row]}
    reviewed={"schema":normal.AUTHORITY,"identity":identity,"inventory":inventory,"slots":[row]}
    basefiles=[{**r,"statements":list(range(1,r["physical_lines"]+1)),"branch_arcs":[],"no_branch":[]} for r in inventory]
    baseline={"schema":normal.BASELINE,"identity":identity,"plan_sha256":normal.digest(normal.wire(plan)),"files":basefiles}
    def observed(base,hit):
        arcs=[[-1,1],[1,-1]] if hit else []
        return {"path":base["path"],"class":base["class"],"sha256":base["pin4"][1],"statements":base["statements"],
                "hit":[1] if hit else [],"missing":base["statements"][1:] if hit else base["statements"],
                "trace":[1] if hit else [],"statement_trace":[1] if hit else [],"raw_arcs":arcs,"normalized_arcs":arcs,
                "branch_stats":[],"branch_executed_arcs":[],"branch_missing_arcs":[],"branch_exempt_arcs":[],
                "branch_reporter_no_branch":[],"explicit_zero_hit":not hit,"trace_measured":hit,"excluded":[]}
    obs={"schema":normal.OBSERVATION,"identity":identity,"plan_sha256":normal.digest(normal.wire(plan)),
         "baseline_sha256":normal.digest(normal.wire(baseline)),"slot_id":slot,
         "files":[observed(basefiles[0],True),observed(basefiles[1],False),observed(basefiles[2],True)]}
    counts={"registered":1,"started":1,"passed":1,"skipped":0,"failed":0,"error":0,"expected_failure":0,"unexpected_success":0,"not_run":0}
    cases=[{"entry_path":entry,"id_sha256":hashlib.sha256(b"__main__.Example.test_one").hexdigest(),"started":True,"state":"PASS","detail_sha256":None}]
    ledger={"schema":"flitz-python-unittest-parent-ledger-v1","cases":cases,"case_ledger_sha256":normal.digest(normal.wire(cases)),
            "counts":counts,"subtests_not_independent_cases":{"passed":0,"skipped":0,"failed":0,"error":0},
            "fixture_events":[],"callbacks":4,"state":"PASS","line_attribution":"NONE_ROUTE_ONLY"}
    d={"natural_rc":0,"ledger":ledger,"observation":obs,"normalized_baseline":baseline,
       "memory_guard":{"registered":2,"opens":2,"handles":2,"retired":2,"denied":0,"active":False,"pending":False,"disk_profile":False},
       "final_source_import_snapshot":[allowed]}
    raw=normal.wire(d)
    need(normal.MAX_RECORD_BYTES<len(raw)<MAX)
    def process(b):
        return {"natural_rc":0,"group_closed":True,"captures_closed":True,"source_closed":True,"fixture_closed":True,
                "no_sqlite_file":True,"effect_controls":0,"fixture_link_controls":35,"private_fixture_links":0,"result_pin4":pin(b)}
    compact,details=parent_route_proof(normal,plan,baseline,reviewed,slot,cr,raw,process(raw))
    rec=normal.parse(compact,normal.MAX_RECORD_BYTES)
    need(DIAG_GATE=="ROUTE_ACCEPTED" and rec["state"]=="PROFILE" and rec["proof"]["counts"]==counts and
         details["case_ledger_sha256"]==ledger["case_ledger_sha256"] and details["normalized_observation_pin4"]==pin(normal.wire(obs)))
    def refuse(gate,kind):
        d2=normal.parse(raw,normal.MAX_DOCUMENT_BYTES);c=cr
        if kind=="parse":b=raw[:-1]
        else:
            if kind=="schema":d2["unexpected"]=True
            elif kind=="memory":d2["memory_guard"]["opens"]=3
            elif kind=="slot":c=normal.wire({**contract,"entry":"tests/foreign.py"})
            elif kind=="counts":d2["ledger"]["counts"]["passed"]=True
            elif kind=="case":d2["ledger"]["cases"][0]["id_sha256"]="f"*64
            elif kind=="aux":d2["ledger"]["subtests_not_independent_cases"]["unknown"]=0
            elif kind=="imports":d2["final_source_import_snapshot"]=[other]
            elif kind=="rows":d2["observation"]["files"][1]=observed(basefiles[1],True)
            elif kind=="compact":d2["observation"]["schema"]="invented-wrong-observation"
            b=normal.wire(d2)
        p=process(b)
        if kind=="process":p["group_closed"]=False
        try:parent_route_proof(normal,plan,baseline,reviewed,slot,c,b,p)
        except (ValueError,TypeError,KeyError,IndexError):
            need(DIAG_GATE==gate);return
        raise ValueError("invented-parent-proof-negative-unrefused")
    cases_negative=(("ROUTE_RESULT_PARSE","parse"),("ROUTE_RESULT_SCHEMA","schema"),("ROUTE_BASELINE_MEMORY","memory"),
                    ("ROUTE_SLOT","slot"),("ROUTE_LEDGER_COUNTS","counts"),("ROUTE_LEDGER_CASES","case"),
                    ("ROUTE_LEDGER_AUX","aux"),("ROUTE_IMPORTS","imports"),("ROUTE_ROWS","rows"),
                    ("ROUTE_PROCESS","process"),("ROUTE_COMPACT","compact"))
    for gate,kind in cases_negative:refuse(gate,kind)
    DIAG_GATE="NONE"
    return 12


def main():
    global MUTATED,PHASE,DIAG_GATE
    identity,workspace,temp,parent,event_raw,event_ref,image=identity_env()
    need(progress_controls()==20 and progress_terminal_controls()==16 and validator_progress_controls()==27 and ledger_auxiliary_controls()==15 and bootstrap_import_controls()==5)
    PHASE="BOOTSTRAP"
    prod,normal,adapter,refs,review_ref=boot(workspace);review=parse(review_ref[0])
    PHASE="BOOTSTRAP_PARENT_PROOF_CONTROLS"
    need(postchild_gate_controls()==6 and parent_proof_controls(normal)==12 and child_stdout_controls()==22 and fixture_link_count_controls()==14 and tls36_controls()==44 and tls36_ancestor_controls()==4 and tls36_retirement_controls()==5 and capacity_controls()==29)
    need(validator_snapshot_controls(normal)==23 and validator_snapshot_binding_controls(normal)==15 and validator_mark_progress_labels_controls()==6)
    PHASE="BOOTSTRAP_PREBIRTH_WAIT_CONTROLS"
    prove_prebirth_wait_controls()
    PHASE="BOOTSTRAP_STOCK_PARENT";DIAG_GATE="NONE"
    stock_authority=adapter.runtime_stock(image);stock_paths=tuple(stock_authority);prod.stock_parent(stock_paths)
    PHASE="BOOTSTRAP_STOCK_BODY"
    stock={p:prod.tool.stock_observation(Path(p)) for p in stock_paths}
    observed_stock={p:{"bytes":v[0][5],"sha256":v[1]} for p,v in stock.items()}
    need(normal.wire(observed_stock)==normal.wire(stock_authority))
    PHASE="BOOTSTRAP_INTAKE_PATHS"
    work=temp/("flitz-python-measured-"+identity["run_id"]+"-1")
    intake=temp/("flitz-python-measured-static-"+identity["run_id"]+"-1")
    output=temp/("flitz-python-measured-output-"+identity["run_id"]+"-1")
    PHASE="BOOTSTRAP_INTAKE_WORK_ABSENT"
    need(not work.exists() and not work.is_symlink())
    PHASE="BOOTSTRAP_INTAKE_OUTPUT_ABSENT"
    need(not output.exists() and not output.is_symlink())
    PHASE="BOOTSTRAP_INTAKE_ARTIFACT_ROOT"
    need(intake.is_dir() and intake.resolve(strict=True)==intake)
    PHASE="BOOTSTRAP_INTAKE_ARTIFACT_ROSTER"
    need(sorted(p.name for p in intake.iterdir())==list(STATIC_FILES))
    # A fresh read-only capacity check before mutation, followed by the
    # original same-work fresh gate after birth. No threshold is relaxed.
    prebirth_capacity(temp)
    # The bounded read-only wait grants no intake identity. Repeat the
    # original absence/roster gates before the first authorized birth.
    PHASE="BOOTSTRAP_INTAKE_WORK_ABSENT"
    need(not work.exists() and not work.is_symlink())
    PHASE="BOOTSTRAP_INTAKE_OUTPUT_ABSENT"
    need(not output.exists() and not output.is_symlink())
    PHASE="BOOTSTRAP_INTAKE_ARTIFACT_ROOT"
    need(intake.is_dir() and intake.resolve(strict=True)==intake)
    PHASE="BOOTSTRAP_INTAKE_ARTIFACT_ROSTER"
    need(sorted(p.name for p in intake.iterdir())==list(STATIC_FILES))
    PHASE="BOOTSTRAP_INTAKE_WORK_BIRTH"
    MUTATED=True;work.mkdir(mode=0o700)
    typed_capacity(work,"POSTBIRTH")
    PHASE="CURRENT_NATIVE"
    tree,native=prod.current(workspace,work,"measured-current",identity["head"]);event=dict(identity,tree=tree)
    parent_row=prod.git(workspace,work,"measured-parent",["rev-list","--parents","-n","1","HEAD"])
    need(parent_row==(identity["head"]+" "+parent+"\n").encode())
    doc,manifest_pin=prod.authority(identity,workspace,tree,native)
    native_rows=prod.analyzer.native_rows(native,tree);role_by={x["path"]:x for x in doc["roles"]}
    for n,p in {**ACTORS,**STATIC_HELPERS}.items():
        k="tools/ci/"+n;need(role_by[k]["pin4"]==p and role_by[k]["class"]=="maintained")
    need(native_rows[ROUTE_REVIEW.encode()][2]==ROUTE_REVIEW_PIN[2].encode())
    source_parent=owned(Path(__file__));parent_role=str(Path(__file__).relative_to(workspace))
    need(role_by[parent_role]["pin4"]==source_parent[1]["pin4"] and role_by[parent_role]["class"]=="maintained")
    workflow,wref=owned(workspace/review["workflow"],review["workflow_pin4"],cap=2*1024*1024)
    t,tr=template_for(normal,adapter,event,doc,manifest_pin,workflow,review)
    PHASE="STATIC_ARTIFACT"
    static_refs={n:owned(intake/n) for n in STATIC_FILES};data={n:v[0] for n,v in static_refs.items()}
    receipt,auth,static=adapter.verify_static(normal,t,event,data["coverage.receipt.json"],data["authority.json"],data["baseline.json"],
                                               data["coverage.lcov"],pin(data["coverage.receipt.json"]))
    need(normal.wire(auth)==normal.wire(doc) and prod.verify_report(doc,static)==static["totals"] and prod.render(doc,static)==data["coverage.lcov"])
    PHASE="WHEEL_IDENTITY"
    wheel_dir=work/"wheel";wheel_dir.mkdir(mode=0o700)
    tls36=None
    if image==adapter.IMAGE:
        wheel,qualification=prod.tool.qualify(wheel_dir)
    else:
        need(image==adapter.IMAGE36)
        wheel,tls36=qualify_profile36(prod,normal,adapter,wheel_dir)
        qualification=receipt["qualification"]
    wheel_dir.chmod(0o500)
    need(normal.wire(qualification)==normal.wire(receipt["qualification"]))
    wheel_ref=owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)
    rejoin_no=0
    def global_rejoin():
        nonlocal rejoin_no
        rejoin_no+=1;label="rejoin-"+str(rejoin_no)
        need(prod.current(workspace,work,label,identity["head"])==(tree,native) and
             prod.authority(identity,workspace,tree,native)==(doc,manifest_pin) and
             prod.git(workspace,work,label+"-parent",["rev-list","--parents","-n","1","HEAD"])==parent_row)
        need(all(owned(HERE/n,p)==refs[n] for n,p in {**ACTORS,**STATIC_HELPERS}.items()) and
             owned(workspace/ROUTE_REVIEW,ROUTE_REVIEW_PIN)==review_ref and
             owned(workspace/review["workflow"],review["workflow_pin4"],cap=2*1024*1024)==(workflow,wref) and
             owned(Path(__file__))==source_parent and owned(Path(event_ref["path"]),event_ref["pin4"],cap=1024*1024)==(event_raw,event_ref) and
             sorted(p.name for p in intake.iterdir())==list(STATIC_FILES) and
             all(owned(intake/n,v[1]["pin4"])==v for n,v in static_refs.items()) and
             all(prod.tool.stock_observation(Path(p))==v for p,v in stock.items()) and
             owned(wheel,normal.WHEEL_PIN4,cap=1024*1024,mode=0o400)==wheel_ref)
    PHASE="RUNTIME_NEUTRAL";DIAG_GATE="NEUTRAL_STAGE"
    stage,c,rejoin=stage_child(prod,normal,adapter,workspace,work,wheel,refs,identity,doc,tree,native,manifest_pin,
                               "NEUTRAL",None,{},global_rejoin)
    neutral_raw,neutral_process=child_run(stage,wheel,c,work,"neutral",rejoin)
    if neutral_raw is None:
        print("FLITZ_HOSTED_RAM_MEASURED_KNOWN_HOLD phase=NEUTRAL successor=NO",flush=True);return 78
    DIAG_GATE="NEUTRAL_RESULT"
    n=normal.parse(neutral_raw,normal.MAX_RECORD_BYTES)
    actor_pin=ACTORS["flitz_ram_hosted_measured_runtime.py"]
    need(normal.wire(n)==normal.wire(adapter.neutral_expected(normal,event,actor_pin)) and
         neutral_process["natural_rc"]==0 and neutral_process["group_closed"] is neutral_process["source_closed"] is
         neutral_process["fixture_closed"] is neutral_process["captures_closed"] is True and neutral_process["effect_controls"]==18 and
         fixture_link_counts("neutral",neutral_process["fixture_link_controls"],neutral_process["private_fixture_links"]))
    runtime={"schema":adapter.RUNTIME if image==adapter.IMAGE else adapter.RUNTIME36,"event":event,"image":image,"python":"cpython-3.14.4","stock":observed_stock,
             "wheel_pin4":normal.WHEEL_PIN4,"supplier_qualification":qualification,"static_receipt_pin4":pin(data["coverage.receipt.json"]),
             "neutral_observation_pin4":pin(neutral_raw),"neutral_actor_pin4":actor_pin,"neutral_fixture_pin4":t["neutral_fixture_pin4"],
             "neutral_natural_rc":0,"neutral_group_closed":True,"source_closed":True,"profile":False,"provider":False}
    if image==adapter.IMAGE36:
        need(tls36 is not None)
        runtime.update(supplier_identity_mode=adapter.SUPPLIER36,tls36=tls36)
    else:need(tls36 is None)
    runtime_raw=normal.wire(runtime)
    PHASE="ADMISSION";DIAG_GATE="NONE"
    admission=adapter.admit(normal,tr,pin(tr),workflow,event,data["coverage.receipt.json"],data["authority.json"],data["baseline.json"],
                            data["coverage.lcov"],pin(data["coverage.receipt.json"]),runtime_raw,pin(runtime_raw),neutral_raw,actor_pin)
    plan=admission["plan"];reviewed=admission["reviewed"]
    need(plan["identity"]["runner_image"]==image==reviewed["identity"]["runner_image"])
    baseline=exact_baseline(normal,plan,reviewed,static)
    slots=normal.validate_plan(plan,reviewed)
    data_inputs={**data,"runtime.json":runtime_raw,"neutral.json":neutral_raw,"template.json":tr,"workflow.raw":workflow}
    records={};processes={};parent_proofs={}
    for slot in sorted(adapter.DIRECT):
        PHASE="ROUTE_"+slot;DIAG_GATE="ROUTE_STAGE"
        stage,c,rejoin=stage_child(prod,normal,adapter,workspace,work,wheel,refs,identity,doc,tree,native,manifest_pin,
                                   "ROUTE",slot,data_inputs,global_rejoin)
        raw,process=child_run(stage,wheel,c,work,slot,rejoin)
        if raw is None:
            print("FLITZ_HOSTED_RAM_MEASURED_KNOWN_HOLD phase="+slot+" successor=NO",flush=True);return 78
        compact,pr=parent_route_proof(normal,plan,baseline,reviewed,slot,admission["contracts"][slot],raw,process)
        records[slot]=compact;processes[slot]=process;parent_proofs[slot]=pr
    for slot in sorted(set(slots)-set(records)):
        records[slot]=normal.nonprofile_record(plan,baseline,reviewed,slot,"UNTRACED_SEPARATE_OWNER_NOT_RUN","SEPARATE_OWNER_NOT_RUN",None)
    PHASE="NORMALIZED_UNION";DIAG_GATE="NONE"
    approved={slot:pin(raw) for slot,raw in records.items()}
    report=normal.merge_profiles(plan,baseline,reviewed,records,approved)
    need(normal.wire(report["identity"])==normal.wire(plan["identity"]) and report["identity"]["runner_image"]==image and
         report["accepted_profiles"]==len(adapter.DIRECT)==3 and report["complete_supported_slots"] is True and
         report["whole_entry_roster_profiled"] is report["whole_slot_roster_profiled"] is report["provider"] is False and
         report["complete_slot_roster"]==66 and report["complete_source_roster"]==len(doc["roles"]))
    maintained=[x for x in static["files"] if x["class"]=="maintained"]
    obs={x["path"]:{"hit":x["hit"],"arcs":x["branch_observed"]} for x in report["files"] if x["class"]=="maintained"}
    lcov=prod.canonical_lcov(maintained,obs)
    global_rejoin()
    PHASE="PUBLICATION"
    documents={"coverage.lcov":lcov,"normalized.baseline.json":normal.wire(baseline),"normalized.report.json":normal.wire(report),
               "compact.records.json":normal.wire({slot:normal.parse(raw,normal.MAX_RECORD_BYTES) for slot,raw in sorted(records.items())}),
               "runtime.json":runtime_raw,"neutral.json":neutral_raw,"template.json":tr,"plan.json":normal.wire(plan),
               "reviewed.json":normal.wire(reviewed)}
    actual={"schema":"flitz-RAM-hosted-CP3144-measured-same-event-normalized-receipt-v1","event":event,"parent":parent,
            "static_receipt_pin4":pin(data["coverage.receipt.json"]),"static_baseline_pin4":pin(data["baseline.json"]),
            "native_pin4":pin(native),"manifest_pin4":manifest_pin,"route_review_pin4":ROUTE_REVIEW_PIN,
            "actor_pins":ACTORS,"parent_source_pin4":source_parent[1]["pin4"],"runtime_qualification_pin4":pin(runtime_raw),
            "neutral_process":neutral_process,"route_processes":processes,"parent_proofs":parent_proofs,
            "record_pins":approved,"artifact_pins":{n:pin(b) for n,b in documents.items()},
            "maintained_totals":report["totals_by_source_class"]["maintained"],"test_totals":report["totals_by_source_class"]["test"],
            "complete_slot_roster":66,"accepted_profiles":3,"progress_controls":20,"progress_terminal_controls":16,"validator_scan_progress_controls":27,"validator_cpu_bucket_controls":18,"validator_snapshot_controls_each":23,"validator_mark_role_controls":15,"validator_snapshot_binding_controls":15,"validator_mark_progress_labels_controls":6,"ledger_auxiliary_controls":15,"bootstrap_import_controls":5,"postchild_gate_controls":6,"parent_proof_controls":12,"child_stdout_controls":22,"fixture_link_count_controls":14,"child_fixture_link_controls":35,"profile36_tls_controls":44,"profile36_ancestor_controls":4,"profile36_retirement_controls":5,"intake_capacity_controls":29,"runtime_image":image,"whole_project_coverage":False,"disk_profile":False,"provider":False}
    documents["measured.receipt.json"]=wire(actual)
    need(sum(map(len,documents.values()))<=32*1024*1024 and all(0<len(b)<=MAX for b in documents.values()))
    output.mkdir(mode=0o700)
    for n,b in sorted(documents.items()):prod.tool.exclusive(output/n,b)
    need(sorted(p.name for p in output.iterdir())==sorted(documents) and all(owned(output/n,pin(b),mode=0o400)[0]==b for n,b in documents.items()))
    global_rejoin()
    totals=actual["maintained_totals"]
    print("FLITZ_HOSTED_RAM_MEASURED PASS routes=3 tests=93 files="+str(totals["files"])+" hit="+str(totals["hit"])+
          " statements="+str(totals["lines"])+" observed_arcs="+str(totals["branches_observed_arcs"])+
          " possible_arcs="+str(totals["branches"])+" receipt="+pin(documents["measured.receipt.json"])[1]+
          " provider=NO whole=NO",flush=True)
    return 0




# A separate hosted contents:read-only job; no wheel, fixture, target script,
# measured child, scanner, provider, network or OIDC credential contact.
UPLOAD_TEST_PIN4=[44138,"714ba030b582cf05a111ef71d10cb8e58f6a2020e3db851db56cbf004bfedc10","24c5175d4ef118fdd112bdb22563036edd95af65","6d2557bde923f1bb132e1aeb42f9745fe94133fb72b2b9bd1dfc2558f68f44bd"]
UPLOAD_TEST_NAMES=["test_actor_roster_substitution_refused","test_arbitrary_positive_stdout_pin_refused","test_boolean_counts_refused","test_complete_invented_union_provider_admission","test_empty_actor_pin_refused","test_extra_or_missing_member_refused","test_measured_receipt_does_not_change_normalized_wire","test_measured_receipt_duplicate_size_and_shape_bounds_refused","test_measured_receipt_float_bounds_nonfinite_and_noncanonical_refused","test_measured_receipt_float_outside_exact_path_refused","test_measured_receipt_float_roster_round_trip","test_measured_receipt_float_wrong_type_refused","test_measured_receipt_missing_location_or_route_refused","test_missing_slot_refused_even_repaired_receipt","test_missing_zero_denominator_role_refused","test_provider_authority_receipt_and_source_states_refused","test_provider_changed_arc_ordinal_refused_even_repaired_pin","test_provider_changed_da_identity_refused_even_repaired_pin","test_provider_changed_hit_mismatch_refused_even_repaired_pin","test_provider_event_parent_and_immutable_source_refused","test_provider_exact_same_event_complete_geometry","test_provider_full_typed_totals_and_test_denominator_required","test_provider_missing_or_duplicate_zero_geometry_refused","test_provider_partial_arcs_not_counted_as_observed_exemption","test_provider_static_zero_and_receipt_rejoin_required","test_repaired_measured_lcov_not_authorized","test_repaired_report_geometry_refused","test_repaired_static_lcov_not_authorized","test_unknown_natural_refused","test_validator_snapshot_mismatch_refused","test_wrong_case_ledger_digest_refused","test_wrong_runtime_identity_refused"]


def upload_root(parent,expected=None):
    s=parent.lstat();m=stamp(s)[:5]
    need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==os.geteuid()
         and not stat.S_IMODE(s.st_mode)&0o022 and (expected is None or m==expected))
    need(parent.resolve(strict=True)==parent and stamp(parent.lstat())[:5]==m)
    return m


def upload_directory(path,parent,anchor,expected=None):
    need(path.parent==parent and upload_root(parent,anchor)==anchor)
    s=path.lstat();m=stamp(s)
    need(stat.S_ISDIR(s.st_mode) and not stat.S_ISLNK(s.st_mode) and s.st_uid==os.geteuid()
         and stat.S_IMODE(s.st_mode)==0o700 and (expected is None or m==expected))
    need(path.resolve(strict=True)==path and upload_root(parent,anchor)==anchor and stamp(path.lstat())==m)
    return m


def upload_roster(directory,parent,anchor,names,mark):
    need(upload_directory(directory,parent,anchor,mark)==mark)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        need(upload_directory(directory,parent,anchor,mark)==mark==stamp(os.fstat(fd)))
        seen=[]
        with os.scandir(fd) as entries:
            for entry in entries:
                need(len(seen)<len(names) and entry.name in names and entry.name not in seen)
                seen.append(entry.name)
        need(sorted(seen)==list(names) and upload_directory(directory,parent,anchor,mark)==mark==stamp(os.fstat(fd)))
    finally:os.close(fd)
    need(upload_directory(directory,parent,anchor,mark)==mark)


def upload_metadata(directory,parent,anchor,names,expected=None,prior_marks=None):
    m=upload_directory(directory,parent,anchor,expected);upload_roster(directory,parent,anchor,names,m)
    marks={};total=0
    for n in names:
        need(upload_directory(directory,parent,anchor,m)==m)
        s=(directory/n).lstat();before=stamp(s)
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not stat.S_IMODE(s.st_mode)&0o022 and
             0<s.st_size<=MAX and (prior_marks is None or before==prior_marks[n]))
        total+=before[6];need(total<=32*1024*1024)
        marks[n]=before
    need(len({tuple(x[:2]) for x in marks.values()})==len(names))
    upload_roster(directory,parent,anchor,names,m)
    return m,marks


def upload_held_file(directory,parent,anchor,m,n,expected,prior=None):
    need(upload_directory(directory,parent,anchor,m)==m)
    path=directory/n;s=path.lstat();before=stamp(s)
    need(before==expected and stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and s.st_nlink==1 and not stat.S_IMODE(s.st_mode)&0o022 and
         0<s.st_size<=MAX and (prior is None or before==prior[1]["mark"]))
    need(path.resolve(strict=True)==path and upload_directory(directory,parent,anchor,m)==m and stamp(path.lstat())==before)
    fd=os.open(path,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY|os.O_CLOEXEC)
    try:
        need(upload_directory(directory,parent,anchor,m)==m and stamp(os.fstat(fd))==stamp(path.lstat())==before)
        b=os.pread(fd,before[6]+1,0)
        need(len(b)==before[6] and os.pread(fd,before[6]+1,0)==b and not os.pread(fd,1,before[6]) and
             upload_directory(directory,parent,anchor,m)==m and stamp(os.fstat(fd))==stamp(path.lstat())==before)
    finally:os.close(fd)
    need(upload_directory(directory,parent,anchor,m)==m and stamp(path.lstat())==before)
    result=(b,{"path":str(path),"mark":before,"pin4":pin(b)})
    need(prior is None or result==prior)
    return result


def upload_artifacts(directory,parent,anchor,names,m,marks,refs=None):
    upload_roster(directory,parent,anchor,names,m)
    selected={n:upload_held_file(directory,parent,anchor,m,n,marks[n],None if refs is None else refs[n]) for n in names}
    upload_roster(directory,parent,anchor,names,m)
    return selected


def upload_pair_valid(static,measured,static_names,measured_names,verified=False):
    if type(verified)is not bool or (verified and (type(static_names)is not tuple or type(measured_names)is not tuple or
            static_names!=STATIC_FILES or measured_names!=("coverage.lcov","provider-admission.json"))):
        return False
    count=2 if verified else 10
    if (type(static) is not dict or type(measured) is not dict or
            set(static)!=set(static_names) or set(measured)!=set(measured_names) or len(static)!=4 or len(measured)!=count):
        return False
    rows=(*static.values(),*measured.values())
    if not all(type(m) is list and len(m)==9 and all(type(x) is int and x>=0 for x in m) and
               stat.S_ISREG(m[2]) and not stat.S_IMODE(m[2])&0o022 and m[5]==1 and 0<m[6]<=MAX for m in rows):
        return False
    return (len({tuple(m[:2]) for m in rows})==4+count and
            sum(m[6] for m in static.values())<=32*1024*1024 and sum(m[6] for m in measured.values())<=32*1024*1024)


def upload_loader_allowed(name,fullname,calls):
    return (type(name) is type(fullname) is str and name==fullname and
            name in ("flitz_python_measured_existing","flitz_ram_upload_admission_controls") and
            type(calls)is int and calls==0)


def upload_owner_controls():
    # Entire invented inode geometry and literal loader identities. No path,
    # descriptor, filesystem, source module or compiler contact.
    s_names=tuple("s"+str(i) for i in range(4));m_names=tuple("m"+str(i) for i in range(10))
    s={p:[1,i+1,stat.S_IFREG|0o400,1,1,1,32,1,1] for i,p in enumerate(s_names)}
    m={p:[1,i+10,stat.S_IFREG|0o400,1,1,1,32,1,1] for i,p in enumerate(m_names)}
    need(upload_pair_valid(s,m,s_names,m_names))
    altered=[]
    for index,value in ((0,True),(5,2),(6,MAX+1),(2,stat.S_IFLNK|0o777),(2,stat.S_IFREG|0o666)):
        copy={k:list(v) for k,v in m.items()};copy[m_names[0]][index]=value;altered.append(copy)
    duplicate={k:list(v) for k,v in m.items()};duplicate[m_names[0]][:2]=s[s_names[0]][:2];altered.append(duplicate)
    excessive={k:list(v) for k,v in m.items()}
    for k in m_names[:3]:excessive[k][6]=MAX
    altered.append(excessive)
    altered.append({k:v for k,v in m.items() if k!=m_names[0]})
    need(all(not upload_pair_valid(s,x,s_names,m_names) for x in altered))
    core="flitz_python_measured_existing";test="flitz_ram_upload_admission_controls"
    need(upload_loader_allowed(core,core,0) and upload_loader_allowed(test,test,0))
    loader_faults=((core,test,0),(core,core,1),("foreign","foreign",0),(core,core,False),(core,None,0))
    need(all(not upload_loader_allowed(*x) for x in loader_faults))
    return 1+len(altered)+2+len(loader_faults)


def upload_pair_metadata(static,measured,parent,anchor,static_names,measured_names,expected=None,verified=False):
    sd,sm=upload_metadata(static,parent,anchor,static_names,None if expected is None else expected[0],
                           None if expected is None else expected[1])
    md,mm=upload_metadata(measured,parent,anchor,measured_names,None if expected is None else expected[2],
                           None if expected is None else expected[3])
    need(upload_pair_valid(sm,mm,static_names,measured_names,verified))
    return sd,sm,md,mm


def provider_artifact_id(value):
    # The pinned download action parses IDs as JavaScript numbers. Keep
    # the complete decimal domain inside exact integer representation.
    need(type(value)is str and re.fullmatch(r"[1-9][0-9]{0,14}",value) is not None)
    return value


def provider_intake_controls():
    # Entire invented inode geometry and artifact ID scalars. No contact.
    names=("coverage.lcov","provider-admission.json")
    s={p:[1,i+1,stat.S_IFREG|0o400,1,1,1,32,1,1] for i,p in enumerate(STATIC_FILES)}
    m={p:[1,i+10,stat.S_IFREG|0o400,1,1,1,32,1,1] for i,p in enumerate(names)}
    need(upload_pair_valid(s,m,STATIC_FILES,names,True))
    duplicate={k:list(v) for k,v in m.items()};duplicate[names[0]][:2]=s[STATIC_FILES[0]][:2]
    need(not upload_pair_valid(s,duplicate,STATIC_FILES,names,True))
    need(not upload_pair_valid(s,{names[0]:m[names[0]]},STATIC_FILES,names,True))
    need(not upload_pair_valid(s,m,STATIC_FILES,names,False))
    need(not upload_pair_valid(s,m,STATIC_FILES,("coverage.lcov","foreign"),True))
    need(provider_artifact_id("123456789")=="123456789" and
         provider_artifact_id("9"*15)=="9"*15)
    refused=0
    for value in (True,"","0","01","1,2","1\n2","1"*16):
        try:provider_artifact_id(value)
        except ValueError:refused+=1
    need(refused==7)
    return 7


def upload_held_source(path,approved,original,operations=None):
    # Repeated access to these exact already-held source roles only.
    # Reject original named-mark drift before canonical resolution or open.
    need(path.is_absolute() and type(original)is tuple and len(original)==2 and type(original[0])is bytes and
         type(original[1])is dict and set(original[1])=={"path","mark","pin4"} and original[1]["path"]==str(path) and
         original[1]["pin4"]==approved==pin(original[0]))
    expected=original[1]["mark"]
    need(type(expected)is list and len(expected)==9 and all(type(v)is int and v>=0 for v in expected) and
         stat.S_ISREG(expected[2]) and expected[3]==os.geteuid() and expected[5]==1 and
         0<expected[6]<=MAX and expected[6]==approved[0])
    if operations is None:
        named=path.lstat;canonical=lambda:path.resolve(strict=True)
        opener=lambda:os.open(path,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY|os.O_CLOEXEC)
        held=os.fstat;reader=os.pread;closer=os.close
    else:
        named,canonical,opener,held,reader,closer=operations
    def name_join():
        need(stamp(named())==expected)
    name_join()
    need(canonical()==path)
    name_join()
    fd=opener()
    try:
        def descriptor_join():
            name_join();need(stamp(held(fd))==expected)
        descriptor_join()
        b=reader(fd,expected[6]+1,0)
        need(b==original[0]);descriptor_join()
        need(reader(fd,expected[6]+1,0)==b);descriptor_join()
        need(reader(fd,1,expected[6])==b"");descriptor_join()
    finally:closer(fd)
    name_join()
    return b,original[1]


def upload_module_join(module,spec,loader,name,path,registry):
    return (type(module)is types.ModuleType and module.__name__==name and module.__file__==str(path) and
            module.__spec__ is spec and module.__loader__ is loader and spec.name==name and
            spec.origin==str(path) and spec.loader is loader and registry.get(name)is module)


def upload_source_owner_controls():
    # Entirely invented metadata and fake operations; the canonical path is
    # never opened. Every callback records the order of its simulated contact.
    path=Path("/invented/held-upload-source.py");body=b"synthetic=1\n";approved=pin(body)
    mark=[1,2,stat.S_IFREG|0o400,os.geteuid(),1,1,len(body),3,4]
    original=(body,{"path":str(path),"mark":mark,"pin4":approved})
    def observed(m):
        return types.SimpleNamespace(**dict(zip(("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_ctime_ns","st_mtime_ns"),m)))
    def trial(fault):
        calls=[];fd=23
        def named():
            calls.append("named")
            m=list(mark)
            if fault=="named" or (fault=="postclose" and "close" in calls):m[1]+=1
            return observed(m)
        def canonical():calls.append("canonical");return path
        def opener():calls.append("open");return fd
        def held(got):
            need(got==fd);calls.append("held");m=list(mark)
            if fault=="held":m[1]+=1
            return observed(m)
        def reader(got,limit,offset):
            need(got==fd);calls.append("read")
            if fault=="body":return b"x"
            return body if offset==0 else b""
        def closer(got):
            need(got==fd);calls.append("close")
            if fault=="close":raise OSError("invented-close")
        refused=False
        try:require_result=upload_held_source(path,approved,original,(named,canonical,opener,held,reader,closer))
        except (ValueError,OSError):refused=True
        if fault is None:
            need(not refused and require_result==original and calls==["named","canonical","named","open",
                 "named","held","read","named","held","read","named","held","read","named","held","close","named"])
        elif fault=="named":need(refused and calls==["named"])
        elif fault=="held":need(refused and calls==["named","canonical","named","open","named","held","close"])
        elif fault=="body":need(refused and calls==["named","canonical","named","open","named","held","read","close"])
        elif fault=="close":need(refused and calls[-1]=="close" and calls.count("close")==1 and calls.count("read")==3)
        else:need(refused and calls[-2:]==["close","named"] and calls.count("close")==1 and calls.count("read")==3)
    for fault in (None,"named","held","body","close","postclose"):trial(fault)
    name="flitz_python_measured_existing";loader=object();spec=types.SimpleNamespace(name=name,origin=str(path),loader=loader)
    module=types.ModuleType(name);module.__file__=str(path);module.__spec__=spec;module.__loader__=loader
    need(upload_module_join(module,spec,loader,name,path,{name:module}))
    need(not upload_module_join(module,spec,loader,name,path,{name:types.ModuleType(name)}))
    need(not upload_module_join(module,spec,object(),name,path,{name:module}))
    need(not upload_module_join(module,spec,loader,name,path.parent/"other.py",{name:module}))
    return 10


def upload_case_diagnostic(result,cls,names):
    # Only cardinalities and an ordinal in the independently admitted fixed
    # test roster. Never inspect the traceback/message/detail column.
    need(type(names)is list and 0<len(names)<=len(UPLOAD_TEST_NAMES) and names==sorted(set(names)) and
         all(type(n)is str and n.startswith("test_") for n in names) and
         type(result.testsRun)is int and 0<=result.testsRun<=len(names))
    categories=(("FAILURE","failures",True),("ERROR","errors",True),
                ("SKIP","skipped",True),("EXPECTED","expectedFailures",True),
                ("UNEXPECTED","unexpectedSuccesses",False))
    counts={};first=[]
    for rank,(kind,field,pair) in enumerate(categories):
        values=getattr(result,field)
        need(type(values)is list and len(values)<=len(names))
        ordinals=[]
        for value in values:
            if pair:
                need(type(value)is tuple and len(value)==2)
                test=value[0]
            else:test=value
            need(type(test)is cls and type(test._testMethodName)is str and test._testMethodName in names)
            ordinal=names.index(test._testMethodName)+1
            ordinals.append(ordinal);first.append((ordinal,rank,kind))
        need(len(ordinals)==len(set(ordinals)))
        counts[field]=len(ordinals)
    ordinal,_,kind=min(first) if first else (0,0,"NONE")
    return {"runs":result.testsRun,**counts,"first_ordinal":ordinal,"first_kind":kind}


def upload_case_diagnostic_controls():
    # Entire invented result metadata; no unittest, module, source or native
    # execution. The detail is intentionally never formatted or inspected.
    class Case:
        def __init__(self,name):self._testMethodName=name
    names=["test_a","test_b","test_c"];a,b,c=map(Case,names)
    class Opaque:
        def __str__(self):raise AssertionError("detail must remain opaque")
        def __repr__(self):raise AssertionError("detail must remain opaque")
    detail=Opaque()
    def result(**change):
        return types.SimpleNamespace(**dict({"testsRun":3,"failures":[],"errors":[],"skipped":[],
               "expectedFailures":[],"unexpectedSuccesses":[]},**change))
    clean={"runs":3,"failures":0,"errors":0,"skipped":0,"expectedFailures":0,"unexpectedSuccesses":0,
           "first_ordinal":0,"first_kind":"NONE"}
    need(upload_case_diagnostic(result(),Case,names)==clean)
    expected={**clean,"failures":1,"errors":1,"first_ordinal":1,"first_kind":"ERROR"}
    need(upload_case_diagnostic(result(failures=[(c,detail)],errors=[(a,detail)]),Case,names)==expected)
    expected={**clean,"skipped":1,"unexpectedSuccesses":1,"first_ordinal":2,"first_kind":"SKIP"}
    need(upload_case_diagnostic(result(skipped=[(b,detail)],unexpectedSuccesses=[c]),Case,names)==expected)
    faults=(result(testsRun=True),result(testsRun=4),result(errors=[(Case("test_foreign"),detail)]),
            result(failures=[(a,detail),(a,detail)]),result(errors=[(a,detail,detail)]))
    for fault in faults:
        refused=False
        try:upload_case_diagnostic(fault,Case,names)
        except ValueError:refused=True
        need(refused)
    return 3+len(faults)


def run_upload_controls(ref,refs):
    # Only the appended tracked invented class, through two literal
    # already-held source loaders. No named path search or cache fallback.
    global PHASE
    PHASE="VERIFY_INVENTED_LOADER_SETUP"
    import importlib.machinery
    import unittest
    test_path=HERE/"test_flitz_ram_hosted_measured_authority.py"
    core_name="flitz_python_measured_existing";core_path=HERE/(core_name+".py")
    test_name="flitz_ram_upload_admission_controls"
    fixed={core_name:(core_path,ACTORS[core_name+".py"],refs[core_name+".py"]),
           test_name:(test_path,UPLOAD_TEST_PIN4,ref)}
    before=tuple(sys.path);need(str(HERE) not in before and all(n not in sys.modules for n in fixed))

    class HeldUploadSource(importlib.machinery.SourceFileLoader):
        def __init__(self,name):
            need(type(name) is str and name in fixed)
            self.fixed_name=name;self.fixed_path,self.fixed_pin,self.fixed_ref=fixed[name]
            self.calls=0;self.fixed_module=None;self.fixed_spec=None;self.fixed_code=None
            super().__init__(name,str(self.fixed_path))

        def get_code(self,fullname):
            need(upload_loader_allowed(self.fixed_name,fullname,self.calls) and self.fixed_code is None and
                 upload_module_join(self.fixed_module,self.fixed_spec,self,self.fixed_name,self.fixed_path,sys.modules))
            need(upload_held_source(self.fixed_path,self.fixed_pin,self.fixed_ref)==self.fixed_ref)
            self.calls=1
            code=compile(self.fixed_ref[0],str(self.fixed_path),"exec",dont_inherit=True,optimize=0)
            need(type(code)is types.CodeType and code.co_name=="<module>" and code.co_filename==str(self.fixed_path) and
                 upload_module_join(self.fixed_module,self.fixed_spec,self,self.fixed_name,self.fixed_path,sys.modules) and
                 upload_held_source(self.fixed_path,self.fixed_pin,self.fixed_ref)==self.fixed_ref)
            self.fixed_code=code
            return self.fixed_code

        def get_data(self,path):
            raise ValueError("held-upload-source-no-file-cache-or-fallback")

        def set_data(self,path,data,**kwargs):
            raise ValueError("held-upload-source-no-write")

    def load_fixed(name):
        need(name in fixed and name not in sys.modules)
        path,approved,original=fixed[name];loader=HeldUploadSource(name)
        spec=importlib.util.spec_from_file_location(name,path,loader=loader)
        need(spec is not None and spec.loader is loader and spec.name==name and spec.origin==str(path) and
             upload_held_source(path,approved,original)==original)
        module=importlib.util.module_from_spec(spec);sys.modules[name]=module
        loader.fixed_module=module;loader.fixed_spec=spec
        need(upload_module_join(module,spec,loader,name,path,sys.modules) and loader.fixed_code is None)
        loader.exec_module(module)
        need(loader.calls==1 and type(loader.fixed_code)is types.CodeType and
             loader.fixed_code.co_filename==str(path) and loader.fixed_code.co_name=="<module>" and
             upload_module_join(module,spec,loader,name,path,sys.modules) and
             tuple(sys.path)==before and upload_held_source(path,approved,original)==original)
        return module

    PHASE="VERIFY_INVENTED_LOADER_CORE"
    core=load_fixed("flitz_python_measured_existing")
    PHASE="VERIFY_INVENTED_LOADER_TEST"
    module=load_fixed("flitz_ram_upload_admission_controls")
    PHASE="VERIFY_INVENTED_CASE_ROSTER"
    cls=module.ProviderAdmissionControls
    loader=unittest.TestLoader();names=loader.getTestCaseNames(cls)
    need(names==UPLOAD_TEST_NAMES and cls.__module__==test_name)
    tests=loader.loadTestsFromTestCase(cls);need(tests.countTestCases()==len(names))
    PHASE="VERIFY_INVENTED_CASE_EXECUTION"
    result=unittest.TextTestRunner(stream=io.StringIO(),verbosity=0).run(tests)
    PHASE="VERIFY_INVENTED_CASE_RESULT"
    if not (result.wasSuccessful() and result.testsRun==len(names) and not
            (result.skipped or result.expectedFailures or result.unexpectedSuccesses)):
        PHASE="VERIFY_INVENTED_CASE_RESULT_SHAPE"
        d=upload_case_diagnostic(result,cls,names)
        PHASE="VERIFY_INVENTED_CASE_REFUSED"
        print("FLITZ_RAM_MEASURED_VERIFY_CONTROL runs="+str(d["runs"])+" failures="+str(d["failures"])+
              " errors="+str(d["errors"])+" skipped="+str(d["skipped"])+" expected="+str(d["expectedFailures"])+
              " unexpected="+str(d["unexpectedSuccesses"])+" first_ordinal="+str(d["first_ordinal"])+
              " first_kind="+d["first_kind"],flush=True)
        need(False)
    PHASE="VERIFY_INVENTED_LOADER_REJOIN"
    need(sys.modules.get(core_name)is core and sys.modules.get(test_name)is module and tuple(sys.path)==before and
         all(upload_held_source(path,approved,original)==original for path,approved,original in fixed.values()))
    return len(names)


def verify_upload_main():
    global MUTATED,PHASE
    PHASE="VERIFY_EVENT"
    ident,workspace,temp,parent,event_raw,event_ref,image=identity_env("VERIFY_UPLOAD")
    PHASE="VERIFY_SOURCE"
    prod,normal,adapter,refs,review_ref=boot(workspace);review=parse(review_ref[0])
    test_ref=owned(HERE/"test_flitz_ram_hosted_measured_authority.py",UPLOAD_TEST_PIN4)
    stock_authority=adapter.STOCK36
    prod.stock_parent(tuple(stock_authority))
    stock={p:prod.tool.stock_observation(Path(p)) for p in stock_authority}
    need(same_stock(normal,stock,stock_authority))
    run_id=ident["run_id"];work=temp/("flitz-python-measured-verify-work-"+run_id+"-1")
    static=temp/("flitz-python-measured-verify-static-"+run_id+"-1")
    measured=temp/("flitz-python-measured-verify-measured-"+run_id+"-1")
    output=temp/("flitz-python-measured-verified-"+run_id+"-1")
    PHASE="VERIFY_PREBIRTH_WAIT_CONTROLS"
    prove_prebirth_wait_controls()
    PHASE="VERIFY_INTAKE"
    need(not work.exists() and not work.is_symlink() and not output.exists() and not output.is_symlink())
    prebirth_capacity(temp)
    PHASE="VERIFY_INTAKE"
    need(not work.exists() and not work.is_symlink() and not output.exists() and not output.is_symlink())
    anchor=upload_root(temp)
    # From the first held descriptor, any ambiguity is a sticky unknown.
    # Jointly admit both complete finite original role/extent rosters before
    # opening any file body; the same marks are rejoined before each read.
    PHASE="VERIFY_INTAKE_METADATA";MUTATED=True
    metadata=upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.MEASURED_ARTIFACTS)
    sd,sm,md,mm=metadata
    need(upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.MEASURED_ARTIFACTS,metadata)==metadata)
    PHASE="VERIFY_INTAKE_BODY"
    srefs=upload_artifacts(static,temp,anchor,adapter.STATIC_ARTIFACTS,sd,sm)
    mrefs=upload_artifacts(measured,temp,anchor,adapter.MEASURED_ARTIFACTS,md,mm)
    work.mkdir(mode=0o700);typed_capacity(work,"POSTBIRTH")
    PHASE="VERIFY_CURRENT_NATIVE"
    tree,native=prod.current(workspace,work,"upload-verify-current",ident["head"]);event=dict(ident,tree=tree)
    parent_row=prod.git(workspace,work,"upload-verify-parent",["rev-list","--parents","-n","1","HEAD"])
    need(parent_row==(ident["head"]+" "+parent+"\n").encode())
    doc,manifest_pin=prod.authority(ident,workspace,tree,native)
    inventory={x["path"]:x for x in doc["roles"]}
    need(len(inventory)==161 and sum(x["class"]=="maintained" for x in inventory.values())==95)
    for n,p in {**ACTORS,**STATIC_HELPERS}.items():
        need(inventory["tools/ci/"+n]["class"]=="maintained" and inventory["tools/ci/"+n]["pin4"]==p)
    need(inventory["tools/ci/test_flitz_ram_hosted_measured_authority.py"]["class"]=="test" and
         inventory["tools/ci/test_flitz_ram_hosted_measured_authority.py"]["pin4"]==UPLOAD_TEST_PIN4)
    source_parent=owned(Path(__file__));parent_role=str(Path(__file__).relative_to(workspace))
    need(inventory[parent_role]["pin4"]==source_parent[1]["pin4"] and inventory[parent_role]["class"]=="maintained")
    native_rows=prod.analyzer.native_rows(native,tree);need(native_rows[ROUTE_REVIEW.encode()][2]==ROUTE_REVIEW_PIN[2].encode())
    workflow,wref=owned(workspace/review["workflow"],review["workflow_pin4"],cap=2*1024*1024)
    t,tr=template_for(normal,adapter,event,doc,manifest_pin,workflow,review)
    def rejoin(label):
        need(prod.current(workspace,work,label,ident["head"])==(tree,native) and
             prod.authority(ident,workspace,tree,native)==(doc,manifest_pin) and
             prod.git(workspace,work,label+"-parent",["rev-list","--parents","-n","1","HEAD"])==parent_row)
        need(all(upload_held_source(HERE/n,p,refs[n])==refs[n] for n,p in {**ACTORS,**STATIC_HELPERS}.items()) and
             upload_held_source(HERE/"test_flitz_ram_hosted_measured_authority.py",UPLOAD_TEST_PIN4,test_ref)==test_ref and
             upload_held_source(workspace/ROUTE_REVIEW,ROUTE_REVIEW_PIN,review_ref)==review_ref and
             upload_held_source(workspace/review["workflow"],review["workflow_pin4"],(workflow,wref))==(workflow,wref) and
             upload_held_source(Path(__file__),source_parent[1]["pin4"],source_parent)==source_parent and
             upload_held_source(Path(event_ref["path"]),event_ref["pin4"],(event_raw,event_ref))==(event_raw,event_ref) and
             all(prod.tool.stock_observation(Path(p))==v for p,v in stock.items()))
        need(upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.MEASURED_ARTIFACTS,metadata)==metadata)
        need(upload_artifacts(static,temp,anchor,adapter.STATIC_ARTIFACTS,sd,sm,srefs)==srefs and
             upload_artifacts(measured,temp,anchor,adapter.MEASURED_ARTIFACTS,md,mm,mrefs)==mrefs)
    PHASE="VERIFY_INVENTED_OWNER_METADATA"
    metadata_controls=upload_owner_controls();need(metadata_controls==16)
    PHASE="VERIFY_INVENTED_HELD_SOURCE"
    source_controls=upload_source_owner_controls();need(source_controls==10)
    owned_controls=metadata_controls+source_controls;need(owned_controls==26)
    PHASE="VERIFY_INVENTED_DIAGNOSTIC_METADATA"
    diagnostic_controls=upload_case_diagnostic_controls();need(diagnostic_controls==8)
    controls=run_upload_controls(test_ref,refs);need(controls==len(UPLOAD_TEST_NAMES)==adapter.PROVIDER_INVENTED_CONTROLS)
    PHASE="VERIFY_PROVIDER_INTAKE_CONTROLS"
    provider_controls=provider_intake_controls();need(provider_controls==adapter.PROVIDER_INTAKE_CONTROLS)
    PHASE="VERIFY_INVENTED_SOURCE_REJOIN"
    rejoin("upload-verify-before")
    PHASE="VERIFY_DATA"
    lcov,result=adapter.measured_provider_data(normal,prod,tr,workflow,event,parent,doc,manifest_pin,ACTORS,
                          source_parent[1]["pin4"],ROUTE_REVIEW_PIN,
                          {k:v[0] for k,v in srefs.items()},{k:v[0] for k,v in mrefs.items()})
    rejoin("upload-verify-after")
    PHASE="VERIFY_PUBLICATION"
    result["verifier_test_pin4"]=UPLOAD_TEST_PIN4;result["invented_controls"]=controls;result["owner_metadata_controls"]=owned_controls
    result["diagnostic_metadata_controls"]=diagnostic_controls
    result["provider_intake_controls"]=provider_controls
    documents={"coverage.lcov":lcov,"provider-admission.json":wire(result)}
    output.mkdir(mode=0o700)
    for n,b in sorted(documents.items()):prod.tool.exclusive(output/n,b)
    need(sorted(p.name for p in output.iterdir())==sorted(documents) and all(owned(output/n,pin(b),mode=0o400)[0]==b for n,b in documents.items()))
    rejoin("upload-verify-final")
    totals=result["maintained_totals"]
    print("FLITZ_RAM_MEASURED_VERIFY PASS controls="+str(controls+owned_controls+diagnostic_controls+provider_controls)+" files="+str(totals["files"])+" hit="+str(totals["hit"])+
          " statements="+str(totals["lines"])+" observed_arcs="+str(totals["branches_observed_arcs"])+
          " possible_arcs="+str(totals["branches"])+" receipt="+pin(documents["provider-admission.json"])[1]+
          " provider=NO whole=NO",flush=True)
    return 0


def provider_upload_main():
    global MUTATED,PHASE
    PHASE="PROVIDER_EVENT"
    ident,workspace,temp,parent,event_raw,event_ref,image=identity_env("PROVIDER_UPLOAD")
    artifact_id=provider_artifact_id(os.environ.get("FLITZ_VERIFIED_ARTIFACT_ID"))
    PHASE="PROVIDER_SOURCE"
    prod,normal,adapter,refs,review_ref=boot(workspace);review=parse(review_ref[0])
    test_ref=owned(HERE/"test_flitz_ram_hosted_measured_authority.py",UPLOAD_TEST_PIN4)
    stock_authority=adapter.STOCK36
    prod.stock_parent(tuple(stock_authority))
    stock={p:prod.tool.stock_observation(Path(p)) for p in stock_authority}
    need(same_stock(normal,stock,stock_authority))
    run_id=ident["run_id"];work=temp/("flitz-python-measured-upload-work-"+run_id+"-1")
    static=temp/("flitz-python-measured-upload-static-"+run_id+"-1")
    measured=temp/("flitz-python-measured-upload-verified-"+run_id+"-1")
    output=temp/("flitz-python-measured-upload-admitted-"+run_id+"-1")
    PHASE="PROVIDER_INTAKE"
    need(not work.exists() and not work.is_symlink() and not output.exists() and not output.is_symlink())
    prebirth_capacity(temp)
    PHASE="PROVIDER_INTAKE"
    need(not work.exists() and not work.is_symlink() and not output.exists() and not output.is_symlink())
    anchor=upload_root(temp)
    # From the first held descriptor, any ambiguity is a sticky unknown.
    # Jointly admit both complete finite original role/extent rosters before
    # opening any file body; the same marks are rejoined before each read.
    PHASE="PROVIDER_INTAKE_METADATA";MUTATED=True
    metadata=upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.VERIFIED_ARTIFACTS,verified=True)
    sd,sm,md,mm=metadata
    need(upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.VERIFIED_ARTIFACTS,metadata,verified=True)==metadata)
    PHASE="PROVIDER_INTAKE_BODY"
    srefs=upload_artifacts(static,temp,anchor,adapter.STATIC_ARTIFACTS,sd,sm)
    mrefs=upload_artifacts(measured,temp,anchor,adapter.VERIFIED_ARTIFACTS,md,mm)
    work.mkdir(mode=0o700);typed_capacity(work,"POSTBIRTH")
    PHASE="PROVIDER_CURRENT_NATIVE"
    tree,native=prod.current(workspace,work,"provider-upload-current",ident["head"]);event=dict(ident,tree=tree)
    parent_row=prod.git(workspace,work,"provider-upload-parent",["rev-list","--parents","-n","1","HEAD"])
    need(parent_row==(ident["head"]+" "+parent+"\n").encode())
    doc,manifest_pin=prod.authority(ident,workspace,tree,native)
    inventory={x["path"]:x for x in doc["roles"]}
    need(len(inventory)==161 and sum(x["class"]=="maintained" for x in inventory.values())==95)
    for n,p in {**ACTORS,**STATIC_HELPERS}.items():
        need(inventory["tools/ci/"+n]["class"]=="maintained" and inventory["tools/ci/"+n]["pin4"]==p)
    need(inventory["tools/ci/test_flitz_ram_hosted_measured_authority.py"]["class"]=="test" and
         inventory["tools/ci/test_flitz_ram_hosted_measured_authority.py"]["pin4"]==UPLOAD_TEST_PIN4)
    source_parent=owned(Path(__file__));parent_role=str(Path(__file__).relative_to(workspace))
    need(inventory[parent_role]["pin4"]==source_parent[1]["pin4"] and inventory[parent_role]["class"]=="maintained")
    native_rows=prod.analyzer.native_rows(native,tree);need(native_rows[ROUTE_REVIEW.encode()][2]==ROUTE_REVIEW_PIN[2].encode())
    workflow,wref=owned(workspace/review["workflow"],review["workflow_pin4"],cap=2*1024*1024)
    t,tr=template_for(normal,adapter,event,doc,manifest_pin,workflow,review)
    def rejoin(label):
        need(prod.current(workspace,work,label,ident["head"])==(tree,native) and
             prod.authority(ident,workspace,tree,native)==(doc,manifest_pin) and
             prod.git(workspace,work,label+"-parent",["rev-list","--parents","-n","1","HEAD"])==parent_row)
        need(all(upload_held_source(HERE/n,p,refs[n])==refs[n] for n,p in {**ACTORS,**STATIC_HELPERS}.items()) and
             upload_held_source(HERE/"test_flitz_ram_hosted_measured_authority.py",UPLOAD_TEST_PIN4,test_ref)==test_ref and
             upload_held_source(workspace/ROUTE_REVIEW,ROUTE_REVIEW_PIN,review_ref)==review_ref and
             upload_held_source(workspace/review["workflow"],review["workflow_pin4"],(workflow,wref))==(workflow,wref) and
             upload_held_source(Path(__file__),source_parent[1]["pin4"],source_parent)==source_parent and
             upload_held_source(Path(event_ref["path"]),event_ref["pin4"],(event_raw,event_ref))==(event_raw,event_ref) and
             all(prod.tool.stock_observation(Path(p))==v for p,v in stock.items()))
        need(upload_pair_metadata(static,measured,temp,anchor,adapter.STATIC_ARTIFACTS,adapter.VERIFIED_ARTIFACTS,metadata,verified=True)==metadata)
        need(upload_artifacts(static,temp,anchor,adapter.STATIC_ARTIFACTS,sd,sm,srefs)==srefs and
             upload_artifacts(measured,temp,anchor,adapter.VERIFIED_ARTIFACTS,md,mm,mrefs)==mrefs)
    PHASE="PROVIDER_INDEPENDENT_DATA"
    rejoin("provider-upload-before")
    lcov,result=adapter.provider_upload_data(normal,prod,tr,workflow,event,parent,doc,manifest_pin,ACTORS,
                            source_parent[1]["pin4"],ROUTE_REVIEW_PIN,UPLOAD_TEST_PIN4,
                            {k:v[0] for k,v in srefs.items()},{k:v[0] for k,v in mrefs.items()})
    rejoin("provider-upload-after")
    PHASE="PROVIDER_PUBLICATION"
    output.mkdir(mode=0o700)
    # This is the one exact ordinary data-only file for the separately
    # authorized Codecov step. No source test or profile was run here.
    report=output/"coverage.lcov";prod.tool.exclusive(report,lcov)
    sealed=owned(report,pin(lcov),mode=0o400)
    need(sorted(p.name for p in output.iterdir())==["coverage.lcov"] and sealed[0]==lcov)
    rejoin("provider-upload-final")
    need(upload_held_source(report,pin(lcov),sealed)==sealed and
         provider_artifact_id(os.environ.get("FLITZ_VERIFIED_ARTIFACT_ID"))==artifact_id)
    totals=result["maintained_totals"]
    print("FLITZ_RAM_MEASURED_PROVIDER_ADMISSION PASS files="+str(totals["files"])+" hit="+str(totals["hit"])+
          " statements="+str(totals["lines"])+" observed_arcs="+str(totals["branches_observed_arcs"])+
          " possible_arcs="+str(totals["branches"])+" artifact_id="+artifact_id+" lcov="+pin(lcov)[1]+
          " provider=NO whole=NO",flush=True)
    return 0


def same_stock(normal,stock,authority):
    return normal.wire({p:{"bytes":v[0][5],"sha256":v[1]} for p,v in stock.items()})==normal.wire(authority)


if __name__=="__main__":
    if sys.argv[1:]==["--admit-provider-upload"]:
        try:result=provider_upload_main()
        except BaseException:
            if MUTATED:
                try:print("FLITZ_RAM_MEASURED_PROVIDER_ADMISSION UNKNOWN phase="+PHASE+" successor=NO",flush=True)
                finally:os._exit(79)
            print("FLITZ_RAM_MEASURED_PROVIDER_ADMISSION HOLD phase="+PHASE+" successor=NO",flush=True)
            result=78
        raise SystemExit(result)
    if sys.argv[1:]==["--verify-upload-data"]:
        try:result=verify_upload_main()
        except BaseException:
            if MUTATED:
                try:print("FLITZ_RAM_MEASURED_VERIFY UNKNOWN phase="+PHASE+" successor=NO",flush=True)
                finally:os._exit(79)
            print("FLITZ_RAM_MEASURED_VERIFY HOLD phase="+PHASE+" successor=NO",flush=True)
            result=78
        raise SystemExit(result)
    try: result=main()
    except BaseException:
        if MUTATED:hard_unknown()
        print("FLITZ_HOSTED_RAM_MEASURED_PRELAUNCH_HOLD phase="+PHASE+" successor=NO",flush=True)
        result=78
    raise SystemExit(result)
