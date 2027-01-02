"""Fixed CPython 3.14.4 supplemental measured child entry.

Tokenless, exact staged source and event inputs; ordinary reviewed scripts
only. A Python audit tripwire scopes fixture mutations to one owned private
temporary root. It is not a kernel sandbox or hostile native-code defense.
"""
import importlib
import json
import os
from pathlib import Path, PosixPath
import re
import resource
import stat
import sys
import types

ACTORS = (
    "flitz_python_coverage_projection.py",
    "flitz_python_hosted_normalized_union.py",
    "flitz_python_measured_existing.py",
    "flitz_python_static_analyzer.py",
    "flitz_python_unittest_ledger.py",
    "flitz_ram_hosted_measured_authority.py",
    "flitz_ram_hosted_measured_child_entry.py",
    "flitz_ram_hosted_measured_runtime.py",
)
INPUTS = (
    "authority.json", "baseline.json", "coverage.lcov", "coverage.receipt.json",
    "neutral.json", "runtime.json", "template.json", "workflow.raw",
)
MAX = 16 * 1024 * 1024
MUTATED = False
VALIDATOR_TEST="tools/ci/test_flitz_coverage_validate.py"
VALIDATOR_TEST_PIN=[51988,"80ad78d4fcdaabf504c735b2ef03bbbe0f488a215392e9aebe422fa9f367e904","bb35a218d903eae642be722c6f4f4c5ceaebf98c","47798d9a629df7be402442402838a251d97347be788a72361a28cf49897bc60d"]
VALIDATOR_METHOD="GroupedCoverageTests.test_physical_group_pair_and_refuse_changed_or_extra_role"
VALIDATOR_LINKS=(
    (1054,"alias","work/profiles/"+("12"*20)+"-1_0-100.profraw","work/profiles/alias.profraw",b"INVENTED-NOT-A-COMPILER-PROFILE\n\0"),
    (1066,"vendor-alias","source/generated/opaque.hpp","source/vendor/opaque.cpp",b"generated\n"),
)
CPU_BUCKETS="012345678"
PROGRESS_SEQUENCES={"NEUTRAL":"ABCDEFGHIJKLM","ROUTE":"ABCDEFGKNTUVOPQRSLM",
                    "VALIDATOR":"ABCDEFGKN?WX"+"abc"*167+"YTUVOPQRSLM"}


def need(ok):
    if ok is not True:
        raise ValueError("fixed-measured-child-admission")


def unknown():
    try:
        print("FLITZ_HOSTED_MEASURED_CHILD_ENTRY_UNKNOWN successor=NO", flush=True)
    finally:
        os._exit(79)


class Progress:
    """One inherited nonblocking pipe; 13 neutral, 19 ordinary, 524 validator enum bytes; never payload."""
    def __init__(self,fd,mode):
        need(type(fd) is int and fd>=3 and mode in PROGRESS_SEQUENCES and
             stat.S_ISFIFO(os.fstat(fd).st_mode) and not os.get_blocking(fd))
        os.set_inheritable(fd,False)
        self.fd=fd;self.sequence=PROGRESS_SEQUENCES[mode];self.index=0

    def emit(self,code):
        if not (self.fd is not None and type(code) is str and len(code)==1 and
                self.index<len(self.sequence) and (code==self.sequence[self.index] or
                 self.sequence[self.index]=="?" and code in CPU_BUCKETS)):
            unknown()
        try:
            if os.write(self.fd,code.encode("ascii"))!=1:unknown()
        except BaseException:unknown()
        self.index+=1

    def close(self,success):
        if not (type(success) is bool and self.fd is not None and
                (not success or self.index==len(self.sequence))):
            unknown()
        fd=self.fd;self.fd=None
        try:os.close(fd)
        except BaseException:unknown()


def shape(path, mode):
    st=path.lstat()
    need(path.is_absolute() and path.resolve(strict=True)==path and stat.S_ISDIR(st.st_mode) and
         st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==mode)
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid)


def pin(raw):
    import hashlib
    w=b"blob "+str(len(raw)).encode()+b"\0"+raw
    return [len(raw),hashlib.sha256(raw).hexdigest(),hashlib.sha1(w,usedforsecurity=False).hexdigest(),
            hashlib.sha256(w).hexdigest()]


def stamp(st):
    return (st.st_dev,st.st_ino,st.st_mode,st.st_uid,st.st_gid,st.st_nlink,st.st_size,st.st_ctime_ns,st.st_mtime_ns)


def held(path,want=None,cap=MAX):
    need(path.is_absolute() and path.resolve(strict=True)==path)
    s=path.lstat();m=stamp(s)
    need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.geteuid() and
         stat.S_IMODE(s.st_mode)==0o400 and 0<s.st_size<=cap)
    if want is not None:need(type(want) is list and len(want)==4 and type(want[0]) is int and s.st_size==want[0])
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
    try:
        need(stamp(os.fstat(fd))==m==stamp(path.lstat()))
        raw=os.pread(fd,s.st_size+1,0)
        need(len(raw)==s.st_size and os.pread(fd,s.st_size+1,0)==raw and not os.pread(fd,1,s.st_size) and
             stamp(os.fstat(fd))==m==stamp(path.lstat()))
    finally:
        os.close(fd)
    need(stamp(path.lstat())==m and (want is None or pin(raw)==want))
    return raw,m


def canonical(doc):
    return (json.dumps(doc,sort_keys=True,separators=(",",":"),ensure_ascii=True,allow_nan=False)+"\n").encode()


def parse(raw):
    doc=json.loads(raw)
    need(canonical(doc)==raw)
    return doc


def owned_mutation_path(value,dir_fd,root):
    """Only private descendants; a directory FD must name our existing directory."""
    if type(value) is int:
        if dir_fd not in (-1,None) or value<3:
            return False
        try:
            p=Path(os.readlink("/proc/self/fd/"+str(value)))
        except OSError:
            return False
    elif type(value) in (str,bytes):
        p=Path(os.fsdecode(value))
        if not p.is_absolute():
            if type(dir_fd) is not int or dir_fd<3:
                return False
            try:
                base=Path(os.readlink("/proc/self/fd/"+str(dir_fd)))
                if not stat.S_ISDIR(os.fstat(dir_fd).st_mode) or not base.is_relative_to(root):
                    return False
            except OSError:
                return False
            p=base/p
        elif dir_fd not in (-1,None):
            return False
    else:
        return False
    if not p.is_absolute() or ".." in p.parts or p==root or not p.is_relative_to(root):
        return False
    try:
        actual=p.resolve(strict=False)
        return actual!=root and actual.is_relative_to(root)
    except (OSError,RuntimeError,ValueError):
        return False


def read_path_allowed(value,stage,wheel):
    if type(value) is int:
        if value<3:
            return False
        try:value=os.readlink("/proc/self/fd/"+str(value))
        except OSError:return False
    if type(value) not in (str,bytes):
        return False
    p=Path(os.fsdecode(value))
    if not p.is_absolute():p=Path.cwd()/p
    if ".." in p.parts:return False
    # Public disposable runner only. Target code and all test-created data
    # are in this exact staged root; interpreter library is separate stock.
    roots=tuple(stage/x for x in ("source","actor","inputs","out","tmp"))+(Path("/usr/lib/python3.14"),)
    exact={wheel,Path("/usr/lib/python314.zip"),Path("/dev/null")}
    if p not in exact and not any(p.is_relative_to(r) for r in roots):
        return False
    try:
        actual=p.resolve(strict=False)
        return actual in exact or any(actual.is_relative_to(r) for r in roots)
    except (OSError,ValueError,RuntimeError):
        return False


def validator_link_paths(tmp,root,src,dst,ordinal,line,mutation):
    if (type(tmp) is not PosixPath or type(root) is not PosixPath or type(src) is not PosixPath or
        type(dst) is not PosixPath or type(ordinal) is not int or not 0<=ordinal<len(VALIDATOR_LINKS) or
        type(line) is not int or type(mutation) is not str):
        return None
    expected_line,expected_mutation,source_name,dest_name,body=VALIDATOR_LINKS[ordinal]
    if (not tmp.is_absolute() or ".." in tmp.parts or root.parent!=tmp or
        re.fullmatch(r"tmp[a-z0-9_]{8}",root.name) is None or
        line!=expected_line or mutation!=expected_mutation or src!=root/source_name or dst!=root/dest_name):
        return None
    return (src,dst,body)


def validator_link_event(pending,seen,args,caller,expected_caller,wrapper,expected_wrapper):
    return (type(pending) is tuple and len(pending)==2 and type(seen) is bool and not seen and
            type(args) is tuple and len(args)==4 and type(args[0]) is str and type(args[1]) is str and
            type(args[2]) is int and type(args[3]) is int and args[2]==args[3]==-1 and
            (args[0],args[1])==pending and caller is expected_caller and wrapper is expected_wrapper)


def validator_link_marks(before,fd_after,src_after,dst_after,extent):
    if (type(extent) is not int or extent<=0 or any(type(m) is not tuple or len(m)!=9 or
            not all(type(v) is int and v>=0 for v in m) for m in (before,fd_after,src_after,dst_after))):
        return False
    return (stat.S_ISREG(before[2]) and before[5]==1 and before[6]==extent and
            fd_after==src_after==dst_after and fd_after[:5]==before[:5] and
            fd_after[5]==2 and fd_after[6]==extent and fd_after[8]==before[8])


def validator_link_controls():
    # Pure invented geometry, event and mark wires only; never perform a link.
    tmp=Path("/invented/tmp");r=tmp/"tmpab12cd34";c=0
    for i,(line,mutation,source_name,dest_name,body) in enumerate(VALIDATOR_LINKS):
        src=r/source_name;dst=r/dest_name
        need(validator_link_paths(tmp,r,src,dst,i,line,mutation)==(src,dst,body));c+=1
        for args in ((tmp,r,dst,src,i,line,mutation),(tmp,r,src,dst,i,line+1,mutation),
                     (tmp,r,src,dst,i,line,"other"),(tmp,r,src,Path("/foreign/dst"),i,line,mutation),
                     (tmp,r,src,dst,True,line,mutation),(tmp,tmp/"tmpbad",src,dst,i,line,mutation)):
            need(validator_link_paths(*args) is None);c+=1
    caller=object();wrapper=object();pending=("/invented/a","/invented/b");event=(*pending,-1,-1)
    need(validator_link_event(pending,False,event,caller,caller,wrapper,wrapper));c+=1
    for (p,s,e,x,w) in ((None,False,event,caller,wrapper),(pending,True,event,caller,wrapper),
                        (pending,False,(event[1],event[0],-1,-1),caller,wrapper),
                        (pending,False,(*pending,True,-1),caller,wrapper),
                        (pending,False,(*pending,3,-1),caller,wrapper),
                        (pending,False,event,object(),wrapper),(pending,False,event,caller,object())):
        need(not validator_link_event(p,s,e,x,caller,w,wrapper));c+=1
    m=(1,2,stat.S_IFREG|0o644,3,4,1,7,8,9)
    n=(1,2,stat.S_IFREG|0o644,3,4,2,7,10,9)
    need(validator_link_marks(m,n,n,n,7));c+=1
    for a,b,d,e in ((m,n,n,8),(m,n,n,True),(m,n,n[:-1]+(12,),7),
                    (m,n,n[:1]+(3,)+n[2:],7),(m,n,n[:5]+(3,)+n[6:],7),
                    (m[:5]+(2,)+m[6:],n,n,7),(m,n,n[:2]+(stat.S_IFLNK|0o777,)+n[3:],7)):
        need(not validator_link_marks(a,b,b,d,e));c+=1
    return c


def validator_method_code(source):
    raw,_=held(source/VALIDATOR_TEST,VALIDATOR_TEST_PIN,cap=65536)
    # Compile pinned original bytes only; the existing whole script still runs
    # once via the ordinary route. No additional target execution.
    root=compile(raw,str(source/VALIDATOR_TEST),"exec",dont_inherit=True,optimize=0)
    classes=[c for c in root.co_consts if type(c) is types.CodeType and c.co_name=="GroupedCoverageTests"]
    need(len(classes)==1)
    methods=[c for c in classes[0].co_consts if type(c) is types.CodeType and c.co_qualname==VALIDATOR_METHOD]
    need(len(methods)==1 and methods[0].co_filename==str(source/VALIDATOR_TEST))
    return methods[0]


def validator_directory_row(path,expected,allow_destination_parent_change,tmp_identity,lstat=Path.lstat,resolve=Path.resolve,require_private=False):
    m=stamp(lstat(path))
    need(type(m) is tuple and len(m)==9 and all(type(v) is int and v>=0 for v in m) and
         stat.S_ISDIR(m[2]) and m[3]==os.geteuid() and stat.S_IMODE(m[2]) in (0o700,0o755) and
         type(allow_destination_parent_change) is bool and type(require_private) is bool and
         (not require_private or stat.S_IMODE(m[2])==0o700))
    if tmp_identity is not None:
        need(type(tmp_identity) is tuple and len(tmp_identity)==5 and m[:5]==tmp_identity)
    if expected is not None:
        # Original exact mark (or only explicitly allowed destination parent
        # identity) is admitted BEFORE resolve or further contact.
        need(type(expected) is tuple and len(expected)==9 and all(type(v) is int and v>=0 for v in expected))
        need(m[:6]==expected[:6] if allow_destination_parent_change else m==expected)
    need(resolve(path,strict=True)==path and stamp(lstat(path))==m)
    return m


def validator_directory_controls():
    p=Path("/invented/tmp");m=(1,2,stat.S_IFDIR|0o700,os.geteuid(),4,2,4096,7,8)
    changed=m[:6]+(8192,9,10);wrong=m[:1]+(3,)+m[2:]
    def info(row):
        return types.SimpleNamespace(**dict(zip(("st_dev","st_ino","st_mode","st_uid","st_gid","st_nlink","st_size","st_ctime_ns","st_mtime_ns"),row,strict=True)))
    def admit(row,expected,post,identity):
        calls=[]
        def ls(path):need(path==p);calls.append("lstat");return info(row)
        def res(path,strict):need(path==p and strict is True);calls.append("resolve");return path
        got=validator_directory_row(p,expected,post,identity,ls,res)
        need(got==row and calls==["lstat","resolve","lstat"])
    admit(m,m,False,m[:5]);admit(changed,m,True,m[:5])
    for row,expected,post,identity in ((changed,m,False,m[:5]),(wrong,m,True,None),(wrong,None,False,m[:5])):
        calls=[]
        def ls(path):need(path==p);calls.append("lstat");return info(row)
        def forbidden(*args,**kwargs):raise AssertionError("directory resolve/contact after drift")
        try:validator_directory_row(p,expected,post,identity,ls,forbidden)
        except ValueError:need(calls==["lstat"])
        else:raise ValueError("directory drift admitted")
    return 5


def validator_link_dirs(tmp,root,src,dst,tmp_identity,prior=None,post_link=False):
    # Every explicit directory is positively lstat-joined root-first before
    # resolve and any deeper contact. Post-link ONLY dst.parent may change
    # size/timestamps, with exact original identity; no new directory.
    need(root.parent==tmp and src.is_relative_to(root) and dst.is_relative_to(root) and type(post_link) is bool)
    allowed={tmp,root,*src.parents,*dst.parents}
    dirs=sorted((p for p in allowed if p==tmp or p.is_relative_to(tmp)),key=lambda p:(len(p.parts),str(p)))
    need(prior is None or (type(prior) is dict and set(prior)==set(dirs)))
    need(not post_link or prior is not None)
    marks={}
    for p in dirs:
        expected=prior[p] if prior is not None else None
        m=validator_directory_row(p,expected,post_link and p==dst.parent,tmp_identity if p==tmp else None,
                                  require_private=p in (tmp,root))
        if p!=tmp:need(m[0]==marks[tmp][0])
        marks[p]=m
    need(set(marks)==set(dirs) and tmp in marks and root in marks)
    return marks

class Effects:
    """One exact staged child's Python audit tripwire, not kernel isolation."""
    def __init__(self,core,stage,wheel):
        self.core=core;self.root=stage;self.tmp=stage/"tmp";self.out=stage/"out"
        self.output=self.out/"result.json"
        self.wheel=wheel;self.output_mark=shape(self.out,0o700)
        self.hooks=(core.MemoryCustody.install.__code__,core.TraceCustody.install.__code__)
        self.adds=0;self.probes=0;self.denied=0;self.phase="RUN"
        self.link_tmp_identity=shape(self.tmp,0o700)
        self.link_slot=None;self.link_method=None;self.link_pending=None;self.link_seen=False
        self.link_original=Path.hardlink_to;self.link_wrapper=None;self.link_roots=[]

    def refuse(self):
        self.denied+=1
        raise self.core.MeasureUnknown("measured-child-external-effect")

    def private(self,value,fd=-1):
        return owned_mutation_path(value,fd,self.tmp)

    def audit(self,event,args):
        before=self.denied
        try:
            self.check(event,args)
        except BaseException:
            if self.denied==before:self.denied+=1
            raise self.core.MeasureUnknown("measured-child-external-effect") from None

    def arm_validator_links(self,source):
        need(self.phase=="RUN" and self.link_slot is None and self.link_method is None and
             self.link_pending is None and not self.link_roots and Path.hardlink_to is self.link_original and
             type(self.link_original) is types.FunctionType and self.link_original.__qualname__=="Path.hardlink_to" and
             self.link_original.__code__.co_filename=="/usr/lib/python3.14/pathlib/__init__.py" and
             self.link_original.__code__.co_names==("os","link") and
             self.link_original.__code__.co_varnames==("self","target") and
             type(source) is PosixPath and source==self.root/"source")
        self.link_method=validator_method_code(source)
        self.link_slot="ordinary-coverage-validator"
        def wrapper(dst,src):
            try:
                frame=sys._getframe(1)
                need(frame.f_code==self.link_method and frame.f_code.co_filename==self.link_method.co_filename and
                     frame.f_code.co_qualname==VALIDATOR_METHOD)
                locals_=frame.f_locals
                root=locals_.get("root");mutation=locals_.get("mutation")
                return self.fixture_link(root,src,dst,frame.f_lineno,mutation)
            except BaseException:
                # Any ambiguous native link/custody failure has no successor,
                # even if unittest would otherwise catch it.
                self.denied+=1
                unknown()
        self.link_wrapper=wrapper
        Path.hardlink_to=wrapper

    def fixture_link(self,root,src,dst,line,mutation):
        need(self.phase=="RUN" and self.link_slot=="ordinary-coverage-validator" and not self.denied and
             self.link_pending is None and not self.link_seen and Path.hardlink_to is self.link_wrapper and
             root not in self.link_roots)
        got=validator_link_paths(self.tmp,root,src,dst,len(self.link_roots),line,mutation)
        need(got is not None)
        src,dst,body=got
        dirs=validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity)
        st=src.lstat();m=stamp(st)
        need(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and
             st.st_dev==dirs[self.tmp][0] and stat.S_IMODE(st.st_mode) in (0o600,0o644) and st.st_size==len(body) and
             src.resolve(strict=True)==src and stamp(src.lstat())==m and
             validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs)==dirs)
        try:dst.lstat()
        except FileNotFoundError:pass
        else:self.refuse()
        need(validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs)==dirs)
        fd=os.open(src,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK|os.O_CLOEXEC)
        need(validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs)==dirs and
             stamp(os.fstat(fd))==m==stamp(src.lstat()) and os.pread(fd,len(body)+1,0)==body and
             os.pread(fd,len(body)+1,0)==body and not os.pread(fd,1,len(body)) and
             validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs)==dirs)
        # One original CP314.4 Path.hardlink_to call (its os.link audit fires
        # before the syscall). The only allowed event is this exact pending
        # absolute pair; no generic link capability or dirfd is granted.
        try:dst.lstat()
        except FileNotFoundError:pass
        else:self.refuse()
        need(validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs)==dirs and stamp(os.fstat(fd))==m==stamp(src.lstat()))
        self.link_pending=(str(src),str(dst))
        self.link_seen=False
        need(self.link_original(dst,src) is None and self.link_seen)
        post=validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,dirs,post_link=True)
        fm,sm,dm=stamp(os.fstat(fd)),stamp(src.lstat()),stamp(dst.lstat())
        need(validator_link_marks(m,fm,sm,dm,len(body)) and
             os.pread(fd,len(body)+1,0)==body and os.pread(fd,len(body)+1,0)==body and not os.pread(fd,1,len(body)) and
             stamp(os.fstat(fd))==fm==stamp(src.lstat())==stamp(dst.lstat()))
        need(validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,post)==post)
        os.close(fd)
        need(validator_link_dirs(self.tmp,root,src,dst,self.link_tmp_identity,post)==post and
             stamp(src.lstat())==fm==stamp(dst.lstat()))
        self.link_pending=None;self.link_seen=False;self.link_roots.append(root)

    def link_audit(self,args):
        if (self.phase!="RUN" or self.link_slot!="ordinary-coverage-validator" or self.link_wrapper is None or
            sys._getframe(4).f_code is not type(self).fixture_link.__code__ or
            not validator_link_event(self.link_pending,self.link_seen,args,sys._getframe(3).f_code,
                 self.link_original.__code__,sys._getframe(5).f_code,self.link_wrapper.__code__)):
            self.refuse()
        self.link_seen=True

    def finish_links(self,slot):
        if slot=="ordinary-coverage-validator":
            need(self.link_slot==slot and self.link_wrapper is not None and Path.hardlink_to is self.link_wrapper and
                 self.link_pending is None and not self.link_seen and not self.denied and len(self.link_roots)==2 and
                 self.link_roots[0]!=self.link_roots[1])
            for root in self.link_roots:
                try:root.lstat()
                except FileNotFoundError:pass
                else:self.refuse()
            Path.hardlink_to=self.link_original
            self.link_wrapper=None;self.link_method=None;self.link_slot=None
            need(Path.hardlink_to is self.link_original)
            return len(self.link_roots)
        need(self.link_slot is None and self.link_wrapper is None and self.link_method is None and
             self.link_pending is None and not self.link_seen and not self.link_roots and Path.hardlink_to is self.link_original)
        return 0

    def check(self,event,args):
        if event=="flitz.measure.effect_probe":
            if self.probes:self.refuse()
            self.probes+=1
        elif event=="sys.addaudithook":
            if self.adds>=len(self.hooks) or sys._getframe(2).f_code is not self.hooks[self.adds]:
                self.refuse()
            self.adds+=1
        elif event=="os.link":
            self.link_audit(args)
        elif event.startswith(("socket.","subprocess.","ctypes.dl","os.exec","os.spawn","os.posix_spawn","os.fork",
                               "os.putenv","os.unsetenv","os.chown","os.fchown","os.setuid","os.setgid")) or event in (
                               "os.system","os.kill","os.killpg","os.mkfifo","os.mknod",
                               "_thread.start_new_thread","_thread.start_joinable_thread"):
            self.refuse()
        elif event in ("sqlite3.connect","sqlite3.connect/handle") and self.adds==0:
            self.refuse()
        elif event=="open":
            if len(args)!=3 or type(args[2]) is not int:
                self.refuse()
            target,_,flags=args
            if flags&(os.O_ACCMODE|os.O_CREAT|os.O_TRUNC|os.O_APPEND):
                publication=(self.phase=="PUBLISH" and target==str(self.output) and
                             flags&(os.O_RDWR|os.O_CREAT|os.O_EXCL)==(os.O_RDWR|os.O_CREAT|os.O_EXCL) and
                             not flags&(os.O_TRUNC|os.O_APPEND))
                if not publication and (self.phase!="RUN" or not self.private(target)):
                    self.refuse()
            elif not read_path_allowed(target,self.root,self.wheel):
                self.refuse()
        elif event=="os.mkdir":
            coverage_existing_out=(self.phase=="RUN" and len(args)==3 and args[0]==str(self.out) and
                    args[1]==0o777 and args[2]==-1 and shape(self.out,0o700)==self.output_mark)
            if not coverage_existing_out and (self.phase!="RUN" or len(args)!=3 or not self.private(args[0],args[2])):
                self.refuse()
        elif event in ("os.remove","os.rmdir"):
            if self.phase!="RUN" or len(args)!=2 or not self.private(args[0],args[1]):self.refuse()
        elif event=="os.rename":
            if self.phase!="RUN" or len(args)!=4 or not self.private(args[0],args[2]) or not self.private(args[1],args[3]):
                self.refuse()
        elif event=="os.symlink":
            # The two original producer controls create links to an owned
            # absolute temporary file. No external or directory traversal target.
            if (self.phase!="RUN" or len(args)!=3 or not self.private(args[0]) or not self.private(args[1],args[2])):
                self.refuse()
        elif event=="os.chmod":
            output_fd=(self.phase=="PUBLISH" and len(args)==3 and type(args[0]) is int and args[1]==0o400 and
                       stamp(os.fstat(args[0]))==stamp(self.output.lstat()))
            if not output_fd and (self.phase!="RUN" or len(args)!=3 or not self.private(args[0],args[2])):
                self.refuse()
        elif event=="os.truncate":
            if self.phase!="RUN" or len(args)!=2 or not self.private(args[0]):self.refuse()
        elif event in ("os.utime","os.chdir"):
            # No genuine selected ordinary control needs these mutations.
            self.refuse()

    def install(self):
        sys.addaudithook(self.audit)
        sys.audit("flitz.measure.effect_probe")
        need(self.probes==1)
        need(not self.denied)

    def ready_output(self,success):
        need(type(success) is bool and not self.denied and self.adds==2 and shape(self.out,0o700)==self.output_mark and
             not list(self.tmp.iterdir()) and not list(self.out.iterdir()))
        self.phase="PUBLISH"

    def complete(self):
        need(self.phase=="PUBLISH" and not self.denied and shape(self.out,0o700)==self.output_mark and
             not list(self.tmp.iterdir()) and [p.name for p in self.out.iterdir()]==["result.json"])
        self.phase="CLOSED"


def neutral_effect_controls(core,stage,wheel):
    tmp=stage/"tmp";own=tmp/"invented.fixture"
    controls=[
        owned_mutation_path(str(own),-1,tmp),
        not owned_mutation_path(str(tmp),-1,tmp),
        not owned_mutation_path(str(stage/"source/invented.py"),-1,tmp),
        not owned_mutation_path(str(stage/"out/result.json"),-1,tmp),
        not owned_mutation_path("../outside",-1,tmp),
        not owned_mutation_path(str(tmp/"../outside"),-1,tmp),
        not owned_mutation_path(1,-1,tmp),
        read_path_allowed(str(own),stage,wheel),
        read_path_allowed(str(wheel),stage,wheel),
        read_path_allowed("/usr/lib/python3.14/invented.py",stage,wheel),
        not read_path_allowed("/etc/unreviewed",stage,wheel),
        not read_path_allowed(str(stage/"foreign"),stage,wheel),
        not read_path_allowed(2,stage,wheel),
    ]
    need(all(controls));n=len(controls)
    # Invented direct audit callbacks, no socket/subprocess/file/thread effects.
    for event,args in (("subprocess.Popen",()),("socket.connect",()),("sqlite3.connect",("foreign",)),
                       ("open",(str(stage/"source/forged"),"w",os.O_WRONLY|os.O_CREAT)),
                       ("os.symlink",(str(stage/"source/forged"),str(own),-1))):
        fake=Effects(core,stage,wheel)
        try:fake.audit(event,args)
        except core.MeasureUnknown:need(fake.denied==1);n+=1
        else:raise ValueError("invented-effect-not-refused")
    return n


def main():
    global MUTATED
    need(sys.executable=="/usr/bin/python3.14" and sys.version_info[:3]==(3,14,4) and sys.platform=="linux" and
         sys.flags.isolated==sys.flags.no_site==sys.flags.dont_write_bytecode==1 and sys.flags.optimize==0 and len(sys.argv)==6)
    stage=Path(sys.argv[1]);wheel=Path(sys.argv[2]);extent=sys.argv[3];sha=sys.argv[4];fdsp=sys.argv[5]
    need(re.fullmatch(r"[1-9][0-9]{0,5}",fdsp) is not None and int(fdsp)>=3)
    need(re.fullmatch(r"[1-9][0-9]{0,7}",extent) is not None and re.fullmatch(r"[0-9a-f]{64}",sha) is not None and
         stage.is_absolute() and stage.resolve(strict=True)==stage and wheel.name=="coverage-7.18.1-py3-none-any.whl")
    actor=stage/"actor";source=stage/"source";inputs=stage/"inputs";out=stage/"out";tmp=stage/"tmp"
    need(Path.cwd()==source and shape(actor,0o500) and shape(source,0o500) and shape(inputs,0o500) and
         shape(out,0o700) and shape(tmp,0o700) and not list(tmp.iterdir()) and not list(out.iterdir()))
    need(set(os.environ)=={"PATH","LANG","LC_ALL","HOME","TMPDIR"} and os.environ["PATH"]=="/usr/bin:/bin" and
         os.environ["LANG"]==os.environ["LC_ALL"]=="C.UTF-8" and os.environ["HOME"]==os.environ["TMPDIR"]==str(tmp))
    for key,limit in ((resource.RLIMIT_AS,(3<<30,3<<30)),(resource.RLIMIT_FSIZE,(16<<20,16<<20)),
                      (resource.RLIMIT_CPU,(180,180)),(resource.RLIMIT_CORE,(0,0)),(resource.RLIMIT_NOFILE,(256,256))):
        resource.setrlimit(key,limit)
    cpath=inputs/"context.json";cr,cm=held(cpath,cap=2*1024*1024)
    need(pin(cr)[:2]==[int(extent),sha]);context=parse(cr)
    need(type(context) is dict and set(context)=={"schema","mode","event","slot","actors","inputs","wheel_pin4"} and
         context["schema"]=="flitz-hosted-CP3144-measured-child-context-v1" and context["mode"] in ("NEUTRAL","ROUTE") and
         sorted(context["actors"])==list(ACTORS))
    MUTATED=True
    mode="VALIDATOR" if context["mode"]=="ROUTE" and context["slot"]=="ordinary-coverage-validator" else context["mode"]
    progress=Progress(int(fdsp),mode);progress.emit("A")
    expected_inputs=[] if context["mode"]=="NEUTRAL" else list(INPUTS)
    need(sorted(context["inputs"])==expected_inputs and
         sorted(p.name for p in inputs.iterdir())==sorted(["context.json",*expected_inputs]) and
         sorted(p.name for p in actor.iterdir())==list(ACTORS))
    ars={n:held(actor/n,context["actors"][n]) for n in ACTORS}
    irs={n:held(inputs/n,context["inputs"][n]) for n in expected_inputs}
    wr=held(wheel,context["wheel_pin4"],cap=1024*1024)
    names={n[:-3] for n in ACTORS}
    need(names.isdisjoint(sys.modules) and not any(n=="coverage" or n.startswith("coverage.") for n in sys.modules))
    need(str(Path(__file__).resolve(strict=True))==str(actor/"flitz_ram_hosted_measured_child_entry.py"))
    sys.path.insert(0,str(actor))
    module_names=tuple(n[:-3] for n in ACTORS if n!="flitz_ram_hosted_measured_child_entry.py")
    mods={n:importlib.import_module(n) for n in module_names}
    need(all(type(m) is types.ModuleType and m.__file__==str(actor/(n+".py")) for n,m in mods.items()))
    normal=mods["flitz_python_hosted_normalized_union"];core=mods["flitz_python_measured_existing"]
    analyser=mods["flitz_python_static_analyzer"];ledger=mods["flitz_python_unittest_ledger"]
    adapter=mods["flitz_ram_hosted_measured_authority"];runtime=mods["flitz_ram_hosted_measured_runtime"]
    analyser.ROOT=source;analyser.WHEEL=wheel
    need(context["wheel_pin4"]==normal.WHEEL_PIN4 and normal.pin4(wr[0])==normal.WHEEL_PIN4)
    progress.emit("B")
    fixture_controls=validator_link_controls()+validator_directory_controls();need(fixture_controls==35)
    pure_effect_controls=neutral_effect_controls(core,stage,wheel) if context["mode"]=="NEUTRAL" else 0
    need(pure_effect_controls==(18 if context["mode"]=="NEUTRAL" else 0))
    MUTATED=True
    effects=Effects(core,stage,wheel);effects.install()
    sys.path.insert(0,str(wheel));package=importlib.import_module("coverage")
    need(package.__file__==str(wheel)+"/coverage/__init__.py" and package.__version__=="7.18.1")
    progress.emit("C")
    if context["mode"]=="NEUTRAL":
        need(context["slot"] is None)
        raw=runtime.runtime_neutral(normal,core,adapter,analyser,ledger,package,source,wheel,out,
                                    context["event"],context["actors"]["flitz_ram_hosted_measured_runtime.py"],progress.emit)
        result=parse(raw);need(result["schema"]==adapter.NEUTRAL)
        code=0
    else:
        data={n:v[0] for n,v in irs.items()}
        admission=adapter.admit(normal,data["template.json"],context["inputs"]["template.json"],data["workflow.raw"],
            context["event"],data["coverage.receipt.json"],data["authority.json"],data["baseline.json"],data["coverage.lcov"],
            context["inputs"]["coverage.receipt.json"],data["runtime.json"],context["inputs"]["runtime.json"],
            data["neutral.json"],context["actors"]["flitz_ram_hosted_measured_runtime.py"])
        need(context["slot"] in adapter.DIRECT)
        if context["slot"]=="ordinary-coverage-validator":effects.arm_validator_links(source)
        result=runtime.measured_route(normal,core,analyser,ledger,package,source,wheel,out,admission,context["slot"],progress.emit)
        code=result["natural_rc"];need(type(code) is int and 0<=code<=255 and code!=79)
        raw=normal.wire(result)
        progress.emit("Q")
    fixture_links=effects.finish_links(context["slot"])
    need(not effects.denied and runtime.no_trace() and Path.cwd()==source and
         fixture_links==(2 if mode=="VALIDATOR" else 0))
    if context["mode"]=="ROUTE":progress.emit("R")
    need(all(held(actor/n,context["actors"][n])==v for n,v in ars.items()) and
         all(held(inputs/n,context["inputs"][n])==v for n,v in irs.items()) and
         held(cpath)==(cr,cm) and held(wheel,context["wheel_pin4"],cap=1024*1024)==wr)
    if context["mode"]=="ROUTE":progress.emit("S")
    if code:
        # Known closed tested script failure cannot mint a compact profile.
        need(not any(out.iterdir()) and not any(tmp.iterdir()))
        progress.close(False)
        print("FLITZ_HOSTED_MEASURED_CHILD_KNOWN_HOLD natural="+str(code)+" no_profile=YES",flush=True)
        return 78
    progress.emit("L")
    effects.ready_output(True)
    analyser.write_observation(out/"result.json",raw)
    effects.complete()
    need(held(out/"result.json",pin(raw))[0]==raw and
         all(held(actor/n,context["actors"][n])==v for n,v in ars.items()) and
         held(wheel,context["wheel_pin4"],cap=1024*1024)==wr)
    progress.emit("M");progress.close(True)
    print("FLITZ_HOSTED_MEASURED_CHILD_COMPLETE bytes="+str(len(raw))+" sha256="+pin(raw)[1]+
          " memory=RETIRED trace=CLOSED no_sqlite_file=YES effects_controls="+str(pure_effect_controls)+
          " fixture_controls="+str(fixture_controls)+" fixture_links="+str(fixture_links),flush=True)
    return 0


if __name__=="__main__":
    try: result=main()
    except BaseException:
        if MUTATED:unknown()
        print("FLITZ_HOSTED_MEASURED_CHILD_PRELAUNCH_HOLD successor=NO",flush=True)
        result=78
    raise SystemExit(result)
