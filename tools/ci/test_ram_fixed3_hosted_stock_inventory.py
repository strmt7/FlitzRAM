"""Synthetic fixed-role, alias, digest and close-ledger controls only."""

from dataclasses import replace
import errno
import hashlib
import stat
import unittest
from unittest.mock import patch

import ram_fixed3_hosted_stock_inventory as m


class Inventory(unittest.TestCase):
    def refusal(self, reason, fn, *args):
        with self.assertRaises(m.Hold) as captured:
            fn(*args)
        self.assertEqual(str(captured.exception), reason)

    def test_exact_roster(self):
        self.assertEqual(len(m.ROLES), 30)
        self.assertEqual(len({x.entry for x in m.ROLES}), 30)
        self.assertEqual(sum(r.directory for r in m.ROLES), 4)
        self.assertEqual(sum(r.executable for r in m.ROLES), 18)
        self.assertEqual(sum(r.expected_sha is not None for r in m.ROLES), 2)
        for role in m.ROLES:
            self.assertIs(m.fixed_role(role), role)
        self.assertEqual(m.ROLES[0].entry, "/usr/local/bin/cmake")
        self.assertEqual(m.ROLES[3].entry, "/usr/lib/llvm-22/bin/clang++")
        self.assertEqual(m.ROLES[4].entry, "/usr/bin/clang++-22")
        self.assertEqual(m.ROLES[18].entry, "/usr/local/doc/cmake-4.5/LICENSE.rst")
        self.assertEqual(m.ROLES[-1].entry, "/usr/lib/llvm-22/lib/clang/22/include")

    def test_alias_exact_closed(self):
        allowed = ("/usr/bin/clang++-22", "/usr/lib/llvm-22/bin/clang++",
                   "/usr/lib/llvm-22/bin/clang", "/usr/lib/llvm-22/bin/clang-22")
        self.assertEqual(m.alias_target(allowed[0], "../lib/llvm-22/bin/clang++",
                                        allowed, (allowed[0],)), allowed[1])
        self.assertEqual(m.alias_target(allowed[1], "clang", allowed, (allowed[0], allowed[1])),
                         allowed[2])
        self.assertEqual(m.alias_target(allowed[2], allowed[3], allowed, allowed[:3]), allowed[3])
        self.assertEqual(m.alias_target("/bin", "usr/bin", ("/usr/bin",), ("/bin",)),
                         "/usr/bin")
        controls = [
            (allowed[0], "", allowed, (), "ALIAS_SYNTAX"),
            (allowed[0], "bad path", allowed, (), "ALIAS_SYNTAX"),
            (allowed[0], "../lib//llvm-22/bin/clang++", allowed, (), "ALIAS_SYNTAX"),
            (allowed[0], "../lib/llvm-22/bin/clang++/", allowed, (), "ALIAS_SYNTAX"),
            (allowed[0], "/tmp/foreign", allowed, (), "ALIAS_FOREIGN"),
            (allowed[0], "../../outside/clang", allowed, (), "ALIAS_FOREIGN"),
            (allowed[0], "../lib/llvm-22/bin/clang", allowed, (allowed[2],), "ALIAS_CYCLE"),
            (allowed[0], "../lib/llvm-22/bin/clang", allowed,
             tuple("/x" + str(i) for i in range(5)), "ALIAS_CYCLE"),
        ]
        for number, (a, b, c, d, reason) in enumerate(controls):
            with self.subTest(number=number):
                self.refusal(reason, m.alias_target, a, b, c, d)

    def test_role_schema_and_geometry(self):
        role = m.ROLES[0]
        bad = [
            object(), replace(role, entry="/"), replace(role, entry="/usr/../bin/cmake"),
            replace(role, alternatives=["/private/cmake"]),
            replace(role, alternatives=(role.entry,)),
            replace(role, cap=True), replace(role, cap=0), replace(role, cap=257*m.MIB),
            replace(role, executable=1), replace(role, directory=True),
            replace(role, expected_sha="0" * 63),
            replace(m.ROLES[-1], cap=1),
        ]
        for number, r in enumerate(bad):
            with self.subTest(number=number):
                self.refusal("ROLE_SCHEMA", m.fixed_role, r)

    def test_protected_marks(self):
        directory = (1, 2, stat.S_IFDIR | 0o755, 0, 0, 2, 4096, 9, 8)
        file = (1, 3, stat.S_IFREG | 0o555, 0, 0, 1, 123, 9, 8)
        self.assertIsNone(m.protected(directory, "dir"))
        self.assertIsNone(m.protected(file, "file", True))
        def update(mark, index, value):
            a = list(mark);a[index] = value;return tuple(a)
        for mark, kind, execute, reason in [
            (update(directory,3,1001),"dir",False,"STOCK_OWNER"),
            (update(directory,4,1001),"dir",False,"STOCK_OWNER"),
            (update(directory,2,stat.S_IFDIR|0o775),"dir",False,"STOCK_OWNER"),
            (update(directory,2,stat.S_IFDIR|0o644),"dir",False,"STOCK_DIRECTORY"),
            (update(file,2,stat.S_IFIFO|0o444),"file",False,"STOCK_FILE"),
            (update(file,2,stat.S_IFREG|0o444),"file",True,"STOCK_FILE"),
            (update(file,6,0),"file",False,"STOCK_FILE"),
            (update(file,5,0),"file",False,"STOCK_FILE"),
        ]:
            self.refusal(reason,m.protected,mark,kind,execute)


    def test_owner_failure_closed_classes(self):
        directory = (1, 2, stat.S_IFDIR | 0o775, 1001, 1002, 2, 4096, 9, 8)
        file = (1, 3, stat.S_IFREG | 0o557, 0, 1001, 1, 123, 9, 8)
        with patch.object(m.os, "geteuid", return_value=1001), \
             patch.object(m.os, "getegid", return_value=1002):
            for mark, kind, expected in (
                (directory, "dir", {"expected_kind": "DIR", "observed_kind": "DIR",
                  "uid_class": "EFFECTIVE", "gid_class": "EFFECTIVE",
                  "group_writable": True, "other_writable": False, "acl_observed": False}),
                (file, "file", {"expected_kind": "FILE", "observed_kind": "FILE",
                  "uid_class": "ROOT", "gid_class": "OTHER",
                  "group_writable": False, "other_writable": True, "acl_observed": False}),
            ):
                with self.assertRaises(m.Hold) as captured:
                    m.protected(mark, kind)
                self.assertEqual(str(captured.exception), "STOCK_OWNER")
                self.assertEqual(captured.exception.owner_detail, expected)
        self.assertEqual(m.failure_context("DIR_PROTECT", 4), {"phase": "DIR_PROTECT", "level": 4})
        self.assertEqual(m.failure_context("private raw", 257), {"phase": "OTHER", "level": -1})
        self.assertEqual(m.failure_context("FILE_LOOKUP", True), {"phase": "FILE_LOOKUP", "level": -1})

    def test_failure_diagnostic_os_fixed_phase(self):
        ledger = m.Ledger()
        with patch.object(m.os, "lstat", side_effect=OSError(errno.ENOENT, "private")):
            with self.assertRaises(OSError) as captured:
                ledger.directory("/")
        self.assertEqual(m.failure_context(ledger.failure_phase, ledger.failure_level),
                         {"phase": "DIR_STAT", "level": 0})
        self.assertEqual(m.os_failure(captured.exception.errno), "ENOENT")
        self.assertEqual(m.os_failure(errno.ENOTDIR), "ENOTDIR")
        self.assertEqual(m.os_failure(errno.EACCES), "EACCES")
        for value in (None, True, 999999, "private"):
            self.assertEqual(m.os_failure(value), "OTHER")
        # No real host path lookup or open; distinguish the exact fixed leaf
        # lookup from its directory traversal even on a refused OS call.
        for role in m.ROLES[18:20]:
            isolated = m.Ledger()
            with patch.object(isolated, "directory", return_value=10), \
                 patch.object(m.os, "stat", side_effect=OSError(errno.ENOENT, "private")):
                with self.assertRaises(OSError):
                    isolated.observe(role)
            self.assertEqual(m.failure_context(isolated.failure_phase, isolated.failure_level),
                             {"phase": "FILE_LOOKUP", "level": role.entry.count("/")})
            self.assertEqual(isolated.slots, [])
            self.assertFalse(isolated.acquire_unknown)

    def test_acl_and_digest_bounds(self):
        self.assertTrue(m.absent_acl(errno.ENODATA))
        self.assertFalse(m.absent_acl(errno.ENOTSUP))
        self.assertFalse(m.absent_acl(True))
        with patch.object(m.os, "getxattr", side_effect=OSError(errno.ENODATA, "")):
            self.assertIsNone(m.no_acl(8))
        with patch.object(m.os, "getxattr", side_effect=OSError(errno.EACCES, "")):
            self.refusal("STOCK_ACL_UNKNOWN",m.no_acl,8)
        with patch.object(m.os, "getxattr", return_value=b"acl"):
            self.refusal("STOCK_ACL_PRESENT",m.no_acl,8)
        with patch.object(m.os, "read", side_effect=[b"ab",b"c",b""]) as read:
            self.assertEqual(m.hash_body(8,3),hashlib.sha256(b"abc").hexdigest())
            self.assertEqual([x.args for x in read.call_args_list],[(8,3),(8,1),(8,1)])
        with patch.object(m.os, "read", side_effect=[b""]) as read:
            self.refusal("STOCK_EOF",m.hash_body,8,1)
            self.assertEqual(read.call_count,1)
        with patch.object(m.os, "read", side_effect=[b"a",b"x"]):
            self.refusal("STOCK_EOF",m.hash_body,8,1)
        for extent in (0,-1,True,256*m.MIB+1):
            self.refusal("STOCK_BODY_CAP",m.hash_body,8,extent)

    def test_close_ledger_attempts_all(self):
        owner=m.Ledger()
        with patch.object(m.os,"open",side_effect=[10,11,12,OSError(errno.EACCES,"")]) as opened:
            for fd in (10,11,12):
                self.assertEqual(owner.open("synthetic",0),fd)
            with self.assertRaises(OSError):
                owner.open("synthetic",0)
            self.assertTrue(owner.acquire_unknown)
            self.refusal("STOCK_ACQUIRE_UNKNOWN",owner.open,"successor",0)
            self.refusal("STOCK_ACQUIRE_UNKNOWN",owner.observe,m.ROLES[0])
            self.refusal("STOCK_ACQUIRE_UNKNOWN",owner.repeat)
            self.assertEqual(opened.call_count,4)
        self.assertEqual(owner.slots,[[10],[11],[12],[None]])
        with patch.object(m.os,"close",side_effect=[OSError(errno.EINTR,""),None,None]) as close:
            with patch.object(m.os,"fstat",side_effect=OSError(errno.EBADF,"")):
                with patch.object(m.os,"lstat") as named:
                    owner.retire()
                    named.assert_not_called()
        self.assertEqual([x.args for x in close.call_args_list],[(12,),(11,),(10,)])
        self.assertEqual(owner.slots,[[None],[None],[None],[None]])
        self.assertFalse(owner.close_known)
        self.assertFalse(owner.post_known)
        # Repeated cleanup never closes an already attempted descriptor.
        with patch.object(m.os,"close") as close:
            owner.retire()
            close.assert_not_called()
        self.assertFalse(owner.close_known)
        self.assertFalse(owner.post_known)

        duplicate=m.Ledger()
        with patch.object(m.os,"open",side_effect=[13,13]) as opened:
            self.assertEqual(duplicate.open("first",0),13)
            self.refusal("STOCK_ACQUIRE_UNKNOWN",duplicate.open,"duplicate",0)
            self.assertEqual(opened.call_count,2)
        self.assertEqual(duplicate.slots,[[13],[None]])
        with patch.object(m.os,"close") as close:
            with patch.object(m.os,"fstat",side_effect=OSError(errno.EBADF,"")):
                duplicate.retire()
        close.assert_called_once_with(13)
        self.assertFalse(duplicate.close_known)
        self.assertFalse(duplicate.post_known)
        for fd in (True,-1,None):
            invalid=m.Ledger()
            with patch.object(m.os,"open",return_value=fd):
                self.refusal("STOCK_ACQUIRE_UNKNOWN",invalid.open,"invalid",0)
            with patch.object(m.os,"close") as close:
                invalid.retire()
                close.assert_not_called()
            self.assertFalse(invalid.close_known)
            self.assertFalse(invalid.post_known)

        known=m.Ledger()
        with patch.object(m.os,"open",side_effect=[14,15]):
            self.assertEqual(known.open("valid",0),14)
            self.assertEqual(known.open("valid",0),15)
        self.assertFalse(known.acquire_unknown)
        with patch.object(m.os,"close") as close:
            with patch.object(m.os,"fstat",side_effect=OSError(errno.EBADF,"")):
                known.retire()
        self.assertEqual([x.args for x in close.call_args_list],[(15,),(14,)])
        self.assertTrue(known.close_known)
        self.assertTrue(known.post_known)

        late=m.Ledger()
        with patch.object(m.os,"open",return_value=16):
            self.assertEqual(late.open("valid",0),16)
        with patch.object(m.os,"close",side_effect=KeyboardInterrupt):
            late.retire()
        self.assertFalse(late.acquire_unknown)
        self.assertFalse(late.close_known)
        self.assertFalse(late.post_known)

        # A failed acquisition in the real inventory loop is terminal for
        # subsequent role reads and final repeat, without reading any host.
        symlink=(1,2,stat.S_IFLNK|0o777,0,0,1,7,9,8)
        def unknown(owner, _role):
            owner.acquire_unknown=True
            raise OSError(errno.EACCES,"")
        with patch.object(m,"exact_host"), patch.object(m.os,"lstat"), \
             patch.object(m,"mark",return_value=symlink), \
             patch.object(m.os,"readlink",return_value="usr/bin"), \
             patch.object(m.Ledger,"observe",autospec=True,side_effect=unknown) as observe, \
             patch.object(m.Ledger,"repeat",autospec=True) as repeat:
            result=m.inventory()
        self.assertEqual(observe.call_count,1)
        repeat.assert_not_called()
        self.assertEqual(result["rows"],[{"ordinal":0,"state":"HOLD","reason":"STOCK_OS",
                                         "diagnostic":{"phase":"ROLE_BEGIN","level":-1,
                                                       "os_class":"EACCES"}}])
        self.assertFalse(result["known_acquire"])
        self.assertFalse(result["known_close"])
        self.assertFalse(result["known_postclose"])
        self.assertFalse(result["complete_observation"])


if __name__=="__main__":
    unittest.main()
