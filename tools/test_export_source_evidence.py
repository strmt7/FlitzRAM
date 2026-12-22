"""In-memory checks for the tracked-source ZIP's producer-specific readback."""
from contextlib import nullcontext
import hashlib
from io import BytesIO
import unittest
from unittest.mock import patch
import zipfile

from export_source_evidence import ARCHIVE, verify_archive, write_archive


BODY = {"docs/note.txt": b"source\r\n", "empty": b"", "tool": b"neutral\n"}
ROWS = tuple(
    dict(path=name, mode="100755" if name == "tool" else "100644",
         bytes=len(data), rawSha256=hashlib.sha256(data).hexdigest())
    for name, data in BODY.items()
)


def make_zip(changes=None, order=None):
    changes = changes or {}
    stream = BytesIO()
    with zipfile.ZipFile(stream, "w") as archive:
        for name in tuple(BODY) if order is None else order:
            mode = (0o100755 if name == "tool" else 0o100644) << 16
            args = {
                "data": BODY.get(name, b"known\n"), "creator": 3,
                "mode": mode, "compression": zipfile.ZIP_STORED,
            }
            args.update(changes.get(name, {}))
            entry = zipfile.ZipInfo(name)
            entry.create_system = args["creator"]
            entry.compress_type = args["compression"]
            entry.external_attr = args["mode"]
            with archive.open(entry, "w") as member:
                entry.external_attr = args["mode"]
                member.write(args["data"])
    return stream


class ExclusiveSink:
    def __init__(self):
        self.open_calls = []
        self.stream = BytesIO()

    def __truediv__(self, name):
        if name != ARCHIVE:
            raise AssertionError
        return self

    def open(self, mode):
        self.open_calls.append(mode)
        if self.open_calls != ["x+b"]:
            raise AssertionError("expected one exclusive descriptor")
        return nullcontext(self.stream)


class ArchiveReadback(unittest.TestCase):
    def test_exact_emitter_rejoins_before_one_descriptor_hash(self):
        rows = [dict(row) for row in ROWS]
        sink = ExclusiveSink()
        with sink.stream, patch("export_source_evidence.plain_blob",
                                side_effect=lambda row: BODY[row["path"]]):
            size, digest = write_archive(sink, rows)
            raw = sink.stream.getvalue()
            self.assertEqual((size, digest), (len(raw), hashlib.sha256(raw).hexdigest()))
            self.assertEqual(sink.open_calls, ["x+b"])
            with zipfile.ZipFile(BytesIO(raw)) as archive:
                fields = [(m.filename, m.create_system, m.external_attr) for m in archive.infolist()]
                self.assertEqual(fields, [("docs/note.txt", 3, 0o100644 << 16),
                                          ("empty", 3, 0o100644 << 16),
                                          ("tool", 3, 0o100755 << 16)])

    def test_exact_roles_and_empty_file_are_admitted(self):
        with make_zip() as archive:
            verify_archive(archive, ROWS)

    def test_other_creator_mode_and_symlink_record_stay_held(self):
        for name, options in (
            ("docs/note.txt", {"creator": 0, "mode": 0}),
            ("docs/note.txt", {"mode": 0o120777 << 16}),
            ("docs/note.txt", {"mode": 0o100755 << 16}),
            ("tool", {"mode": 0o100644 << 16}),
        ):
            with self.subTest(name=name, options=options):
                with make_zip({name: options}) as archive, self.assertRaises(ValueError):
                    verify_archive(archive, ROWS)

    def test_missing_additional_duplicate_or_reordered_members_stay_held(self):
        for names in (("docs/note.txt", "empty"), (*BODY, "extra/"), tuple(reversed(BODY))):
            with self.subTest(names=names):
                with make_zip(order=names) as archive, self.assertRaises(ValueError):
                    verify_archive(archive, ROWS)
        with self.assertWarns(UserWarning):
            archive = make_zip(order=("docs/note.txt", "empty", "empty"))
        with archive, self.assertRaises(ValueError):
            verify_archive(archive, ROWS)

    def test_other_serialization_and_bad_crc_stay_held(self):
        with make_zip({"docs/note.txt": {"compression": zipfile.ZIP_DEFLATED}}) as archive:
            with self.assertRaises(ValueError):
                verify_archive(archive, ROWS)
        with make_zip() as archive:
            raw = bytearray(archive.getvalue())
        off = raw.index(BODY["docs/note.txt"])
        raw[off] ^= 1
        with BytesIO(raw) as corrupted, self.assertRaises(zipfile.BadZipFile):
            verify_archive(corrupted, ROWS)

    def test_same_size_substitution_and_size_mismatch_stay_held(self):
        for body in (b"tamper\r\n", b"different size\n"):
            with self.subTest(body=body):
                with make_zip({"docs/note.txt": {"data": body}}) as archive:
                    with self.assertRaises(ValueError):
                        verify_archive(archive, ROWS)

    def test_failed_readback_does_not_issue_digest(self):
        rows = [dict(row) for row in ROWS]
        sink = ExclusiveSink()
        with sink.stream, patch("export_source_evidence.plain_blob",
                                side_effect=lambda row: BODY[row["path"]]):
            with patch("export_source_evidence.verify_archive", side_effect=ValueError):
                with patch("export_source_evidence.hashlib.file_digest") as digest:
                    with self.assertRaises(ValueError):
                        write_archive(sink, rows)
                    digest.assert_not_called()


if __name__ == "__main__":
    unittest.main()
