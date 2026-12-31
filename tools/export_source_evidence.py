"""Export the tracked source files of one already-verified GitHub push/dispatch."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
import zipfile


REPOSITORY = "strmt7/FlitzRAM"
WORKFLOW = ".github/workflows/source-evidence.yml"
ARCHIVE = "flitzram-source.zip"
HEX = rb"[0-9a-f]{40}"
MAX_ENTRIES = 1024
MAX_BLOB = 1_048_576
MAX_SOURCE = 33_554_432
MAX_LISTING = 262_144
FILE_ZIP_MODES = {"100644": 0o100644 << 16, "100755": 0o100755 << 16}
COMPONENT = re.compile(r"[A-Za-z0-9_.-]{1,100}\Z")
DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])\Z", re.I)


def require(condition):
    if not condition:
        raise ValueError


def git(limit, *args):
    with subprocess.Popen(
        ["git", *args], stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
    ) as process:
        try:
            result = process.stdout.read(limit + 1)
            require(len(result) <= limit and process.wait(timeout=15) == 0)
            return result
        finally:
            if process.poll() is None:
                process.kill()
                process.wait(timeout=15)


def safe_path(raw):
    path = raw.decode("ascii")
    require(len(path) <= 180)
    for part in path.split("/"):
        require(COMPONENT.fullmatch(part) is not None
                and not part.endswith(".")
                and part.lower() != ".git"
                and DEVICE.fullmatch(part.split(".")[0]) is None)
    return path


def parse_tree(data):
    require(data.endswith(b"\0"))
    lines = data[:-1].split(b"\0")
    require(0 < len(lines) <= MAX_ENTRIES)
    paths = {}
    files = []
    directories = []
    source_bytes = 0
    for line in lines:
        match = re.fullmatch(
            rb"(040000|100644|100755) (tree|blob) (" + HEX
            + rb") +(-|0|[1-9][0-9]{0,6})\t([^\0]+)", line,
        )
        require(match is not None)
        mode, kind, oid, width, raw_path = match.groups()
        path = safe_path(raw_path)
        require(path.lower() not in paths)
        is_dir = mode == b"040000"
        require(is_dir == (kind == b"tree") == (width == b"-"))
        paths[path.lower()] = (path, is_dir)
        row = {"path": path, "mode": mode.decode(), "gitObject": oid.decode()}
        if is_dir:
            directories.append(row)
        else:
            size = int(width)
            require(size <= MAX_BLOB)
            source_bytes += size
            require(source_bytes <= MAX_SOURCE)
            files.append({**row, "bytes": size})
    for path, _ in paths.values():
        parent, sep, _ = path.rpartition("/")
        if sep:
            require(paths.get(parent.lower()) == (parent, True))
    require(files)
    return sorted(files, key=lambda row: row["path"]), sorted(
        directories, key=lambda row: row["path"]
    ), source_bytes


def plain_blob(row):
    size = row["bytes"]
    blob = git(size, "cat-file", "blob", row["gitObject"])
    require(len(blob) == size)
    prefix = f"blob {size}".encode("ascii") + b"\0"
    require(hashlib.sha1(prefix + blob, usedforsecurity=False).hexdigest() == row["gitObject"])
    require(not blob.startswith(b"version https://git-lfs.github.com/spec/v1"))
    return blob


def verify_archive(stream, rows):
    stream.seek(0)
    with zipfile.ZipFile(stream, "r") as archive:
        entries = archive.infolist()
        require(len(entries) == len(rows))
        for entry, row in zip(entries, rows, strict=True):
            size = row["bytes"]
            require(entry.filename == row["path"] and not entry.is_dir()
                    and entry.create_system == 3
                    and entry.external_attr == FILE_ZIP_MODES.get(row["mode"])
                    and entry.compress_type == zipfile.ZIP_STORED and entry.flag_bits == 0
                    and entry.file_size == entry.compress_size == size)
            with archive.open(entry) as member:
                data = member.read(size + 1)
            require(len(data) == size and hashlib.sha256(data).hexdigest() == row["rawSha256"])


def write_archive(stage, rows):
    # Use one exclusively created file for ZIP generation, readback and hashing.
    with (stage / ARCHIVE).open("x+b") as stream:
        with zipfile.ZipFile(stream, "w", allowZip64=False) as archive:
            for row in rows:
                body = plain_blob(row)
                info = zipfile.ZipInfo(row["path"], date_time=(1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = FILE_ZIP_MODES[row["mode"]]
                archive.writestr(info, body, compress_type=zipfile.ZIP_STORED)
                row["rawSha256"] = hashlib.sha256(body).hexdigest()
        archive_bytes = stream.seek(0, os.SEEK_END)
        verify_archive(stream, rows)
        stream.seek(0)
        return archive_bytes, hashlib.file_digest(stream, "sha256").hexdigest()


def write_new(stage, name, data):
    with (stage / name).open("xb") as target:
        target.write(data)


def main():
    commit = os.environ["GITHUB_SHA"]
    event = os.environ["GITHUB_EVENT_NAME"]
    run_id = os.environ["GITHUB_RUN_ID"]
    attempt = os.environ["GITHUB_RUN_ATTEMPT"]
    require(re.fullmatch(HEX, commit.encode("ascii")) is not None)
    require(event in {"push", "workflow_dispatch"})
    require(os.environ["GITHUB_REF"] == "refs/heads/main")
    require(os.environ["GITHUB_REPOSITORY"] == REPOSITORY)
    require(os.environ["GITHUB_WORKFLOW_SHA"] == commit)
    require(all(re.fullmatch(r"[1-9][0-9]{0,19}", part) for part in (run_id, attempt)))
    require(git(41, "rev-parse", "--verify", "HEAD") == (commit + "\n").encode())
    require(git(5, "rev-parse", "--show-object-format") == b"sha1\n")
    root_tree = git(41, "rev-parse", "--verify", commit + "^{tree}")
    require(re.fullmatch(HEX + rb"\n", root_tree) is not None)
    listing = git(MAX_LISTING, "ls-tree", "-r", "-t", "-z", "-l", "--full-tree", commit)
    files, directories, source_bytes = parse_tree(listing)
    workflow_rows = [row for row in files if row["path"] == WORKFLOW]
    require(len(workflow_rows) == 1 and workflow_rows[0]["mode"] == "100644")

    stage = Path(tempfile.mkdtemp(prefix="flitzram-source-", dir=os.environ["RUNNER_TEMP"]))
    archive_bytes, archive_sha = write_archive(stage, files)
    manifest = {
        "schema": "flitzram-tracked-source-evidence-v1",
        "repository": REPOSITORY,
        "event": event,
        "ref": "refs/heads/main",
        "commit": commit,
        "tree": root_tree.decode("ascii").strip(),
        "objectFormat": "sha1",
        "runId": run_id,
        "runAttempt": int(attempt),
        "workflow": WORKFLOW,
        "workflowBlob": workflow_rows[0]["gitObject"],
        "fileCount": len(files),
        "sourceBytes": source_bytes,
        "archive": {"name": ARCHIVE, "bytes": archive_bytes, "sha256": archive_sha},
        "files": files,
        "directories": directories,
    }
    write_new(stage, "source-identity.json",
              (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode("ascii"))
    write_new(stage, "source-sha256.txt", f"{archive_sha}  {ARCHIVE}\n".encode("ascii"))
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as outputs:
        outputs.write(f"directory={stage}\n")
    print(f"Prepared {len(files)} tracked files ({source_bytes} source bytes); no build or test ran.")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, subprocess.SubprocessError,
            zipfile.BadZipFile, zipfile.LargeZipFile):
        raise SystemExit("Refusing source evidence: checkout or tracked object did not qualify.")
