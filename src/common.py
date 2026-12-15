#!/usr/bin/python3 -I
import datetime
import fcntl
import hashlib
import json
import os
import secrets
import stat
from pathlib import Path

BIDI_CHARS = set("\u200e\u200f\u061c\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")


def utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def fmt_utc(dt: datetime.datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_utc(s: str) -> datetime.datetime:
    return datetime.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.timezone.utc)


def is_hex(s: object, length: int) -> bool:
    return isinstance(s, str) and len(s) == length and all(c in "0123456789abcdef" for c in s)


def has_unsafe_chars(s: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in BIDI_CHARS for ch in s)


def write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    off = 0
    while off < len(data):
        n = os.write(fd, view[off:])
        if n <= 0:
            raise OSError("short write")
        off += n


def fsync_dir(path: Path) -> None:
    fd = os.open(str(path), os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_regular_bounded(path: Path, max_bytes: int) -> tuple[bytes, int]:
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path}")
        chunks = []
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"file grew beyond {max_bytes} bytes: {path}")
            chunks.append(buf)
        return b"".join(chunks), stat.S_IMODE(st.st_mode)
    finally:
        os.close(fd)


def open_and_hash_regular(path: Path, max_bytes: int) -> tuple[int, str, int]:
    fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} bytes: {path}")
        h = hashlib.sha256()
        total = 0
        while True:
            buf = os.read(fd, 65536)
            if not buf:
                break
            total += len(buf)
            if total > max_bytes:
                raise ValueError(f"file grew beyond {max_bytes} bytes: {path}")
            h.update(buf)
        return fd, h.hexdigest(), stat.S_IMODE(st.st_mode)
    except Exception:
        os.close(fd)
        raise


def atomic_create_excl(path: Path, data: bytes, mode: int = 0o600) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        write_all(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    fsync_dir(path.parent)


def atomic_replace(path: Path, data: bytes, mode: int = 0o600) -> None:
    tmp_path = path.parent / f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    try:
        write_all(fd, data)
        os.fsync(fd)
    except Exception:
        os.close(fd)
        try:
            os.unlink(str(tmp_path))
        except OSError:
            pass
        raise
    else:
        os.close(fd)
    os.replace(str(tmp_path), str(path))
    fsync_dir(path.parent)


def parse_json_no_dups(raw: bytes) -> dict:
    def no_dups(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dups)
    if not isinstance(doc, dict):
        raise ValueError("JSON root must be object")
    return doc


def append_chained_jsonl(directory: Path, file_name: str, lock_name: str, entry_body: dict) -> str:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = directory / lock_name
    log_path = directory / file_name
    lfd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    try:
        fcntl.flock(lfd, fcntl.LOCK_EX)
        seq = 1
        prev_hash = "0" * 64
        if log_path.is_file():
            lines = [ln for ln in log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                last = json.loads(lines[-1])
                seq = int(last["seq"]) + 1
                prev_hash = str(last["entry_hash"])
        rec = dict(entry_body)
        rec["seq"] = seq
        rec["prev_hash"] = prev_hash
        rec["timestamp_utc"] = fmt_utc(utc_now())
        canonical = json.dumps(rec, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry_hash = hashlib.sha256(canonical).hexdigest()
        rec["entry_hash"] = entry_hash
        line = (json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
        fd = os.open(str(log_path), os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        try:
            write_all(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        fsync_dir(directory)
        return entry_hash
    finally:
        fcntl.flock(lfd, fcntl.LOCK_UN)
        os.close(lfd)
