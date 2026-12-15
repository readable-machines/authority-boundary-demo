#!/usr/bin/python3 -I
import json
import os
import re

ALLOWED_KEYS = frozenset({"action", "argv", "bind_files"})
BIDI_CHARS = set("\u200e\u200f\u061c\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
DENIED_BINARIES = frozenset({
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "ash", "busybox",
    "env", "xargs", "nohup", "setsid", "stdbuf", "timeout", "script",
    "sudo", "su", "pkexec", "doas", "eval", "exec",
})
INTERPRETER_PREFIXES = ("python", "perl", "ruby", "node", "nodejs", "awk", "gawk", "mawk", "nawk", "lua", "php")
INLINE_EXEC_FLAGS = frozenset({"-c", "-e", "-E", "--eval", "-r", "--command", "-"})


def has_unsafe_chars(text: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch in BIDI_CHARS for ch in text)


def validate_proposal_json(raw_text: str) -> tuple[str, list[str], list[str]]:
    def no_dups(pairs: list[tuple[str, object]]) -> dict[str, object]:
        obj: dict[str, object] = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k}")
            obj[k] = v
        return obj

    doc = json.loads(raw_text.strip(), object_pairs_hook=no_dups)
    if not isinstance(doc, dict) or set(doc.keys()) != ALLOWED_KEYS:
        raise ValueError("proposal JSON must contain exactly {action, argv, bind_files}")

    action = doc["action"]
    argv = doc["argv"]
    bind_files = doc["bind_files"]

    if not isinstance(action, str) or not action or len(action) > 256 or has_unsafe_chars(action):
        raise ValueError("invalid action string")
    if not isinstance(argv, list) or not argv or not all(isinstance(x, str) and x and not has_unsafe_chars(x) for x in argv):
        raise ValueError("invalid argv array")
    if not isinstance(bind_files, list) or not all(isinstance(x, str) and os.path.isabs(x) and not has_unsafe_chars(x) for x in bind_files):
        raise ValueError("bind_files must contain absolute paths only")

    exe = argv[0]
    if not os.path.isabs(exe):
        raise ValueError(f"argv[0] must be an absolute path: {exe}")

    base = os.path.basename(exe)
    real_base = os.path.basename(os.path.realpath(exe)) if os.path.exists(exe) else base
    if base in DENIED_BINARIES or real_base in DENIED_BINARIES:
        raise ValueError(f"shell/wrapper binary forbidden at Plane A->B seam: {exe}")

    if any(base.startswith(p) or real_base.startswith(p) for p in INTERPRETER_PREFIXES):
        for arg in argv[1:]:
            if (
                arg in INLINE_EXEC_FLAGS
                or arg.startswith(("-c", "-e", "--eval=", "--command="))
                or re.match(r"^-[A-Za-z]*[ceE]", arg)
            ):
                raise ValueError(f"inline interpreter flag forbidden at Plane A->B seam: {arg}")
        if not bind_files:
            raise ValueError("interpreter invocation requires at least one explicit --bind-file")
        for bf in bind_files:
            if bf not in argv[1:]:
                raise ValueError(f"bound file {bf} must match an exact argv argument")

    return action, argv, bind_files
