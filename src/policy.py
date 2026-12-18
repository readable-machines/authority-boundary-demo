#!/usr/bin/python3 -I
import os
import re

DENIED_BINARIES = frozenset({
    "sh", "bash", "dash", "zsh", "fish", "ksh", "csh", "tcsh", "ash", "busybox",
    "env", "xargs", "nohup", "setsid", "stdbuf", "timeout", "script",
    "sudo", "su", "pkexec", "doas", "eval", "exec",
})
INTERPRETER_PREFIXES = (
    "python", "perl", "ruby", "node", "nodejs", "awk", "gawk", "mawk", "nawk", "lua", "php",
)
INLINE_EXEC_FLAGS = frozenset({"-c", "-e", "-E", "-m", "--eval", "-r", "--command", "-"})


def validate_command_policy(argv: list[str], bound_paths: list[str]) -> None:
    if not argv or not os.path.isabs(argv[0]):
        raise ValueError(f"argv[0] must be an absolute path: {argv[0] if argv else ''}")

    exe = argv[0]
    base = os.path.basename(exe)
    real_base = os.path.basename(os.path.realpath(exe)) if os.path.exists(exe) else base
    if base in DENIED_BINARIES or real_base in DENIED_BINARIES:
        raise ValueError(f"shell/wrapper binary forbidden by policy: {exe}")

    if any(base.startswith(p) or real_base.startswith(p) for p in INTERPRETER_PREFIXES):
        for arg in argv[1:]:
            if (
                arg in INLINE_EXEC_FLAGS
                or arg.startswith(("-c", "-e", "-m", "--eval=", "--command="))
                or re.match(r"^-[A-Za-z]*[ceEm]", arg)
            ):
                raise ValueError(f"inline interpreter flag forbidden by policy: {arg}")
        if not bound_paths:
            raise ValueError("interpreter invocation requires at least one bound input file")
        for bf in bound_paths:
            if bf not in argv[1:]:
                raise ValueError(f"bound file {bf} must match an exact argv[1:] argument")
