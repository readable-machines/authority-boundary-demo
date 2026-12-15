#!/usr/bin/python3 -I
import json
import os

from common import has_unsafe_chars
from policy import validate_command_policy

ALLOWED_KEYS = frozenset({"action", "argv", "bind_files"})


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

    validate_command_policy(argv, bind_files)
    return action, argv, bind_files
