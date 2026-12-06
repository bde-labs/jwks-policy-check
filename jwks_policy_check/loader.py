from __future__ import annotations
import json
from typing import Any, Optional

MAX_JSON_DEPTH = 32
_PRIVATE_KEYS = ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k')

class BadInputError(Exception):
    pass

class DuplicateKeyError(Exception):
    def __init__(self, key: str, secrets: tuple[str, ...] = ()):
        self.key = key
        self.secrets = secrets
        super().__init__(key)

def parse_strict_json(text: str) -> Any:
    def check_string(s: str) -> None:
        if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
            raise BadInputError('invalid Unicode surrogate')
    check_string(text)
    depth = 0
    quoted = escaped = False
    for c in text:
        if quoted:
            if escaped:
                escaped = False
            elif c == '\\':
                escaped = True
            elif c == '"':
                quoted = False
        elif c == '"':
            quoted = True
        elif c in '[{':
            depth += 1
            if depth > MAX_JSON_DEPTH:
                raise BadInputError('JSON nesting exceeds limit')
        elif c in ']}':
            depth -= 1
    seen_secrets: list[str] = []
    def collect_strings(value: Any) -> None:
        pending = [value]
        while pending:
            item = pending.pop()
            if isinstance(item, str) and item:
                seen_secrets.append(item)
            elif isinstance(item, dict):
                pending.extend(item.values())
            elif isinstance(item, list):
                pending.extend(item)
    def pairs(items: list) -> dict:
        result = {}
        dup: Optional[str] = None
        for k, v in items:
            if k in _PRIVATE_KEYS:
                collect_strings(v)
            if dup is None and k in result:
                dup = k
            result[k] = v
        if dup is not None:
            raise DuplicateKeyError(dup, tuple(seen_secrets))
        return result
    def constant(value: str) -> None:
        raise BadInputError('invalid JSON constant')
    try:
        result = json.loads(text, object_pairs_hook=pairs, parse_constant=constant)
    except (ValueError, RecursionError) as exc:
        raise BadInputError('invalid JSON') from exc
    pending = [result]
    while pending:
        value = pending.pop()
        if isinstance(value, str):
            check_string(value)
        elif isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
        elif isinstance(value, list):
            pending.extend(value)
    return result
