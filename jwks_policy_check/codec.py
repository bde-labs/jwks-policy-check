from __future__ import annotations
import base64
import binascii
import re
from typing import Any, Optional

def decode_base64url(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value) or len(value) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    except (ValueError, binascii.Error):
        return None
    return raw if base64.urlsafe_b64encode(raw).rstrip(b'=').decode('ascii') == value else None

def decode_base64url_uint(value: Any) -> tuple:
    raw = decode_base64url(value)
    if raw is None:
        return None, 'invalid_base64url'
    if len(raw) > 1 and raw[0] == 0:
        return None, 'leading_zero'
    return raw, None

def decode_standard_base64(value: Any) -> Optional[bytes]:
    if not isinstance(value, str) or len(value) % 4 or not re.fullmatch(r'[A-Za-z0-9+/]+={0,2}', value):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    return raw if raw and base64.b64encode(raw).decode('ascii') == value else None

def validate_https_uri(value: Any) -> bool:
    if not isinstance(value, str) or not re.fullmatch(r"https://[A-Za-z0-9\-._~:/?#\[\]@!$&'()*+,;=%]+", value) or re.search(r'%(?![0-9A-Fa-f]{2})', value):
        return False
    authority = re.split(r'[/?#]', value[8:], maxsplit=1)[0]
    if '@' in authority:
        user, authority = authority.split('@', 1)
        if not user or '@' in authority:
            return False
    if authority.startswith('['):
        match = re.fullmatch(r'\[([0-9A-Fa-f:.]+)\](?::([0-9]{1,5}))?', authority)
        if not match or ':' not in match.group(1):
            return False
        port = match.group(2)
    else:
        match = re.fullmatch(r'([A-Za-z0-9\-._~%]+)(?::([0-9]{1,5}))?', authority)
        if not match:
            return False
        port = match.group(2)
    return port is None or 1 <= int(port) <= 65535
