from __future__ import annotations
import base64
import hashlib
import json
from collections import Counter
from typing import Any, Optional
from .codec import decode_base64url, decode_base64url_uint, decode_standard_base64, validate_https_uri
from .loader import DuplicateKeyError, parse_strict_json

PRIVATE_PARAMS = ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth')
RSA_ONLY_PRIVATE_PARAMS = PRIVATE_PARAMS[1:]
RSA_CRT_PARAMS = ('p', 'q', 'dp', 'dq', 'qi')
SIG_OPS = {'sign', 'verify'}
ENC_OPS = {'encrypt', 'decrypt', 'wrapKey', 'unwrapKey', 'deriveKey', 'deriveBits'}
CURVES = {'EC': {'P-256': 32, 'P-384': 48, 'P-521': 66}, 'OKP': {'Ed25519': 32, 'X25519': 32, 'Ed448': 57, 'X448': 56}}
ALGS = {}
for name in ('HS256', 'HS384', 'HS512'):
    ALGS[name] = ('sig', 'oct', None)
for name in ('RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'):
    ALGS[name] = ('sig', 'RSA', None)
for name, curve in (('ES256', 'P-256'), ('ES384', 'P-384'), ('ES512', 'P-521')):
    ALGS[name] = ('sig', 'EC', {curve})
ALGS['EdDSA'] = ('sig', 'OKP', {'Ed25519', 'Ed448'})
for name in ('RSA1_5', 'RSA-OAEP', 'RSA-OAEP-256'):
    ALGS[name] = ('enc', 'RSA', None)
for name in ('A128KW', 'A192KW', 'A256KW', 'A128GCMKW', 'A192GCMKW', 'A256GCMKW', 'dir', 'PBES2-HS256+A128KW', 'PBES2-HS384+A192KW', 'PBES2-HS512+A256KW'):
    ALGS[name] = ('enc', 'oct', None)
for name in ('ECDH-ES', 'ECDH-ES+A128KW', 'ECDH-ES+A192KW', 'ECDH-ES+A256KW'):
    ALGS[name] = ('enc', 'ECDH', None)

def validate_json(text: str, **kwargs: Any) -> dict:
    try:
        return validate(parse_strict_json(text), **kwargs)
    except DuplicateKeyError as exc:
        result = validate(None, **kwargs)
        # Reparse all pairs to find secrets even when a later duplicate would
        # otherwise overwrite one, while preserving exc.key when trailing input
        # is malformed and no secret matches.
        secrets = list(exc.secrets)
        class Pairs(list):
            pass
        def constant(value: str) -> None:
            raise ValueError('invalid JSON constant')
        parsed: Any = None
        try:
            parsed = json.loads(text, object_pairs_hook=Pairs, parse_constant=constant)
        except (ValueError, RecursionError):
            try:
                parsed, _ = json.JSONDecoder(object_pairs_hook=Pairs, parse_constant=constant).raw_decode(text.lstrip())
            except (ValueError, RecursionError):
                parsed = None
        if parsed is not None:
            pending = [(parsed, False)]
            while pending:
                item, private = pending.pop()
                if isinstance(item, str) and item and private:
                    secrets.append(item)
                elif isinstance(item, Pairs):
                    pending.extend((value, private or name in PRIVATE_PARAMS + ('k',)) for name, value in item)
                elif isinstance(item, list):
                    pending.extend((value, private) for value in item)
        field = None if any(secret in exc.key for secret in secrets) or any(0xD800 <= ord(c) <= 0xDFFF for c in exc.key) else exc.key
        result['findings'] = [{'severity': 'error', 'code': 'json_duplicate_key', 'key_index': None, 'kid': None, 'field': field, 'message': 'Duplicate JSON member name'}]
        return result

def validate(root: Any, allow_private: bool = False, min_rsa_bits: int = 2048, flag_curves: Optional[list] = None, flag_ktys: Optional[list] = None) -> dict:
    curves, ktys = sorted(set(flag_curves or [])), sorted(set(flag_ktys or []))
    # Collect secrets across the whole set: one key's metadata can repeat
    # another key's private material, including values inside RSA 'oth'.
    secrets = set()
    candidates = root.get('keys', []) if isinstance(root, dict) and 'keys' in root else [root]
    if isinstance(candidates, list):
        for candidate in candidates:
            if isinstance(candidate, dict):
                pending = [candidate[p] for p in PRIVATE_PARAMS + ('k',) if p in candidate]
                while pending:
                    value = pending.pop()
                    if isinstance(value, str) and value:
                        secrets.add(value)
                    elif isinstance(value, dict):
                        pending.extend(value.values())
                    elif isinstance(value, list):
                        pending.extend(value)
    def safe(value: Optional[str]) -> Optional[str]:
        return None if value is not None and any(secret in value for secret in secrets) else value
    findings = []
    keys = []
    def add(code: str, field: Optional[str], message: str, idx: Optional[int] = None, kid: Optional[str] = None, severity: str = 'error') -> None:
        findings.append(dict(severity=severity, code=code, key_index=idx, kid=kid, field=field, message=message))
    kind = 'invalid'
    items = []
    if not isinstance(root, dict):
        add('root_not_object', None, 'Root must be an object')
    elif 'keys' in root:
        kind = 'jwks'
        if not isinstance(root['keys'], list):
            add('jwks_keys_not_array', 'keys', "Member 'keys' must be an array")
        else:
            items = root['keys']
            if not items:
                add('jwks_empty_keys', 'keys', "Member 'keys' is empty", severity='warning')
    elif 'kty' in root:
        kind, items = 'jwk', [root]
    else:
        add('root_not_jwk_or_jwks', None, 'Root is not a JWK or JWK Set')
    kids = {}
    for idx, key in enumerate(items):
        kid = key.get('kid') if isinstance(key, dict) and isinstance(key.get('kid'), str) else None
        def finding(code: str, field: Optional[str], message: str, severity: str = 'error') -> None:
            add(code, field, message, idx, kid, severity)
        info = dict(index=idx, kty=None, crv=None, rsa_bits=None, kid=kid, use=None, alg=None, has_private_params=False, thumbprint_sha256=None, status='PASS')
        keys.append(info)
        if not isinstance(key, dict):
            finding('jwk_not_object', None, 'JWK must be an object')
            info['status'] = 'FAIL'
            continue
        kty = key.get('kty') if isinstance(key.get('kty'), str) else None
        crv = key.get('crv') if isinstance(key.get('crv'), str) else None
        use = key.get('use') if isinstance(key.get('use'), str) else None
        alg = key.get('alg') if isinstance(key.get('alg'), str) else None
        info.update(kty=safe(kty), crv=safe(crv), kid=safe(kid), use=safe(use), alg=safe(alg), has_private_params=any(p in key for p in PRIVATE_PARAMS + ('k',)))
        if kid and kind == 'jwks':
            kids.setdefault(kid, []).append(idx)
        if not allow_private:
            for p in PRIVATE_PARAMS:
                if p in key:
                    finding('public_private_param_leaked', p, "Private key parameter '%s' must not appear in a public JWK" % p)
            if kty == 'oct':
                finding('public_symmetric_key_leaked', 'kty', "Symmetric 'oct' key must not appear in a public JWK")
            elif 'k' in key:
                finding('public_private_param_leaked', 'k', "Private key parameter 'k' must not appear in a public JWK")
        def string_field(field: str, missing: Optional[str] = None) -> Optional[str]:
            if field not in key:
                if missing:
                    finding(missing, field, "Missing required '%s'" % field)
                return None
            if not isinstance(key[field], str):
                finding('jwk_invalid_field_type', field, "Member '%s' must be a string" % field)
                return None
            return key[field]
        if 'kty' not in key:
            finding('jwk_missing_kty', 'kty', "Missing required 'kty'")
        elif kty is None:
            finding('jwk_invalid_field_type', 'kty', "Member 'kty' must be a string")
        elif kty not in ('RSA', 'EC', 'OKP', 'oct'):
            finding('jwk_unsupported_kty', 'kty', "Unsupported key type '%s'" % (safe(kty) or '[redacted]'))
        valid = True
        required = []
        if kty == 'RSA':
            required = ['e', 'kty', 'n']
            def uint(field: str, required_field: bool = False) -> Optional[bytes]:
                value = string_field(field, 'rsa_missing_param' if required_field else None)
                if value is None:
                    return None
                raw, error = decode_base64url_uint(value)
                if error:
                    if error == 'leading_zero':
                        finding('rsa_uint_leading_zero', field, "RSA '%s' Base64urlUInt has a non-minimal leading 0x00 octet" % field)
                    else:
                        finding('rsa_invalid_base64url', field, "Invalid RSA '%s' encoding" % field)
                return raw
            n, e = uint('n', True), uint('e', True)
            valid = n is not None and e is not None
            if n is not None:
                bits = int.from_bytes(n, 'big').bit_length()
                info['rsa_bits'] = bits or None
                if bits < min_rsa_bits:
                    finding('rsa_modulus_too_small', 'n', 'RSA modulus is %d bits (minimum %d)' % (bits, min_rsa_bits))
            if e is not None and (int.from_bytes(e, 'big') < 3 or int.from_bytes(e, 'big') % 2 == 0):
                finding('rsa_invalid_exponent', 'e', 'RSA exponent must be odd and at least 3')
            if allow_private and any(p in key for p in PRIVATE_PARAMS):
                if 'd' not in key:
                    finding('rsa_private_missing_d', 'd', "Private RSA key requires 'd'")
                if any(p in key for p in RSA_ONLY_PRIVATE_PARAMS) and not all(p in key for p in RSA_CRT_PARAMS):
                    finding('rsa_crt_incomplete', 'oth' if 'oth' in key else 'p', 'RSA CRT parameters must be complete')
                for p in ('d',) + RSA_CRT_PARAMS:
                    if p in key:
                        raw = uint(p)
                        if raw is not None and not int.from_bytes(raw, 'big'):
                            finding('rsa_private_zero_value', p, 'RSA private scalar must be positive')
                if 'oth' in key:
                    oth = key['oth']
                    if not isinstance(oth, list) or not oth or any(not isinstance(x, dict) or any(not isinstance(x.get(p), str) or decode_base64url_uint(x[p])[0] is None or not int.from_bytes(decode_base64url_uint(x[p])[0], 'big') for p in ('r', 'd', 't')) for x in oth):
                        finding('rsa_invalid_oth', 'oth', "Invalid RSA 'oth' parameters")
            if allow_private and 'k' in key:
                finding('jwk_unexpected_private_param', 'k', 'Unexpected private parameter')
        elif kty in CURVES:
            prefix = kty.lower()
            required = ['crv', 'kty', 'x'] + (['y'] if kty == 'EC' else [])
            string_field('crv', prefix + '_missing_param')
            size = CURVES[kty].get(crv)
            if crv is not None and size is None:
                finding(prefix + '_unsupported_crv', 'crv', 'Unsupported curve')
            valid = size is not None
            for p in ['x'] + (['y'] if kty == 'EC' else []):
                value = string_field(p, prefix + '_missing_param')
                raw = decode_base64url(value)
                if value is not None and raw is None:
                    finding(prefix + '_invalid_base64url', p, "Invalid '%s' encoding" % p)
                if raw is not None and size is not None and len(raw) != size:
                    finding(prefix + ('_invalid_coord_length' if kty == 'EC' else '_invalid_key_length'), p, "Invalid '%s' length" % p)
                valid = valid and raw is not None and size is not None and len(raw) == size
            if allow_private:
                if 'd' in key:
                    value = string_field('d')
                    raw = decode_base64url(value)
                    if value is not None and raw is None:
                        finding(prefix + '_invalid_base64url', 'd', 'Invalid private scalar encoding')
                    elif raw is not None and size is not None and len(raw) != size:
                        finding(prefix + '_invalid_private_length', 'd', 'Invalid private scalar length')
                for p in RSA_ONLY_PRIVATE_PARAMS + ('k',):
                    if p in key:
                        finding('jwk_unexpected_private_param', p, 'Unexpected private parameter')
        elif kty == 'oct':
            required = ['k', 'kty']
            value = string_field('k', 'oct_missing_k')
            valid = decode_base64url(value) is not None
            if value is not None and not valid:
                finding('oct_invalid_k', 'k', 'Invalid symmetric key encoding')
            if allow_private:
                for p in PRIVATE_PARAMS:
                    if p in key:
                        finding('jwk_unexpected_private_param', p, 'Unexpected private parameter')
        if required and valid:
            canonical = json.dumps({p: key[p] for p in required}, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')
            info['thumbprint_sha256'] = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).rstrip(b'=').decode('ascii')
        if kty in ktys:
            finding('policy_flagged_kty', 'kty', "Key type '%s' is flagged by migration policy" % (safe(kty) or '[redacted]'))
        if crv in curves:
            finding('policy_flagged_curve', 'crv', "Curve '%s' is flagged by migration policy" % (safe(crv) or '[redacted]'))
        for p in ('use', 'kid', 'alg'):
            if p in key and not isinstance(key[p], str):
                finding('jwk_invalid_field_type', p, "Member '%s' must be a string" % p)
        if use is not None and use not in ('sig', 'enc'):
            finding('use_unrecognized', 'use', 'Unrecognized use', 'warning')
        if kid == '':
            finding('kid_empty', 'kid', 'Empty kid', 'warning')
        ops = set()
        if 'key_ops' in key:
            value = key['key_ops']
            if not isinstance(value, list) or any(not isinstance(op, str) for op in value):
                finding('jwk_invalid_field_type', 'key_ops', 'Member key_ops must be an array of strings')
            else:
                if not value:
                    finding('key_ops_empty', 'key_ops', 'Empty key_ops', 'warning')
                for op, count in Counter(value).items():
                    if count > 1:
                        finding('key_ops_duplicate', 'key_ops', 'Duplicate key operation')
                    if op not in SIG_OPS | ENC_OPS:
                        finding('key_ops_unrecognized', 'key_ops', 'Unrecognized key operation', 'warning')
                ops = set(value) & (SIG_OPS | ENC_OPS)
                if len(ops) > 1 and not any(ops <= pair for pair in (SIG_OPS, {'encrypt', 'decrypt'}, {'wrapKey', 'unwrapKey'})):
                    finding('key_ops_unrelated_combination', 'key_ops', "Unrelated 'key_ops' combination: " + ', '.join(safe(op) or '[redacted]' for op in sorted(ops)))
        if 'use' in key and 'key_ops' in key:
            finding('use_and_key_ops_both_present', 'key_ops', "RFC 7517 §4.3 advises against using both 'use' and 'key_ops' together", 'warning')
            if (use == 'sig' and ops - SIG_OPS) or (use == 'enc' and ops - ENC_OPS):
                finding('use_key_ops_conflict', 'key_ops', "Members 'use': '%s' and 'key_ops' conflict" % (safe(use) or '[redacted]'))
        if kty == 'OKP' and ((crv in ('Ed25519', 'Ed448') and (use == 'enc' or ops & ENC_OPS)) or (crv in ('X25519', 'X448') and (use == 'sig' or ops & SIG_OPS))):
            finding('okp_usage_mismatch', 'crv', 'Curve and key usage conflict')
        if alg == '':
            finding('alg_empty', 'alg', 'Algorithm must not be empty')
        elif alg == 'none':
            finding('alg_none_forbidden', 'alg', "Algorithm 'none' is insecure and forbidden")
        elif alg is not None and alg not in ALGS:
            finding('alg_unrecognized', 'alg', 'Unrecognized algorithm', 'warning')
        elif alg in ALGS:
            usage, expected, allowed = ALGS[alg]
            compatible = (kty == expected and (allowed is None or crv in allowed)) or (expected == 'ECDH' and ((kty == 'EC' and crv in CURVES['EC']) or (kty == 'OKP' and crv in ('X25519', 'X448'))))
            if not compatible:
                finding('alg_incompatible_with_key', 'alg', "Algorithm '%s' is incompatible with key type '%s' and curve '%s'" % tuple(safe(v) or '[redacted]' if v is not None else None for v in (alg, kty, crv)))
            if use in ('sig', 'enc') and use != usage:
                finding('alg_use_mismatch', 'alg', 'Algorithm and use conflict')
            if ops - (SIG_OPS if usage == 'sig' else ENC_OPS):
                finding('alg_key_ops_mismatch', 'alg', 'Algorithm and key operations conflict')
        if 'x5u' in key and not validate_https_uri(key['x5u']):
            finding('x5u_invalid_uri', 'x5u', 'Invalid HTTPS URI')
        if 'x5c' in key and (not isinstance(key['x5c'], list) or not key['x5c'] or any(decode_standard_base64(x) is None for x in key['x5c'])):
            finding('x5c_invalid', 'x5c', 'Invalid certificate chain')
        for p, size in (('x5t', 20), ('x5t#S256', 32)):
            if p in key:
                raw = decode_base64url(key[p])
                if raw is None or len(raw) != size:
                    finding('x5t_invalid', p, 'Invalid certificate thumbprint')
        info['status'] = 'FAIL' if any(f['severity'] == 'error' and f['key_index'] == idx for f in findings) else 'PASS'
    for kid, indices in sorted(kids.items()):
        if len(indices) > 1:
            add('jwks_duplicate_kid', 'kid', "Duplicate 'kid' '%s' shared by key indices %s" % (safe(kid) or '[redacted]', indices), kid=safe(kid))
    errors = sum(f['severity'] == 'error' for f in findings)
    warnings = sum(f['severity'] == 'warning' for f in findings)
    by_kty = Counter(k['kty'] for k in keys if k['kty'] is not None)
    by_curve = Counter(k['crv'] for k in keys if k['crv'] is not None)
    for finding_item in findings:
        finding_item['kid'] = safe(finding_item['kid'])
    return dict(verdict='FAIL' if errors else 'PASS', input_kind=kind, allow_private=allow_private, policy=dict(min_rsa_bits=min_rsa_bits, flagged_curves=[safe(v) for v in curves], flagged_ktys=[safe(v) for v in ktys]), summary=dict(key_count=len(keys), error_count=errors, warning_count=warnings, by_kty=dict(sorted(by_kty.items())), by_curve=dict(sorted(by_curve.items())), rsa_bits=sorted(k['rsa_bits'] for k in keys if k['rsa_bits'] is not None)), keys=keys, findings=findings)
