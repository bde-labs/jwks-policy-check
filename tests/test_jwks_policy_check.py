from __future__ import annotations
import base64
import io
import json
import sys
import unittest
from pathlib import Path
from jwks_policy_check.cli import main
from jwks_policy_check.codec import decode_base64url, decode_base64url_uint, decode_standard_base64, validate_https_uri
from jwks_policy_check.validator import validate

SAMPLES = Path(__file__).resolve().parent.parent / 'samples'
def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
def run(args, text=''):
    out, err = io.StringIO(), io.StringIO()
    code = main(args, stdin=io.StringIO(text), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()
def codes(key, **kwargs):
    return [f['code'] for f in validate(key, **kwargs)['findings']]
def ec(curve='P-256', length=32):
    return dict(kty='EC', crv=curve, x=b64(bytes(length)), y=b64(bytes(length)))
def okp(curve='Ed25519', length=32):
    return dict(kty='OKP', crv=curve, x=b64(bytes(length)))

class Tests(unittest.TestCase):
    def test_valid_public_jwks_sample_passes_and_matches_rfc_thumbprints(self):
        path = str(SAMPLES / 'valid_public_jwks.json')
        code, text, _ = run([path]); self.assertEqual(code, 0)
        code, out, _ = run([path, '--json']); data = json.loads(out)
        self.assertEqual(code, 0)
        self.assertIn('NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs', text)
        self.assertEqual(data['keys'][1]['thumbprint_sha256'], 'kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k')
        self.assertEqual(data['summary']['by_kty'], {'EC': 1, 'OKP': 1, 'RSA': 1})
        self.assertEqual(data['summary']['by_curve'], {'Ed25519': 1, 'P-256': 1})
        self.assertEqual(data['summary']['rsa_bits'], [2048])
        self.assertEqual(data['keys'][0]['thumbprint_sha256'], 'NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs')
        expected = (SAMPLES.parent / 'README.md').read_text().split('```text\n')[1].split('```')[0]
        self.assertEqual(text, expected)
    def test_broken_public_jwks_sample_fails_with_expected_findings_and_redacts_secrets(self):
        path = str(SAMPLES / 'broken_public_jwks.json'); source = json.loads(Path(path).read_text())
        for options in ([], ['--json']):
            code, out, _ = run([path] + options); self.assertEqual(code, 1)
            for name in ('rsa_uint_leading_zero', 'public_private_param_leaked', 'alg_incompatible_with_key', 'public_symmetric_key_leaked', 'key_ops_unrelated_combination', 'use_and_key_ops_both_present', 'use_key_ops_conflict', 'alg_none_forbidden', 'jwks_duplicate_kid'):
                self.assertIn(name, out)
            self.assertNotIn(source['keys'][1]['d'], out); self.assertNotIn(source['keys'][2]['k'], out)
            if options:
                summary = json.loads(out)['summary']
                self.assertEqual((summary['error_count'], summary['warning_count']), (8, 1))
            else:
                expected = (SAMPLES.parent / 'README.md').read_text().split('```text\n')[2].split('```')[0]
                self.assertEqual(out, expected)
    def test_valid_private_jwks_sample_passes_with_allow_private_and_fails_in_public_mode(self):
        path = str(SAMPLES / 'valid_private_jwks.json')
        source = json.loads(Path(path).read_text())
        for private, expected in (([], 1), (['--allow-private'], 0)):
            for fmt in ([], ['--json']):
                code, out, _ = run([path] + private + fmt)
                self.assertEqual(code, expected)
                for secret in (source['keys'][0]['d'], source['keys'][1]['k']):
                    self.assertNotIn(secret, out)
        sample_val = b64(b'secret-value')
        keys = {'keys': [dict(kty='oct', k=sample_val, kid=sample_val),
                         dict(kty=sample_val, crv=sample_val, kid=sample_val, use=sample_val, alg=sample_val)]}
        for fmt in ([], ['--json']):
            for private in ([], ['--allow-private']):
                _, out, _ = run(['-'] + private + fmt + ['--flag-kty', sample_val, '--flag-curve', sample_val], json.dumps(keys))
                self.assertNotIn(sample_val, out)
        # Asymmetric JWKs carrying symmetric 'k' fail in public mode and flag unexpected private param with --allow-private.
        rsa_pub = json.loads((SAMPLES / 'valid_public_jwks.json').read_text())['keys'][0]
        for asym in (rsa_pub, ec(), okp()):
            leaked = dict(asym, k=sample_val)
            pub_res = validate(leaked)
            self.assertEqual(pub_res['verdict'], 'FAIL')
            self.assertIn(('public_private_param_leaked', 'k'), [(f['code'], f['field']) for f in pub_res['findings']])
            self.assertTrue(pub_res['keys'][0]['has_private_params'])
            self.assertNotIn(sample_val, json.dumps(pub_res))
            priv_res = validate(leaked, allow_private=True)
            self.assertEqual(priv_res['verdict'], 'FAIL')
            self.assertIn(('jwk_unexpected_private_param', 'k'), [(f['code'], f['field']) for f in priv_res['findings']])
            self.assertNotIn(sample_val, json.dumps(priv_res))
    def test_single_jwk_input_and_stdin_dash(self):
        code, out, _ = run(['-', '--json'], json.dumps(ec()))
        self.assertEqual(code, 0); self.assertEqual(json.loads(out)['input_kind'], 'jwk')
    def test_duplicate_json_member_names_rejected_exit_1(self):
        for text, expected_field in (
            ('{"kty":"EC","kty":"RSA"}', 'kty'),
            ('{"keys":[{"x":1,"x":2}]}', 'x'),
            ('{"a":1,"a":2} trailing', 'a'),
            ('{"keys":[{"a":1,"a":2}, broken', 'a'),
        ):
            code, out, _ = run(['-', '--json'], text); self.assertEqual(code, 1)
            finding = json.loads(out)['findings'][0]
            self.assertEqual(finding['code'], 'json_duplicate_key')
            self.assertEqual(finding['field'], expected_field)
            self.assertEqual(json.loads(out)['input_kind'], 'invalid')
        sample_val = b64(b'secret-value')
        for text in ('{"kty":"oct","k":"%s","%s":1,"%s":2}' % (sample_val, sample_val, sample_val),
                     '{"keys":[{"%s":1,"%s":2},{"d":"%s"}]}' % (sample_val, sample_val, sample_val),
                     '{"kty":"RSA","oth":[{"r":"%s","r":"AQ"}],"%s":1,"%s":2}' % (sample_val, sample_val, sample_val),
                     '{"kty":"oct","k":"%s","%s":1,"%s":2} trailing' % (sample_val, sample_val, sample_val),
                     '{"keys":[{"%s":1,"%s":2,"d":"%s"}, broken' % (sample_val, sample_val, sample_val)):
            for fmt in ([], ['--json']):
                code, out, _ = run(['-'] + fmt, text)
                self.assertEqual(code, 1)
                self.assertNotIn(sample_val, out)
    def test_thumbprint_preserved_when_private_value_is_substring(self):
        key = json.loads((SAMPLES / 'valid_public_jwks.json').read_text())['keys'][2]
        key['d'] = 'a'
        expected = 't1ZI8tOt77KZ9YepYcUiqtqXcpIYInMJhkFb6casAFo'
        for fmt in ([], ['--json']):
            code, out, _ = run(['-'] + fmt, json.dumps(key))
            self.assertEqual(code, 1)
            self.assertIn(expected, out)
    def test_oversized_min_rsa_bits_has_plain_error(self):
        limit = getattr(sys, 'get_int_max_str_digits', lambda: 0)()
        if not limit:
            self.skipTest('integer string conversion has no limit')
        code, out, err = run(['-', '--min-rsa-bits', '9' * (limit + 1)], json.dumps(ec()))
        self.assertEqual(code, 2)
        self.assertEqual(out, '')
        self.assertTrue(err.startswith('error: '))
        self.assertEqual(len(err.splitlines()), 1)
        self.assertNotIn('Traceback', err)
    def test_malformed_json_constants_surrogates_and_depth_limit_exit_2(self):
        for text in ('{', 'NaN', 'Infinity', '"\\uD800"', '['*35 + '0' + ']'*35):
            code, _, err = run(['-'], text); self.assertEqual(code, 2); self.assertTrue(err.startswith('error: ')); self.assertNotIn('Traceback', err)
    def test_root_and_container_shape_errors_and_empty_keys_warning(self):
        for root, code in [(1, 'root_not_object'), ({}, 'root_not_jwk_or_jwks'), ({'keys': 1}, 'jwks_keys_not_array'), ({'keys': [1]}, 'jwk_not_object'), ({'keys': []}, 'jwks_empty_keys')]:
            result = validate(root); self.assertIn(code, [f['code'] for f in result['findings']])
        self.assertEqual(validate({'keys': []})['verdict'], 'PASS')
    def test_unpadded_base64url_and_non_canonical_trailing_bits_rejected(self):
        for value in ('AA=', '+A', '/A', 'A A', 'A', 'AB'):
            self.assertIsNone(decode_base64url(value))
        self.assertEqual(decode_base64url('AA'), b'\0')
    def test_rsa_uint_leading_zero_small_modulus_and_invalid_exponent(self):
        self.assertEqual(decode_base64url_uint(b64(b'\0\1'))[1], 'leading_zero')
        self.assertIn('rsa_uint_leading_zero', codes(dict(kty='RSA', n=b64(b'\0' + bytes([255])*256), e='AQAB')))
        for n, e, expected in [('AA', 'AQAB', 'rsa_modulus_too_small'), ('AQ', 'AQAB', 'rsa_modulus_too_small'), ('AQ', 'Ag', 'rsa_invalid_exponent'), ('AQ', 'AQ', 'rsa_invalid_exponent')]:
            self.assertIn(expected, codes(dict(kty='RSA', n=n, e=e)))
    def test_rsa_private_crt_all_or_none_zero_scalar_and_oth_validation(self):
        base = dict(kty='RSA', n='AQ', e='Aw')
        for extra, expected in [({'p':'AQ'}, 'rsa_private_missing_d'), ({'d':'AQ','p':'AQ'}, 'rsa_crt_incomplete'), ({'d':'AA'}, 'rsa_private_zero_value'), ({'d':'AQ','oth':[]}, 'rsa_invalid_oth')]:
            self.assertIn(expected, codes(dict(base, **extra), allow_private=True))
        self.assertIn('rsa_crt_incomplete', codes(dict(base, d='AQ', oth=[dict(r='AQ', d='AQ', t='AQ')]), allow_private=True))
        complete = dict(base, **{p:'AQ' for p in ('d','p','q','dp','dq','qi')}, oth=[dict(r='AQ',d='AQ',t='AQ')])
        self.assertEqual(validate(complete, allow_private=True, min_rsa_bits=1)['verdict'], 'PASS')
    def test_ec_curves_exact_lengths_leading_zero_and_sec1_compressed_rejected(self):
        for curve, size in [('P-256',32), ('P-384',48), ('P-521',66)]:
            self.assertEqual(validate(dict(ec(curve,size), d=b64(bytes(size))), allow_private=True)['verdict'], 'PASS')
        key = ec(); key.pop('y'); key['x'] = b64(bytes(33))
        self.assertIn('ec_missing_param', codes(key)); self.assertIn('ec_invalid_coord_length', codes(key))
        self.assertIn('ec_invalid_private_length', codes(dict(ec(), d='AQ'), allow_private=True))
        self.assertIn('ec_unsupported_crv', codes(ec('unknown')))
        self.assertIn('jwk_unexpected_private_param', codes(dict(ec(), p='AQ'), allow_private=True))
    def test_okp_curves_exact_lengths_and_rfc8037_alg_usage_separation(self):
        for curve, size, alg in [('Ed25519',32,'EdDSA'), ('Ed448',57,'EdDSA'), ('X25519',32,'ECDH-ES'), ('X448',56,'ECDH-ES+A128KW')]:
            use = 'sig' if curve.startswith('Ed') else 'enc'
            self.assertEqual(validate(dict(okp(curve,size), alg=alg, use=use))['verdict'], 'PASS')
            if use == 'enc':
                for op in ('deriveKey', 'deriveBits'):
                    self.assertEqual(validate(dict(okp(curve,size), alg=alg, use=use, key_ops=[op]))['verdict'], 'PASS')
        self.assertIn('okp_invalid_key_length', codes(okp('Ed25519', 31)))
        self.assertIn('okp_invalid_private_length', codes(dict(okp(), d='AQ'), allow_private=True))
        self.assertIn('alg_incompatible_with_key', codes(dict(okp(), alg='ECDH-ES')))
        self.assertIn('okp_usage_mismatch', codes(dict(okp(), use='enc')))
        self.assertIn('alg_incompatible_with_key', codes(dict(okp('X25519'), alg='EdDSA')))
        self.assertIn('okp_usage_mismatch', codes(dict(okp('X25519'), use='sig')))
    def test_use_key_ops_and_alg_consistency_branches(self):
        key = ec()
        for ops in (['deriveKey'], ['deriveBits'], ['sign','verify'], ['encrypt','decrypt'], ['wrapKey','unwrapKey']):
            self.assertNotIn('key_ops_unrelated_combination', codes(dict(key,key_ops=ops)))
        self.assertIn('key_ops_duplicate', codes(dict(key,key_ops=['sign','sign'])))
        self.assertIn('key_ops_unrelated_combination', codes(dict(key,key_ops=['sign','encrypt'])))
        self.assertIn('use_key_ops_conflict', codes(dict(key,use='sig',key_ops=['encrypt'])))
        self.assertIn('alg_none_forbidden', codes(dict(key,alg='none')))
        self.assertIn('alg_use_mismatch', codes(dict(key,alg='ES256',use='enc')))
        self.assertIn('alg_key_ops_mismatch', codes(dict(key,alg='ES256',key_ops=['encrypt'])))
        self.assertEqual(validate(dict(kty='oct',k='AQ',alg='PBES2-HS256+A128KW'), allow_private=True)['verdict'], 'PASS')
        result = validate(dict(key, use='sig', key_ops=['sign']))
        self.assertEqual(result['verdict'], 'PASS')
        self.assertIn('use_and_key_ops_both_present', [f['code'] for f in result['findings']])
        for field, value, expected in [('use', 'unknown', 'use_unrecognized'), ('key_ops', ['unknown'], 'key_ops_unrecognized'), ('alg', 'unknown', 'alg_unrecognized')]:
            self.assertIn(expected, codes(dict(key, **{field: value})))
    def test_x5u_x5c_x5t_x5t_s256_validation(self):
        self.assertTrue(validate_https_uri('https://[::1]:443/path'))
        for uri in ('http://a', 'https:///a', 'https://a:99999/', 'https://a/%ZZ'):
            self.assertFalse(validate_https_uri(uri))
        self.assertEqual(decode_standard_base64('YQ=='), b'a'); self.assertIsNone(decode_standard_base64('YQ'))
        self.assertEqual(validate(dict(ec(), x5u='https://a/', x5c=['YQ=='], x5t=b64(bytes(20)), **{'x5t#S256': b64(bytes(32))}))['verdict'], 'PASS')
        self.assertIn('x5c_invalid', codes(dict(ec(), x5c=[])))
        self.assertIn('x5t_invalid', codes(dict(ec(), x5t='AQ')))
        self.assertIn('x5t_invalid', codes(dict(ec(), **{'x5t#S256': 'AQ'})))
        for value in (['YQ'], ['-_==']):
            self.assertIn('x5c_invalid', codes(dict(ec(), x5c=value)))
        for uri in ('http://a', 'https:///a', 'https://a:99999/', 'https://a/%ZZ'):
            self.assertIn('x5u_invalid_uri', codes(dict(ec(), x5u=uri)))
    def test_migration_policy_flags_and_deduplication(self):
        result = validate(ec(), flag_curves=['P-256','P-256'], flag_ktys=['EC','EC'])
        self.assertEqual(result['policy']['flagged_curves'], ['P-256']); self.assertEqual(result['policy']['flagged_ktys'], ['EC'])
        self.assertEqual(result['summary']['error_count'], 2)
        code, out, _ = run([str(SAMPLES / 'valid_public_jwks.json'), '--min-rsa-bits','3072', '--flag-curve', 'P-256', '--flag-curve', 'P-256', '--flag-kty', 'RSA', '--flag-kty', 'RSA', '--json'])
        self.assertEqual(code, 1)
        result = json.loads(out)
        self.assertEqual(result['policy']['flagged_curves'], ['P-256'])
        self.assertEqual(result['policy']['flagged_ktys'], ['RSA'])
        self.assertEqual({f['code'] for f in result['findings']}, {'rsa_modulus_too_small', 'policy_flagged_curve', 'policy_flagged_kty'})
        code, out, _ = run([str(SAMPLES / 'valid_public_jwks.json'), '--min-rsa-bits', '3072', '--flag-curve', 'P-256'])
        self.assertEqual(code, 1)
        self.assertEqual(out, '''Verdict: FAIL
Kind: jwks | Mode: public
Keys: 3 | Errors: 2 | Warnings: 0
Inventory: kty[EC=1, OKP=1, RSA=1] crv[Ed25519=1, P-256=1] rsa_bits[2048]

Keys:
  [0] FAIL RSA-2048 kid=2011-04-29 sha256=NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs
  [1] PASS OKP/Ed25519 kid=ed25519-rfc8037 sha256=kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
  [2] FAIL EC/P-256 kid=ec-p256-sample sha256=t1ZI8tOt77KZ9YepYcUiqtqXcpIYInMJhkFb6casAFo

Findings:
  - ERROR rsa_modulus_too_small (key[0] field=n): RSA modulus is 2048 bits (minimum 3072)
  - ERROR policy_flagged_curve (key[2] field=crv): Curve 'P-256' is flagged by migration policy
''')
    def test_cli_missing_and_invalid_options_exit_2(self):
        for args in ([], ['-', '--min-rsa-bits','0'], ['-', '--min-rsa-bits','abc'], ['-', '--flag-curve',''], ['-', '--flag-kty',''], ['-', '--bogus'], ['missing-file']):
            code, _, err = run(args); self.assertEqual(code, 2); self.assertTrue(err.startswith('error: '))

if __name__ == '__main__':
    unittest.main()
