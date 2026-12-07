# jwks-policy-check

Audit JWK sets offline for key leaks, structural errors, and cryptographic migration policy violations.

![Checks](https://github.com/bde-labs/jwks-policy-check/actions/workflows/checks.yml/badge.svg) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen) ![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

From a checkout, run a sample with any of these options:

```sh
uvx --from git+https://github.com/bde-labs/jwks-policy-check jwks-policy-check samples/valid_public_jwks.json
pipx install git+https://github.com/bde-labs/jwks-policy-check
jwks-policy-check samples/valid_public_jwks.json
python3 -B -m jwks_policy_check.cli samples/valid_public_jwks.json
```

```sh
python3 -B -m jwks_policy_check.cli samples/valid_public_jwks.json
```

```text
Verdict: PASS
Kind: jwks | Mode: public
Keys: 3 | Errors: 0 | Warnings: 0
Inventory: kty[EC=1, OKP=1, RSA=1] crv[Ed25519=1, P-256=1] rsa_bits[2048]

Keys:
  [0] PASS RSA-2048 kid=2011-04-29 sha256=NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs
  [1] PASS OKP/Ed25519 kid=ed25519-rfc8037 sha256=kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
  [2] PASS EC/P-256 kid=ec-p256-sample sha256=t1ZI8tOt77KZ9YepYcUiqtqXcpIYInMJhkFb6casAFo
```

```sh
python3 -B -m jwks_policy_check.cli samples/broken_public_jwks.json
```

```text
Verdict: FAIL
Kind: jwks | Mode: public
Keys: 3 | Errors: 8 | Warnings: 1
Inventory: kty[OKP=1, RSA=1, oct=1] crv[Ed25519=1] rsa_bits[none]

Keys:
  [0] FAIL RSA kid=rollover-key sha256=-
  [1] FAIL OKP/Ed25519 kid=rollover-key sha256=kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k
  [2] FAIL oct kid=leaked-hmac sha256=Gfw6p8MgF7HNm9fCh8Jn0sG9JFY2YTyX_W4T2I2O7C8

Findings:
  - ERROR rsa_uint_leading_zero (key[0] field=n): RSA 'n' Base64urlUInt has a non-minimal leading 0x00 octet
  - ERROR public_private_param_leaked (key[1] field=d): Private key parameter 'd' must not appear in a public JWK
  - ERROR alg_incompatible_with_key (key[1] field=alg): Algorithm 'ECDH-ES' is incompatible with key type 'OKP' and curve 'Ed25519'
  - ERROR public_symmetric_key_leaked (key[2] field=kty): Symmetric 'oct' key must not appear in a public JWK
  - ERROR key_ops_unrelated_combination (key[2] field=key_ops): Unrelated 'key_ops' combination: encrypt, sign
  - WARNING use_and_key_ops_both_present (key[2] field=key_ops): RFC 7517 §4.3 advises against using both 'use' and 'key_ops' together
  - ERROR use_key_ops_conflict (key[2] field=key_ops): Members 'use': 'sig' and 'key_ops' conflict
  - ERROR alg_none_forbidden (key[2] field=alg): Algorithm 'none' is insecure and forbidden
  - ERROR jwks_duplicate_kid (document field=kid): Duplicate 'kid' 'rollover-key' shared by key indices [0, 1]
```

## What it checks

The tool checks JWK and JWK Set structure, canonical encodings, public key leaks, key usage and algorithm compatibility, certificate metadata, and duplicate key IDs. It computes SHA-256 JWK thumbprints. Use `--allow-private` for private or symmetric keys, `--min-rsa-bits` to set the minimum RSA modulus size, and repeat `--flag-curve` or `--flag-kty` to flag migration targets. Use `--json` for structured output, or `-` to read standard input. Exit codes are 0 for a pass, 1 for findings with errors, and 2 for invalid input or arguments.

## Scope and non-goals

Validation is offline and checks structure and encoding, not mathematical key validity, certificate trust, key ownership, or signatures. It does not fetch URLs or establish that keys are suitable for a particular deployment. Private key material should still be handled with care.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/jwks-policy-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/jwks-policy-check/discussions.
