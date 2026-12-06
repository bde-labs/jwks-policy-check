from __future__ import annotations
import argparse
import contextlib
import json
import sys
from typing import Optional, Sequence, TextIO
from .loader import BadInputError
from .validator import validate_json

class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        self.exit(2, 'error: %s\n' % message)

def render(result: dict) -> str:
    summary = result['summary']
    def counts(values: dict) -> str:
        return ', '.join('%s=%s' % pair for pair in values.items()) or 'none'
    bits = ', '.join(str(n) for n in summary['rsa_bits']) or 'none'
    lines = ['Verdict: ' + result['verdict'], 'Kind: %s | Mode: %s' % (result['input_kind'], 'private' if result['allow_private'] else 'public'), 'Keys: %(key_count)s | Errors: %(error_count)s | Warnings: %(warning_count)s' % summary, 'Inventory: kty[%s] crv[%s] rsa_bits[%s]' % (counts(summary['by_kty']), counts(summary['by_curve']), bits), '', 'Keys:']
    for key in result['keys']:
        name = key['kty'] or '-'
        if key['rsa_bits'] is not None:
            name += '-%d' % key['rsa_bits']
        elif key['crv'] and key['kty'] in ('EC', 'OKP'):
            name += '/' + key['crv']
        lines.append('  [%d] %s %s kid=%s sha256=%s' % (key['index'], key['status'], name, key['kid'] or '-', key['thumbprint_sha256'] or '-'))
    if result['findings']:
        lines.extend(['', 'Findings:'])
        for f in result['findings']:
            location = 'document' if f['key_index'] is None else 'key[%d]' % f['key_index']
            if f['field'] is not None:
                location += ' field=' + f['field']
            lines.append('  - %s %s (%s): %s' % (f['severity'].upper(), f['code'], location, f['message']))
    return '\n'.join(lines) + '\n'

def main(argv: Optional[Sequence[str]] = None, stdin: Optional[TextIO] = None, stdout: Optional[TextIO] = None, stderr: Optional[TextIO] = None) -> int:
    inp, out, err = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    parser = Parser(prog='jwks-policy-check')
    parser.add_argument('input')
    parser.add_argument('--allow-private', action='store_true')
    parser.add_argument('--min-rsa-bits', default='2048')
    parser.add_argument('--flag-curve', action='append', default=[])
    parser.add_argument('--flag-kty', action='append', default=[])
    parser.add_argument('--json', action='store_true')
    try:
        with contextlib.redirect_stderr(err):
            args = parser.parse_args(argv)
            try:
                min_rsa_bits = int(args.min_rsa_bits) if args.min_rsa_bits.isascii() and args.min_rsa_bits.isdigit() else 0
            except ValueError:
                min_rsa_bits = 0
            if min_rsa_bits < 1:
                parser.error('--min-rsa-bits must be a positive integer')
            if any(not x for x in args.flag_curve + args.flag_kty):
                parser.error('policy flags must not be empty')
    except SystemExit as exc:
        return int(exc.code)
    try:
        if args.input == '-':
            text = inp.read()
        else:
            with open(args.input, encoding='utf-8') as file:
                text = file.read()
        result = validate_json(text, allow_private=args.allow_private, min_rsa_bits=min_rsa_bits, flag_curves=args.flag_curve, flag_ktys=args.flag_kty)
    except (OSError, UnicodeError, BadInputError) as exc:
        err.write('error: %s\n' % str(exc).replace('\n', ' '))
        return 2
    out.write(json.dumps(result, ensure_ascii=False, indent=2) + '\n' if args.json else render(result))
    return 0 if result['verdict'] == 'PASS' else 1

if __name__ == '__main__':
    sys.exit(main())
