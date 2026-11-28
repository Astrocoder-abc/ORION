#!/usr/bin/env python3
"""Orion desktop app and John-compatible wordlist generator."""
import argparse
import sys

from orion import __version__
from orion.wordlist import WordlistOptions, write_wordlist


def main(argv=None):
    parser = argparse.ArgumentParser(prog='orion', description='Create wordlists for authorized password audits.')
    parser.add_argument('--version', action='version', version=f'Orion {__version__}')
    sub = parser.add_subparsers(dest='command')
    gen = sub.add_parser('wordlist', help='generate a John-compatible wordlist')
    gen.add_argument('-s', '--seed', action='append', default=[], help='seed word or phrase; repeat as needed')
    gen.add_argument('--seed-file', help='UTF-8 file with one seed per line')
    gen.add_argument('-o', '--output', required=True, help='output file (replaces an existing file)')
    gen.add_argument('--no-case', action='store_true', help='disable case variants')
    gen.add_argument('--leet', action='store_true', help='include common character substitutions')
    gen.add_argument('--suffix', action='append', default=[], help='append this suffix; repeat as needed')
    gen.add_argument('--years', metavar='START:END', help='append each year in an inclusive range')
    gen.add_argument('--max-words', type=int, default=100000)
    sub.add_parser('voice-check', help='check offline voice dependencies')
    sub.add_parser('status', help='print application status')
    args = parser.parse_args(argv)
    if args.command == 'wordlist':
        try:
            seeds = list(args.seed)
            if args.seed_file:
                with open(args.seed_file, encoding='utf-8-sig') as source:
                    seeds.extend(source.read().splitlines())
            years = None
            if args.years:
                parts = args.years.split(':')
                if len(parts) != 2:
                    raise ValueError('Years must be formatted START:END.')
                years = (int(parts[0]), int(parts[1]))
            options = WordlistOptions(not args.no_case, args.leet, tuple(args.suffix), years, args.max_words)
            count = write_wordlist(args.output, seeds, options)
            print(f'Wrote {count:,} candidates to {args.output}')
            return 0
        except (OSError, UnicodeError, ValueError) as exc:
            print(f'Cannot generate wordlist: {exc}', file=sys.stderr)
            return 1
    if args.command in ('voice-check', 'status'):
        from orion.voice import voice_status
        print(('Orion wordlist generator ready.\n' if args.command == 'status' else '') + voice_status())
        return 0
    try:
        from orion.ui import run
        return run()
    except (ImportError, RuntimeError) as exc:
        print(f'Cannot open the desktop app: {exc}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
