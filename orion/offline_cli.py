"""Command-line access to local-only wordlist and analysis utilities."""
import os
import stat

from .wordlist import WordlistOptions, write_wordlist
from .tools.offline_analysis import analyze_headers, identify_hash


def configure(sub):
    gen = sub.add_parser('wordlist', help='generate a John-compatible wordlist')
    gen.add_argument('-s', '--seed', action='append', default=[])
    gen.add_argument('--seed-file', help='UTF-8 file, one seed per line')
    gen.add_argument('-o', '--output', required=True, help='output file (replaces existing file)')
    gen.add_argument('--no-case', action='store_true')
    gen.add_argument('--leet', action='store_true')
    gen.add_argument('--suffix', action='append', default=[])
    gen.add_argument('--years', metavar='START:END')
    gen.add_argument('--max-words', type=int, default=100000)
    sub.add_parser('wordlist-gui', help='open Wordlist Studio')
    sub.add_parser('voice-check', help='check offline speech input dependencies and model')
    headers = sub.add_parser('inspect-headers', help='review a saved HTTP response header block (offline)')
    headers.add_argument('file', help='saved UTF-8 headers, not a URL')
    hashes = sub.add_parser('identify-hash', help='identify possible formats of a saved hash (offline)')
    hashes.add_argument('file', help='UTF-8 file containing one hash')


def read_bounded(path, limit):
    # Avoid blocking the UI on a named pipe or device selected by mistake.
    fd = os.open(path, os.O_RDONLY | getattr(os, 'O_NONBLOCK', 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('Input must be a regular file.')
        with os.fdopen(fd, 'rb') as f:
            fd = -1
            data = f.read(limit + 1)
    finally:
        if fd != -1:
            os.close(fd)
    if len(data) > limit:
        raise ValueError(f'Input file exceeds {limit:,} bytes.')
    return data.decode('utf-8-sig')


def run(args):
    if args.command == 'wordlist':
        seeds = list(args.seed)
        if args.seed_file:
            seeds.extend(read_bounded(args.seed_file, 256 * 1024).splitlines())
        years = None
        if args.years:
            parts = args.years.split(':')
            if len(parts) != 2:
                raise ValueError('Years must be formatted START:END.')
            years = (int(parts[0]), int(parts[1]))
        options = WordlistOptions(not args.no_case, args.leet, tuple(args.suffix), years, args.max_words)
        count = write_wordlist(args.output, seeds, options)
        print(f'Wrote {count:,} candidates to {args.output}')
    elif args.command == 'inspect-headers':
        print(analyze_headers(read_bounded(args.file, 256 * 1024)))
    elif args.command == 'identify-hash':
        print(identify_hash(read_bounded(args.file, 4096)))
    return 0
