"""Bounded, deterministic wordlists: UTF-8, one candidate per line for John."""
from dataclasses import dataclass
from itertools import product
from pathlib import Path
import os
import tempfile
from typing import Iterable, Iterator, Optional, Tuple

MAX_WORDS = 1_000_000
MAX_SEEDS = 500
MAX_SEED_LENGTH = 128
MAX_SUFFIXES = 200


@dataclass(frozen=True)
class WordlistOptions:
    case_variants: bool = True
    leet: bool = False
    suffixes: Tuple[str, ...] = ()
    years: Optional[Tuple[int, int]] = None
    max_words: int = 100_000


def validate(seeds: Iterable[str], options: WordlistOptions) -> Tuple[str, ...]:
    if not 1 <= options.max_words <= MAX_WORDS:
        raise ValueError(f"Maximum words must be between 1 and {MAX_WORDS:,}.")
    cleaned = []
    for seed in seeds:
        seed = seed.strip()
        if not seed:
            continue
        if len(seed) > MAX_SEED_LENGTH or any(c in seed for c in "\r\n\x00"):
            raise ValueError(f"Each seed must be a single line of at most {MAX_SEED_LENGTH} characters.")
        if seed not in cleaned:
            cleaned.append(seed)
        if len(cleaned) > MAX_SEEDS:
            raise ValueError(f"Use at most {MAX_SEEDS} unique seeds.")
    if not cleaned:
        raise ValueError("Enter at least one seed word or phrase.")
    if len(options.suffixes) > MAX_SUFFIXES:
        raise ValueError(f"Use at most {MAX_SUFFIXES} suffixes.")
    for suffix in options.suffixes:
        if len(suffix) > MAX_SEED_LENGTH or any(c in suffix for c in "\r\n\x00"):
            raise ValueError("Suffixes must be single lines of at most 128 characters.")
    if options.years is not None:
        start, end = options.years
        if start < 0 or end > 9999 or start > end or end - start > 99:
            raise ValueError("Year range must be ascending, between 0 and 9999, and span at most 100 years.")
    return tuple(cleaned)


def candidates(seeds: Iterable[str], options: WordlistOptions) -> Iterator[str]:
    """Yield unique candidates in a stable order, stopping at the configured limit."""
    seeds = validate(seeds, options)
    suffixes = list(dict.fromkeys(('',) + options.suffixes + (
        tuple(str(y) for y in range(options.years[0], options.years[1] + 1))
        if options.years else ()
    )))
    seen = set()
    for seed in seeds:
        variants = [seed]
        if options.case_variants:
            variants.extend((seed.lower(), seed.upper(), seed.capitalize()))
        if options.leet:
            table = str.maketrans({'a': '4', 'e': '3', 'i': '1', 'o': '0', 's': '5', 't': '7',
                                   'A': '4', 'E': '3', 'I': '1', 'O': '0', 'S': '5', 'T': '7'})
            variants.extend(v.translate(table) for v in list(variants))
        for variant, suffix in product(dict.fromkeys(variants), suffixes):
            word = variant + suffix
            if word not in seen:
                seen.add(word)
                yield word
                if len(seen) >= options.max_words:
                    return


def write_wordlist(path, seeds: Iterable[str], options: WordlistOptions) -> int:
    """Write atomically, leaving any existing destination intact on failure."""
    seeds = validate(seeds, options)
    destination = Path(path)
    temp_name = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', newline='\n',
                                         dir=str(destination.parent), delete=False) as output:
            temp_name = output.name
            count = 0
            for word in candidates(seeds, options):
                output.write(word + '\n')
                count += 1
        os.replace(temp_name, destination)
        temp_name = None
        return count
    finally:
        if temp_name is not None:
            os.unlink(temp_name)
