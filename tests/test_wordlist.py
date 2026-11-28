import os
import subprocess
import sys
from pathlib import Path

import pytest

from orion.wordlist import WordlistOptions, candidates, validate, write_wordlist

ROOT = Path(__file__).resolve().parents[1]


def test_variants_suffixes_and_years_are_stable_and_deduplicated():
    opts = WordlistOptions(case_variants=True, leet=True, suffixes=('1', '1'), years=(2023, 2024))
    words = list(candidates(['test', 'test'], opts))
    assert words[:4] == ['test', 'test1', 'test2023', 'test2024']
    assert 'TEST!' not in words
    assert 'TEST2023' in words and '7357' in words
    assert len(words) == len(set(words))


def test_caps_and_unicode():
    opts = WordlistOptions(case_variants=False, suffixes=('!', '2'), max_words=2)
    assert list(candidates(['café'], opts)) == ['café', 'café!']


@pytest.mark.parametrize('seeds,options', [
    ([], WordlistOptions()),
    (['x\ny'], WordlistOptions()),
    (['x'], WordlistOptions(suffixes=('bad\nline',))),
    (['x'], WordlistOptions(max_words=0)),
    (['x'], WordlistOptions(max_words=1_000_001)),
    (['x'], WordlistOptions(years=(2025, 2024))),
    (['x'], WordlistOptions(years=(1900, 2000))),
    ([str(i) for i in range(501)], WordlistOptions()),
])
def test_invalid_inputs(seeds, options):
    with pytest.raises(ValueError):
        validate(seeds, options)


def test_atomic_write_preserves_destination_on_failure(tmp_path, monkeypatch):
    output = tmp_path / 'words.txt'
    output.write_text('old', encoding='utf8')
    def fail_replace(src, dst):
        raise OSError('no permission')
    monkeypatch.setattr(os, 'replace', fail_replace)
    with pytest.raises(OSError):
        write_wordlist(output, ['hello'], WordlistOptions())
    assert output.read_text() == 'old'
    assert list(tmp_path.iterdir()) == [output]


def test_write_utf8_lf(tmp_path):
    output = tmp_path / 'words.txt'
    assert write_wordlist(output, ['café'], WordlistOptions(case_variants=False, suffixes=('!',))) == 2
    assert output.read_bytes() == 'café\ncafé!\n'.encode('utf-8')


def test_cli_with_seed_file_and_invalid_input(tmp_path):
    seeds = tmp_path / 'seeds.txt'
    seeds.write_text('alpha\nbeta\n', encoding='utf8')
    output = tmp_path / 'words.txt'
    cmd = [sys.executable, str(ROOT / 'main.py'), 'wordlist', '--seed-file', str(seeds), '--no-case', '--suffix', '1', '-o', str(output)]
    result = subprocess.run(cmd, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert output.read_text() == 'alpha\nalpha1\nbeta\nbeta1\n'
    result = subprocess.run(cmd + ['--years', 'oops'], capture_output=True, text=True)
    assert result.returncode == 1
    assert 'Years' in result.stderr
    assert output.read_text() == 'alpha\nalpha1\nbeta\nbeta1\n'
