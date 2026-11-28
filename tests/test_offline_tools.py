import subprocess
import sys
from pathlib import Path

import pytest

from orion.offline_cli import read_bounded
from orion.tools.offline_analysis import analyze_headers, identify_hash

ROOT = Path(__file__).resolve().parents[1]


def test_header_review_never_shows_secrets_or_body():
    text = ('HTTP/1.1 200 OK\r\nSet-Cookie: session=topsecret; Secure\r\n'
            'X-Content-Type-Options: nosniff\r\n\r\n<body>private</body>')
    result = analyze_headers(text)
    assert 'HttpOnly' in result and 'SameSite' in result
    assert 'Content-Security-Policy' in result and 'HSTS' in result
    assert 'topsecret' not in result and 'private' not in result and 'session' not in result


def test_header_review_recognizes_frame_ancestors():
    text = ('Content-Security-Policy: default-src none; frame-ancestors none\n'
            'Strict-Transport-Security: max-age=100\nX-Content-Type-Options: nosniff\n'
            'Referrer-Policy: no-referrer\nSet-Cookie: x=y; Secure; HttpOnly; SameSite=Strict\n')
    result = analyze_headers(text)
    assert 'No missing flags' in result
    assert 'not verified vulnerabilities' in result


@pytest.mark.parametrize('text', ['', 'BadHeader', ' HTTP: bad', 'X: a\x00'])
def test_header_review_rejects_bad_input(text):
    with pytest.raises(ValueError):
        analyze_headers(text)


def test_hash_identification_is_ambiguous_and_redacted():
    secret = 'a' * 32
    result = identify_hash(secret)
    assert 'MD5, NTLM' in result and 'not proof' in result and secret not in result
    assert 'bcrypt' in identify_hash('$2b$12$' + 'A' * 53)
    assert 'unknown' in identify_hash('not-a-hash')
    with pytest.raises(ValueError):
        identify_hash('abc\ndef')


def test_bounded_reads_and_cli(tmp_path):
    file = tmp_path / 'hash'
    file.write_text('a' * 32)
    with pytest.raises(ValueError):
        read_bounded(file, 31)
    result = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'identify-hash', str(file)], capture_output=True, text=True)
    assert result.returncode == 0 and 'MD5, NTLM' in result.stdout
    assert 'a' * 32 not in result.stdout
    result = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'inspect-headers', str(tmp_path / 'missing')], capture_output=True, text=True)
    assert result.returncode == 1 and 'Cannot process input' in result.stderr


def test_bounded_read_rejects_fifo_without_blocking(tmp_path):
    import os
    if not hasattr(os, 'mkfifo'):
        pytest.skip('FIFO unavailable on this platform')
    fifo = tmp_path / 'pipe'
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match='regular file'):
        read_bounded(fifo, 1024)
