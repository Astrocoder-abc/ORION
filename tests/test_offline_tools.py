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


def token(header, payload, signature='signature'):
    import base64
    import json
    def part(obj):
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip('=')
    return part(header) + '.' + part(payload) + '.' + signature


def test_jwt_metadata_is_unverified_redacted_and_checks_dates():
    from orion.tools.offline_analysis import inspect_jwt
    value = token({'alg': 'none', 'kid': 'private-key-id'},
                  {'exp': 99, 'nbf': 200, 'email': 'private@example.test'}, '')
    result = inspect_jwt(value, now=100)
    assert 'NOT verified' in result and 'unsigned token' in result and 'no signature' in result
    assert 'Expiration is in the past' in result and 'Not-before time is in the future' in result
    assert value not in result and 'private-key-id' not in result and 'private@example.test' not in result


def test_jwt_rejects_malformed_and_handles_numeric_edge_cases():
    from orion.tools.offline_analysis import inspect_jwt
    for value in ('a.b', 'a.!.c', 'YWJj.e30.signature', 'e30.e30.!'):
        with pytest.raises(ValueError):
            inspect_jwt(value)
    result = inspect_jwt(token({'alg': 'HS256'}, {'exp': True, 'nbf': 10 ** 400}), now=0)
    assert 'not a finite numeric date' in result and 'Not-before time is in the future' in result
    assert 'signature' in result and 'NOT verified' in result


def test_url_review_redacts_user_input_and_never_connects(monkeypatch):
    import socket
    from orion.tools.offline_analysis import inspect_url
    monkeypatch.setattr(socket, 'socket', lambda *a, **kw: pytest.fail('unexpected network access'))
    value = 'http://user:secret@127.0.0.1:8080/private?password=topsecret#fragment'
    result = inspect_url(value)
    assert 'credentials' in result and 'HTTP does not encrypt' in result and 'IP literal' in result
    assert 'Query parameters' in result and 'explicit port' in result
    assert all(s not in result for s in ('secret', 'user', '127.0.0.1', 'private', '8080'))
    with pytest.raises(ValueError, match='HTTP'):
        inspect_url('file:///etc/passwd')
    with pytest.raises(ValueError, match='port'):
        inspect_url('https://example.test:99999/')


def test_cidr_summary_is_arithmetic_and_handles_ipv6():
    from orion.tools.offline_analysis import inspect_cidr
    assert '192.0.2.0/24' in inspect_cidr('192.0.2.5/24')
    assert '256' in inspect_cidr('192.0.2.5/24')
    result = inspect_cidr('::1/128')
    assert '::1 to ::1' in result and 'IPv6' in result
    result = inspect_cidr('::/0')
    assert 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff' in result
    with pytest.raises(ValueError):
        inspect_cidr('192.0.2.1/99')


def test_workbench_and_new_cli_commands_share_limits(tmp_path):
    from orion.tools.workbench import BY_COMMAND, BY_NAME, analyze
    assert set(BY_COMMAND) == {'inspect-headers', 'identify-hash', 'inspect-jwt', 'inspect-url', 'inspect-cidr'}
    with pytest.raises(ValueError, match='exceeds'):
        analyze(BY_NAME['CIDR summary'], 'a' * 129)
    file = tmp_path / 'url.txt'
    file.write_text('http://example.test/?password=private', encoding='utf-8')
    result = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'inspect-url', str(file)], capture_output=True, text=True)
    assert result.returncode == 0 and 'HTTP does not encrypt' in result.stdout
    assert 'private' not in result.stdout
    file.write_text('::1/128', encoding='utf-8')
    result = subprocess.run([sys.executable, str(ROOT / 'main.py'), 'inspect-cidr', str(file)], capture_output=True, text=True)
    assert result.returncode == 0 and '::1 to ::1' in result.stdout
