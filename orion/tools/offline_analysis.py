"""Local-only helpers. These do not connect to a host or verify vulnerabilities."""
import re


def analyze_headers(text):
    """Review one saved HTTP response header block without displaying values."""
    if '\x00' in text:
        raise ValueError('Input is not a valid text header block.')
    lines = text.replace('\r\n', '\n').split('\n')
    if lines and lines[0].startswith('HTTP/'):
        lines = lines[1:]
    headers = {}
    for line in lines:
        if not line.strip():
            break
        if line[0].isspace() or ':' not in line:
            raise ValueError('Malformed header line; provide a single HTTP response header block.')
        name, value = line.split(':', 1)
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name):
            raise ValueError('Malformed HTTP header name.')
        headers.setdefault(name.lower(), []).append(value.strip())
    if not headers:
        raise ValueError('No HTTP headers found.')
    notes = []
    for key, label in [('content-security-policy', 'Content-Security-Policy'),
                       ('x-content-type-options', 'X-Content-Type-Options'),
                       ('referrer-policy', 'Referrer-Policy')]:
        if key not in headers:
            notes.append(f'Review: {label} is missing.')
    if 'x-content-type-options' in headers and not any(v.lower() == 'nosniff' for v in headers['x-content-type-options']):
        notes.append('Review: X-Content-Type-Options is not nosniff.')
    csp = ';'.join(headers.get('content-security-policy', [])).lower()
    if 'x-frame-options' not in headers and not re.search(r'(?:^|;)\s*frame-ancestors\b', csp):
        notes.append('Review: no X-Frame-Options or CSP frame-ancestors directive found.')
    if 'strict-transport-security' not in headers:
        notes.append('Review: HSTS is absent; applicable only to HTTPS responses.')
    cookies = headers.get('set-cookie', [])
    for idx, cookie in enumerate(cookies, 1):
        flags = {part.strip().split('=', 1)[0].lower() for part in cookie.split(';')[1:]}
        missing = [name for key, name in [('secure', 'Secure'), ('httponly', 'HttpOnly'), ('samesite', 'SameSite')] if key not in flags]
        if missing:
            notes.append(f'Review: cookie {idx} lacks {", ".join(missing)}; assess whether each flag applies.')
    summary = '\n'.join('- ' + note for note in notes) if notes else '- No missing flags detected by these limited checks.'
    return ('Offline header review (heuristics, not verified vulnerabilities). Header and cookie values are not shown.\n'
            + summary + '\nReview policy contents, response context and other headers manually.')


def identify_hash(text):
    """Report format possibilities only: a digest length does not prove its algorithm."""
    value = text.strip()
    if not value or '\n' in value or '\r' in value:
        raise ValueError('Provide exactly one hash in the file.')
    formats = []
    if re.fullmatch(r'[0-9a-fA-F]+', value):
        names = {32: 'MD5, NTLM, or another 128-bit hex digest', 40: 'SHA-1 or another 160-bit hex digest',
                 64: 'SHA-256 or another 256-bit hex digest', 128: 'SHA-512 or another 512-bit hex digest'}
        if len(value) in names:
            formats.append(names[len(value)])
    if re.fullmatch(r'\$2[abxy]\$\d{2}\$[./A-Za-z0-9]{53}', value):
        formats.append('bcrypt')
    if re.match(r'^\$argon2(?:id|i|d)\$', value):
        formats.append('Argon2 (encoded format; parameters not validated)')
    if re.match(r'^\$(?:5|6)\$', value):
        formats.append('SHA-crypt (encoded format; parameters not validated)')
    return ('Possible formats: ' + ('; '.join(formats) if formats else 'unknown') +
            '. Format identification is heuristic, not proof; consult the source system. Hash value is not shown.')


def inspect_jwt(text, now=None):
    """Inspect a compact JWT's metadata, without verifying or revealing claims."""
    import base64
    import binascii
    import json
    import math
    import time

    value = text.strip()
    if len(value.encode('utf-8')) > 16 * 1024 or '\n' in value or '\r' in value:
        raise ValueError('Provide a single JWT of at most 16 KiB.')
    parts = value.split('.')
    if len(parts) != 3 or not parts[0] or not parts[1]:
        raise ValueError('Expected a three-part compact JWT.')
    def decode_object(part):
        if not re.fullmatch(r'[A-Za-z0-9_-]+', part):
            raise ValueError('Invalid JWT encoding.')
        try:
            decoded = base64.b64decode(part + '=' * (-len(part) % 4), altchars=b'-_', validate=True)
            obj = json.loads(decoded.decode('utf-8'))
        except (ValueError, UnicodeError, binascii.Error, RecursionError):
            raise ValueError('Invalid JWT encoding or JSON.') from None
        if not isinstance(obj, dict):
            raise ValueError('JWT header and payload must be JSON objects.')
        return obj
    header, payload = decode_object(parts[0]), decode_object(parts[1])
    if parts[2] and not re.fullmatch(r'[A-Za-z0-9_-]+', parts[2]):
        raise ValueError('Invalid JWT signature encoding.')
    notes = ['JWT review: signature, issuer, audience and token validity were NOT verified.',
             'Header and claim values are not displayed. Do not trust decoded data without verification.']
    alg = header.get('alg')
    if not isinstance(alg, str) or not alg:
        notes.append('- Review: algorithm is missing or invalid.')
    elif alg.lower() == 'none':
        notes.append('- Review: algorithm is none (unsigned token).')
    elif alg in ('HS256', 'HS384', 'HS512', 'RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512', 'ES256', 'ES384', 'ES512', 'EdDSA'):
        notes.append('- Algorithm is a recognized JWT algorithm; acceptability depends on your verifier configuration.')
    else:
        notes.append('- Review: algorithm is not in the recognized list.')
    if not parts[2]:
        notes.append('- Review: token has no signature segment.')
    if 'crit' in header:
        notes.append('- Review: critical header parameters are present; the verifier must understand them.')
    current = time.time() if now is None else now
    for claim, label in (('exp', 'expiration'), ('nbf', 'not-before')):
        v = payload.get(claim)
        if claim not in payload:
            notes.append(f'- {label.capitalize()} claim is absent.')
        elif isinstance(v, bool) or not isinstance(v, (int, float)) or (isinstance(v, float) and not math.isfinite(v)):
            notes.append(f'- Review: {label} claim is not a finite numeric date.')
        elif claim == 'exp':
            notes.append('- Expiration is in the past.' if v <= current else '- Expiration is in the future.')
        else:
            notes.append('- Not-before time is in the future.' if v > current else '- Not-before time has passed.')
    return '\n'.join(notes)


def inspect_url(text):
    """Assess URL structure only; never resolve, connect, or display input values."""
    from urllib.parse import urlsplit
    import ipaddress

    value = text.strip()
    if not value or len(value.encode('utf-8')) > 8192 or any(ord(c) <= 32 or ord(c) == 127 for c in value):
        raise ValueError('Provide one HTTP(S) URL without whitespace or control characters (maximum 8 KiB).')
    try:
        url = urlsplit(value)
        host, port = url.hostname, url.port
    except ValueError:
        raise ValueError('Invalid URL authority or port.') from None
    if url.scheme.lower() not in ('http', 'https') or not host:
        raise ValueError('Provide an absolute HTTP(S) URL with a host.')
    notes = ['Offline URL review: no DNS lookup or network connection was made. URL values are not displayed.']
    if url.scheme.lower() == 'http':
        notes.append('- Review: HTTP does not encrypt traffic in transit.')
    else:
        notes.append('- HTTPS scheme is present; certificate and connection were not checked.')
    if url.username is not None or url.password is not None:
        notes.append('- Review: credentials appear in the URL authority.')
    if url.fragment:
        notes.append('- A fragment is present; it is generally handled by the client.')
    if url.query:
        notes.append('- Query parameters are present; review them for sensitive data and logging exposure.')
    if any(ord(c) > 127 for c in host) or 'xn--' in host.lower():
        notes.append('- Review: host contains an internationalized or punycode label; check for lookalikes.')
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        notes.append('- Host is an IP literal; scope and certificate matching may need extra review.')
    if port is not None:
        notes.append('- An explicit port is present; check it against the authorized scope.')
    notes.append('These are structural hints, not verified vulnerabilities.')
    return '\n'.join(notes)


def inspect_cidr(text):
    """Summarize a single IP network arithmetically, without enumerating hosts."""
    import ipaddress

    value = text.strip()
    if not value or len(value) > 128 or '\n' in value or '\r' in value:
        raise ValueError('Provide one IPv4 or IPv6 address or CIDR.')
    try:
        network = ipaddress.ip_network(value, strict=False)
    except ValueError:
        raise ValueError('Invalid IPv4 or IPv6 address or CIDR.') from None
    first = network.network_address
    last = type(first)(int(first) + network.num_addresses - 1)
    return (f'Offline CIDR summary (no hosts contacted or enumerated):\n'
            f'- Network: {network}\n- Address family: IPv{network.version}\n'
            f'- Address range: {first} to {last}\n- Total addresses: {network.num_addresses:,}\n'
            'Total includes addresses that may not be usable hosts; verify scope before any assessment.')
