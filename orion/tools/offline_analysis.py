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
