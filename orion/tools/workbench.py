"""Shared registry and input limits for the local analysis workbench."""
from dataclasses import dataclass
from typing import Callable

from .offline_analysis import analyze_headers, identify_hash, inspect_cidr, inspect_jwt, inspect_url


@dataclass(frozen=True)
class OfflineTool:
    name: str
    command: str
    hint: str
    max_bytes: int
    analyze: Callable[[str], str]


TOOLS = (
    OfflineTool('HTTP headers', 'inspect-headers', 'One saved HTTP response header block.', 256 * 1024, analyze_headers),
    OfflineTool('Hash format', 'identify-hash', 'One hash. Format identification is ambiguous.', 4096, identify_hash),
    OfflineTool('JWT metadata', 'inspect-jwt', 'One compact JWT. Signatures are not verified.', 16 * 1024, inspect_jwt),
    OfflineTool('URL structure', 'inspect-url', 'One HTTP(S) URL. No network request is made.', 8192, inspect_url),
    OfflineTool('CIDR summary', 'inspect-cidr', 'One IP address or CIDR. Addresses are not scanned.', 128, inspect_cidr),
)
BY_NAME = {tool.name: tool for tool in TOOLS}
BY_COMMAND = {tool.command: tool for tool in TOOLS}


def analyze(tool, text):
    if len(text.encode('utf-8')) > tool.max_bytes:
        raise ValueError(f'Input exceeds {tool.max_bytes:,} bytes for {tool.name}.')
    return tool.analyze(text)
