"""Built-in rules knowledge: titles, impact and remediation text. Used by the
deterministic (no-AI) explainer, so explanations never depend on a model."""
from __future__ import annotations

RULES = {
    "secret_aws_access_key_id": ("AWS access key ID in source", "high",
        "A leaked cloud access key can let an attacker call cloud APIs with the key's permissions.",
        "Treat the key as exposed: rotate it in the cloud console, remove it from the repository and its history, "
        "and load credentials from environment variables or a secrets manager."),
    "secret_private_key_block": ("Private key committed to repository", "high",
        "Anyone with read access to the repository can impersonate the key's owner or decrypt traffic.",
        "Revoke and replace the key pair, remove the file from the repository and history, and add it to .gitignore."),
    "secret_github_token": ("GitHub token in source", "high",
        "The token may grant read or write access to repositories and organisation data.",
        "Revoke the token in GitHub settings, issue a new one with minimal scopes, and store it outside the code."),
    "secret_slack_token": ("Slack token in source", "high",
        "The token may allow reading messages or posting as an app or user.",
        "Revoke the token in Slack, issue a replacement, and keep it out of source control."),
    "secret_google_api_key": ("Google API key in source", "medium",
        "An exposed key can be abused for quota theft or unauthorised API access depending on its restrictions.",
        "Restrict or rotate the key in Google Cloud, and inject it at build or run time instead."),
    "secret_generic_assignment": ("Possible hard-coded credential", "medium",
        "If this is a real credential, anyone who can read the code can use it.",
        "Confirm whether the value is real. If so, rotate it and move it to a secrets manager or environment variable."),
    "sensitive_file": ("Sensitive file present in repository", "medium",
        "Files such as .env or key stores often contain credentials and should not be shared with the code.",
        "Remove the file from version control, add it to .gitignore, rotate any secrets it held, and commit a "
        "sanitised example file instead."),
    "unpinned_python_deps": ("Python dependencies not pinned to exact versions", "low",
        "Builds can silently pick up new releases, including compromised or breaking ones.",
        "Pin exact versions (or use a lock file with hashes) and update deliberately."),
    "insecure_package_index": ("Package index configured without TLS or verification", "medium",
        "Packages fetched over plain HTTP or with host verification disabled can be tampered with in transit.",
        "Use an HTTPS index and remove --trusted-host."),
    "npm_wildcard_version": ("npm dependency with wildcard version", "medium",
        "A wildcard or 'latest' version lets any future release, including a malicious one, enter the build.",
        "Declare a specific version range and commit a lock file."),
    "npm_url_dependency": ("npm dependency fetched from a URL or git ref", "low",
        "Such dependencies bypass registry integrity checks and may point to mutable code.",
        "Prefer registry packages with pinned versions, or pin the git dependency to a commit hash."),
    "missing_lockfile": ("Dependency manifest without a lock file", "low",
        "Without a lock file, installs are not reproducible and dependency changes go unnoticed.",
        "Generate and commit the lock file, and install from it in CI."),
    "world_writable": ("World-writable file", "low",
        "Any local user can modify this file, which can lead to code or configuration tampering.",
        "Remove world-write permission (for example chmod o-w) unless it is required."),
    "debug_enabled": ("Debug mode enabled in configuration", "low",
        "Debug mode can expose stack traces, settings and an interactive console in production.",
        "Disable debug in production configuration and drive it from an environment variable."),
    "docker_root_user": ("Container image runs as root", "low",
        "A compromise of the application inherits root inside the container, easing escape and tampering.",
        "Add a USER instruction that switches to an unprivileged account."),
    "exposed_service": ("Potentially risky network service reachable", "medium",
        "Some services are frequently abused when exposed (cleartext protocols, unauthenticated databases, admin interfaces).",
        "Confirm the service is intended to be reachable from this network position; restrict it with a firewall, "
        "require authentication and encryption, or disable it."),
}


def rule_text(rule_id: str):
    """(title, default_severity, impact, remediation) with a safe fallback."""
    return RULES.get(rule_id, (rule_id, "info", "No built-in guidance for this rule.", "Review manually."))
