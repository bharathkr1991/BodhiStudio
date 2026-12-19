# Security Policy

Bodhi Studio is a local-first desktop application with no publisher backend, telemetry, or analytics.

## Built-In Safeguards
- **Credential isolation:** API keys and tokens are stored via OS credential storage (`keyring` / Windows Credential Manager) with a user-bound Windows DPAPI fallback (`secrets.dpapi`), separate from `settings.json`.
- **Workspace Trust & approvals:** Opened folders default to Restricted Mode (`.bodhi/rules/` and `.bodhi/tools/` stay disabled until trusted). Autopilot is off by default, and file writes, shell commands, Office generation, and web/map searches require manual approval.
- **Boundary & parsing guards:** Path containment checks, sanitized subprocess environments, HTTPS checks on non-loopback endpoints, SSRF/redirect guards, `defusedxml` RSS parsing, HTML sanitization (`nh3`), Excel formula-injection neutralization, Office zip checks, and redacted local audit logs.
- **Local login note:** `users.dat` uses Argon2id hashing and exponential-backoff lockouts as a local access gate, not a tamper-proof server-side security boundary.

## Reporting a Vulnerability
Because this is a personal open-source project maintained on a best-effort basis, please report vulnerabilities via the repository's **Security** tab (if private reporting is enabled) or open an issue without posting real API keys, tokens, or sensitive local files.
