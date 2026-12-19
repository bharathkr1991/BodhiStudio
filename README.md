# Bodhi Studio

A local-first Windows desktop IDE and BYOK (Bring-Your-Own-Key) AI workbench built with Python and PySide6.

> **Project status:** Personal open-source project shared as-is. Issues and pull requests are welcome, though updates and support are best-effort only.

## Features
- Tabbed dark-theme code editor (optional locally self-hosted Monaco via Qt WebEngine when bundled)
- Integrated multi-tab command shell (`CMD` / `PowerShell`)
- Direct BYOK AI integrations (Google Gemini / Vertex AI, OpenAI-compatible/local endpoints, AWS Bedrock)
- Local Office document generation & inspection (`.xlsx`, `.pptx`, `.docx`, `matplotlib`, `numpy`)
- Approved web and OpenStreetMap research helpers

## Security & Privacy Design
- **Zero publisher telemetry:** No backend server, analytics, tracking, or crash-reporting service collects your code, prompts, logs, or API keys.
- **Credential isolation:** Non-secret settings live in `%USERPROFILE%\.bodhi_studio\settings.json`; API keys and tokens are stored in Windows Credential Manager (`keyring`) with a user-bound DPAPI fallback (`secrets.dpapi`).
- **Workspace Trust & approvals:** Opened folders default to Restricted Mode (`.bodhi/rules/` and `.bodhi/tools/` stay disabled until trusted), Autopilot is off by default, and writes/commands/searches prompt for approval.
- **Defense-in-depth:** Path containment guards, sanitized subprocess environments, HTTPS checks on non-loopback endpoints, `defusedxml` RSS parsing, HTML sanitization (`nh3`), Excel formula-injection neutralization, and redacted local audit logs.
- **Local login note:** `users.dat` is a local convenience gate backed by Argon2id hashing and exponential-backoff lockouts, not a tamper-proof server-side license boundary.
- **Third-party connections:** Requests sent to your configured AI providers or approved web/map lookups go directly from your machine to those services under their respective privacy policies.

## Run from Source
```powershell
git clone https://github.com/bharathkr1991/BodhiStudio.git
cd BodhiStudio
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# Create your local login account (required on first run)
python auth/manage_users.py add

python main.py
```

## License
Licensed under the **GNU General Public License v3.0 or later** (GPL-3.0-or-later). See [LICENSE](LICENSE).

This program comes with **ABSOLUTELY NO WARRANTY**; see Sections 15 and 16 of the GPLv3 for details.
