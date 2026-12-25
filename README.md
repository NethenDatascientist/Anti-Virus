# MI Security & Malware Scanner

Standalone Vercel-ready Virus, File Hash & Website Security Scanner with a live CMD-style console UI.

## Features
- **PC File & Folder Scan:** Computes SHA-256 hashes locally in the browser (files never leave the user's PC), checks risky/double extensions, and queries **70+ antivirus engines via VirusTotal API**.
- **Website / URL Scan:** Live HTTPS, security headers, HTML/script obfuscation check + VirusTotal URL check.
- **Full PC Scan (Windows Defender CMD Helper):** 1-click copyable official Microsoft `MpCmdRun.exe` scan commands (zero downloads, 100% Safe Browsing friendly).

## Deploy to GitHub + Vercel
1. Create a new GitHub repository (e.g. `mi-security-scanner`) and upload these files.
2. Import the repo in **Vercel** and click **Deploy**.
3. *(Optional, recommended)* Get a free API key from https://www.virustotal.com -> Vercel Project **Settings -> Environment Variables** -> add `VT_API_KEY` -> **Redeploy**.
