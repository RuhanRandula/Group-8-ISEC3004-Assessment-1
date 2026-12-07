# ISEC3004 Assignment 1 — Group 8: Vulnerability Analysis, Detection, Tracing & Mitigation

Curtin University Colombo — ISEC3004 Cyber Crime and Security Enhanced Programming
Group Security Project (25%) — submitted 14 October 2026

> Warning: **This repository contains deliberately vulnerable code.** Every vulnerable application here
> is for educational demonstration only. Run everything on `localhost` / `127.0.0.1`, never on a
> network-exposed or production host.

## Group members

| Member | Role | Vulnerability |
|---|---|---|
| N.A.S.S. Wickramaratne ([@Spencer-Wickramaratne](https://github.com/Spencer-Wickramaratne)) | Vulnerable Application Developer | DOM-based XSS |
| R.R. Nanayakkara ([@Susangatha](https://github.com/Susangatha)) | Exploit, Detection & Mitigation Lead | DOM-based XSS |
| H.P.S.M. Arunadee ([@Sahansa-Mahelie](https://github.com/Sahansa-Mahelie)) | Vulnerable Application Developer | Path Traversal |
| W.D.S. Withanage ([@Warsha-Wijerathne](https://github.com/Warsha-Wijerathne)) | Exploit, Detection & Mitigation Lead | Path Traversal |
| C.D.W. Wijerathne ([@RuhanRandula](https://github.com/RuhanRandula)) | Project Manager & QA Lead | Report, presentation, both vulnerabilities |


## What's in here

Two vulnerabilities, each shipped as a **vulnerable version** and a **mitigated version**, with an
exploit script / exploit procedure and detection evidence for both.

### 1. DOM-based Cross-Site Scripting — CWE-79
**CurtiBoard**, a small Flask app mimicking a university notice board.

| | |
|---|---|
| Source | `location.hash` (the URL fragment — never sent to the server) |
| Sink | `innerHTML` in `static/js/board.js` |
| Exploit | `exploit/dom_xss_exploit.py` prints 4 ready-to-use payload URLs (cookie theft, silent `fetch()` exfiltration, page defacement, URL-encoded bypass of naive filters) |
| Detection | Browser DevTools, Burp Suite DOM Invader, OWASP ZAP HUD |
| Mitigation | **Layer 1:** `innerHTML` → `textContent` (the sink no longer invokes the HTML parser). **Layer 2 (defence-in-depth):** a `Content-Security-Policy` header in `app.py` |

```
dom_xss_demo_vulnerable/   the vulnerable app (preserved as-is for the live demo — do not edit)
dom_xss_demo/              the mitigated app + exploit/dom_xss_exploit.py
```
Run instructions: [`DOM_XSS_Readme.txt`](./DOM_XSS_Readme.txt)

### 2. Path Traversal — CWE-22
A Java console file viewer and a web-based **Student Portal**, each as vulnerable/mitigated pairs.

| | |
|---|---|
| Root cause | A user-supplied filename concatenated onto a base directory with no canonicalisation |
| Exploit | `../confidential/confidential.txt` (or deeper, e.g. `../../`, to escape the project entirely) |
| Detection | Application console logging, Burp Suite, OWASP ZAP, Windows Process Monitor |
| Mitigation | Canonical-path validation per **SEI CERT IDS02-J** *"Canonicalize path names before validating them"* (now maintained as FIO16-J) — resolve both the base directory and the requested file to their real, symlink-free path, then require the requested path to start with the base path |

```
path_traversal_demo/src/   FileViewer / FileViewerMitigated (console), StudentPortalServer / StudentPortalServerMitigated (web)
path_traversal_demo/       documents, downloads, resources, reports, attachments (legitimate fixtures), confidential (restricted — never linked from the UI)
```
Run instructions: [`PATH_TRAVERSAL_Readme.txt`](./PATH_TRAVERSAL_Readme.txt) — **note:** the web
portal and the console viewer are launched from different working directories; see that file
before running either one.

### Quality assurance
`qa/` — Pylint, Flake8, Pycodestyle and Bandit scan output for the DOM XSS Flask code,
before and after the security fixes.

## Assignment brief

Investigate two vulnerabilities: design/adapt vulnerable code, demonstrate exploitation, detect
and trace the resulting activity with security tooling, implement and justify a mitigation, and
verify it. Full write-up, evidence, and project-management documentation are in the report
(submitted separately, not committed to this repository).
