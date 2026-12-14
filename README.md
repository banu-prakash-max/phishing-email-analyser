# 🛡️ Phishing Email Analyser — Local SOC Threat Triage

[![Live Demo](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-2ea44f?style=for-the-badge)](https://banu-prakash-max.github.io/phishing-email-analyser/)
![Client-Side](https://img.shields.io/badge/Architecture-100%25%20Client--Side-0ea5e9?style=for-the-badge)
![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-6366f1?style=for-the-badge)

A browser-based SOC Tier-1 phishing triage dashboard built in vanilla HTML, CSS, and JavaScript. Inspects raw RFC-822 email headers and message bodies locally without sending sensitive email data to external servers or APIs.

🔗 **Live Application:** [https://banu-prakash-max.github.io/phishing-email-analyser/](https://banu-prakash-max.github.io/phishing-email-analyser/)

---

## Key Features
* **Privacy-First Local Execution:** All parsing, regex rule matching, and DOM rendering run locally in the browser with zero backend uploads.
* **Explainable Threat Scoring (0–100):** Replaces opaque scores with a circular SVG risk gauge, category progress breakdowns, and indicator cards detailing matched snippets, security impact, and analyst remediation steps.
* **RFC-822 Header & Body Inspection:** Evaluates `Authentication-Results` (`SPF`, `DKIM`, `DMARC` failures), `From` vs. `Reply-To` domain mismatches, credential/MFA harvesting lures, Business Email Compromise (BEC) payment requests, raw IP/shortened/lookalike URLs, and double-extension or macro-enabled attachments.
* **XSS-Safe Rendering:** Sanitizes untrusted email snippets via HTML entity escaping (`esc()`) before DOM injection.
* **Built-In Fictional Triage Scenarios:** Includes 6 one-click sample emails spanning high-risk phishing, BEC wire fraud, and clean baseline notifications, plus Dark/Light SOC dashboard themes.

---

## Detection Rules Overview

| Indicator Code | Category | Weight | What It Detects |
| :--- | :--- | :---: | :--- |
| `AUTH_FAIL` | Sender & Authentication | +30 | `spf=fail`, `spf=softfail`, `dkim=fail`, or `dmarc=fail` in headers |
| `REPLY_MISMATCH` | Sender & Authentication | +25 | Mismatch between `From:` domain and `Reply-To:` domain |
| `CRED_HARVEST` | Credential & Sensitive Requests | +25 | Requests for passwords, MFA codes, or re-authentication |
| `PAYMENT_BEC` | Payment & BEC Fraud | +25 | Urgent wire transfers, gift cards, or vendor bank-detail changes |
| `URGENCY_THREAT` | Threats & Social Engineering | +18 | Account suspension threats and artificial countdown deadlines |
| `IP_OR_SHORT_URL` | Links & Attachments | +25 | Raw IPv4 URLs or URL shorteners (`bit.ly`, `tinyurl.com`, `t.co`) |
| `DECEPTIVE_SUBDOMAIN` | Links & Attachments | +22 | Lookalike brand domains and deceptive nested subdomains |
| `RISKY_ATTACHMENT_MACRO` | Links & Attachments | +30 | Double extensions (`.pdf.exe`, `.scr`, `.bat`) and macro lures (`.docm`, `.xlsm`) |

---

## Running Locally
1. Clone or download this repository.
2. Open `index.html` directly in any modern web browser (no build step, server, or API key required).
