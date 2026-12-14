"use strict";

document.addEventListener("DOMContentLoaded", () => {
  // 1. Theme Toggle
  const root = document.documentElement;
  const toggle = document.getElementById("themeToggle");
  const icon = document.getElementById("themeIcon");
  const label = document.getElementById("themeLabel");

  function applyTheme(theme) {
    root.setAttribute("data-theme", theme);
    localStorage.setItem("theme", theme);
    if (icon) icon.textContent = theme === "light" ? "🌙" : "☀️";
    if (label) label.textContent = theme === "light" ? "Dark Mode" : "Light Mode";
  }

  applyTheme(localStorage.getItem("theme") || "dark");

  if (toggle) {
    toggle.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      applyTheme(next);
    });
  }

  // 2. Built-in Fictional Demo Samples
  const DEMOS = {
    obvious: {
      headers: `From: "PayPal Security" <security@update-paypal-alert.invalid>
Reply-To: verify-user@fast-mail-srv.invalid
Return-Path: <bounce@fast-mail-srv.invalid>
Authentication-Results: mx.example.invalid; spf=fail; dkim=fail; dmarc=fail`,
      body: `URGENT SECURITY ALERT: Your account has been temporarily suspended due to unusual login activity!

You must verify your password and billing details within 24 hours or your account will be permanently closed.

Click here immediately to restore access: http://198.51.100.42/login-verify
Backup link: http://bit.ly/restore-account-now

Attached: Security_Verification_Form.pdf.exe (Please enable macros if prompted).`
    },
    sophisticated: {
      headers: `From: "IT Helpdesk" <helpdesk@corp-sso-support.invalid>
Reply-To: support-desk@external-portal.invalid
Authentication-Results: mx.example.invalid; spf=softfail; dkim=none; dmarc=fail`,
      body: `Hello,

Our mandatory quarterly MFA token synchronization is scheduled for today. Employees who do not re-authenticate their corporate credentials before 5:00 PM will lose VPN and email access.

Review policy and sign in via our SSO portal: https://login.microsoftonline.com.auth-verify.invalid/session

Regards,
Enterprise Identity Team`
    },
    m365: {
      headers: `From: "Microsoft 365 Admin" <no-reply@m365-license-billing.invalid>
Reply-To: billing@m365-renew-portal.invalid
Authentication-Results: mx.example.invalid; spf=fail; dkim=none; dmarc=fail`,
      body: `Action Required: Your Microsoft 365 Business subscription expires today.

To prevent immediate suspension of your mailbox and OneDrive files, confirm your admin password and MFA verification code now:
https://m365-account-recovery.invalid/oauth/login`
    },
    parcel: {
      headers: `From: "Express Parcel Delivery" <tracking@parcel-customs-notice.invalid>
Authentication-Results: mx.example.invalid; spf=fail; dkim=fail; dmarc=none`,
      body: `Delivery Attempt Failed: Package #EXP-884920 is held at our distribution center due to an unpaid customs clearance fee of $2.99.

Schedule redelivery and submit card payment within 12 hours:
http://tinyurl.com/parcel-fee-pay

Attachment: Shipping_Label_Invoice.docm (Enable editing and macros to view barcode).`
    },
    bec: {
      headers: `From: "CEO Office" <ceo.executive.desk@gmail.com>
Reply-To: director.urgent.wire@proton.me
Authentication-Results: mx.example.invalid; spf=pass; dkim=pass; dmarc=none`,
      body: `Are you at your desk? I am in a confidential board meeting and cannot take calls right now.

We need to process an urgent wire transfer of $18,500 to a new acquisition vendor today. Please update the vendor bank account details on file and send me the confirmation receipt as soon as possible. Keep this strictly confidential.`
    },
    legit: {
      headers: `From: "GitHub" <noreply@github.com>
Reply-To: noreply@github.com
Authentication-Results: mx.github.com; spf=pass; dkim=pass; dmarc=pass`,
      body: `Hi Bhanu,

A new SSH public key (Workstation-Key) was added to your GitHub account on December 14, 2026.

If you added this key, no further action is needed. You can review your security settings anytime at https://github.com/settings/keys.`
    }
  };

  // 3. Grab Inputs & Wire Buttons (supports both IDs and fallback selectors)
  const textareas = document.querySelectorAll("textarea");
  const emailInput = document.getElementById("emailInput") || textareas[0];
  const headersInput = document.getElementById("headersInput") || textareas[1];
  const analyseBtn = document.getElementById("analyseBtn") || Array.from(document.querySelectorAll("button")).find(b => /analyse/i.test(b.textContent));
  const clearBtn = document.getElementById("clearBtn") || Array.from(document.querySelectorAll("button")).find(b => /clear/i.test(b.textContent));

  const demoMap = [
    ["obvious", /obvious/i],
    ["sophisticated", /sophisticated/i],
    ["m365", /microsoft|365/i],
    ["parcel", /parcel|delivery/i],
    ["bec", /invoice|bec/i],
    ["legit", /legitimate/i]
  ];

  document.querySelectorAll(".demo-btn, button").forEach(btn => {
    const key = btn.dataset?.demo || (demoMap.find(([, rx]) => rx.test(btn.textContent))?.[0]);
    if (key && DEMOS[key]) {
      btn.addEventListener("click", () => {
        if (emailInput) emailInput.value = DEMOS[key].body;
        if (headersInput) {
          headersInput.value = DEMOS[key].headers;
          const details = headersInput.closest("details");
          if (details) details.open = true;
        }
        runAnalysis();
      });
    }
  });

  if (analyseBtn) analyseBtn.addEventListener("click", runAnalysis);
  if (clearBtn) {
    clearBtn.addEventListener("click", () => {
      if (emailInput) emailInput.value = "";
      if (headersInput) headersInput.value = "";
      const existing = document.getElementById("resultsContainer");
      if (existing) existing.remove();
    });
  }

  // 4. Detection Rules Engine
  const RULES = [
    {
      id: "AUTH_FAIL",
      cat: "Sender & Authentication",
      points: 30,
      title: "Email Authentication Failure (SPF / DKIM / DMARC)",
      regex: /(spf=fail|spf=softfail|dkim=fail|dmarc=fail)/i,
      why: "The sending mail server failed cryptographic or DNS sender verification, indicating possible domain spoofing.",
      fix: "Treat the sender address as unverified and check the originating server IP before trusting the message."
    },
    {
      id: "REPLY_MISMATCH",
      cat: "Sender & Authentication",
      points: 25,
      title: "Sender vs. Reply-To Domain Mismatch",
      custom: (hdr) => {
        const fromM = hdr.match(/^From:.*@([a-z0-9.-]+)/im);
        const replyM = hdr.match(/^Reply-To:.*@([a-z0-9.-]+)/im);
        if (fromM && replyM && fromM[1].toLowerCase() !== replyM[1].toLowerCase()) {
          return `From: @${fromM[1]} vs Reply-To: @${replyM[1]}`;
        }
        return null;
      },
      why: "Replies are routed to a different domain than the visible sender, a common spoofing and BEC tactic.",
      fix: "Do not hit Reply. Contact the organization using a verified address from their official website."
    },
    {
      id: "CRED_HARVEST",
      cat: "Credential & Sensitive Requests",
      points: 25,
      title: "Credential, Password, or MFA Code Request",
      regex: /(verify your password|confirm your admin password|mfa verification code|re-authenticate|login credentials|enter your password)/i,
      why: "Legitimate security teams never ask users to submit passwords or MFA codes through email links.",
      fix: "Navigate directly to the official login page via your browser bookmark rather than clicking links in the email."
    },
    {
      id: "PAYMENT_BEC",
      cat: "Payment & BEC Fraud",
      points: 25,
      title: "Urgent Wire Transfer, Gift Card, or Bank-Detail Change",
      regex: /(wire transfer|bank account details|gift card|unpaid customs.*fee|card payment|confidential.*meeting)/i,
      why: "Business Email Compromise (BEC) attackers pressure staff into sending funds or changing vendor banking details.",
      fix: "Verify any payment or banking change out-of-band by calling a known, trusted phone number."
    },
    {
      id: "URGENCY_THREAT",
      cat: "Threats & Social Engineering",
      points: 18,
      title: "Urgency or Account Suspension Threat",
      regex: /(temporarily suspended|permanently closed|within 24 hours|within 12 hours|expires today|immediate suspension|urgent security alert)/i,
      why: "Artificial deadlines create panic so recipients act before verifying the sender.",
      fix: "Pause and independently check your account status inside the official app or website."
    },
    {
      id: "IP_OR_SHORT_URL",
      cat: "Links & Attachments",
      points: 25,
      title: "Raw IP-Address URL or Shortened Link",
      regex: /(https?:\/\/\d{1,3}(?:\.\d{1,3}){3}[^\s]*|https?:\/\/(?:bit\.ly|tinyurl\.com|t\.co|goo\.gl)\/[^\s]+)/i,
      why: "Raw IP addresses and URL shorteners disguise the true destination domain to bypass user inspection.",
      fix: "Never click obfuscated links; expand or inspect URLs in an isolated sandbox."
    },
    {
      id: "DECEPTIVE_SUBDOMAIN",
      cat: "Links & Attachments",
      points: 22,
      title: "Lookalike Domain or Brand Spoofing in URL",
      regex: /https?:\/\/[^\s]*(?:microsoftonline\.com\.|paypal-alert|m365-login|m365-account|dhl-tracking|parcel-customs)[^\s]*/i,
      why: "Attackers embed trusted brand names inside subdomains or lookalike domains to trick quick visual checks.",
      fix: "Inspect the root domain right before the first single slash (/) to verify who actually owns the site."
    },
    {
      id: "RISKY_ATTACHMENT_MACRO",
      cat: "Links & Attachments",
      points: 30,
      title: "Executable / Double-Extension File or Macro Prompt",
      regex: /(\.[a-z0-9]{2,4}\.(?:exe|scr|bat|js|vbs)|\.docm|\.xlsm|enable macros|enable editing and macros)/i,
      why: "Double extensions (like .pdf.exe) and macro-enabled documents are primary malware delivery vectors.",
      fix: "Do not download or open the attachment. Report the email to your security team."
    }
  ];

  // 5. Run Analysis & Render Dashboard
  function runAnalysis() {
    const body = emailInput ? emailInput.value.trim() : "";
    const headers = headersInput ? headersInput.value.trim() : "";

    if (!body && !headers) {
      alert("Please paste an email or select one of the demo examples first.");
      return;
    }

    const combined = `${headers}\n${body}`;
    const urls = [...new Set(combined.match(/https?:\/\/[^\s<>"]+/gi) || [])];
    const files = [...new Set(combined.match(/\b[\w.-]+\.(?:pdf\.exe|exe|docm|xlsm|zip|scr|bat|pdf|docx)\b/gi) || [])];

    let rawScore = 0;
    const findings = [];
    const catTotals = {
      "Sender & Authentication": { score: 0, max: 55 },
      "Credential & Sensitive Requests": { score: 0, max: 25 },
      "Payment & BEC Fraud": { score: 0, max: 25 },
      "Threats & Social Engineering": { score: 0, max: 20 },
      "Links & Attachments": { score: 0, max: 55 }
    };

    RULES.forEach(rule => {
      let matchedSnippet = null;
      if (rule.custom) {
        matchedSnippet = rule.custom(combined);
      } else if (rule.regex) {
        const m = combined.match(rule.regex);
        if (m) matchedSnippet = m[0];
      }

      if (matchedSnippet) {
        rawScore += rule.points;
        if (catTotals[rule.cat]) {
          catTotals[rule.cat].score = Math.min(catTotals[rule.cat].max, catTotals[rule.cat].score + rule.points);
        }
        findings.push({
          ...rule,
          snippet: matchedSnippet
        });
      }
    });

    const score = Math.min(100, rawScore);
    const level = score >= 60 ? "HIGH RISK" : score >= 25 ? "SUSPICIOUS" : "LOW RISK";
    const color = score >= 60 ? "#ef4444" : score >= 25 ? "#f59e0b" : "#10b981";
    const summary = score >= 60
      ? "Multiple high-confidence phishing indicators detected. Do not click links, reply, or open attachments."
      : score >= 25
      ? "Suspicious patterns found. Independently verify the sender before taking any action."
      : "No obvious phishing indicators detected. Continue following standard email verification practices.";

    const triggeredGroups = Object.values(catTotals).filter(c => c.score > 0).length;

    let rc = document.getElementById("resultsContainer");
    if (!rc) {
      rc = document.createElement("section");
      rc.id = "resultsContainer";
      rc.className = "card";
      rc.style.marginTop = "24px";
      const anchor = emailInput?.closest("section, .card") || document.querySelector("main") || document.body;
      if (anchor.parentNode && anchor !== document.body) {
        anchor.parentNode.insertBefore(rc, anchor.nextSibling);
      } else {
        document.body.appendChild(rc);
      }
    }

    const r = 46;
    const circ = (2 * Math.PI * r).toFixed(2);
    const offset = (circ - (circ * score) / 100).toFixed(2);

    rc.innerHTML = `
      <div style="display:flex;flex-wrap:wrap;gap:24px;align-items:center;padding-bottom:20px;border-bottom:1px solid var(--border, #263042);">
        <div style="position:relative;width:120px;height:120px;flex-shrink:0;">
          <svg width="120" height="120" viewBox="0 0 120 120" style="transform:rotate(-90deg);">
            <circle cx="60" cy="60" r="${r}" stroke="var(--border, #263042)" stroke-width="10" fill="none" />
            <circle cx="60" cy="60" r="${r}" stroke="${color}" stroke-width="10" stroke-dasharray="${circ}" stroke-dashoffset="${offset}" stroke-linecap="round" fill="none" />
          </svg>
          <div style="position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;">
            <span style="font-size:1.65rem;font-weight:800;color:${color};line-height:1;">${score}</span>
            <span style="font-size:0.72rem;color:var(--text-muted, #94a3b8);">OUT OF 100</span>
          </div>
        </div>
        <div style="flex:1;min-width:240px;">
          <span style="display:inline-block;padding:4px 12px;border-radius:999px;font-size:0.78rem;font-weight:700;background:${color}22;color:${color};border:1px solid ${color}66;margin-bottom:8px;">${level}</span>
          <h2 style="margin:0 0 6px;font-size:1.25rem;">Threat Triage Verdict</h2>
          <p style="margin:0;color:var(--text-muted, #94a3b8);font-size:0.92rem;line-height:1.5;">${summary}</p>
        </div>
      </div>

      <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin:20px 0;">
        ${statBox("Characters Analysed", combined.length)}
        ${statBox("Headers Detected", headers.length > 0 || /^From:/im.test(body) ? "Yes" : "No")}
        ${statBox("Web Addresses Found", urls.length)}
        ${statBox("File Names Found", files.length)}
        ${statBox("Warning Signs Found", findings.length)}
        ${statBox("Score Groups Triggered", `${triggeredGroups} / 5`)}
      </div>

      <div style="margin:22px 0;padding:16px;border-radius:10px;background:var(--surface-alt, rgba(255,255,255,0.03));border:1px solid var(--border, #263042);">
        <h3 style="margin:0 0 12px;font-size:0.98rem;">Risk Category Breakdown</h3>
        ${Object.entries(catTotals).map(([name, val]) => {
          const pct = Math.round((val.score / val.max) * 100);
          return `
            <div style="margin-bottom:10px;">
              <div style="display:flex;justify-content:space-between;font-size:0.82rem;margin-bottom:4px;">
                <span>${name}</span>
                <span style="color:var(--text-muted, #94a3b8);">${val.score} / ${val.max} pts</span>
              </div>
              <div style="height:7px;border-radius:999px;background:var(--border, #263042);overflow:hidden;">
                <div style="height:100%;width:${pct}%;background:${val.score > 0 ? color : "transparent"};border-radius:999px;"></div>
              </div>
            </div>`;
        }).join("")}
      </div>

      <div>
        <h3 style="margin:0 0 12px;font-size:1rem;">Explainable Warning Signs (${findings.length})</h3>
        ${findings.length === 0
          ? `<p style="color:var(--text-muted, #94a3b8);font-size:0.9rem;">No high-risk phishing rules were triggered by this message.</p>`
          : findings.map(f => `
            <div style="padding:14px 16px;margin-bottom:12px;border-radius:10px;background:var(--surface-alt, rgba(255,255,255,0.03));border:1px solid var(--border, #263042);border-left:4px solid ${color};">
              <div style="display:flex;justify-content:space-between;align-items:center;gap:10px;margin-bottom:8px;">
                <strong style="font-size:0.95rem;">${esc(f.title)}</strong>
                <span style="padding:2px 9px;border-radius:999px;font-size:0.78rem;font-weight:700;background:${color}22;color:${color};">+${f.points} pts</span>
              </div>
              <div style="font-size:0.72rem;text-transform:uppercase;letter-spacing:0.05em;color:var(--text-muted, #94a3b8);margin-bottom:4px;">Taken from the message</div>
              <code style="display:block;padding:8px 10px;border-radius:6px;background:rgba(0,0,0,0.28);font-size:0.82rem;margin-bottom:10px;word-break:break-all;">${esc(f.snippet)}</code>
              <p style="margin:0 0 6px;font-size:0.86rem;"><strong>Why this matters:</strong> ${esc(f.why)}</p>
              <p style="margin:0;font-size:0.86rem;"><strong>What to do about it:</strong> ${esc(f.fix)}</p>
              <div style="margin-top:8px;font-family:monospace;font-size:0.75rem;color:var(--text-muted, #94a3b8);">Indicator code: ${f.id} | Category: ${f.cat}</div>
            </div>`).join("")}
      </div>
    `;

    rc.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function statBox(labelText, valueText) {
    return `
      <div style="padding:12px;border-radius:8px;background:var(--surface-alt, rgba(255,255,255,0.03));border:1px solid var(--border, #263042);">
        <div style="font-size:0.74rem;color:var(--text-muted, #94a3b8);">${labelText}</div>
        <div style="font-size:1.2rem;font-weight:800;margin-top:4px;">${valueText}</div>
      </div>`;
  }

  function esc(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }
});