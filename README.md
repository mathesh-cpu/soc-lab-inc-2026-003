
---

#### Repository 3: `soc-lab-inc-2026-003/README.md`

```markdown
# INC-2026-003: Phishing Email Triage & OSINT Investigation

**Role:** Tier-1 SOC Analyst  
**Artifacts Analyzed:** Raw RFC 5322 Email (`phishing-alert-sample.eml`), SMTP Headers, OSINT Feeds  
**OSINT Tools:** MXToolbox Email Header Analyzer, AbuseIPDB, VirusTotal, `urlscan.io`  
**MITRE ATT&CK:** `T1566.001` (Spearphishing Attachment), `T1566.002` (Spearphishing Link), `T1036.005` (Masquerading)  
**Verdict:** True Positive — High-Severity Credential Harvesting & Malware Delivery (Escalated)

---

## 1. Executive Summary

Triaged a suspicious urgent MFA re-verification email sent to `employee.finance@example-corp.com` spoofing internal `"IT Security Helpdesk" <security-alerts@example-corp.com>`. Full SMTP header forensics and passive OSINT enrichment confirmed the message originated from blacklisted external relay **`185.220.101.34`** (`relay-out04.mail-auth-reset.net`) via `PHPMailer 6.8.0`, failed **`SPF`**, **`DKIM`**, and **`DMARC`** checks, embedded a deceptive unencrypted credential-harvesting link (`?uid=fin04`), and carried a malicious executable payload (`MFA_Cert_Updater.exe`) flagged by **66/68** antivirus engines on VirusTotal.

---

## 2. SMTP Header & OSINT Enrichment Findings

| Indicator Category | Observed Artifact | Forensic / OSINT Verdict |
| :--- | :--- | :--- |
| **Sender Alignment** | `From: security-alerts@example-corp.com` vs. `Return-Path: bounce-9482@mail-auth-reset.net` | Spoofed corporate sender; `Reply-To` routes externally to `helpdesk-recovery@mail-auth-reset.net`. |
| **Email Authentication** | `spf=fail`, `dkim=none`, `dmarc=fail` (`p=REJECT`) | Failed server authorization, cryptographic signing, and domain alignment. |
| **Originating Relay IP** | `185.220.101.34` (`relay-out04.mail-auth-reset.net`) | Flagged on DNS blacklist in MXToolbox; confirmed Tor exit node / malicious relay in AbuseIPDB. |
| **Phishing URL & Domain** | `http://login-verify.mail-auth-reset.net/sso-update?uid=fin04` | Masked behind `https://sso.example-corp.com/mfa-verify`; `0` historical scans in `urlscan.io` (newly staged lookalike domain). |
| **Attachment Hash** | `MFA_Cert_Updater.exe` (`275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f`) | Flagged malicious by **66 / 68** security vendors on VirusTotal. |

### Visual Evidence
* **MXToolbox Delivery & Relay Blacklist Check:**  
  ![MXToolbox Delivery and Relay](screenshots/01a-mxtoolbox-delivery-relay.png)
* **MXToolbox Parsed SMTP Headers & `PHPMailer` Trace:**  
  ![MXToolbox Parsed Headers](screenshots/01b-mxtoolbox-headers-parsed.png)
* **AbuseIPDB Originating IP Reputation (`185.220.101.34`):**  
  ![AbuseIPDB IP Reputation](screenshots/02-abuseipdb-ip-reputation.png)
* **VirusTotal Attachment Hash Detection (`66/68`):**  
  ![VirusTotal Hash Detection](screenshots/03-virustotal-hash-detection.png)
* **`urlscan.io` Passive Domain Lookup (`mail-auth-reset.net`):**  
  ![urlscan Domain Lookup](screenshots/04-urlscan-domain-lookup.png)

---

## 3. Tier-1 Containment & Escalation Actions

1. **Email Gateway Purge:** Quarantine all inbound messages matching `Message-ID <20261223091420.9482.sec@mail-auth-reset.net>` or domain `mail-auth-reset.net`, and enforce strict `DMARC p=REJECT` filtering.
2. **Perimeter & DNS Blocking:** Block IP `185.220.101.34` at the edge firewall and sinkhole `mail-auth-reset.net` / `login-verify.mail-auth-reset.net` across internal DNS resolvers and web proxies.
3. **EDR Blocklist & User Verification:** Add SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` to the global EDR blocklist and verify zero link clicks or binary execution on `employee.finance@example-corp.com`'s workstation.

---

## 4. Repository Structure & Evidence Integrity

```text
soc-lab-inc-2026-003/
├── samples/
│   └── phishing-alert-sample.eml
├── evidence/
│   ├── 01-smtp-header-analysis.txt
│   ├── 02-osint-ioc-enrichment.txt
│   └── 03-tier1-soc-escalation-ticket.txt
├── screenshots/
│   ├── 01a-mxtoolbox-delivery-relay.png
│   ├── 01b-mxtoolbox-headers-parsed.png
│   ├── 01c-mxtoolbox-headers-parsed.png
│   ├── 02a-abuseipdb-ip-summary.png
│   ├── 02b-abuseipdb-ip-summary.png
│   ├── 03-virustotal-hash-detection.png
│   └── 04-urlscan-domain-lookup.png
└── SHA256SUMS.txt
