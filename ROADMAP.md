# Local Network Auditor — Long-Term Roadmap

**Vision:** a professional-grade, sellable, authorized network audit platform for
SMBs, schools, clinics, offices and homes — one tool that shows, with evidence,
what is on the network, what is missing (firewall, VLANs, endpoint protection,
backups, logging), how traffic actually behaves, and exactly what to fix first.

**Author:** Mehedi Hasan — Network & Cybersecurity Professional, Dhaka
(Infrizo IT Solutions). Repo: https://github.com/mehedirocks1/local-network-auditor

Current state: **v3.1.0** — subnet discovery, device fingerprinting, MikroTik/
firewall/router/NAS/CCTV/endpoint login checks (read-only, credentials in memory
only), live network view, app reachability test (WhatsApp/YouTube/Facebook/M365),
lateral-movement & worm risk scores, protocol checks, 31 CISA-aligned controls,
Infrizo-branded HTML/PDF report with 7/30/90-day remediation roadmap.

---

## Non-negotiable principles (every phase)

1. **Authorized only.** `--authorized` gate stays. The operator audits a network
   they own or have written permission to assess. Public/third-party addresses
   are refused by design.
2. **Metadata, never content.** We record *that* a flow happened — endpoints,
   timing, size, protocol, app category — never message text, call audio,
   passwords in transit, or decrypted payloads. No TLS interception, no
   credential harvesting, no exploitation, no brute force.
3. **Consent & privacy.** On a client network, staff/users are informed that a
   security audit is running (notice template ships with the tool). Reports
   aggregate by device/role where possible; per-person activity reporting is
   out of scope.
4. **Credentials are borrowed, not kept.** Login checks use operator-supplied
   credentials in memory for one read-only session. Nothing is stored, logged,
   or transmitted anywhere except to the device itself.
5. **Evidence over opinion.** Every finding shows what was checked, when, and
   how — and clearly separates *scanned* facts from *questionnaire* answers.
6. **Safe by default.** Read-only checks, rate-limited scans, no configuration
   changes without a separate, explicit, logged operator action.

These principles are the product's selling point: a "black-hat depth, white-hat
rules" audit a business can legally buy and an auditor can defend.

---

## Phase 1 — Packet metadata & flow visibility (v3.2–v3.5)

Goal: Wireshark-class *visibility* without content inspection.

- **Flow collector (own network, consent):** optional capture on the audit
  machine / SPAN port / router NetFlow-IPFIX-sFlow export. Parse headers only;
  store flow records (src, dst, ports, protocol, bytes, packets, start/end,
  TCP flags) — payloads are discarded at capture time, never written to disk.
- **App flow detection:** classify flows by DNS names, SNI (hostname only),
  known app endpoint ranges and port/protocol patterns:
  - WhatsApp: distinguish *messaging pattern* (small periodic bursts to
    WhatsApp endpoints) vs *voice/video call pattern* (sustained UDP media
    flow, steady bitrate) — report "WhatsApp call activity from 192.168.13.45,
    14:02–14:09, ~2.1 MB" — never who was called or what was said.
  - Same treatment: YouTube/streaming, Facebook, Zoom/Meet/Teams, gaming,
    software updates, cloud backup, unknown/uncategorized.
- **Live traffic dashboard:** per-device and per-app bandwidth (live + 24h),
  top talkers, new-device alerts, "this IP started talking to a new country"
  flags. Charts in the existing web UI.
- **Anomaly hints (metadata only):** beaconing-like regularity, DNS tunneling
  indicators (query length/entropy/volume), data-exfiltration shape (large
  sustained upload to a rare destination), port-scan patterns inside the LAN.
- **Retention & privacy controls:** flow data auto-expires (default 7 days),
  export is operator-initiated, capture requires an explicit consent checkbox
  naming the network owner.

## Phase 2 — Kali-grade tool integration, as optional wrappers (v4.0)

Goal: one console that orchestrates the proven open-source arsenal instead of
reinventing it. Each integration is **optional, detected at runtime, and
skipped gracefully** if absent (the stdlib core keeps working anywhere).

| Tool | Role in the auditor | Mode |
|---|---|---|
| **Nmap** | Deep service/version detection, OS fingerprint, NSE safe scripts | Wrapper, XML parsed into findings |
| **tshark** (Wireshark CLI) | Header-only capture & protocol statistics for Phase 1 flows | Wrapper, `capinfos`/field extraction, payloads dropped |
| **Zeek** | Connection/DNS/SSL logs, notice framework for anomaly detection | Log ingestion + optional live sensor |
| **Suricata** | IDS rules on LAN traffic, alert correlation into the report | Log ingestion (EVE JSON) + optional live sensor |
| **Nuclei** | Template-based vulnerability checks against *own* web services | Wrapper, curated safe templates only |
| **WPScan** | WordPress sites on the LAN / client-owned sites | Wrapper, non-aggressive mode |
| **testssl.sh / sslyze** | Deep TLS grading of internal services | Wrapper |
| **arp-scan / masscan (rate-capped)** | Fast asset discovery on large subnets | Wrapper with hard rate limits |

Rules for wrappers: pinned safe flag sets (no exploit scripts, no credential
attacks), full command shown to the operator before running, output parsed
into the same findings model, tool versions recorded in the report for
reproducibility.

## Phase 3 — Credentialed deep audit (v4.x)

Goal: with the owner's login, verify configuration — not just exposure.

- **Network devices:** MikroTik (REST/SSH), FortiGate, pfSense/OPNsense,
  Cisco/Aruba/Ubiquiti switches & APs, generic SSH/SNMPv3 devices.
  Checks: firmware currency, risky services enabled, default/weak accounts
  present (existence only), firewall rule hygiene (any-any, shadowed rules,
  management from WAN), VLAN/trunk config vs intended segmentation, Wi-Fi
  security (WPA3, WPS, guest isolation), VPN config (MFA, split tunnel),
  logging destination, config backup presence.
- **Servers & endpoints (agentless, credentialed):** Windows (WinRM/WMI
  read-only: patch level, Defender/EDR status, SMBv1, RDP exposure, local
  admin sprawl, BitLocker), Linux (SSH read-only: patch level, listening
  services, SSH hardening, fail2ban, unattended-upgrades).
- **Identity & cloud (read-only API):** Microsoft 365 / Google Workspace
  security posture (MFA coverage, legacy auth, external sharing, admin count),
  SPF/DKIM/DMARC grading for the org's domains.
- **Backup verification:** NAS/backup target presence, last successful job,
  immutability/offline copy, restore-test date — questionnaire + API where
  available.
- Every credentialed check is read-only, allowlisted, and logged in an
  operator audit trail included in the report appendix.

## Phase 4 — Continuous monitoring & SIEM (v5.0)

Goal: from one-off audit to a managed service Infrizo can sell monthly.

- **Sensor mode:** lightweight always-on collector (flow metadata, device
  inventory diff, IDS alerts, uptime/latency) on a mini-PC/Raspberry Pi class
  device or existing server at the client site.
- **SIEM-lite:** central log store (syslog from firewall/router/servers),
  correlation rules (new admin login, firewall rule change, malware alert +
  unusual egress, backup failure), alerting via email/Telegram/WhatsApp
  *to the operator* (alerts about the network, never message content).
- **Compliance mapping:** findings mapped to CISA CPGs, NIST CSF 2.0,
  ISO/IEC 27001 Annex A and CIS Controls v8 — one scan, multiple report views
  for management, auditors and insurers.
- **Trend reporting:** monthly score movement, MTTR for findings, SLA view —
  the renewal argument for a managed contract.
- **Multi-site console:** Infrizo-side dashboard across client sites with
  strict per-client data separation and role-based access.

## Phase 5 — Product hardening for sale (parallel track)

- Signed license keys (replace placeholder format check), offline activation
  for air-gapped clients, Community vs Pro feature gates.
- Windows installer + service mode; Linux package; auto-update with signed
  releases; SBOM and reproducible builds.
- Report templates: executive (2-page), technical (full), compliance-mapped;
  English + Bangla executive summary.
- Sample/demo dataset so prospects see a full report without a network.
- Pricing/packaging: one-off audit, audit + remediation, monthly managed
  monitoring; Fiverr/LinkedIn service tie-in (vulnerability assessment gig).

---

## Explicitly out of scope (forever)

- Reading message/call content, decrypting traffic, TLS interception.
- Credential brute-forcing, password spraying, exploit execution, persistence.
- Scanning or monitoring networks without owner authorization and user notice.
- Covert employee surveillance features (keylogging, screenshots, per-person
  activity dossiers).
- Selling or sharing client network data.

## Milestone order (next actions)

1. **v3.2:** flow-record model + tshark header-only wrapper + WhatsApp
   call-vs-message metadata classification (consent-gated).
2. **v3.3:** live per-device/per-app bandwidth dashboard from flow records.
3. **v3.4:** Nmap + Nuclei wrappers with safe flag sets.
4. **v4.0:** Zeek/Suricata log ingestion + anomaly hints.
5. **v4.x:** credentialed checks — FortiGate/pfSense, Windows/Linux endpoints,
   M365/Google posture.
6. **v5.0:** sensor mode + SIEM-lite + multi-site console.

*This is a long-term build. Each phase ships only when its checks are verified
on a real LAN and its privacy guardrails are tested, not just documented.*
