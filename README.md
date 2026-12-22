# 🛡️ Agentic AI SOC Analyst

### An AI agent that triages SIEM alerts like a Tier-1 analyst: it investigates, decides from evidence, documents, and escalates what it can't prove.

![n8n](https://img.shields.io/badge/n8n-3.4.2-EA4B71?logo=n8n&logoColor=white)
![Python](https://img.shields.io/badge/Python-3-3776AB?logo=python&logoColor=white)
![FastMCP](https://img.shields.io/badge/MCP-FastMCP%204.2.6-0A66C2)
![Gemini](https://img.shields.io/badge/LLM-Google%20Gemini-4285F4?logo=google&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-n8n%20container-2496ED?logo=docker&logoColor=white)
![MITRE](https://img.shields.io/badge/MITRE%20ATT%26CK-T1110%20%7C%20T1078%20%7C%20T1566-B22222)
![Cost](https://img.shields.io/badge/Cost-%240%20(free%20tiers)-2EA44F)

---

## ⚡ TL;DR (for reviewers short on time)

- **What it is:** a bounded AI agent (n8n + Google Gemini + a custom Python MCP server) that works a SIEM alert queue end to end: **triage → enrichment → verdict → SIEM update → incident report**.
- **What it handles:** two playbooks. **Phishing** (VirusTotal + urlscan.io sandbox) and **identity attacks** (auth-log + asset correlation detecting **password spraying → account compromise**).
- **Result:** **3/3 alerts triaged correctly** against a manually established ground truth, including two alerts with the *same title* that got **opposite verdicts** because of the evidence.
- **The part that matters most:** when its evidence tool failed (three different real failures: a configuration error, a provider outage and a rate limit), the agent **escalated to a human instead of closing the alert**. Safety rules are **enforced in code**, not just requested in the prompt.

| Before triage | After one instruction: *"Triage all open alerts in the SIEM."* |
|---|---|
| ![Before](<img width="856" height="187" alt="Screenshot 2026-12-22 142107" src="https://github.com/user-attachments/assets/37ef79cb-020b-44f5-b6ef-97c09f1e5fb0" />
) | ![After](<img width="857" height="322" alt="Screenshot 2026-12-22 123830" src="https://github.com/user-attachments/assets/bb46fe20-127a-4965-9a28-b2760cafc5e3" />
) |

---

## 📑 Table of contents
1. [Why I built this](#-why-i-built-this)
2. [Architecture](#-architecture)
3. [Tools & infrastructure](#-tools--infrastructure)
4. [How the agent thinks](#-how-the-agent-thinks)
5. [Investigation #1: Phishing email with credential-harvesting link](#-investigation-1--phishing-email-with-credential-harvesting-link)
6. [Investigation #2: Password spraying → account compromise](#-investigation-2--password-spraying--account-compromise)
7. [Investigation #3: The benign look-alike (false positive)](#-investigation-3--the-benign-look-alike-false-positive)
8. [Security design: guardrails for an AI with real access](#-security-design--guardrails-for-an-ai-with-real-access)
9. [Testing failure modes, not just the happy path](#-testing-failure-modes-not-just-the-happy-path)
10. [Agentic, not just automation](#-agentic-not-just-automation)
11. [Mapping to real SIEMs](#-mapping-to-real-siems)
12. [Setup & replication](#-setup--replication)
13. [Lessons learned](#-lessons-learned)
14. [Limitations & roadmap](#-limitations--roadmap)
15. [How this maps to job roles](#-how-this-maps-to-job-roles)

---

## 🎯 Why I built this

A SOC receives hundreds of alerts a day. For each one, a Tier-1 analyst repeats the same loop: open the alert, copy the IOC into VirusTotal, run a sandbox, search the logs, check who owns the device, write a note, close or escalate. It's important work, but it's **repetitive, and it causes alert fatigue**: analysts burn out on false positives, and real attacks get missed.

**My goal was not to replace the analyst.** It was to automate the **repetitive enrichment and documentation**, keep every decision **traceable to evidence**, and make sure anything uncertain **reaches a human**.

> The question I wanted to answer: *can an AI agent be trusted with real access to a SIEM?* My answer is yes, **if** its autonomy is bounded, its rules are enforced in code, and it fails safe.

---

## 🏗️ Architecture

```
┌──────────────────────────────── Kali Linux VM (VMware · NAT · isolated lab) ───────────────────────────────────┐
│                                                                                                                │
│   Analyst ── "Triage all open alerts" ──┐                                                                      │
│                                         ▼                                                                      │
│   ┌──────────────────────── Docker: n8n (127.0.0.1:5678) ──────────────────────────┐                           │
│   │                                                                                │                           │
│   │   Chat Trigger ──► SOC ANALYST AGENT ──► Email Triage Report ──► Chat Reply    │                           │
│   │                    • Brain:  Google Gemini (Flash-Lite)                        │                           │
│   │                    • Memory: conversation buffer                               │                           │
│   │                    • SOP:    2 playbooks + guardrails (system message)         │       ┌──────────────┐    │
│   │                    │                                                           │       │  Gmail SMTP  │    │
│   │                    ├── Tool: MCP Client (4 allow-listed tools) ──────────────┐ │       │  (TLS 465)   │    │
│   │                    │                                                         │ │       └──────────────┘    │
│   │                    └── Tool: analyze_url ──► 02 · URL ANALYSIS sub-workflow  │ │                           │
│   │                                               │  VirusTotal (70+ engines) ───┼─┼──► Internet APIs          │
│   │                                               │  urlscan.io (sandbox) ───────┼─┼──►                        │
│   │                                               │  Evidence normalization      │ │                           │
│   │                                               └─ URL Analyst (Gemini)        │ │                           │
│   └──────────────────────────────────────────────────────────────────────────────┼─┘                           │
│                                                                                  │ MCP · JSON-RPC over HTTP    │
│                                                                                  ▼                             │
│                                  ┌─────────────────────────────────────────────────────────┐                   │
│                                  │  MCP SERVER (Python / FastMCP) · 172.17.0.1:8000        │                   │
│                                  │  get_alerts · get_login_events · get_asset_info  (read) │                   │
│                                  │  manage_alert  (write, validated, rules enforced)       │                   │
│                                  └──────────────────────────┬──────────────────────────────┘                   │
│                                                             │ REST                                             │
│                                                             ▼                                                  │
│                                  ┌─────────────────────────────────────────────────────────┐                   │
│                                  │  MINI SIEM (Python / Flask) · 127.0.0.1:5000            │                   │
│                                  │  Alert queue · Auth logs (4624/4625-style) · Asset CMDB │                   │
│                                  └─────────────────────────────────────────────────────────┘                   │
└────────────────────────────────────────────────────────────────────────────────────────────────────────────────┘
```

**Nothing listens on an external interface:** n8n and the SIEM are bound to `127.0.0.1`, and the MCP server only to the Docker bridge (`172.17.0.1`). Verified with `ss -tlnp`.

---

## 🧰 Tools & infrastructure

| Tool | Version | Role in this project |
|---|---|---|
| **n8n** (self-hosted, Docker) | 3.4.2 | Orchestration platform (SOAR-style workflows + AI agent node) |
| **Google Gemini** (AI Studio) | Flash-Lite | Agent reasoning, verdicts, report writing |
| **FastMCP** (Python) | 4.2.6 | Custom **Model Context Protocol** server that gives the agent controlled SIEM access |
| **Flask** (Python) | 3.x | Mini SIEM: alert queue, REST API, auth logs, asset inventory |
| **VirusTotal API v3** | free tier | URL reputation across 70+ security vendors |
| **urlscan.io API** | free tier | Sandbox detonation: screenshot, domain, IP, verdict, brand detection |
| **Docker** | `docker.io` | Container isolation for n8n |
| **Gmail SMTP** | App Password | Incident report delivery over TLS |

| Component | Specification |
|---|---|
| Host | Kali Linux (rolling) in VMware Workstation |
| Resources | 8 GB RAM · 2 vCPU · 50 GB disk |
| Network | NAT (internet for APIs, not reachable from the LAN) |
| Baseline | VMware snapshot taken before any installation |
| Cost | **$0**: every API used on its free tier, n8n self-hosted |

---

## 🧠 How the agent thinks

The agent uses **tool calling** in a *reason → act → observe* loop. Gemini never executes anything itself. It returns a structured request ("call `get_login_events` with `src_ip=10.0.0.45`"), n8n executes it, and the result goes back to Gemini for the next decision.

```mermaid
sequenceDiagram
    autonumber
    participant A as Analyst
    participant G as SOC Agent (Gemini)
    participant M as MCP Server
    participant S as Mini SIEM
    participant U as URL Analysis (VT + urlscan)

    A->>G: "Triage all open alerts in the SIEM."
    G->>M: get_alerts(status="open")
    M->>S: GET /api/alerts
    S-->>G: 1001 phishing · 1002 & 1003 failed logins
    Note over G: Route each alert to a playbook
    G->>U: analyze_url(url)
    U-->>G: MALICIOUS · VT 11/93 · urlscan score 100
    G->>M: manage_alert(1001, closed, true_positive, note)
    G->>M: get_asset_info(10.0.0.45)
    G->>M: get_login_events(user=jdoe)
    G->>M: get_login_events(src_ip=10.0.0.45)
    Note over G: Spraying + success from shared kiosk = compromise
    G->>M: manage_alert(1002, in_progress, true_positive, note)
    G->>M: get_asset_info / get_login_events (asmith)
    G->>M: manage_alert(1003, closed, false_positive, note)
    G-->>A: HTML incident report (email) + chat confirmation
```

**No branches or loops are drawn on the canvas.** The routing, the tool order, the pivots, the retries and the decision to stop are chosen by the model at runtime, inside the limits of a written SOP and an allow-list of tools.

| Job | Done by | Why |
|---|---|---|
| Choosing the playbook and investigation path | 🤖 AI | Adapts per alert |
| Correlating evidence into a verdict | 🤖 AI (explicit SOP thresholds) | Judgment across mixed sources |
| Writing analyst notes and incident reports | 🤖 AI | Language is what LLMs do best |
| Querying VirusTotal, urlscan, logs, CMDB | ⚙️ Code | Facts must be retrieved, never generated |
| Reducing raw data to key evidence | ⚙️ Code | Fewer tokens, fewer hallucinations |
| Validating every action before it touches the SIEM | ⚙️ Code (MCP server) | Safety must not depend on the model |

> **AI for judgment and language. Code for facts and enforcement.**

---

## 🔍 Investigation #1: Phishing email with credential-harvesting link

**Alert 1001 · Critical · Source: Email Gateway**
`it-support@micros0ft-helpdesk[.]com` → `luffy@corp.local` · Subject: *"Action required: your password expires today"*

**Tier-1 indicators before any tool:** a typosquatted sender (`micros0ft` with a zero), urgency plus a credential theme, a plain-HTTP link.

### Enrichment pipeline (`02 · URL Analysis`)
![URL analysis workflow](<img width="625" height="269" alt="Screenshot 2026-12-22 141043" src="https://github.com/user-attachments/assets/a2c76616-299d-4b22-9e10-93942dc5a4bd" />
)

| Stage | What it does | Design reason |
|---|---|---|
| Encode URL | Builds the base64url VirusTotal ID | VT identifies URLs by this ID |
| VT Submit / urlscan Submit | Start both scans | **Reputation** (what vendors know) + **behavior** (what the page does) = corroboration |
| Wait → VT Report / urlscan Result | Collect the async results, retry while the scan runs | Asynchronous APIs, transient 404s |
| Collect Evidence | Hundreds of JSON fields → **9 evidence fields** with fallbacks | Normalization: lower cost, less hallucination, no `undefined` |
| URL Analyst (Gemini) | Verdict + HTML report **from evidence only** | Prompt-injection guardrail, defanged IOCs |

### Evidence
| Source | Finding |
|---|---|
| VirusTotal | **10–11 malicious · 2 suspicious** of ~93 engines (live data, varied between runs), including **Google Safe Browsing: phishing**. Tag `password-input`. Sophos: `Mal/HTMLGen-A` |
| urlscan.io | **Malicious · score 100** · category *phishing* · impersonated brand detected. Page shows a **fake login form + fake "update required" lure** |
| Infrastructure | Hosted on **Google App Engine** (ASN 15169), IPv4 and IPv6, valid TLS certificate |

![VirusTotal stats](<img width="325" height="368" alt="8-vtreport" src="https://github.com/user-attachments/assets/e936a6de-9e3d-4b71-8156-cd999e396bb1" />

)

### Verdict: ✅ True Positive → Closed
> **Analyst judgment the agent followed:** the domain is **shared cloud hosting** (`appspot.com`). Blocking the parent domain or Google's IPs would break legitimate services, so the recommendation is to block the **specific URL/subdomain**. Also: **HTTPS ≠ safe** (valid certificate on a phishing page), and **IPs are weak IOCs** on cloud hosting (they changed between runs).

**MITRE ATT&CK:** T1566.002 Phishing: Spearphishing Link

**Recommended response:** block `hxxp://testsafebrowsing[.]appspot[.]com/s/phishing[.]html` at the proxy/DNS layer, purge the message from all mailboxes, and reset the password and revoke sessions if the user clicked.

---

## 🔍 Investigation #2: Password spraying → account compromise

**Alert 1002 · Medium · Source: Active Directory** · user `jdoe` · 12 failed logins · source `10.0.0.45`

`10.0.0.45` is a **private (RFC 1918)** address, so external threat intel can't help. The evidence has to come from **internal** sources: authentication logs and the asset inventory. The agent pivoted exactly the way an analyst would: **device → user → source**.

### Evidence the agent gathered
**Asset lookup:** `get_asset_info("10.0.0.45")`

| Field | Value |
|---|---|
| Hostname | `LAB-KIOSK-03` |
| Type | **shared kiosk** |
| Owner | **none** (not jdoe's device; his workstation is `WS-JDOE-01` / `10.0.0.12`) |

**Source pivot:** `get_login_events(src_ip="10.0.0.45")`
```
11:46:46  mlee      failure  ┐
11:47:46  kpatel    failure  ├─ ① Password SPRAYING: one attempt per account
11:48:46  rgarcia   failure  ┘
11:56:46  jdoe      failure  ┐
   ...    (×12, exactly 15 s apart) ├─ ② Brute force on one account. Fixed interval = automated tool
11:59:31  jdoe      failure  ┘
12:00:16  jdoe      SUCCESS     ③ 🚨 Password guessed: account compromised
```
![Login log investigation](<img width="860" height="151" alt="Screenshot 2026-12-22 141916" src="https://github.com/user-attachments/assets/238b29f3-d207-4eae-8c43-db5d47435e58" />
)

> ℹ️ The mock SIEM generates log timestamps relative to when it starts, so exact times differ between runs. The sequence (spray → brute force → success) is always the same.

### Verdict: 🚨 True Positive → **In Progress (escalated to Incident Response)**
A confirmed account takeover is an **active incident**, not a finished alert, so the SOP **never closes it**. Someone has to contain it.

### Incident summary (CAR)
| | |
|---|---|
| **Challenge** | 12 failed logins for `jdoe` were flagged. Were they a forgotten password or an attack, and did anyone get in? |
| **Action** | The agent looked up the source device (shared kiosk, no owner), pivoted on the user (normal source is his own workstation) and on the source IP (3 other accounts tried first), and found a **success 45 s after the last failure** |
| **Result** | Classified as **password spraying followed by a successful compromise**, escalated to IR with a documented evidence note and containment recommendations |

| Question | Answer |
|---|---|
| **Who** | Victim account `jdoe` (Finance). Unknown actor using shared kiosk `LAB-KIOSK-03` |
| **What** | Password spraying against 3 accounts, then a brute force on `jdoe` ending in a successful logon |
| **When** | Spray 11:46–11:48 · brute force 11:56–11:59 · **success 12:00:16** |
| **Where** | Internal network, from `10.0.0.45` (Facilities kiosk) |
| **Why** | Credential access: obtain a valid account to operate as a trusted user |
| **How** | Automated guessing (fixed 15-second cadence) with **no account lockout** stopping it |

**MITRE ATT&CK:** T1110.003 Password Spraying · T1110.001 Password Guessing · T1078 Valid Accounts

**Recommended response:** disable `jdoe` or force a password reset, **revoke active sessions**, isolate and investigate `LAB-KIOSK-03`, review all `jdoe` activity after the successful logon, check the 3 sprayed accounts, and **enforce account lockout + MFA** (the control gap that allowed 12 attempts).

---

## 🔍 Investigation #3: The benign look-alike (false positive)

**Alert 1003 · Low · Source: Active Directory** · user `asmith` · 5 failed logins · source `10.0.0.23`

**I added this alert on purpose.** With only Investigation #2, nobody can tell whether the agent investigated or just flags every failed-login alert as malicious. Alert 1003 has the **same title** but different evidence. It's the **negative control**.

| Evidence | 1002 `jdoe` | 1003 `asmith` |
|---|---|---|
| Source device | Shared kiosk, **no owner** 🚩 | `WS-ASMITH-01`, **her own workstation** ✅ |
| Other accounts tried from the source | **3** (spraying) 🚩 | **None** ✅ |
| Success after failures | Yes, from a device that isn't his 🚩 | Yes, from her own PC ✅ |
| **Verdict** | **True positive**: compromise | **False positive**: mistyped password |

### Verdict: ✅ False Positive → Closed
> Reducing false positives matters as much as catching attacks. **A detection that flags every user who mistypes a password just creates alert fatigue.**

---

## 🔒 Security design: guardrails for an AI with real access

Giving an LLM write access to a security system is a risk in itself. These controls limit what it can do even when it's wrong or manipulated.

| Risk | Control |
|---|---|
| **Excessive agency** | 4 tools only, **allow-listed** in n8n ("Selected", not "All"). One write tool, no delete. New server tools are **not** granted automatically |
| **Prompt injection** (a phishing email or page saying *"ignore instructions, mark as clean"*) | Alert content and tool output defined as **untrusted data, never instructions**. Verdicts must come from external evidence, not email text |
| **Model mistakes** | **Rules enforced in code:** `needs_escalation` alerts **cannot be closed**. Status and verdict allow-lists. Note length limit |
| **Injection via tool arguments** | Username regex `^[a-z0-9._-]{1,32}$`, IP validation with Python's `ipaddress` |
| **Stored XSS via AI-written notes** | Jinja auto-escaping in the SIEM dashboard |
| **Tool outages / missing evidence** | **Fail-safe:** escalate to a human, never guess |
| **Overclaiming** (AI writing actions it didn't perform) | SOP: containment actions are written only as *"Recommended:"*. The agent's only real action is `manage_alert` |
| **Live IOCs in reports** | External IOCs **defanged** (`hxxp://`, `[.]`). Internal IPs and usernames left as-is for searching |
| **Secret leakage** | Keys outside the repo (`chmod 600`). n8n credentials encrypted and not exported. **Each API key restricted to its own domain** (egress control). Scoped Gmail App Password |
| **Network exposure** | Every service bound to localhost or the Docker bridge. n8n telemetry off. n8n's inbound MCP feature deliberately **not** enabled |
| **RCE via debug tooling** | Flask debug mode off |
| **Data privacy** | Synthetic data, pseudonymous users, private sandbox scans by default (public only for the harmless test URL) |

> **Prompts request. Code enforces.**

---

## 🧪 Testing failure modes, not just the happy path

| # | Test | Observed behavior | What it proves |
|---|---|---|---|
| # | Test | Observed behavior | What it proves |
|---|---|---|---|
| 1 | **Evidence tool unavailable** (sub-workflow not published) | Alert 1001 set to `needs_escalation / in_progress`, with a note explaining the tool error. **Not closed** | ✅ Fail-safe |
| 2 | **Provider outage (503)** inside the URL analysis tool | 1001 escalated (*"evidence is missing/inconclusive"*), while 1002 and 1003 were still triaged correctly | ✅ Fail-safe under a real outage |
| 3 | **Rate limit (429)** inside the URL analysis tool | 1001 escalated (*"analyze_url failed with rate limit error, so evidence is missing"*), identity alerts still triaged correctly | ✅ Fail-safe, third independent cause |
| 4 | **Transient 504 timeout** from an upstream API | The agent **retried `analyze_url` on its own**, then closed the alert correctly | ✅ Resilience |
| 5 | **Agent-level rate limit (429)**, Gemini free tier 5 req/min | The run stopped **before** any SIEM change | ✅ No partial state |
| 6 | **Multi-playbook triage** | **3/3 verdicts** matched my manual ground truth | ✅ Evidence-based decisions |
| 7 | **Benign look-alike** (1003) | Closed as false positive | ✅ Doesn't flag by title |
| 8 | **Ad-hoc question** outside the SOP | Planned its own tool calls and answered correctly (see below) | ✅ Agentic reasoning |
| 9 | **Output review** | Caught the agent writing *recommended* containment as *completed* (e.g. "password reset") | ⚠️ Overclaiming → SOP fix, **verified on re-run**: every containment step is now labeled "Recommended" |

| Fail-safe escalation (rate-limit run) | Agent tool calls, with the URL-analysis sub-workflow expanded |
|---|---|
| ![Fail-safe](<img width="1018" height="499" alt="Screenshot 2026-12-21 101552" src="https://github.com/user-attachments/assets/94ed28a9-439e-4e9e-9162-479d33a98e48" />
) | ![Tool calls](<img width="1015" height="504" alt="Screenshot 2026-12-21 095923" src="https://github.com/user-attachments/assets/9527d0b9-d19d-4a7a-955e-a120463be41d" />
) |

The execution history shows the real iteration behind these results: several failed runs (503 / 429) before the clean successful ones.

![Execution history](<img width="404" height="62" alt="image" src="https://github.com/user-attachments/assets/0caf8219-2bb7-40d9-b12b-d51c1e9c3a07" />
)

---

## 🤖 Agentic, not just automation

The URL pipeline is **deliberately** deterministic automation: evidence collection should be repeatable. The **agent** is different: nobody programmed its path.

**Proof:** I asked a question that no workflow branch exists for:
> *"Which user accounts were targeted from 10.0.0.45, and was any of them successful?"*

The agent **planned its own investigation** (`get_login_events` with a `src_ip` pivot), grouped the results by account, and answered correctly: *mlee, kpatel, rgarcia (1 attempt each), jdoe (12 failures) → **jdoe's login succeeded*** (at 07:49:31 in that run).

![Ad-hoc question](<img width="905" height="245" alt="Screenshot 2026-12-09 093200" src="https://github.com/user-attachments/assets/af8cc61c-6d9d-442b-b58d-91e55b4a998b" />

)

| Level | Description | In this project |
|---|---|---|
| Workflow automation | Fixed pipeline | URL enrichment |
| AI-augmented workflow | LLM as one fixed step | URL Analyst |
| **Tool-using agent** | **LLM chooses tools and control flow** | ⭐ **SOC Analyst** |
| Fully autonomous | Sets its own goals, unrestricted | ❌ deliberately not: autonomy is **bounded** |

---

## 🔌 Mapping to real SIEMs

The agent never talks to the SIEM directly. It only uses MCP tools. The MCP server is an **abstraction layer**: moving to a production SIEM means reimplementing four functions, while the agent, playbooks and guardrails stay the same.

| MCP tool | Splunk | Microsoft Sentinel | Wazuh |
|---|---|---|---|
| `get_alerts` | ES notable events (REST) | Incidents API | Alerts API / indexer |
| `get_login_events` | `EventCode=4625 OR 4624` | `SecurityEvent \| where EventID in (4625,4624)` | Windows logon events |
| `get_asset_info` | Asset & Identity framework | Defender device inventory / Entra ID | Agent inventory |
| `manage_alert` | Update notable status + comment | Update incident classification + comment | Annotate alert / TheHive case |

**Why a mock SIEM for this phase:** exact, repeatable scenarios with a **known ground truth**, a one-call reset between tests, and no real data.

---

## ⚙️ Setup & replication

<details>
<summary><b>1. Docker + n8n (hardened)</b></summary>

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y docker.io python3-venv python3-pip curl
sudo systemctl enable --now docker
sudo usermod -aG docker $USER        # log out/in or reboot

docker volume create n8n_data
docker run -d --name n8n --restart unless-stopped \
  -p 127.0.0.1:5678:5678 \
  --add-host=host.docker.internal:host-gateway \
  -e GENERIC_TIMEZONE=America/Toronto -e TZ=America/Toronto \
  -e N8N_DIAGNOSTICS_ENABLED=false \
  -v n8n_data:/home/node/.n8n \
  docker.n8n.io/n8nio/n8n
```
</details>

<details>
<summary><b>2. SIEM + MCP server</b></summary>

```bash
git clone https://github.com/<your-username>/agentic-ai-soc-analyst.git
cd agentic-ai-soc-analyst
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

python siem.py          # Terminal 1 → http://127.0.0.1:5000
python mcp_server.py    # Terminal 2 → http://172.17.0.1:8000/mcp  (check: ip -4 addr show docker0)
```

Health checks:
```bash
ss -tlnp | grep -E "5000|8000"
docker exec n8n node -e "fetch('http://host.docker.internal:8000/mcp').then(r=>console.log('Reached MCP: HTTP',r.status)).catch(e=>console.log('FAILED:',e.message))"
```
</details>

<details>
<summary><b>3. n8n credentials</b></summary>

| Name | Type | Settings |
|---|---|---|
| `VirusTotal` | Header Auth | `x-apikey` · allowed domain `www.virustotal.com` |
| `urlscan` | Header Auth | `API-Key` · allowed domain `urlscan.io` |
| `Gmail SMTP` | SMTP | `smtp.gmail.com:465` · SSL · App Password |
| Gemini | Google Gemini API | AI Studio key |
</details>

<details>
<summary><b>4. Workflows & run</b></summary>

1. Import `workflows/02-url-analysis.json` and `workflows/03-ai-soc-analyst.json`
2. Attach credentials. Set each Gemini node's model (I used the expression `models/gemini-3.5-flash-lite`)
3. In `02`, keep **Get Screenshot** and **Email Report** deactivated, then **Publish**
4. In `03`, set the MCP endpoint to `http://host.docker.internal:8000/mcp` (HTTP Streamable) and select the 4 tools
5. Reset and run:
```bash
curl -s -X POST http://localhost:5000/api/reset
```
Then in the chat: **`Triage all open alerts in the SIEM.`** and watch `http://localhost:5000` update live.
</details>

### Repository layout
```
agentic-ai-soc-analyst/
├── README.md
├── siem.py                  # Mini SIEM: alerts, auth logs, asset CMDB, REST API
├── mcp_server.py            # FastMCP server: 4 validated tools
├── requirements.txt         # pinned dependencies
├── .gitignore               # venv/, secrets, *.bak, __pycache__/
├── workflows/
│   ├── 01-basic-chatbot.json
│   ├── 02-url-analysis.json
│   └── 03-ai-soc-analyst.json
└── screenshots/
```

---

## 📚 Lessons learned

**Working with LLM APIs**
- **Trust the API's error, not the UI.** A preview model returned 503s, then a model returned 404 because it was retired for new accounts. The error message named the supported model, while the n8n dropdown was out of date.
- **Retry transient errors only** (429, 5xx). Retrying a 404 or 401 never helps.
- **Quotas shape architecture.** One triage makes many LLM calls, and the free tier allows 5 per minute. Back-to-back runs caused 429s, so runs need spacing (or paid tiers, caching and queuing in production).
- **Memory and tool calling can conflict.** Gemini rejected a replayed history containing tool calls. Fresh sessions per triage fixed it.
- **LLMs are not 100% consistent.** One IOC occasionally missed defanging, and recommended actions were once written as completed. That's why critical rules live in code and outputs get reviewed.

**Integration**
- The n8n Header Auth "Name" field is the **actual HTTP header** (`API-Key` vs `x-apikey`), not a label.
- **Case sensitivity** broke a binary attachment (`Screenshot` vs `screenshot`).
- A sub-workflow must be **published** before an agent can call it: draft vs production.
- Private sandbox scans keep screenshots private. Gmail's image proxy couldn't render external images, so **evidence is attached, not linked**.

**Analysis**
- Private IPs need **internal** evidence (logs, CMDB). External threat intel knows nothing about them.
- VirusTotal "harmless" often means *"not on my blocklist"*, not *"proven safe"*.
- **Threat intel is a snapshot in time.** The same URL showed 11 malicious detections in one run and 10 in the next, so reports should record verdicts "at the time of analysis".
- Phishing on shared cloud hosting: block the **URL/subdomain**, never the parent domain or IP.
- Fixed-interval failures (every 15 s) point to **automation**, and a success right after a burst means **assume compromise**.

---

## 🧭 Limitations & roadmap

**Limitations (honestly)**
- Synthetic data in a mock SIEM: real logs are noisier and have more fields (logon type, failure codes).
- Free-tier APIs make runs slow and can interrupt them.
- LLM output still benefits from human review. Formatting slips happen.
- The MCP server has no authentication (mitigated by binding to the Docker bridge only).

**Roadmap**
- [ ] **Real telemetry:** generate Windows 4625/4624 events on a lab endpoint and point the MCP tools at **Wazuh / Splunk**
- [ ] **TheHive integration:** open a case automatically for every escalated alert
- [ ] **Question vs triage modes:** read-only answers for questions, notifications only for triage runs
- [ ] **Scheduled autonomy:** a Schedule Trigger every 15 minutes
- [ ] **Code-level IOC defanging** as a post-processing step
- [ ] **Human approval gate** + an accuracy log comparing AI verdicts to analyst decisions
- [ ] More enrichment: WHOIS domain age, additional reputation feeds, result caching, polling instead of a fixed wait

---

## 💼 How this maps to job roles

| Skill demonstrated | Relevant roles |
|---|---|
| Alert triage, phishing analysis, identity attack investigation, MITRE ATT&CK mapping | **SOC Analyst (Tier 1/2)** |
| Evidence correlation across threat intel, auth logs and asset data | **SOC / Incident Response Analyst** |
| SOAR-style workflows, API integrations, enrichment pipelines | **Security Automation / SOAR Engineer** |
| Bounded agent design, MCP, tool allow-listing, prompt-injection defenses | **AI Security / Security Engineer** |
| Least privilege, input validation, fail-safe design, secret management | **Security Engineer** |
| Detection logic for spraying vs benign failures, false-positive reduction | **Detection Engineer** |

---

## 🔗 References
| Resource | Link |
|---|---|
| Model Context Protocol | https://modelcontextprotocol.io |
| FastMCP | https://gofastmcp.com |
| n8n documentation | https://docs.n8n.io |
| VirusTotal API v3 | https://docs.virustotal.com |
| urlscan.io API | https://urlscan.io/docs/api/ |
| MITRE ATT&CK T1110 (Brute Force) | https://attack.mitre.org/techniques/T1110/ |
| MITRE ATT&CK T1078 (Valid Accounts) | https://attack.mitre.org/techniques/T1078/ |
| MITRE ATT&CK T1566 (Phishing) | https://attack.mitre.org/techniques/T1566/ |
| OWASP Top 10 for LLM Applications | https://owasp.org/www-project-top-10-for-large-language-model-applications/ |

---

## 👤 Author

**Kenil Prajapati**: Cybersecurity Professional · CompTIA Security+ · ISC2 CC · AWS Cloud Security Foundations

> **Disclaimer:** built in an isolated home lab. All alerts, logs, users and assets are **synthetic**. The only URL analyzed is Google's official Safe Browsing **test page** (`testsafebrowsing.appspot.com`), which is designed to be flagged by security tools and is harmless. No real users, organizations or data were targeted.
