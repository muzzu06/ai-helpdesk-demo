# ResolveAI Helpdesk — AI L1/L2 Service Desk Demo

A polished, self-contained demo of an **AI-assisted L1/L2 helpdesk** for MSPs
and SMBs: customers raise tickets over WhatsApp / email / web chat, the **AI
solves routine issues conversationally** (guided step-by-step troubleshooting),
L1 agents approve replies, and **L2 specialists** get auto-generated escalation
packages for everything complex.

![Demo dashboard](docs/demo.png)

## What it shows

- **AI auto-resolution (customer chat)** — for low-risk issues (VPN, Outlook/
  M365, printer, password guidance, slow PC, software) above a 50% confidence
  threshold, the AI chats like a human agent: empathy, a clarifying question,
  one fix step at a time, "did that fix it?" after each step, remembers every
  answer, and closes the ticket itself on success (**AI resolved** badge).
  Security, P1, escalation-criteria or low-confidence tickets skip straight to
  a human/L2 — the AI never guesses there, and never asks for a password.
  Quick-reply buttons (✓ Yes / ✗ Still not working) make the flow one-tap.
- **Customer intake (right panel)** — WhatsApp / Email / Web chat channel mock
  with quick prompts. Sending a message creates a ticket and starts the flow.
- **L1/L2 queue tabs** — All / L1 (AI + agents) / L2 (specialists) with live
  counts; tier badges on every card. Search + filter by status (incl. L2
  statuses), priority and channel; live SLA countdown on every card.
- **Escalation package (auto-generated)** — summary, impact, symptoms, steps
  already tried, mock logs/diagnostics, environment, escalation reasons and
  requested L2 action, so L2 never re-asks L1 questions. Copyable, and
  pushable to ServiceNow/Zendesk.
- **L2 workspace** — assign a named L2 engineer (Network, Identity/AD,
  Microsoft 365, Desktop/Endpoint, Security, Service Desk Lead), L2 status
  (Investigating → Root cause identified → Fix in progress → Workaround
  provided → Resolved), its own L2 SLA clock, domain **runbook root-cause
  checklist** (AD/Entra, M365, network, VPN, endpoint, security), and
  root-cause / workaround / fix fields — all pushable back to the ITSM.
- **Agent workspace (centre)** — AI triage card (intent, category,
  ITIL impact × urgency → P1–P4, confidence, matched signals, SLA targets),
  knowledge-base article with resolution steps, escalation recommendation with
  reasons, conversation thread, and an **editable AI draft reply** with
  Approve & Send / Escalate / Resolve / Re-triage actions.
- **Metrics bar** — **AI resolved % vs 60% target**, **L1 deflection %**
  (handled without L2), open, P1/P2, L2 open + L2 resolution %, combined
  L1+L2 SLA-at-risk, resolved, AI-triage confidence coverage.
- **Create-ticket flow** — modal form; new tickets are triaged on creation.
- **Persistence** — state is saved in `localStorage`; "Reset demo" restores the
  fictional sample queue.
- **Integrations panel (mock)** — ServiceNow, Zendesk, Jira Service
  Management, Freshdesk and ConnectWise Manage connect/disconnect toggles
  (ServiceNow + Zendesk connected by default), each showing its auth method
  and inbound route. No credentials, no network calls.
- **Ticket source badges** — queue and detail show the source system and
  external ID (e.g. `SNOW INC0001042`, `ZD #49041`, `JSM IT-1040`).
- **Write-back actions** — from any ticket: *Push AI note*, *Push tags +
  priority*, *Push assignment*, *Push full AI triage* to its source system,
  with per-system priority/status mapping (P2 → ServiceNow "2 - High",
  Zendesk "high", Jira "High"…). Native ResolveAI tickets can be pushed to
  any connected system. Approving a reply also logs a reply write-back.
- **Sync log** — every connect, push and webhook is recorded with timestamp
  and payload preview; persisted in `localStorage`.
- **Webhook event simulator** — fire `ticket.created` / `updated` /
  `comment` / `resolved` from a connected system, see the JSON payload;
  `ticket.created` creates and AI-triages a real demo ticket with that
  system's external ID.
- **Architecture section** — in-page diagram of the production design.

## Integration architecture (production design)

ResolveAI does **not** replace the customer's ITSM — it sits on top:

```
ServiceNow / Zendesk / Jira / Freshdesk / ConnectWise
        │  webhook (ticket.created/updated) or API polling
        ▼
ResolveAI AI layer — classify · priority · KB match · draft · escalation
        │  human approves
        ▼
Write-back — internal note · tags · priority · assignment group · reply
             + two-way status/SLA sync + full audit log
```

- **Auth:** per-client OAuth 2.0 / API keys held server-side; webhook
  receiver verifies signatures, queues events, retries with backoff.
- **Field mapping:** priority, status, category and assignment groups are
  mapped per system (see `INTEGRATIONS` in `app.js`); customer-specific
  mappings are configuration, not code.
- **Rollout order:** Zendesk/Freshdesk first (REST + webhooks, fastest
  pilot), then Jira Service Management and ConnectWise (MSP staple),
  ServiceNow via Table API + Flow Designer with customer admin approval.
- **Safety:** AI never writes a customer-visible reply without human
  approval; internal notes/tags/priority can auto-sync once trust is earned.

## AI triage logic

Adapted (simplified to JavaScript) from the
[AI Service Desk Agent](https://github.com/muzzu06/ai-service-desk-agent)
Python project:

- Transparent keyword scoring per intent (VPN, password/lockout, Outlook/M365,
  printer, slow PC, network outage, software, hardware, security, access).
  Subject terms weigh double; confidence is a normalised rule score, **not** a
  calibrated probability.
- ITIL-style impact × urgency matrix → P1–P4; security incidents are never
  below P2.
- SLA targets per priority (e.g. P1 respond 15 min / resolve 4 h) with
  low/medium/high/breached risk from ticket age.
- Escalation rules with auditable reasons (security, P1, ≥10 users, repeat
  issue, low confidence) and target L2 team.
- KB suggestion + draft reply per intent. Phishing gets a stop-and-escalate
  draft; drafts never ask for passwords.

## Run it

No build step, no dependencies:

```bash
# open index.html directly, or serve it:
python3 -m http.server 8000
# then visit http://localhost:8000
```

## Tests

```bash
node tests/test_logic.js   # 23 tests: classification, SLA, escalation, metrics, integrations, L2, AI auto-resolution
node --check app.js        # syntax check
```

## Honesty notes

- Demo / portfolio project. All tickets, users and companies are fictional.
- Triage and guided flows are deterministic rules/scripts, not an LLM; in
  production this layer would sit in front of a model with the same
  confidence gate and human/L2 fallback. Logs in escalation packages are
  fictional mock diagnostics.
- WhatsApp/email are UI mocks — no messages leave the browser. A production
  version would connect WhatsApp Business API / email ingestion, a real
  ticketing backend, auth, and audit logging.
- Integrations are mocks too: connect toggles, pushes and webhooks are
  simulated locally with realistic payload shapes and field mappings, but
  nothing calls ServiceNow/Zendesk/etc. APIs and no credentials are stored.

## Files

| File | Purpose |
|---|---|
| `index.html` | Layout: metrics, queue, agent workspace, customer intake, modal |
| `styles.css` | Dark dashboard theme, responsive grid |
| `app.js` | Triage engine (exported for Node tests) + browser UI + localStorage |
| `tests/test_logic.js` | Node test suite for the triage logic |
| `docs/demo.png` | Dashboard preview render |
| `docs/generate_demo.py` | Regenerates the preview image |
