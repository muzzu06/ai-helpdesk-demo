# ResolveAI Helpdesk — AI L1 Service Desk Demo

A polished, self-contained demo of an **AI-assisted L1 helpdesk** for MSPs and
SMBs: customers raise tickets over WhatsApp / email / web chat, AI triages
instantly, and a **human agent approves every reply** before it is sent.

![Demo dashboard](docs/demo.png)

## What it shows

- **Customer intake (right panel)** — WhatsApp / Email / Web chat channel mock
  with quick prompts. Sending a message creates a ticket and AI-triages it live.
- **Ticket queue (left panel)** — search + filter by status, priority and
  channel; priority badges and live SLA countdown on every card.
- **Agent workspace (centre)** — AI triage card (intent, category,
  ITIL impact × urgency → P1–P4, confidence, matched signals, SLA targets),
  knowledge-base article with resolution steps, escalation recommendation with
  reasons, conversation thread, and an **editable AI draft reply** with
  Approve & Send / Escalate / Resolve / Re-triage actions.
- **Metrics bar** — open tickets, P1/P2, escalated, SLA-at-risk, resolved,
  AI-triage confidence coverage.
- **Create-ticket flow** — modal form; new tickets are triaged on creation.
- **Persistence** — state is saved in `localStorage`; "Reset demo" restores the
  fictional sample queue.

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
node tests/test_logic.js   # 9 logic tests: classification, SLA, escalation, metrics
node --check app.js        # syntax check
```

## Honesty notes

- Demo / portfolio project. All tickets, users and companies are fictional.
- Triage is deterministic rules, not an LLM; in production this layer would
  sit in front of a model with the same human-approval gate.
- WhatsApp/email are UI mocks — no messages leave the browser. A production
  version would connect WhatsApp Business API / email ingestion, a real
  ticketing backend, auth, and audit logging.

## Files

| File | Purpose |
|---|---|
| `index.html` | Layout: metrics, queue, agent workspace, customer intake, modal |
| `styles.css` | Dark dashboard theme, responsive grid |
| `app.js` | Triage engine (exported for Node tests) + browser UI + localStorage |
| `tests/test_logic.js` | Node test suite for the triage logic |
| `docs/demo.png` | Dashboard preview render |
| `docs/generate_demo.py` | Regenerates the preview image |
