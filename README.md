# Cloud Resource Archaeologist

> Know why every cloud resource exists. Retire it safely.

---

## What It Does

Answers 3 questions about any AWS cloud resource:
1. **Why does it exist?** — Full history timeline from creation to today, and whether a person, a pipeline or an AI agent created it.
2. **Who owns it?** — Current owner with confidence level.
3. **Is it safe to delete?** — Rule-based verdict with evidence. Never auto-deletes.

---

## Project Structure

```
cloud-resource-archaeologist/
├── PLAN.md                    ← Full build plan (read this first)
├── engine/                    ← The brain: collects, links, calculates
│   ├── models.py              ← Data shapes
│   ├── linker.py              ← Joins all sources
│   ├── timeline_builder.py    ← Builds history
│   ├── origin_detector.py     ← Person, pipeline or AI agent?
│   ├── owner_resolver.py      ← Finds owner
│   ├── risk_engine.py         ← Risk verdict
│   ├── readiness_checker.py   ← Signal availability
│   └── collectors/            ← One file per data source
├── db/                        ← Storage + seed data
├── api/                       ← FastAPI REST server
├── mcp_tools/                 ← MCP tools for AI agent
├── agent/                     ← ICA agent config
└── tests/                     ← Automated tests
```

---

## Quick Start

### 1. Install dependencies
Use Python 3.11 or 3.12.
```bash
pip install -r requirements.txt
```

### 2. Set up environment
```bash
cp .env.example .env
# Edit .env if you have real AWS credentials.
# Without credentials, choose "Seed Sandbox Data" in the dashboard to use sample data.
```

### 3. Set up the database and load seed data
```bash
python -m db.database
```

### 4. Run the API
```bash
uvicorn api.main:app --reload
```

API docs available at: http://localhost:8000/docs

### 5. Launch the Web UI Dashboard
```bash
streamlit run ui/app.py
```

Dashboard available at: http://localhost:8501

### 6. Run tests
```bash
pytest -v
```

---

## Development Mode (No Real AWS)

The project can run on **seed data** — realistic fake AWS resources in `db/seed_data/`.
No AWS account, no credentials, no cost needed. The API uses it by default; in the dashboard,
choose **Seed Sandbox Data** in the sidebar.

Sample data is never shown in live mode. If AWS cannot be read, the dashboard says so and the API
returns `503`. In live mode, Terraform is read only from `terraform/terraform.tfstate`, and GitHub
shows as not connected because the real GitHub API is not built yet. Set `ACCOUNT_OWNER` in `.env`
to name a default owner; without it, resources with no known owner go to the review queue.

A resource is only rated `LOW_RISK` with proof that it has been unused over time: a volume unattached
for 30+ days, no traffic for 21+ days, or 7+ days of near-zero CPU. Otherwise the verdict is `BLOCKED`.

The main fake resources included:
| Name | Type | Story |
|---|---|---|
| payment-api-prod | EC2 | Active, owned, Terraform-managed |
| old-analytics-server | EC2 | Idle 60 days, owner left |
| vol-orphaned-001 | EBS | Unattached, no activity |
| dev-test-instance | EC2 | Manual creation, unknown owner |
| sg-legacy-open | Security Group | Wide-open ports, 3 years old |
| agent-load-test | EC2 | Created by an AI agent, idle 35 days |

---

## Who Created It: Person, Pipeline or AI Agent

The answer always comes from a mark in the CloudTrail record of the creation event:

| Mark in CloudTrail | Answer | Confidence |
|---|---|---|
| Source identity `agent=<name>,run=<id>` (see below) | AI agent, with its name and run | HIGH |
| Call made by `aws-mcp.amazonaws.com` (the managed AWS MCP Server) | AI agent | HIGH |
| Role session name `agent=<name>,run=<id>` | AI agent, with its name and run | MEDIUM |
| User agent of an open-source AWS MCP server (`md/awslabs#mcp#...`) | AI agent, with the client name if it was sent | MEDIUM |
| Call made by CloudFormation / user agent reports Terraform | Pipeline | HIGH / MEDIUM |
| AWS console session | Person | HIGH |
| None of these | **Unknown** | LOW |

An AI agent that uses ordinary access keys looks exactly like a person, so a call with no mark is
reported as unknown and never as a person. CloudTrail event history goes back 90 days; older
resources are also unknown unless they are managed in Terraform.

### Mark your own agents

Give each agent run a source identity when it assumes its role. AWS keeps it for the whole session
and it cannot be changed during the session. The role's trust policy must allow `sts:SetSourceIdentity`.

```bash
aws sts assume-role --role-arn <agent-role-arn> --role-session-name release-bot --source-identity "agent=release-bot,run=4812"
```

---

## Build Order

See [PLAN.md](PLAN.md) for the full step-by-step build plan.

Steps: Models → Seed Data → Database → Collectors → Linker →
Timeline → Owner Resolver → Risk Engine → Readiness Checker →
API → MCP Tools → Agent → Tests

---

## Tech Stack

- **Python 3.11+** — FastAPI, boto3, Pydantic v2, SQLAlchemy
- **moto** — Fake AWS for testing (no real account needed)
- **SQLite** → PostgreSQL for production
- **MCP Python SDK** — Agent-agnostic tool interface
- **IBM ICA / watsonx** — AI agent layer

---

*Evidence in. Safe decisions out.*
