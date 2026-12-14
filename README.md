# AI Cyber Threat Intelligence Correlation and Automated Investigation Agent

A local n8n workflow that validates an indicator, enriches it with VirusTotal, calculates deterministic severity, and asks Google Gemini for a structured investigation report. It returns sanitized JSON on success or failure.

## Current verified state

- The published workflow `GM0ALrohVXA9C7ZV` is active. The n8n CLI published export confirms 16 nodes, the original `threat-intel` path, and preserved credential references.
- Production webhook path: `POST /webhook/threat-intel`.
- The exported workflow has 16 nodes and 14 connection sources; all connection targets resolve.
- VirusTotal enrichment and severity calculation have succeeded in live executions. See `cti_final_enrichment_tests_2026-12-01.json` for real counts.
- Gemini has returned HTTP 429 rate/quota errors and HTTP 503 temporary-unavailability errors. No Gemini report was verified from the available response bodies. Do not treat the workflow as fully operational until a successful response body is inspected.
- `node --test test_cti_workflow_local.js`: 32 passed, 0 failed. These are offline tests, not provider tests.
- After deployment, a production webhook request with `not-an-indicator` returned HTTP 400 `INVALID_INDICATOR` from the validation node. This confirms the route responds and rejects malformed input before any provider call.
- One production request for `1.1.1.1` returned HTTP 429 `GEMINI_RATE_LIMITED`, but included live VirusTotal counts (1 malicious, 0 suspicious, 57 harmless, 34 undetected) and MEDIUM severity score 5. No Gemini report was generated, and no repeat request was sent. Full sanitized response: `cti_final_live_test_1.1.1.1_2026-12-01.json`.

The current Gemini primary is `gemini-3.8-flash`; fallback is `gemini-3.6-flash`. Both use the existing Gemini Header Auth credential reference. The primary is configured for one attempt; a 429 stops without retry or fallback, while temporary 5xx/network errors can take one fallback after a five-second wait. Do not add API keys to this repository or the workflow JSON.

## Architecture

1. Webhook receives `indicator`.
2. Validation classifies URL, public IP, domain, or supported file hash. Invalid indicators and private, reserved, or local destinations are rejected.
3. VirusTotal API v3 is queried once.
4. Detection counts and metadata are extracted; deterministic severity and score are calculated.
5. A prompt based on those facts is sent to Gemini. The primary makes one request and stops immediately on HTTP 429 to avoid spending additional quota. For temporary 5xx/network timeouts it may make one delayed fallback request to a separate model.
6. Gemini output must parse as structured JSON before the final report is assembled. Gemini failure returns an error and may include partial VirusTotal statistics and severity; no mock AI report is generated.

## Technologies and data

- n8n workflow automation and JavaScript Code nodes
- VirusTotal API v3
- Google Gemini Developer API using `generateContent`
- Node.js built-in test runner

This project has no evidenced custom training dataset, model-training pipeline, or model-accuracy result. Gemini is a hosted pretrained model; VirusTotal supplies external reputation data at request time.

## Setup

1. Install and start n8n locally. The current project was verified with n8n 2.49.8; import/export behavior can vary by version.
2. In n8n, import `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` as a new workflow or use the active export only for review. Do not import over a different workflow unintentionally.
3. Configure credentials in n8n, never in JSON:
   - VirusTotal: Header Auth, header name `x-apikey`, your own VirusTotal API key.
   - Gemini: Header Auth, header name `x-goog-api-key`, your own Gemini API key.
4. In the imported workflow, select/map those credentials on the VirusTotal and both Gemini HTTP Request nodes. Exported credential IDs belong to the originating n8n instance and may not resolve on another instance.
5. Review the node connections, save, and activate only after credential mapping and local validation.

See [TEAM_SETUP.md](TEAM_SETUP.md) for teammate-specific instructions and safe sharing guidance.

## Academic submission

The curated submission index is [submission/README.md](submission/README.md). The PDF report is in `output/pdf/`, selected sanitized evidence is in `submission/evidence/`, and `submission/screenshots/README.md` lists authentic screenshots still to capture. No screenshots are included because none were present in the project.

## Run locally

For local HTTP development, start the existing installation with `./start_n8n_local_dev.sh`. The launcher refuses to start if port 5678 is already occupied, binds only to `127.0.0.1`, and disables the Secure cookie attribute only for that process. This is suitable only for loopback development. Do not expose this HTTP instance to a LAN or the public internet; use HTTPS with secure cookies for remote access.

Production endpoint when n8n runs on the same computer:

```sh
curl -sS -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"1.1.1.1"}'
```

Example validation check:

```sh
curl -i -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"not-an-indicator"}'
```

Run offline regression tests from the project directory:

```sh
node --test test_cti_workflow_local.js
```

## Live results and limitations

- Invalid URL `javascript:alert(1)`: HTTP 400 `INVALID_INDICATOR`.
- Private IP `10.0.0.1`: HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION`.
- Live VirusTotal examples and severity are in `cti_final_enrichment_tests_2026-12-01.json`.
- A saved `1.1.1.1` probe records HTTP 200 and a success/report object, and n8n execution 76 reached `Assemble Final Report` and `Respond: Success (200)`. The body was not retained, so the Gemini prose, counts, severity, confidence, and non-placeholder content for that specific 200 response cannot be verified.
- Later live attempts returned Gemini 429/503 and no report. The latest saved 429 evidence includes `1.1.1.1` VirusTotal counts and MEDIUM severity score 5.

The exact 429 sub-limit is not in the sanitized saved error. Check the correct project in [AI Studio Rate Limits](https://aistudio.google.com/rate-limit?timeRange=last-28-days), [Usage](https://aistudio.google.com/usage), and [Billing](https://aistudio.google.com/billing). Inspect RPM, TPM, RPD, project tier, spend limits, and any billing/prepay status. Avoid repeated webhook calls until quota availability is confirmed: an execution uses one primary request and only uses one fallback for temporary 5xx/network failures.

The deployed workflow classifies numeric n8n transport status `120` as a timeout and routes it through the existing single delayed fallback. This change passed offline regression tests. No Gemini or VirusTotal request was sent during final deployment verification; provider connectivity and a complete investigation remain unverified.

## Evidence and workflow files

- `cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json`: published active export for reference.
- `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json`: inactive deployment copy.
- `cti_final_enrichment_tests_2026-12-01.json`: sanitized live VirusTotal and Gemini outcomes.
- `cti_diagnostic_live_tests_2026-12-01.json`: earlier sanitized timeout/503 diagnostics; those older error payloads did not include VT counts.
- `cti_final_validation_tests_2026-12-01.json`: live validation outcomes.
- `cti_latest_success_response_evidence_2026-12-01.json`: latest sanitized `1.1.1.1` result.
- `cti_partial_results_probe_2026-12-01.json`: metadata for the earlier HTTP 200 probe; response body not saved.
- `cti_offline_regression_2026-12-01.log`: offline test totals.
- `cti_final_deployment_evidence_2026-12-01.json`: sanitized workflow export checks and live validation-only webhook result.
- `cti_final_live_test_1.1.1.1_2026-12-01.json`: one post-deployment provider test, including the full sanitized 429 response and retained VirusTotal data.
- `CTI_PROJECT_FINAL_REPORT.md`: detailed report and academic screenshot checklist.

Local backup exports and intermediate diagnostic snapshots are retained on the originating computer and excluded from Git. They can contain internal workflow structure and credential references, so share them only when needed.

## Security

Never commit API keys, n8n credentials, `.env` files, SQLite databases, or raw execution dumps. Do not expose a local n8n server directly to the public internet. Use a private VPN or authenticated SSH tunnel for remote access, with TLS and strong n8n authentication where applicable.## Latest Testing and Verification

### Successful End-to-End Test

A successful test-mode execution was completed using the indicator `1.1.1.1` on December 14, 2026.

**Verified results:**
- Webhook received and processed the submitted indicator.
- Indicator validation and classification completed.
- VirusTotal API enrichment succeeded.
- 92 security engines were included in the results:
  - Malicious: 0
  - Suspicious: 0
  - Harmless: 58
  - Undetected: 34
- Threat severity was calculated as LOW (2/10).
- Gemini successfully generated the investigation report.
- The final JSON response included a summary, threat context, potential impact, five recommended actions, and a confidence level of HIGH.

### Current Verification Status

- **Test-mode end-to-end execution:** Successful.
- **VirusTotal integration:** Verified.
- **Gemini AI report generation:** Verified in the successful test.
- **Production webhook activation:** Pending resolution of a conflicting webhook path.
- **Offline regression tests:** 34 passed, 0 failed, 0 skipped (as previously recorded).

The successful test demonstrates that the main analysis pipeline can execute end to end. Production activation should be verified separately before describing the workflow as fully deployed.# 🛡️ AI Cyber Threat Intelligence Agent

An automated Cyber Threat Intelligence (CTI) investigation system built using **n8n, VirusTotal API v3, and Google Gemini**.

The project automates the process of receiving Indicators of Compromise (IOCs), validating them, collecting threat intelligence, calculating severity, and generating AI-assisted investigation reports.

---

## 📌 Project Overview

Cybersecurity analysts often need to investigate suspicious IP addresses, URLs, domains, and file hashes using multiple threat intelligence sources.

This project provides an automated workflow that:

1. Receives an indicator through a webhook.
2. Validates and classifies the indicator.
3. Queries VirusTotal for threat intelligence.
4. Extracts detection statistics and metadata.
5. Calculates a threat severity score.
6. Sends the collected information to Google Gemini.
7. Generates a structured cyber threat investigation report in JSON format.

## ✨ Key Features

- **IOC Validation:** Validates and classifies submitted indicators.
- **VirusTotal Integration:** Retrieves threat detection statistics from VirusTotal API v3.
- **Threat Severity Assessment:** Calculates a risk score based on detection statistics.
- **AI Investigation:** Uses Google Gemini to generate structured investigation reports.
- **Automated Workflow:** Connects all investigation stages using n8n.
- **Error Handling:** Handles invalid indicators and external service failures.
- **JSON Output:** Returns structured investigation results.

## 🏗️ System Architecture

```text
             USER / SECURITY ANALYST
                       |
                       v
               WEBHOOK TRIGGER
                       |
                       v
             INDICATOR VALIDATION
                       |
                       v
              VIRUSTOTAL API v3
                       |
                       v
            EXTRACT DETECTION DATA
                       |
                       v
             THREAT SEVERITY SCORE
                       |
                       v
               BUILD AI PROMPT
                       |
                       v
                 GOOGLE GEMINI
                       |
                       v
             AI INVESTIGATION REPORT
                       |
                       v
               FINAL JSON RESPONSE
```

An error-handling branch manages validation and external service failures.

## 🧰 Technology Stack

| Technology | Purpose |
|---|---|
| n8n | Workflow automation |
| JavaScript | Data processing and severity calculation |
| VirusTotal API v3 | Threat intelligence enrichment |
| Google Gemini API | AI-assisted investigation |
| JSON | Structured request and response format |
| Node.js | Local runtime environment |

## 🔄 Workflow Components

| Component | Function |
|---|---|
| Webhook: Receive Indicator | Receives the submitted IOC |
| Validate and Classify Indicator | Checks and identifies the IOC type |
| VirusTotal API v3 | Queries the indicator |
| Extract Detection Statistics | Extracts security engine results |
| Calculate Threat Severity | Calculates risk level and score |
| Build Gemini AI Prompt | Prepares investigation context |
| Gemini AI | Generates the investigation report |
| Assemble Final Report | Combines the analysis |
| Respond: Success / Error | Returns the result |

## 📸 Project Screenshots

Screenshots demonstrating the workflow and test results are provided below.

### 1. Complete n8n Workflow

![Workflow Architecture](docs/screenshots/workflow-architecture.png)

### 2. VirusTotal Analysis

![VirusTotal Analysis](docs/screenshots/virustotal-analysis.png)

### 3. Gemini Investigation Report

![Gemini Investigation Report](docs/screenshots/gemini-investigation-report.png)

### 4. Successful JSON Response

![Successful JSON Response](docs/screenshots/successful-json-response.png)

## 🧪 Successful Test Execution

A successful test-mode webhook execution was performed using the indicator:

`1.1.1.1`

**VirusTotal Results:**

| Metric | Result |
|---|---:|
| Malicious | 0 |
| Suspicious | 0 |
| Harmless | 58 |
| Undetected | 34 |
| Total engines | 92 |
| Detection ratio | 0/92 |

**Severity Assessment:**

- Severity: LOW
- Score: 2/10
- ASN: AS13335
- AS Owner: Cloudflare, Inc.

**Gemini Investigation:**

The Gemini API successfully generated:

- Threat summary
- Threat context
- Potential impact
- Five recommended defensive actions
- Confidence level: HIGH

The final workflow returned a successful JSON response.

## ⚙️ Installation and Execution

### Prerequisites

- Node.js
- n8n
- VirusTotal API key

