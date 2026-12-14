# AI Cyber Threat Intelligence Correlation and Automated Investigation Agent

An automated Cyber Threat Intelligence (CTI) investigation workflow built with **n8n, VirusTotal API v3, and Google Gemini**. It accepts an indicator of compromise (IOC) via webhook, validates and classifies it, enriches it with VirusTotal reputation data, calculates a deterministic threat severity score, and requests a structured JSON investigation report from Google Gemini.

---

## Project Overview & Current Status

Cybersecurity analysts regularly triage suspicious IP addresses, URLs, domains, and file hashes across multiple data sources. This workflow automates the end-to-end triage pipeline:

1. Receives an indicator (`ip`, `domain`, `url`, or file hash) via `POST /webhook/threat-intel`.
2. Validates and classifies the indicator while blocking private, reserved, and local network destinations before any external lookup.
3. Queries **VirusTotal API v3** once for threat intelligence.
4. Extracts engine detection counts and indicator metadata, then calculates a deterministic severity level and score.
5. Builds a grounded investigation prompt from the verified VirusTotal results and sends it to **Google Gemini** (`generateContent`).
6. Parses and validates Gemini's structured JSON investigation output and returns a sanitized JSON response (or a structured error response with retained VirusTotal partial results if Gemini fails).

### Current Verified State

- **Workflow structure:** Workflow `GM0ALrohVXA9C7ZV` (`POST /webhook/threat-intel`) contains 16 nodes across 14 connection sources in the active export ([cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json](cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json)), with all connection targets resolving and credential references preserved externally in n8n.
- **Validation & SSRF protection:** Verified via live webhook requests (`not-an-indicator` and `javascript:alert(1)` -> HTTP 400 `INVALID_INDICATOR`; `10.0.0.1` -> HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION`).
- **VirusTotal enrichment & severity calculation:** Verified across live provider executions for public IPs, URLs, and file hashes.
- **End-to-end Gemini investigation report:** Verified in the latest successful live production test using indicator `1.1.1.1`, where VirusTotal enrichment, deterministic severity scoring, Gemini JSON generation, and final report assembly all completed successfully.
- **Offline regression suite:** Baseline suite recorded in [cti_offline_regression_2026-12-01.log](cti_offline_regression_2026-12-01.log) passed **32/32** offline logic and wiring tests (`node --test test_cti_workflow_local.js`).

> **Scope note:** A passing end-to-end test for `1.1.1.1` confirms the integrated pipeline works when provider quotas and services are available. Live requests remain subject to external VirusTotal/Gemini availability, project quota limits (HTTP 429), and temporary upstream errors (HTTP 503).

---

## Architecture

```text
             USER / SECURITY ANALYST
                       |
                       v
        Webhook: Receive Indicator (POST)
                       |
                       v
       Validate and Classify Indicator
          |                        | (invalid / private / reserved -> 400)
          v                        v
  VirusTotal API v3         Error Handler ---> Respond: Error
          |                        ^
          v                        |
Extract Detection Statistics ------+
          |                        |
          v                        |
  Calculate Threat Severity -------+
          |                        |
          v                        |
   Build Gemini AI Prompt ---------+
          |
          v
Gemini Primary (gemini-3.8-flash)
   |                 | (failure)
   |                 v
   |     Classify Gemini Primary Failure
   |        | (429 / auth -> stop)   | (transient 5xx / timeout 120)
   |        v                        v
   |  Error Handler         Wait (5s) -> Gemini Fallback (gemini-3.6-flash)
   |                                 | (success)     | (failure)
   |                                 |               v
   +----------------+----------------+   Normalize Error -> Error Handler
                    |
                    v
          Assemble Final Report
                    |
                    v
         Respond: Success (200)
```

### Workflow Components

| Component | Function |
|---|---|
| `Webhook: Receive Indicator` | Accepts `POST` JSON payload with `indicator` on `/webhook/threat-intel` |
| `Validate and Classify Indicator` | Classifies URL, public IPv4/IPv6, domain, MD5, SHA-1, or SHA-256; rejects malformed and private/reserved/local targets |
| `VirusTotal API v3: Query Indicator` | Performs a single authenticated lookup against VirusTotal API v3 |
| `Extract Detection Statistics` | Maps `malicious`, `suspicious`, `harmless`, `undetected`, `timeout`, `total`, metadata, and sample vendor detections |
| `Calculate Threat Severity` | Computes deterministic severity level (`UNKNOWN`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`) and numeric score |
| `Build Gemini AI Prompt` | Formats grounded VirusTotal statistics, metadata, and severity into the investigation prompt |
| `Gemini AI: Generate Investigation Report` | Calls primary model `gemini-3.8-flash` (`POST :generateContent`, 1 attempt; stops immediately on 429) |
| `Classify Gemini Primary Failure` / `Gemini Temporary Failure?` / `Wait Before Gemini Fallback` | Stops quota (`429`) and auth errors without retry; routes transient `5xx`/network/`120` timeouts through one 5-second wait to fallback `gemini-3.6-flash` |
| `Assemble Final Report` | Strictly parses Gemini's JSON object and validates required fields before building the final response |
| `Error Handler` / `Respond: Error (400)` | Returns sanitized JSON errors (`httpStatus` 400/429/502/503) and preserves VirusTotal `partial_results` when Gemini fails |

---

## Testing and Verification

Live provider tests and offline regression tests are tracked separately so offline fixture checks are never confused with external API verification.

### 1. Latest Verified Live End-to-End Test (`1.1.1.1`)

The latest successful production test for indicator `1.1.1.1` verified the complete pipeline end to end:

* **VirusTotal Detection Statistics (92 engines):**
  * **Malicious:** `0` / `92`
  * **Suspicious:** `0`
  * **Harmless:** `58`
  * **Undetected:** `34`
  * **Detection ratio:** `0/92`
* **Deterministic Severity Assessment:**
  * **Severity:** `LOW`
  * **Score:** `2/10`
* **Gemini Investigation Output:**
  * Successfully generated structured JSON containing:
    * `summary`
    * `threat_context`
    * `potential_impact`
    * `recommended_actions` (**5** defensive recommendations)
    * `confidence`: **`HIGH`**
* **Result:** Returned a complete, structured JSON investigation report without placeholder content.

### 2. Earlier Live Validation & VirusTotal Enrichment Checks

* **Validation error handling (no external calls):**
  * `not-an-indicator` -> HTTP 400 `INVALID_INDICATOR`
  * `javascript:alert(1)` -> HTTP 400 `INVALID_INDICATOR`
  * `10.0.0.1` -> HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION`
* **Earlier live VirusTotal enrichment examples** ([cti_final_enrichment_tests_2026-12-01.json](cti_final_enrichment_tests_2026-12-01.json)):
  * `https://www.cloudflare.com/` -> `0` malicious, `0` suspicious, `60` harmless, `33` undetected (`93` total), severity `LOW` (`1/10`)
  * EICAR SHA-256 -> `65` malicious, `0` suspicious, `0` harmless, `2` undetected (`67` total), severity `CRITICAL` (`10/10`)
  * `http://testsafebrowsing.appspot.com/s/phishing.html` -> `11` malicious, `2` suspicious, `47` harmless, `33` undetected (`93` total), severity `CRITICAL` (`10/10`)

### 3. Offline Regression Suite (32 Tests)

Run offline fixture tests from the repository root:

```sh
node --test test_cti_workflow_local.js
```

* **Recorded baseline result** ([cti_offline_regression_2026-12-01.log](cti_offline_regression_2026-12-01.log)): **32 passed, 0 failed, 0 skipped**.
* **Scope:** Validates URL/IP/domain/hash classification, private/reserved/local blocking, graph connection integrity, single-lookup VirusTotal structure, 429 no-retry guard, status-`120` timeout handling, partial-result preservation, error redaction, deterministic severity rules, and strict report JSON assembly. These tests use local fixtures and do **not** call VirusTotal or Gemini.

---

## Troubleshooting History (Nov 30 – Dec 1, 2026)

During initial deployment and diagnostics (prior to the latest successful `1.1.1.1` test), live Gemini requests hit upstream **HTTP 429**, **HTTP 503**, and n8n transport status **120** timeouts:

* **2026-11-30 diagnostics** ([cti_diagnostic_live_tests_2026-12-01.json](cti_diagnostic_live_tests_2026-12-01.json)): Recorded upstream status `120` timeout on `https://www.cloudflare.com/` (~132s) and upstream `503 UNAVAILABLE` on EICAR (~118s) and `1.1.1.1` (~49s). This led to adding a 45-second per-attempt timeout and classifying status `120` as a transient timeout.
* **2026-11-30 enrichment & quota runs** ([cti_final_enrichment_tests_2026-12-01.json](cti_final_enrichment_tests_2026-12-01.json), [cti_final_live_test_1.1.1.1_2026-12-01.json](cti_final_live_test_1.1.1.1_2026-12-01.json)): Returned HTTP 429 (`GEMINI_RATE_LIMITED`) from Gemini while retaining real VirusTotal partial results (`1` malicious, `0` suspicious, `57` harmless, `34` undetected; `MEDIUM` score `5` for `1.1.1.1`). The workflow was updated so HTTP 429 stops immediately without consuming extra quota on retries or fallback.
* **2026-11-30 HTTP 200 probe metadata** ([cti_partial_results_probe_2026-12-01.json](cti_partial_results_probe_2026-12-01.json)): Recorded an HTTP 200 `status: success` metadata probe (`reportPresent: true`), though its response body was not saved at the time—prompting the subsequent full end-to-end response verification documented above.

If HTTP 429 recurs in another environment or project, check [AI Studio Rate Limits](https://aistudio.google.com/rate-limit?timeRange=last-28-days), [Usage](https://aistudio.google.com/usage), and [Billing](https://aistudio.google.com/billing) for RPM, TPM, RPD, and project tier status before repeating requests.

---

## Technologies and Data

* **n8n** (verified on `2.49.8`) — workflow orchestration and JavaScript Code nodes
* **VirusTotal API v3** — external threat intelligence enrichment
* **Google Gemini Developer API** (`generateContent`) — hosted LLM investigation report synthesis
* **Node.js** built-in test runner (`node --test`) — offline regression testing

This project has no custom training dataset, training pipeline, or model-accuracy benchmark. VirusTotal data is fetched at request time, and Gemini acts as a hosted pretrained model strictly constrained by prompt and response validation.

---

## Setup and Run Locally

1. Install Node.js and n8n (verified with n8n `2.49.8`).
2. Import `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` into n8n (keep `cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json` as the published active reference).
3. Configure credentials in n8n UI (never in workflow JSON or Git):
   * **VirusTotal:** Generic Credential Type -> Header Auth, header name `x-apikey`, value = your VirusTotal API key.
   * **Gemini:** Generic Credential Type -> Header Auth, header name `x-goog-api-key`, value = your Gemini API key.
4. Select those credentials on the VirusTotal node and both Gemini HTTP Request nodes, review connections, save, and activate.
5. For local loopback HTTP development, start n8n with `./start_n8n_local_dev.sh` (binds strictly to `127.0.0.1:5678` and refuses to start if port `5678` is already in use; do not expose this local HTTP configuration to a LAN or public internet).

See [TEAM_SETUP.md](TEAM_SETUP.md) for collaborator setup and safe sharing notes.

### Example Requests

Submit a valid public indicator:

```sh
curl -sS -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"1.1.1.1"}'
```

Verify malformed input rejection:

```sh
curl -i -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"not-an-indicator"}'
```

---

## Evidence, Academic Submission & Security

* **Academic submission index:** [submission/README.md](submission/README.md), sanitized evidence in `submission/evidence/`, screenshot checklist in `submission/screenshots/README.md`, and detailed historical report in [CTI_PROJECT_FINAL_REPORT.md](CTI_PROJECT_FINAL_REPORT.md).
* **Workflow & historical evidence files:**
  * `cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json` — published active workflow export reference
  * `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` — inactive deployment candidate
  * `cti_offline_regression_2026-12-01.log` — baseline 32-test offline suite output
  * `cti_final_validation_tests_2026-12-01.json` — live validation checks
  * `cti_final_enrichment_tests_2026-12-01.json` & `cti_final_live_test_1.1.1.1_2026-12-01.json` — historical 429/VirusTotal partial-result diagnostics
  * `cti_diagnostic_live_tests_2026-12-01.json` — earlier timeout/503 diagnostics
* **Security:** Never commit API keys, n8n credentials, `.env` files, SQLite databases, or raw execution dumps containing sensitive data. Use TLS, authentication, and a private VPN or SSH tunnel for any non-local n8n access.
