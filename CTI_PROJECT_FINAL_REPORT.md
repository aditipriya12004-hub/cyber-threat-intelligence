# Cyber Threat Intelligence Correlation and Automated Investigation Agent

## Final deployment status — 1 December 2026

The existing n8n workflow `GM0ALrohVXA9C7ZV` was updated through the installed n8n CLI, which uses the same local n8n instance, and activated. The project workflow was not duplicated or deleted. A fresh export backup was created before each live update, and the older supplied backup was retained.

- n8n: `http://localhost:5678`
- Workflow: `http://localhost:5678/workflow/GM0ALrohVXA9C7ZV`
- Production endpoint: `http://localhost:5678/webhook/threat-intel`
- Published state: active; verified by exporting the published version
- Workflow graph: 16 nodes, 14 connection sources, no unresolved connection targets
- Indicator webhook path: `threat-intel`
- VirusTotal, Gemini primary, and Gemini fallback credential references are present and preserved. Credential values were not read or exposed. Provider acceptance was not proven by reference checks.

## Architecture

The workflow receives a POST webhook request, validates and classifies an indicator, calls VirusTotal API v3, extracts detection statistics, calculates deterministic threat severity, builds an investigation prompt, and requests a structured report from Gemini. Gemini has two primary attempts with a five-second delay and one fallback model request. Successful model output flows into final report assembly. Error paths normalize failures and return sanitized JSON with the appropriate HTTP response code.

Validation rejects malformed input and private, local, and reserved destinations. The final validation repair distinguishes unsupported URI schemes such as `javascript:` from IPv6 addresses. Errors omit raw provider response text and credentials.

## Deployment evidence

The supported n8n CLI confirmed the workflow ID exists in the instance's configured data store. A fresh normal and published export was created before the first update. Before the follow-up validator repair, another fresh normal and published export was created. The deployment JSON was imported inactive, checked for the expected ID, path, 16 nodes, credentials and connection targets, and then published after the user-authorized activation. The published export confirms `active: true`.

Evidence files:

- `cyber_threat_intelligence_workflow_LIVE_BACKUP_predeploy_2026-12-01.json`
- `cyber_threat_intelligence_workflow_LIVE_PUBLISHED_BACKUP_predeploy_2026-12-01.json`
- `cyber_threat_intelligence_workflow_LIVE_BACKUP_pre_validation_fix_2026-12-01.json`
- `cyber_threat_intelligence_workflow_LIVE_PUBLISHED_BACKUP_pre_validation_fix_2026-12-01.json`
- `cyber_threat_intelligence_workflow_LIVE_ACTIVE_EXPORT_2026-12-01.json`
- `cti_deployment_evidence_2026-12-01.json`

The imported graph was not inspected through Chrome because browser/computer-use automation is unavailable in this environment. Deployment used n8n's installed supported CLI, not browser automation or direct database editing.

## Live production webhook tests — initial deployment pass (superseded below)

These initial results predate the follow-up diagnostic table later in this report. Requests were sent to the production webhook and the sanitized responses were saved in `cti_live_test_results_2026-12-01.json`. These were real webhook requests, not fixture simulations.

| Case | Actual result | Assessment |
|---|---|---|
| Legitimate URL `https://www.cloudflare.com/` | HTTP 503, service `Gemini`, `GEMINI_UNAVAILABLE` | VirusTotal/Gemini end-to-end success not demonstrated; Gemini retry/fallback ended without a report |
| EICAR SHA-256 test hash | HTTP 503, service `Gemini`, `GEMINI_UNAVAILABLE` | No AI report or final success payload; Gemini reported temporary 503 after retries/fallback |
| Invalid URL `javascript:alert(1)` | Initially HTTP 400 with an incorrect blocked-destination code; after fix HTTP 400 `INVALID_INDICATOR` | Corrected and live retest passed |
| Public IP `1.1.1.1` | HTTP 502, service `Gemini`, `GEMINI_UPSTREAM_ERROR`, reported upstream status `120` | Error was accurately returned as an upstream failure, but no report was assembled |
| Private IP `10.0.0.1` | HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION` | Rejection verified |
| Reserved IP `192.0.2.1` | HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION` | Rejection verified |

The invalid URL validator bug was fixed in `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json`, then imported to the same workflow ID and republished. Its live retest returned the expected structured validation error. No VirusTotal or Gemini API key was changed.

### Integration status and limitation

The later sanitized n8n event trace confirms that for all three valid indicators, the VirusTotal Request, detection-statistics extraction, severity calculation, and prompt-building nodes completed before Gemini failed. The trace and webhook errors do not retain the numeric VirusTotal counts or severity values, so those values are not independently verified. Gemini report generation and final successful report assembly remain unverified because no live request produced an AI report. Do not present the project as fully operational until a valid webhook response includes those outputs.

The error handling did return structured JSON and suitable 400/502/503 status responses for the observed cases. Temporary Gemini unavailability returned HTTP 503 and stated that no AI report was generated.

## Current project completion status

**Not complete.** The workflow is deployed and active, validates and blocks disallowed indicators, and executes VirusTotal enrichment and severity calculation for valid test inputs. The required successful AI-generated final report has not been demonstrated in a live request.

## Academic screenshot checklist

Capture these from the n8n UI after opening the workflow. Hide credential values and redact sensitive execution data.

- Workflow canvas showing all 16 connected nodes and published/active state.
- Webhook node showing POST and `threat-intel`.
- Validator execution for an invalid indicator and for a blocked private/reserved address.
- VirusTotal node credential selection by name and actual sanitized detection statistics from a successful execution.
- Gemini primary request settings, credential selection by name, retry count and five-second wait.
- Gemini fallback model path and the shared prompt mapping.
- Successful Assemble Final Report output containing classification, detection statistics, severity, confidence, summary, impact, and recommended actions.
- Error Handler and Respond node showing sanitized JSON and the dynamic HTTP response code.
- One successful live execution and one validation/upstream failure execution, with sensitive data redacted.
- Production webhook request and matching response/status.

The success screenshots still require successful live provider responses; current executions only substantiate the failure and validation paths.

## Follow-up Gemini and VirusTotal diagnosis — 1 December 2026

The live workflow remained active and unchanged during this diagnostic. Fresh normal and published backups were created before testing, and a published export after testing confirms the same workflow ID, active state, 16-node graph, 14 connection sources, and `threat-intel` path.

### Configuration checks

- Gemini primary uses `POST https://generativelanguage.googleapis.com/v1beta/models/gemini-3.8-flash:generateContent`; fallback uses the documented `gemini-3.6-flash` model. Google currently lists both model IDs as stable. The REST endpoint and POST method match Google's `generateContent` API reference.
- Both Gemini HTTP Request nodes reference the same existing `Header Auth account 2` credential ID. The body uses `contents[].parts[].text` populated from `geminiPrompt`, with JSON response mode. This request shape matches the API's `GenerateContentRequest` format.
- The exported workflow contains credential references, not the Header Auth credential's configured header name or value. The credential value was not read. Live responses are not 401s; they show Gemini returning 503 or the request timing out. The reference is connected, but I cannot independently inspect the credential's header name without the n8n UI.
- The configured Gemini HTTP timeout is 120,000 ms. The primary request has two attempts with a five-second fixed wait; the fallback uses `gemini-3.6-flash` with the same credential and prompt.

Google describes 503 `UNAVAILABLE` as temporary service capacity/overload and recommends bounded exponential backoff for 503/429 failures. This is a provider availability issue, not evidence of a wrong model ID or malformed GenerateContent body. The fallback also returned 503 in the live EICAR and public-IP executions.

### Confirmed timeout-classification defect

The legitimate URL request returned HTTP 502 after 131.8 seconds and the workflow reported upstream status `120`. The Gemini node's configured timeout is 120 seconds. The sanitized n8n event sequence shows the run went from the Gemini primary error classifier to the non-retry error branch; it did not enter the fallback path. The classifier recognizes `ETIMEDOUT`, `ECONNRESET`, and `EAI_AGAIN`, but not `ECONNABORTED` or generic timeout messages. The error handler also treats the internal `120` value as if it were an HTTP status. This is a workflow bug: timeout-shaped failures can skip fallback and be mislabeled as HTTP 120.

A minimal Code-node patch is prepared in `cti_gemini_timeout_patch_2026-12-01.json`. It updates only `Classify Gemini Primary Failure`, `Normalize Gemini Fallback Error`, and `Error Handler`: it recognizes timeout/network-abort failures as transient, accepts only HTTP status codes 200–599, and turns exhausted Gemini timeouts into a sanitized 503 `GEMINI_UNAVAILABLE` response. The three code fragments passed a local syntax and behavior check using a synthetic timeout shaped like the observed `120` failure. This was a code-level check, not a live retest.

The patch was **not applied to the active workflow**. No authenticated UI/browser session is available, and n8n's supported CLI import deactivates the existing workflow before import; that would violate the instruction to keep it active. The existing live workflow remains unchanged. Apply the three prepared code fragments to their matching nodes in the existing workflow editor, then Save/Publish to make the repair live.

### Fresh production webhook tests

Evidence: `cti_diagnostic_live_tests_2026-12-01.json` and `cti_sanitized_execution_trace_2026-12-01.json`.

| Input | Actual HTTP result | Observed result |
|---|---:|---|
| `https://www.cloudflare.com/` | 502 | `GEMINI_UPSTREAM_ERROR`, upstream status `120`; no report |
| EICAR SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | 503 | `GEMINI_UNAVAILABLE`, upstream 503; no report |
| `1.1.1.1` | 503 | `GEMINI_UNAVAILABLE`, upstream 503; no report |
| `javascript:alert(1)` | 400 | `INVALID_INDICATOR` |
| `10.0.0.1` | 400 | `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION` |

The sanitized execution trace confirms that each of the three valid-input executions completed the VirusTotal HTTP Request, `Extract Detection Statistics`, `Calculate Threat Severity`, and `Build Gemini AI Prompt` nodes before Gemini failed. This verifies the enrichment and severity-calculation path executed, but the event log does not retain the actual VirusTotal counts or calculated severity values. Those numeric values and a completed final report remain unverified.

### Remaining action and honest status

The active workflow still does not produce a completed investigation report for the three valid indicators. The timeout-classification fix is prepared but requires editing and publishing those three nodes in the n8n UI; importing via CLI is intentionally avoided because it deactivates the current workflow. Gemini 503s may continue even after the timeout fix because they are returned by the provider and also affected the fallback attempt. The final project is not complete until a live success response includes VirusTotal statistics, calculated severity, and the parsed Gemini report.

Google references checked: [Gemini model list](https://ai.google.dev/gemini-api/docs/models), [GenerateContent API reference](https://ai.google.dev/api/generate-content), and [Gemini troubleshooting and retry guidance](https://ai.google.dev/gemini-api/docs/troubleshooting).
