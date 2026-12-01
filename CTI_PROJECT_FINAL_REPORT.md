# Cyber Threat Intelligence Correlation and Automated Investigation Agent

## Final project report — 1 December 2026

### Abstract

This project implements a local n8n workflow that accepts a cyber threat indicator, validates and classifies it, enriches it with VirusTotal API v3, computes a deterministic severity, and requests a structured investigation from Google's Gemini API. It returns JSON through a production webhook and provides structured, sanitized error responses if validation or provider calls fail.

**Status: repaired workflow deployed and active; AI end-to-end result is not verified.** The n8n CLI exported the published workflow after deployment and confirmed its ID, active state, nodes, connections, webhook path, and credential references. The production route returned a validation HTTP 400 for malformed input. Gemini has returned 429 rate/quota errors and 503 temporary availability errors. A saved HTTP 200 response indicates that the success branch and an AI investigation object were returned, but the response body was not captured; its report text and contents cannot be inspected. Do not claim the AI report is verified or the project fully operational.

## Objectives

- Accept URLs, public IP addresses, domains, and supported file hashes through a webhook.
- Reject malformed indicators and private, reserved, and local destinations before external lookup.
- Use VirusTotal data to calculate reproducible severity.
- Use Gemini for a fact-based investigation report and recommendations.
- Return structured success and failure JSON without exposing provider secrets or fabricating AI output.

## Architecture and workflow

The published workflow is `GM0ALrohVXA9C7ZV`, active in the local n8n instance. Its POST webhook path is `threat-intel`. The latest published export has 16 nodes, 14 connection sources, and no unresolved connection targets.

The processing path is:

1. **Webhook: Receive Indicator** reads `indicator` from the POST body.
2. **Validate and Classify Indicator** accepts supported URL, IP, domain, or hash forms and rejects invalid, private, reserved, and local targets.
3. **VirusTotal API v3: Query Indicator** performs one reputation lookup for the validated indicator.
4. **Extract Detection Statistics** maps malicious, suspicious, harmless, undetected, timeout, and total engine counts plus available metadata.
5. **Calculate Threat Severity** calculates a deterministic severity level, score, and explanation from the VirusTotal counts.
6. **Build Gemini AI Prompt** constructs a prompt from the verified indicator, counts, metadata, detections, and calculated severity.
7. **Gemini primary/fallback** requests structured JSON. The primary gets one attempt; HTTP 429 stops immediately. Temporary 5xx/network failures can use one fallback request after five seconds.
8. **Assemble Final Report** strictly parses and validates the Gemini response before constructing the success payload.
9. **Error Handler / Respond: Error** returns sanitized structured errors and may carry verified VirusTotal statistics and severity as partial results if Gemini fails. It does not create a substitute AI report.

## Technologies, APIs, data, and training

- n8n workflow automation and JavaScript Code nodes
- VirusTotal API v3
- Google Gemini Developer API `generateContent`
- Node.js built-in test runner

The repository contains no evidenced custom training dataset, training pipeline, model fine-tuning, or model-accuracy evaluation. Gemini is a hosted pretrained model. VirusTotal data is retrieved at request time; the project does not contain an authored threat-intelligence dataset. No accuracy or recall claim is made.

## Indicator validation and security

- Supports the workflow's configured HTTP(S) URL, IP/domain, and MD5/SHA-1/SHA-256 indicator forms.
- Blocks private, loopback, reserved, and local network destinations before the VirusTotal request.
- The VirusTotal request is not repeated during Gemini fallback handling.
- API keys are kept in n8n credentials and are absent from the committed workflow JSON.
- Errors do not return raw provider bodies or credential values.
- Gemini output must be a valid JSON report with required fields; a missing or malformed report follows the error path.

## Severity calculation

Severity is deterministic and derived from VirusTotal counts. Current code maps counts into UNKNOWN, LOW, MEDIUM, HIGH, or CRITICAL with a numeric score and explanation. Offline tests verify representative thresholds. Live examples below report the exact observed values; an indicator's result is not generalized to other times or sources.

## Confidence handling

Confidence is a separate field produced by Gemini in its structured report; it is not inferred from the VirusTotal severity score. The report assembler accepts only `LOW`, `MEDIUM`, or `HIGH` confidence and rejects missing or invalid confidence as a report-generation failure. Error responses do not contain a confidence value. In the latest `1.1.1.1` live test, Gemini returned 429 before generating a report, so confidence was unavailable and is not fabricated.

## Error handling and partial results

Malformed or unsupported indicators receive HTTP 400. VirusTotal and Gemini failures are returned as structured errors with sanitized messages and no raw credential/provider body. Gemini HTTP 429 is returned as `GEMINI_RATE_LIMITED` and does not trigger a retry or fallback. Temporary 5xx/network timeouts may make one fallback request after five seconds; if that fails, the webhook returns an error. When VirusTotal enrichment completed first, its detection statistics and calculated severity are retained in `partial_results`. This is an incomplete investigation, not a success response, and contains no substitute AI report.

## Gemini models, retries, and current blocker

- Primary: `gemini-3.8-flash:generateContent`, POST.
- Fallback: `gemini-3.6-flash:generateContent`, POST.
- Both nodes refer to the existing Gemini Header Auth credential reference. The actual secret and credential header value were not read. The exported workflow can verify the credential reference, but not the credential's configured header name.
- Current deployed workflow uses a 45-second timeout per HTTP attempt. The primary makes a single request; HTTP 429 stops immediately without another primary or fallback call. Temporary 5xx/network timeout errors, including numeric n8n transport status 120, may take one fallback model request after five seconds. Fallback has no retries. Gemini failures are returned as errors, never as success reports.
- Saved provider errors include HTTP 429 `GEMINI_RATE_LIMITED` / upstream 429 and HTTP 503 `GEMINI_UNAVAILABLE` / upstream 503. Google's model pages list both configured models as stable. The saved 429 response does not include enough quota detail to identify whether it is RPM, TPM, RPD, spend-based limit, or another project restriction. A 503 is separate temporary provider unavailability.
- Repeated tests while the quota is unknown are not recommended. A webhook may make one primary request and, for temporary 5xx/network failures only, one fallback request. Do not increase retries or change models blindly.

**Manual Google action:** select the project associated with the Gemini credential in [AI Studio Rate Limits](https://aistudio.google.com/rate-limit?timeRange=last-28-days), then inspect both models' RPM, TPM, and RPD; check [Usage](https://aistudio.google.com/usage) and [Billing](https://aistudio.google.com/billing) for tier, spend caps, prepay/billing status, and warnings. If a limit was reached, wait for its reset or address the project limit before requesting one bounded webhook test. If the dashboard shows no limit or billing issue, obtain the full sanitized provider quota error details before changing workflow logic.

## Test results

### Offline regression suite

Command: `node --test test_cti_workflow_local.js`

Latest run: **32 passed, 0 failed, 0 skipped**. Output is saved in `cti_offline_regression_2026-12-01.log`. Coverage includes URL/IP/domain/hash validation, private/reserved/local blocking, single VirusTotal lookup, error/success graph wiring, bounded retry/fallback structure, status-120 timeout classification, partial-result error responses, prompt/credential reference equality, HTTP error mapping, report parsing/assembly, statistics extraction, and severity behavior. These are offline logic tests, not live provider calls.

After deployment, a production request using `{"indicator":"not-an-indicator"}` returned HTTP 400 with `status: error`, `service: validation`, and `code: INVALID_INDICATOR`. The request was rejected before VirusTotal or Gemini. It verifies webhook registration and malformed-input handling, not provider integration.

On 1 December 2026, one production request for `1.1.1.1` returned HTTP 429 `GEMINI_RATE_LIMITED` from the primary Gemini node. The response contained genuine VirusTotal partial results: 1 malicious, 0 suspicious, 57 harmless, and 34 undetected (92 total); severity MEDIUM, score 5. The workflow returned `status: error`, made no fallback request for the 429, and produced no Gemini report or confidence value. This verifies the live VirusTotal enrichment, Gemini rate-limit error handling, partial-result preservation, and final error response. It does not verify a successful AI investigation. The complete sanitized response is saved in `cti_final_live_test_1.1.1.1_2026-12-01.json`.

The sanitized deployment verification is saved in `cti_final_deployment_evidence_2026-12-01.json`; the full current active export is `cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json`. The fresh pre-deployment backup remains local and is excluded from Git. Post-test published export still matches the committed active export.

### Live validation and VirusTotal

Evidence files contain sanitized results from actual production webhook executions:

| Indicator | VirusTotal counts | Severity | Gemini/webhook outcome |
|---|---|---|---|
| `https://www.cloudflare.com/` | 0 malicious, 0 suspicious, 60 harmless, 33 undetected (93 total) | LOW, 1 | Saved webhook HTTP 503 / `GEMINI_UNAVAILABLE`; upstream was recorded as 429; no report |
| EICAR SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | 65 malicious, 0 suspicious, 0 harmless, 2 undetected (67 total) | CRITICAL, 10 | Saved webhook HTTP 503 / `GEMINI_UNAVAILABLE`; upstream was recorded as 429; no report |
| Google Safe Browsing test URL `http://testsafebrowsing.appspot.com/s/phishing.html` | 11 malicious, 2 suspicious, 47 harmless, 33 undetected (93 total) | CRITICAL, 10 | Saved webhook HTTP 503 / `GEMINI_UNAVAILABLE`; upstream was recorded as 429; no report |
| `1.1.1.1` | 1 malicious, 0 suspicious, 57 harmless, 34 undetected (92 total) | MEDIUM, 5 | Latest detailed result: HTTP 429 / `GEMINI_RATE_LIMITED`; no report |

Validation evidence:

- `javascript:alert(1)` returned HTTP 400 `INVALID_INDICATOR`.
- `10.0.0.1` returned HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION`.
- Offline suite also covers other private/reserved IPs, local hostnames, valid public indicators, and malformed domains.

An earlier sanitized diagnostic run (`cti_diagnostic_live_tests_2026-12-01.json`) recorded a legitimate URL timing out with upstream status 120 after about 132 seconds, an EICAR lookup returning upstream 503 after about 118 seconds, and a public IP returning upstream 503 after about 49 seconds. Those old error responses had no severity or detection counts in their payloads. Later enrichment evidence retained VirusTotal partial results; the deployed Error Handler now preserves them on Gemini failures, and that behavior is covered by offline tests. None of these records includes the Google quota metric or detailed quota violation needed to identify the exact 429 limit.

A saved `1.1.1.1` probe (`cti_partial_results_probe_2026-12-01.json`) records HTTP 200, `status: success`, and `reportPresent: true`. The matching sanitized n8n event trace (execution 76) shows `Assemble Final Report` and `Respond: Success (200)` completed. **The response body was not retained.** Therefore, that HTTP 200 does not verify the report's actual text, its non-placeholder nature, VirusTotal counts, severity, confidence, or required fields together. A later request returned HTTP 429 with VirusTotal statistics and severity but no Gemini report. Older saved enrichment records wrapped provider 429s as webhook 503s; the current Error Handler code maps an upstream 429 to HTTP 429 in offline tests.

### Screenshots for academic submission

Capture in the n8n UI only after a new successful report is available. Redact credential values and sensitive execution details.

- Active 16-node workflow canvas and webhook path.
- Validator result for invalid and blocked private indicators.
- VirusTotal execution with detection counts.
- Gemini primary retry settings, fallback route, and credential name only.
- Successful parsed Gemini response and Assemble Final Report output.
- Final webhook success JSON and HTTP status.
- Error Handler outputs for validation 400, Gemini 429, and Gemini 503.

## Install and run

1. Install Node.js and n8n; the originating instance was verified with n8n 2.49.8.
2. Import `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` into your n8n instance and map your own credentials in the node editor.
3. Confirm the webhook path and graph, then save and activate in your own instance.
4. Run offline checks with `node --test test_cti_workflow_local.js`.
5. When active, test the local endpoint:

```sh
curl -sS -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"1.1.1.1"}'
```

See `README.md` and `TEAM_SETUP.md` for concise installation, credential, and sharing instructions.

## Git and evidence handling

The final active export and sanitized summaries are tracked. Per-instance live backups and intermediate inactive imports remain on the originating computer and are ignored by Git. Credentials, SQLite files, and raw execution dumps must not be committed. Secret-pattern checks were performed on the files committed in the project update; no API key/JWT/private key pattern was found.

## Future improvements

- Capture sanitized provider quota reason fields (`quotaMetric`, `quotaId`, model and retry delay) without logging prompts or secrets.
- Consider a persistent circuit breaker across webhook executions after confirming how Google reports this project's quota reset and limit type.
- Use provider-supported exponential backoff with jitter for transient 503/network failures, while keeping a strict attempt ceiling.
- Add monitoring and request correlation IDs without retaining sensitive indicators unnecessarily.
- Add schema validation and integration tests that run only after provider quota availability is established.
