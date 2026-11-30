# Cyber Threat Intelligence Correlation and Automated Investigation Agent

## Verification summary — 1 December 2026

**Project status: partially demonstrated; not complete.** The existing n8n workflow is deployed and active, and live VirusTotal enrichment and deterministic severity calculation are verified. One production request for `1.1.1.1` is recorded as HTTP 200 with `status: success`, an AI investigation object present, and n8n logs showing that `Assemble Final Report` and `Respond: Success (200)` completed. However, that successful response body was not retained. Its actual Gemini text, statistics, severity, confidence and fields could not be inspected together. Later production requests returned Gemini rate-limit or availability errors. Therefore, a genuine, non-placeholder Gemini report and its final response contents are **not verified**.

## Workflow and architecture

- n8n workflow ID: `GM0ALrohVXA9C7ZV`
- Production webhook: `POST http://localhost:5678/webhook/threat-intel`
- Published/active: verified in the latest published export
- Graph: 16 nodes, 14 connection sources, no unresolved connection targets
- Existing VirusTotal, Gemini primary and Gemini fallback credential references are present and preserved. Credential values were not read, copied, or committed.
- Pipeline: validate/classify the indicator; query VirusTotal v3; extract detection statistics; compute severity; build a fact-limited prompt; request Gemini with bounded retries and fallback; parse JSON and assemble a final report; return structured success or sanitized error JSON.
- The Gemini timeout/status repair recognizes explicit 429/5xx and network timeout cases, bounds both primary and fallback request timeouts to 45 seconds, distinguishes rate-limit/authentication/service errors, and avoids mistaking timeout durations such as 120 or 450 for HTTP status codes.
- No AI report is fabricated when Gemini fails. Sanitized VirusTotal counts and severity can be returned as `partial_results` on Gemini errors.

## Exact live evidence

### Recorded HTTP 200 for `1.1.1.1`

`cti_partial_results_probe_2026-12-01.json` records HTTP 200 and `status: success`, with `reportPresent: true`. The matching n8n event is execution 76, which completed `Assemble Final Report` and `Respond: Success (200)`. The response body was not captured in that artifact. It does not contain the Gemini report text, VirusTotal counts, severity score, or confidence. This proves that a success/report object was returned, but does **not** prove that its contents were genuine, complete, or non-placeholder.

### Detailed VirusTotal enrichment and Gemini failures

`cti_final_enrichment_tests_2026-12-01.json` contains sanitized live results:

| Indicator | VirusTotal counts | Calculated severity | Gemini/webhook result |
|---|---|---|---|
| `https://www.cloudflare.com/` | 0 malicious, 0 suspicious, 60 harmless, 33 undetected (93 total) | LOW, score 1 | HTTP 503, Gemini `GEMINI_UNAVAILABLE`; no report |
| EICAR SHA-256 `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | 65 malicious, 0 suspicious, 0 harmless, 2 undetected (67 total) | CRITICAL, score 10 | HTTP 503, Gemini `GEMINI_UNAVAILABLE`; no report |
| Google Safe Browsing test URL `http://testsafebrowsing.appspot.com/s/phishing.html` | 11 malicious, 2 suspicious, 47 harmless, 33 undetected (93 total) | CRITICAL, score 10 | HTTP 503, Gemini `GEMINI_UNAVAILABLE`; no report |

`cti_provider_classification_probe_2026-12-01.json` recorded `1.1.1.1`: 1 malicious, 0 suspicious, 57 harmless, 34 undetected (92 total), MEDIUM severity, score 5. Gemini returned upstream HTTP 429. The final handler correctly returned HTTP 429 `GEMINI_RATE_LIMITED`. Another saved response recorded HTTP 503 `GEMINI_UNAVAILABLE`. These outcomes distinguish provider rate/quota limiting from temporary provider unavailability; neither indicates a demonstrated authentication failure.

### Validation and automated checks

- `cti_final_validation_tests_2026-12-01.json`: invalid `javascript:alert(1)` returned HTTP 400 `INVALID_INDICATOR`; private `10.0.0.1` returned HTTP 400 `BLOCKED_PRIVATE_OR_RESERVED_DESTINATION`.
- `node --test test_cti_workflow_local.js`: **31 passed, 0 failed**. Saved output: `cti_offline_regression_2026-12-01.log`. These are local regression/fixture checks, not provider tests.
- Current response verification artifact: `cti_latest_success_response_evidence_2026-12-01.json`. It records a later HTTP 429 response for `1.1.1.1`, with the four VirusTotal counts and MEDIUM severity score 5; all success/report-content checks failed for that request.

## Limits and remaining work

The one HTTP 200 response is evidence that the success branch executed, but its body was not saved. It is not possible to verify the actual Gemini narrative or prove that the returned object was not a placeholder. Later requests reached Gemini's rate limit (HTTP 429) or temporary unavailability (HTTP 503) and returned no AI report. Final project completion therefore remains **unverified** until a sanitized successful response body shows the VirusTotal statistics, severity, and genuine Gemini fields together.

No further live test was run while preparing this report. The workflow remains active. The Gemini API's observed 429 rate limit/quota and intermittent 503 availability need to clear for a complete demonstration. Check the Gemini project's quota/rate limits and billing in Google AI Studio if 429 continues; retry after provider availability improves for 503.

## Evidence and deployment files

- `cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json` — published workflow export
- `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` — inactive deployment copy for review
- `cti_partial_results_probe_2026-12-01.json` — metadata from the HTTP 200 success probe; report body not retained
- `cti_final_enrichment_tests_2026-12-01.json` — live VirusTotal counts/severity and Gemini failures
- `cti_provider_classification_probe_2026-12-01.json` — live 429 classification and `1.1.1.1` enrichment
- `cti_latest_success_response_evidence_2026-12-01.json` — latest 1.1.1.1 check (HTTP 429)
- `cti_final_validation_tests_2026-12-01.json` — live invalid/private-input results
- `cti_offline_regression_2026-12-01.log` — 31-test regression run
- `cti_sanitized_execution_trace_2026-12-01.json` — sanitized n8n node execution evidence
- `cti_gemini_timeout_patch_2026-12-01.json` and `CTI_GEMINI_TIMEOUT_REPAIR_UI_STEPS.md` — patch source and node code

## Academic screenshot checklist

Capture from n8n after a report-producing execution is available. Redact secrets and sensitive execution data.

- Active workflow canvas with all 16 connected nodes.
- Webhook method and `threat-intel` path.
- Validation result for invalid and blocked private indicators.
- VirusTotal node and sanitized actual counts.
- Gemini primary retry settings, 45-second timeout, fallback route and shared prompt.
- Gemini successful response showing parsed structured JSON.
- Assemble Final Report output with threat classification, statistics, severity, confidence, summary, impact and recommended actions.
- Error Handler examples for HTTP 429, 503, and validation HTTP 400.
- Matching successful production webhook request and HTTP 200 response.
