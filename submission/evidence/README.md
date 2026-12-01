# Curated Test Evidence

- `offline_regression.log`: local Node test runner output; 32 passed, 0 failed. No provider APIs are called by this suite.
- `live_1.1.1.1.json`: the complete sanitized production webhook response from one request. It contains actual VirusTotal counts and severity plus Gemini HTTP 429; no Gemini report or confidence value was generated.
- `deployment.json`: n8n published-export checks and the live malformed-indicator response.
- `live_validation.json`: saved invalid/private-indicator webhook results.
- `live_enrichment_history.json`: earlier sanitized VirusTotal results and provider outcomes, with their original statuses retained.

The files distinguish live provider results from offline tests. They contain no API key values.
