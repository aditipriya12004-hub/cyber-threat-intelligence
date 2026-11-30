# Teammate setup and safe sharing

## Clone the repository

```sh
git clone https://github.com/aditipriya12004-hub/cyber-threat-intelligence.git
cd cyber-threat-intelligence
```

Install Node.js (a current supported LTS release) and n8n. The project uses the Node.js built-in test runner:

```sh
node --test test_cti_workflow_local.js
```

The offline suite does not contact VirusTotal or Gemini.

## Import into your own n8n

1. Start your own local n8n instance and open `http://localhost:5678` in a browser on that same computer.
2. Import `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json` from the n8n workflow menu. Keep it inactive while reviewing it.
3. Confirm the webhook path is `threat-intel` and inspect the node connections.
4. Exported credential IDs are local to the source n8n instance. Select or create your own credentials on the three HTTP Request nodes:
   - **VirusTotal:** Generic Credential Type → Header Auth; header name `x-apikey`; value is your own VirusTotal API key.
   - **Gemini primary and fallback:** Generic Credential Type → Header Auth; header name `x-goog-api-key`; value is your own Google AI Studio Gemini key. Both Gemini nodes may share your own credential.
5. Enter credentials only in n8n's credential editor. Never put a key in this repository, a workflow JSON file, a shell command, a screenshot, or a shared chat.
6. Save, test with a benign public indicator, inspect execution results, and activate only after confirming both provider responses and the final report.

The workflow makes one primary request and does not retry or call fallback after HTTP 429, since that may represent exhausted project quota. For temporary 5xx/network errors it can make one fallback request after five seconds. The deployment candidate also treats n8n transport status `120` as a timeout eligible for that same bounded fallback. Gemini quota/rate limits apply to the Google Cloud project, not just to a key. Check [AI Studio Rate Limits](https://aistudio.google.com/rate-limit?timeRange=last-28-days), [Usage](https://aistudio.google.com/usage), and [Billing](https://aistudio.google.com/billing) before repeated testing. A 429 may be a per-minute, token, daily, or spend-based limit; a 503 means the service is temporarily unavailable. The saved project evidence does not identify which specific 429 quota was hit.

## Run the webhook

When n8n is running locally and your workflow is active:

```sh
curl -sS -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"1.1.1.1"}'
```

The request body supports an `indicator` value. A validation example:

```sh
curl -i -X POST http://localhost:5678/webhook/threat-intel \
  -H 'Content-Type: application/json' \
  -d '{"indicator":"not-an-indicator"}'
```

## Access and sharing safely

`localhost` (or `127.0.0.1`) always refers to the computer making the request. Your friends cannot reach your computer's `localhost` URL from their machines.

For collaboration, each teammate should run their own n8n and configure their own credentials. If a teammate needs temporary access to a running instance, use an authenticated private network such as a private VPN (for example, Tailscale/WireGuard) or an SSH tunnel with access restricted to named users. Require n8n authentication and TLS for any non-local access. Do not port-forward the n8n editor or webhook openly to the internet, and do not share session cookies or API keys.

## What is and is not in this repository

The repository contains workflow configuration, code, documentation, and sanitized test summaries. It must not contain API keys, credentials, n8n database files, raw execution records, or decrypted credential exports. Local workflow backup snapshots are excluded from Git; keep them on the source computer and transfer only a reviewed workflow export when necessary.
