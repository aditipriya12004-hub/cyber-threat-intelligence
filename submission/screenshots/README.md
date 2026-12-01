# Screenshot Checklist

No screenshot images were present in the project when this packet was prepared. Capture these from the actual n8n interface; do not recreate screens or substitute fixtures.

- [ ] Active workflow canvas showing the 16-node flow and `threat-intel` webhook path.
- [ ] Validation execution for an invalid indicator and a blocked private IP.
- [ ] Actual `1.1.1.1` VirusTotal enrichment showing 1 malicious, 0 suspicious, 57 harmless, 34 undetected, and MEDIUM severity score 5.
- [ ] Actual Gemini 429 error execution showing `GEMINI_RATE_LIMITED` and preserved VirusTotal `partial_results`.
- [ ] Offline regression command/result showing 32 passed and 0 failed.
- [ ] A successful Gemini report and assembled success response: **not available yet**. Capture only after a real Gemini report is generated; do not use a mock or old response whose body was not saved.

Before capture, hide credential values, API keys, browser tokens, and unrelated execution data. Keep visible the status and fields needed to substantiate the result.
