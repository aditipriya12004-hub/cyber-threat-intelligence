# Academic Submission Packet

## Main documents

- Final report PDF: [`../output/pdf/CTI_Project_Final_Report.pdf`](../output/pdf/CTI_Project_Final_Report.pdf)
- Editable report source: [`../CTI_PROJECT_FINAL_REPORT.md`](../CTI_PROJECT_FINAL_REPORT.md)
- Project overview: [`../README.md`](../README.md)
- Teammate setup guide: [`../TEAM_SETUP.md`](../TEAM_SETUP.md)
- Current active n8n export: [`../cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json`](../cyber_threat_intelligence_workflow_GEMINI_TIMEOUT_FINAL_ACTIVE_2026-12-01.json)

## Evidence

The `evidence/` folder contains the latest offline regression log, deployment verification, validation results, sanitized live enrichment summary, and the complete sanitized `1.1.1.1` webhook response. The live request received Gemini HTTP 429 `GEMINI_RATE_LIMITED`; VirusTotal results and MEDIUM severity were preserved, but Gemini produced no report or confidence value. Do not present this as a successful AI investigation.

## Screenshots

The `screenshots/` folder contains a capture checklist only. No screenshots were found in the project, so no images were fabricated. Capture the listed items from the real n8n UI and redact credential values before submission.

## Scope and limitations

Offline regression results are separate from live provider results. The test log reports 32 passing offline tests. Gemini success is not verified because the most recent single live request returned a quota/rate-limit error. Historical database backups, workflow snapshots, and unrelated repair scripts remain outside this curated packet.
