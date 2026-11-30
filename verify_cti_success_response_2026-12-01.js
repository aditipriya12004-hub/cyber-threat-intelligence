'use strict';
const fs=require('node:fs');
const crypto=require('node:crypto');
const endpoint='http://localhost:5678/webhook/threat-intel';
(async()=>{
 const response=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indicator:'1.1.1.1'}),signal:AbortSignal.timeout(180000)});
 let body;try{body=await response.json()}catch{}
 const ai=body?.ai_investigation||null;
 const stats=body?.detection_statistics||body?.partial_results?.detection_statistics||null;
 const severity=body?.severity||body?.partial_results?.severity||null;
 const required=['summary','threat_context','potential_impact'];
 const hasRequired=!!ai&&required.every(k=>typeof ai[k]==='string'&&ai[k].trim().length>0)&&Array.isArray(ai.recommended_actions)&&ai.recommended_actions.length>=3&&ai.recommended_actions.length<=5&&['HIGH','MEDIUM','LOW'].includes(String(ai.confidence||'').toUpperCase());
 const looksPlaceholder=!!ai&&/placeholder|gemini unavailable|no ai report was generated|not generated/i.test([ai.summary,ai.threat_context,ai.potential_impact].join(' '));
 const evidence={capturedAt:new Date().toISOString(),endpoint,workflowId:'GM0ALrohVXA9C7ZV',indicator:'1.1.1.1',httpStatus:response.status,status:body?.status||null,indicator:body?.indicator||null,threat_classification:body?.threat_classification||null,detection_statistics:stats,severity,confidence:body?.confidence||ai?.confidence||null,ai_investigation:ai,reportHash:ai?crypto.createHash('sha256').update(JSON.stringify(ai)).digest('hex'):null,error:{service:body?.service||null,code:body?.error?.code||null,upstream_status:body?.error?.upstream_status??null},checks:{successStatus:response.status===200&&body?.status==='success',nonPlaceholder:!!ai&&!looksPlaceholder,requiredReportFields:hasRequired,statisticsPresent:!!stats&&['malicious','suspicious','harmless','undetected'].every(k=>Number.isFinite(Number(stats[k]))),severityPresent:!!severity&&typeof severity.level==='string'&&Number.isFinite(Number(severity.score)),finalReportObjectPresent:!!ai}};
 evidence.allChecksPass=Object.values(evidence.checks).every(Boolean);
 fs.writeFileSync('cti_latest_success_response_evidence_2026-12-01.json',JSON.stringify(evidence,null,2)+'\n');
 console.log(JSON.stringify({httpStatus:evidence.httpStatus,status:evidence.status,error:evidence.error,checks:evidence.checks,confidence:evidence.confidence,severity:evidence.severity?.level||null,detection_statistics:evidence.detection_statistics||null,reportHash:evidence.reportHash,evidenceFile:'cti_latest_success_response_evidence_2026-12-01.json'}));
 if(!evidence.allChecksPass)process.exitCode=1;
})().catch(e=>{const x={capturedAt:new Date().toISOString(),endpoint,workflowId:'GM0ALrohVXA9C7ZV',transportError:e?.cause?.code||e?.name||'request_failed'};fs.writeFileSync('cti_latest_success_response_evidence_2026-12-01.json',JSON.stringify(x,null,2)+'\n');console.log(JSON.stringify(x));process.exitCode=2;});
