# Gemini timeout repair — n8n UI paste guide

The live workflow was not changed. In the existing workflow `GM0ALrohVXA9C7ZV`, edit each named Code node and replace its JavaScript with the corresponding code below. The patch contains no credential values. Keep the workflow ID, other nodes, and credential selections unchanged. After all three nodes are updated, save and publish the existing workflow.

## Classify Gemini Primary Failure

```javascript
// Classify the exhausted primary Gemini request; never forward raw upstream text.
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const err=data.error;
const message=typeof err==='string'?err:(typeof err?.message==='string'?err.message:(typeof data.message==='string'?data.message:''));
const rawStatus=data.statusCode||data.httpStatus||data.status||err?.statusCode||err?.httpStatus||err?.status||0;
const match=message.match(/(?:HTTP\s*)?([1-5]\d\d)/i); const candidate=Number(rawStatus)||Number(match?.[1])||0; const status=Number.isInteger(candidate)&&candidate>=200&&candidate<=599?candidate:0;
const code=String(err?.code||data.code||'');
const transient=status===429||(status>=500&&status<=599)||/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded|temporarily unavailable|UNAVAILABLE|high demand/i.test(code+' '+message);
const auth=status===401||status===403||/WrongCredentialsError|API key|PERMISSION_DENIED|UNAUTHENTICATED/i.test(code+' '+message);
const isTransient=transient&&!auth;
console.log('[CTI] Gemini primary failure classified',{upstreamStatus:status||null,retryable:isTransient,authenticationFailure:auth});
return [{json:{service:'Gemini',node:'Gemini AI: Generate Investigation Report',geminiRetryable:isTransient,upstreamStatus:status||null,error:{code:isTransient?'GEMINI_TEMPORARY_FAILURE':'GEMINI_UPSTREAM_FAILURE',message:status?'Gemini request failed with HTTP '+status+'.':'Gemini request failed.',statusCode:status||undefined}}}];
```

## Normalize Gemini Fallback Error

```javascript
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const err=data.error;
const msg=typeof err==='string'?err:(typeof err?.message==='string'?err.message:(typeof data.message==='string'?data.message:''));
const raw=data.statusCode||data.httpStatus||data.status||err?.statusCode||err?.httpStatus||err?.status||0; const match=msg.match(/(?:HTTP\s*)?([1-5]\d\d)/i); const candidate=Number(raw)||Number(match?.[1])||0; const status=Number.isInteger(candidate)&&candidate>=200&&candidate<=599?candidate:0;
const transient=status===429||(status>=500&&status<=599)||/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded|temporarily unavailable|UNAVAILABLE|high demand/i.test(String(err?.code||'')+' '+msg);
console.log('[CTI] Gemini fallback failed',{upstreamStatus:status||null,temporary:transient});
return [{json:{service:'Gemini',node:'Gemini AI: Fallback Investigation Report',error:{code:transient?'GEMINI_UNAVAILABLE':'GEMINI_UPSTREAM_FAILURE',message:transient?'Gemini remained unavailable after the primary retries and fallback attempt.':(status?'Gemini request failed with HTTP '+status+'.':'Gemini fallback request failed.'),statusCode:status||undefined},statusCode:status||undefined}}];
```

## Error Handler

```javascript
// Return sanitized structured errors; raw provider text and credential values are never returned.
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const e=data.error;
const rawMessage=typeof e==='string'?e:(typeof e?.message==='string'?e.message:(typeof data.message==='string'?data.message:''));
const nodeHint=item.metadata?.nodeName||item.metadata?.node?.name||data.node?.name||e?.node?.name||data.node||'';
let indicator=data.indicator;
try{const req=$('Webhook: Receive Indicator').first().json;const body=req.body&&typeof req.body==='object'?req.body:req;indicator=body.indicator??body.ioc??body.value??indicator;}catch{}
if(indicator===undefined||indicator===null||indicator==='') indicator='unknown'; else indicator=String(indicator).slice(0,2048);
const rawStatus=data.statusCode||data.httpStatus||data.status||e?.statusCode||e?.httpStatus||e?.status||data.upstreamStatus||e?.response?.status||0;
const m=rawMessage.match(/(?:HTTP\s*)?([1-5]\d\d)/i);const statusCandidate=Number(rawStatus)||Number(m?.[1])||0;const status=Number.isInteger(statusCandidate)&&statusCandidate>=200&&statusCandidate<=599?statusCandidate:0;
const combined=String(data.service||'')+' '+String(data.node||'')+' '+String(nodeHint)+' '+String(data.error?.code||'')+' '+rawMessage;
const validation=/MISSING_INDICATOR|Missing required field/i.test(combined)||/INVALID_INDICATOR|Invalid indicator/i.test(combined);
const blocked=/BLOCKED_PRIVATE_OR_RESERVED_DESTINATION/.test(combined);
const gemini=/Gemini|generativelanguage\.googleapis\.com|GEMINI_/i.test(combined);
const vt=/VirusTotal|virustotal\.com|VIRUSTOTAL_/i.test(combined);
let service='workflow', node=String(nodeHint||'workflow'), code='INTERNAL_ERROR', message='An unexpected internal error occurred.', hint='Inspect the failed n8n node details; the response omits raw upstream text and secrets.', httpStatus=500;
if(validation||blocked){service='validation';node='Validate and Classify Indicator';code=blocked?'BLOCKED_PRIVATE_OR_RESERVED_DESTINATION':(/MISSING_INDICATOR|Missing required field/i.test(combined)?'MISSING_INDICATOR':'INVALID_INDICATOR');message=blocked?'Private, reserved, and local network destinations are not accepted.':(code==='MISSING_INDICATOR'?'The indicator field is required.':'The supplied indicator is not a supported public IP, domain, HTTP(S) URL, or file hash.');hint='Submit a public IPv4/IPv6 address, public domain, HTTP(S) URL, or MD5/SHA-1/SHA-256 hash.';httpStatus=400;}
else if(gemini){service='Gemini';node='Gemini AI: Generate Investigation Report';code=(status===429||(status>=500&&status<=599)||/GEMINI_UNAVAILABLE|GEMINI_TEMPORARY_FAILURE|UNAVAILABLE|ECONNABORTED|ETIMEDOUT|timeout|timed out|deadline exceeded|temporarily unavailable|high demand/i.test(combined))?'GEMINI_UNAVAILABLE':'GEMINI_UPSTREAM_ERROR';message=code==='GEMINI_UNAVAILABLE'?'Gemini is temporarily unavailable after the configured retry and fallback attempts. No AI report was generated.':status?'Gemini request failed with HTTP '+status+'.':'Gemini request failed; no AI report was generated.';hint=code==='GEMINI_UNAVAILABLE'?'Retry later; the investigation is incomplete because Gemini did not produce a report.':'Check the Gemini credential and request configuration in n8n.';httpStatus=code==='GEMINI_UNAVAILABLE'?503:502;}
else if(vt){service='VirusTotal';node='VirusTotal API v3: Query Indicator';code=/WrongCredentialsError|401|UNAUTHENTICATED/i.test(combined)?'VIRUSTOTAL_INVALID_CREDENTIAL':status===429?'VIRUSTOTAL_RATE_LIMIT':'VIRUSTOTAL_UPSTREAM_ERROR';message=code==='VIRUSTOTAL_INVALID_CREDENTIAL'?'VirusTotal rejected the configured credential.':status?'VirusTotal request failed with HTTP '+status+'.':'VirusTotal request failed; no analysis report was generated.';hint='Check the existing VirusTotal Header Auth credential (header name x-apikey) and provider availability.';httpStatus=status===429||(status>=500&&status<=599)?503:502;}
else if(status){service='upstream';code='UPSTREAM_ERROR';message='An upstream request failed with HTTP '+status+'.';httpStatus=status===429||(status>=500&&status<=599)?503:502;}
console.log('[CTI] Request failed',{service,node,code,httpStatus,upstreamStatus:status||null});
return [{json:{status:'error',timestamp:new Date().toISOString(),indicator,service,error:{message,node,code,upstream_status:status||null},hint,httpStatus}}];
```
