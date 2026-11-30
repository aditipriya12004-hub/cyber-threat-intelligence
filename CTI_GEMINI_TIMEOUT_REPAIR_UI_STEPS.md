# Gemini timeout and quota handling repair — n8n UI reference

Current reviewed settings: the existing Gemini primary makes one request and does not retry HTTP 429; the classifier returns the error path for 429. Temporary 5xx/network failures can use one fallback request after five seconds. The fallback has no retry. Both models retain the existing Gemini credential reference; no credential values are included.

The deployable change is in `cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json`. The live workflow remains on the original ID. Confirm quota availability in AI Studio before testing live.

## Classify Gemini Primary Failure Code node

```javascript
// Classify the exhausted primary Gemini request; never forward raw upstream text.
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const err=data.error;
const message=typeof err==='string'?err:(typeof err?.message==='string'?err.message:(typeof data.message==='string'?data.message:''));
const code=String(err?.code||data.code||'');
const rawStatus=data.statusCode??data.httpStatus??data.status??err?.statusCode??err?.httpStatus??err?.status??err?.response?.status??0;
const timeoutSignal=Number(rawStatus)===120||/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded/i.test(code+' '+message);
const match=message.match(/\b(?:HTTP|status(?:\s+code)?)\s*[:=]?\s*([1-5]\d\d)\b/i); const candidate=timeoutSignal?0:(Number(rawStatus)||Number(match?.[1])||0); const status=Number.isInteger(candidate)&&candidate>=400&&candidate<=599?candidate:0;
// HTTP 429 can represent a project quota limit; do not retry or call the fallback for it.
const transient=(status>=500&&status<=599)||/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded|temporarily unavailable|UNAVAILABLE|high demand/i.test(code+' '+message);
const auth=status===401||status===403||/WrongCredentialsError|API key|PERMISSION_DENIED|UNAUTHENTICATED/i.test(code+' '+message);
const isTransient=transient&&!auth;
const context=data.stats?data:(()=>{try{return $('Build Gemini AI Prompt').first().json;}catch{return {};}})();const partialResults=context?.stats?{indicator_type:context.indicatorType,detection_statistics:{malicious:context.stats.malicious,suspicious:context.stats.suspicious,harmless:context.stats.harmless,undetected:context.stats.undetected,timeout:context.stats.timeout,total:context.stats.total,detection_ratio:context.stats.detectionRatio},severity:{level:context.severity,score:context.severityScore,explanation:context.severityExplanation}}:undefined;
console.log('[CTI] Gemini primary failure classified',{upstreamStatus:status||null,retryable:isTransient,authenticationFailure:auth});
const output={service:'Gemini',node:'Gemini AI: Generate Investigation Report',geminiRetryable:isTransient,upstreamStatus:status||null,error:{code:isTransient?'GEMINI_TEMPORARY_FAILURE':'GEMINI_UPSTREAM_FAILURE',message:status?'Gemini request failed with HTTP '+status+'.':'Gemini request failed.',statusCode:status||undefined}};if(partialResults)output.partial_results=partialResults;return [{json:output}];
```

## Normalize Gemini Fallback Error Code node

```javascript
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const err=data.error;
const msg=typeof err==='string'?err:(typeof err?.message==='string'?err.message:(typeof data.message==='string'?data.message:''));
const raw=data.statusCode??data.httpStatus??data.status??err?.statusCode??err?.httpStatus??err?.status??err?.response?.status??0; const timeoutSignal=Number(raw)===120||/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded/i.test(String(err?.code||'')+' '+msg); const match=msg.match(/\b(?:HTTP|status(?:\s+code)?)\s*[:=]?\s*([1-5]\d\d)\b/i); const candidate=timeoutSignal?0:(Number(raw)||Number(match?.[1])||0); const status=Number.isInteger(candidate)&&candidate>=400&&candidate<=599?candidate:0;
const transient=status===429||(status>=500&&status<=599)||timeoutSignal||/temporarily unavailable|UNAVAILABLE|high demand/i.test(String(err?.code||'')+' '+msg);
const context=data.stats?data:(()=>{try{return $('Build Gemini AI Prompt').first().json;}catch{return {};}})();const partialResults=context?.stats?{indicator_type:context.indicatorType,detection_statistics:{malicious:context.stats.malicious,suspicious:context.stats.suspicious,harmless:context.stats.harmless,undetected:context.stats.undetected,timeout:context.stats.timeout,total:context.stats.total,detection_ratio:context.stats.detectionRatio},severity:{level:context.severity,score:context.severityScore,explanation:context.severityExplanation}}:undefined;
console.log('[CTI] Gemini fallback failed',{upstreamStatus:status||null,temporary:transient});
const output={service:'Gemini',node:'Gemini AI: Fallback Investigation Report',error:{code:transient?'GEMINI_UNAVAILABLE':'GEMINI_UPSTREAM_FAILURE',message:transient?'Gemini remained unavailable after the primary attempt and fallback attempt.':(status?'Gemini request failed with HTTP '+status+'.':'Gemini fallback request failed.'),statusCode:status||undefined},statusCode:status||undefined};if(partialResults)output.partial_results=partialResults;return [{json:output}];
```

## Error Handler Code node

```javascript
// Return sanitized structured errors; raw provider text and credential values are never returned.
const item=$input.first()||{}; const data=item.json&&typeof item.json==='object'?item.json:{}; const e=data.error;
const rawMessage=typeof e==='string'?e:(typeof e?.message==='string'?e.message:(typeof data.message==='string'?data.message:''));
const nodeHint=item.metadata?.nodeName||item.metadata?.node?.name||data.node?.name||e?.node?.name||data.node||'';
let indicator=data.indicator;
try{const req=$('Webhook: Receive Indicator').first().json;const body=req.body&&typeof req.body==='object'?req.body:req;indicator=body.indicator??body.ioc??body.value??indicator;}catch{}
if(indicator===undefined||indicator===null||indicator==='') indicator='unknown'; else indicator=String(indicator).slice(0,2048);
const timeoutSignal=/ECONNABORTED|ETIMEDOUT|ECONNRESET|EAI_AGAIN|timeout|timed out|deadline exceeded/i.test(String(e?.code||'')+' '+rawMessage);
const rawStatus=data.statusCode??data.httpStatus??data.status??e?.statusCode??e?.httpStatus??e?.status??data.upstreamStatus??e?.response?.status??0;
const m=rawMessage.match(/\b(?:HTTP|status(?:\s+code)?)\s*[:=]?\s*([1-5]\d\d)\b/i);const statusCandidate=timeoutSignal?0:(Number(rawStatus)||Number(m?.[1])||0);const status=Number.isInteger(statusCandidate)&&statusCandidate>=400&&statusCandidate<=599?statusCandidate:0;
const combined=String(data.service||'')+' '+String(data.node||'')+' '+String(nodeHint)+' '+String(data.error?.code||'')+' '+rawMessage;
let partialResults=data.partial_results;try{if(!partialResults){const enriched=$('Build Gemini AI Prompt').first().json;if(enriched?.stats)partialResults={indicator_type:enriched.indicatorType,detection_statistics:{malicious:enriched.stats.malicious,suspicious:enriched.stats.suspicious,harmless:enriched.stats.harmless,undetected:enriched.stats.undetected,timeout:enriched.stats.timeout,total:enriched.stats.total,detection_ratio:enriched.stats.detectionRatio},severity:{level:enriched.severity,score:enriched.severityScore,explanation:enriched.severityExplanation}};}}catch{}
const validation=/MISSING_INDICATOR|Missing required field/i.test(combined)||/INVALID_INDICATOR|Invalid indicator/i.test(combined);
const blocked=/BLOCKED_PRIVATE_OR_RESERVED_DESTINATION/.test(combined);
const gemini=/Gemini|generativelanguage\.googleapis\.com|GEMINI_/i.test(combined);
const vt=/VirusTotal|virustotal\.com|VIRUSTOTAL_/i.test(combined);
let service='workflow', node=String(nodeHint||'workflow'), code='INTERNAL_ERROR', message='An unexpected internal error occurred.', hint='Inspect the failed n8n node details; the response omits raw upstream text and secrets.', httpStatus=500;
if(validation||blocked){service='validation';node='Validate and Classify Indicator';code=blocked?'BLOCKED_PRIVATE_OR_RESERVED_DESTINATION':(/MISSING_INDICATOR|Missing required field/i.test(combined)?'MISSING_INDICATOR':'INVALID_INDICATOR');message=blocked?'Private, reserved, and local network destinations are not accepted.':(code==='MISSING_INDICATOR'?'The indicator field is required.':'The supplied indicator is not a supported public IP, domain, HTTP(S) URL, or file hash.');hint='Submit a public IPv4/IPv6 address, public domain, HTTP(S) URL, or MD5/SHA-1/SHA-256 hash.';httpStatus=400;}
else if(gemini){service='Gemini';node='Gemini AI: Generate Investigation Report';if(status===429||/GEMINI_RATE_LIMITED|RESOURCE_EXHAUSTED|rate.?limit|quota/i.test(combined)){code='GEMINI_RATE_LIMITED';message='Gemini returned a rate or quota limit response. No AI report was generated.';hint='Check the Gemini project quota, rate limits, and billing in Google AI Studio.';httpStatus=429;}else if(status===401||status===403||/WrongCredentialsError|API key|PERMISSION_DENIED|UNAUTHENTICATED/i.test(combined)){code='GEMINI_AUTHENTICATION_FAILED';message='Gemini rejected the configured authentication. No AI report was generated.';hint='Verify the existing Gemini Header Auth credential uses x-goog-api-key; do not paste the key into workflow fields.';httpStatus=502;}else if((status>=500&&status<=599)||/GEMINI_UNAVAILABLE|GEMINI_TEMPORARY_FAILURE|UNAVAILABLE|ECONNABORTED|ETIMEDOUT|timeout|timed out|deadline exceeded|temporarily unavailable|high demand/i.test(combined)){code='GEMINI_UNAVAILABLE';message='Gemini is temporarily unavailable after the configured retry and fallback attempts. No AI report was generated.';hint='Retry later; the investigation is incomplete because Gemini did not produce a report.';httpStatus=503;}else{code='GEMINI_UPSTREAM_ERROR';message=status?'Gemini request failed with HTTP '+status+'. No AI report was generated.':'Gemini request failed; no AI report was generated.';hint='Inspect the sanitized Gemini execution error and request configuration.';httpStatus=502;}}
else if(vt){service='VirusTotal';node='VirusTotal API v3: Query Indicator';code=/WrongCredentialsError|401|UNAUTHENTICATED/i.test(combined)?'VIRUSTOTAL_INVALID_CREDENTIAL':status===429?'VIRUSTOTAL_RATE_LIMIT':'VIRUSTOTAL_UPSTREAM_ERROR';message=code==='VIRUSTOTAL_INVALID_CREDENTIAL'?'VirusTotal rejected the configured credential.':status?'VirusTotal request failed with HTTP '+status+'.':'VirusTotal request failed; no analysis report was generated.';hint='Check the existing VirusTotal Header Auth credential (header name x-apikey) and provider availability.';httpStatus=status===429||(status>=500&&status<=599)?503:502;}
else if(status){service='upstream';code='UPSTREAM_ERROR';message='An upstream request failed with HTTP '+status+'.';httpStatus=status===429||(status>=500&&status<=599)?503:502;}
console.log('[CTI] Request failed',{service,node,code,httpStatus,upstreamStatus:status||null});
const output={status:'error',timestamp:new Date().toISOString(),indicator,service,error:{message,node,code,upstream_status:status||null},hint,httpStatus};if(partialResults)output.partial_results=partialResults;return [{json:output}];
```
