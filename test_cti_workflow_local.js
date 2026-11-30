'use strict';
// Offline fixture tests for the workflow Code nodes and graph. No network/API keys are used.
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const workflowPath = path.join(__dirname, 'cyber_threat_intelligence_workflow_DEPLOY_INACTIVE.json');
const sourcePath = path.join(__dirname, 'cyber_threat_intelligence_workflow_COMPLETE.json');
const parseWorkflow = file => { const parsed=JSON.parse(fs.readFileSync(file,'utf8')); return Array.isArray(parsed)?parsed[0]:parsed; };
const workflow = parseWorkflow(workflowPath);
const source = parseWorkflow(sourcePath);
const node = name => { const found=workflow.nodes.find(n=>n.name===name); assert.ok(found,`missing node: ${name}`); return found; };
const code = name => node(name).parameters.jsCode;
function execute(name, json, lookup={}) {
  const fn = new Function('$input','$','Buffer','URL','console',code(name));
  const result=fn({first:()=>({json})}, name => ({first:()=>({json:lookup[name]})}), Buffer, URL, {log:()=>{}});
  return result[0].json;
}
function validation(indicator) { return execute('Validate and Classify Indicator',{body:{indicator}}); }
function errorResponse({indicator='x',service='',nodeName='',status=0,message='',code='',partial_results}={}) {
  const request={body:{indicator}};
  return execute('Error Handler',{service,node:nodeName,statusCode:status,error:{message,code,statusCode:status},partial_results}, {'Webhook: Receive Indicator':request});
}

const indicatorCases = [
  ['legitimate URL','https://www.cloudflare.com/path?q=hello','url'],
  ['phishing-shaped URL','http://secure-account-paypal-check.com/login','url'],
  ['invalid URL','javascript:alert(1)',null],
  ['public IPv4','1.1.1.1','ip_address'],
  ['private IPv4','10.0.0.1',null],
  ['reserved IPv4','192.0.2.10',null],
  ['localhost address','127.0.0.1',null],
  ['localhost hostname','http://localhost/secret',null],
  ['valid domain','cloudflare.com','domain'],
  ['reserved example domain','sub.example.net',null],
  ['invalid domain','-bad..domain',null],
  ['public IPv6','2606:4700:4700::1111','ip_address_v6'],
  ['loopback IPv6','::1',null],
  ['private IPv6','fd00::1',null],
  ['reserved file hash','275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f','file_hash_sha256'],
];
for(const [label,indicator,type] of indicatorCases) test(`indicator validation: ${label}`,()=>{
  if(type) { const result=validation(indicator); assert.equal(result.indicatorType,type); assert.match(result.vtEndpoint,/^https:\/\/www\.virustotal\.com\/api\/v3\//); if(type==='url') {const id=result.vtEndpoint.split('/').pop();assert.equal(id,Buffer.from(result.indicator).toString('base64').replace(/=/g,'').replace(/\+/g,'-').replace(/\//g,'_'));} }
  else assert.throws(()=>validation(indicator));
});

test('missing indicator is rejected',()=>assert.throws(()=>validation('')));
test('VirusTotal lookup occurs exactly once and has configured credential preserved',()=>{
 const vts=workflow.nodes.filter(n=>n.name==='VirusTotal API v3: Query Indicator'); assert.equal(vts.length,1);
 assert.deepEqual(vts[0].credentials.httpHeaderAuth,source.nodes.find(n=>n.name===vts[0].name).credentials.httpHeaderAuth);
 assert.equal(vts[0].onError,'continueErrorOutput');
});
test('all graph connections resolve; error and success webhooks are connected',()=>{
 const names=new Set(workflow.nodes.map(n=>n.name));
 for(const [sourceName,groups] of Object.entries(workflow.connections)) {assert.ok(names.has(sourceName),`unknown source ${sourceName}`); for(const group of groups.main||[]) for(const edge of group) assert.ok(names.has(edge.node),`unknown target ${edge.node}`);}
 assert.ok(workflow.connections['Error Handler'].main[0][0].node==='Respond: Error (400)');
 assert.ok(workflow.connections['Assemble Final Report'].main[0][0].node==='Respond: Success (200)');
 assert.equal(workflow.nodes.find(n=>n.name==='Respond: Error (400)').parameters.options.responseCode,'={{ $json.httpStatus || 500 }}');
});
test('Gemini quota failures do not trigger repeated requests; transient failures use one delayed fallback',()=>{
 const primary=node('Gemini AI: Generate Investigation Report'), fallback=node('Gemini AI: Fallback Investigation Report');
 assert.equal(primary.retryOnFail,false);assert.equal(primary.maxTries,1);
 assert.equal(fallback.retryOnFail,false);assert.equal(fallback.maxTries,1);
 assert.equal(node('Wait Before Gemini Fallback').parameters.amount,5);assert.equal(node('Wait Before Gemini Fallback').parameters.unit,'seconds');
 assert.equal(workflow.connections['Gemini AI: Generate Investigation Report'].main[1][0].node,'Classify Gemini Primary Failure');
 assert.equal(workflow.connections['Gemini AI: Fallback Investigation Report'].main[1][0].node,'Normalize Gemini Fallback Error');
 assert.equal(workflow.connections['Wait Before Gemini Fallback'].main[0][0].node,'Gemini AI: Fallback Investigation Report');
 for(const src of ['Classify Gemini Primary Failure','Gemini Temporary Failure?','Wait Before Gemini Fallback','Gemini AI: Fallback Investigation Report','Normalize Gemini Fallback Error']) for(const group of workflow.connections[src].main||[]) for(const edge of group) assert.notEqual(edge.node,'VirusTotal API v3: Query Indicator',`retry re-enters VirusTotal from ${src}`);
});
test('Gemini primary and fallback use the same prompt and credential',()=>{
 const primary=node('Gemini AI: Generate Investigation Report'), fallback=node('Gemini AI: Fallback Investigation Report');
 assert.match(primary.parameters.jsonBody, /\$json\.geminiPrompt/);
 assert.match(fallback.parameters.jsonBody, /\$\('Build Gemini AI Prompt'\)\.first\(\)\.json\.geminiPrompt/);
 assert.deepEqual(primary.credentials.httpHeaderAuth,fallback.credentials.httpHeaderAuth);
 assert.equal(primary.credentials.httpHeaderAuth.id,source.nodes.find(n=>n.name===primary.name).credentials.httpHeaderAuth.id);
 assert.match(fallback.parameters.url,/models\/gemini-3\.6-flash:generateContent$/);
});
test('Gemini failure classifier stops on 429, recognizes transport status 120, and falls back for temporary errors only',()=>{
 const classify=workflow.nodes.find(n=>n.name==='Classify Gemini Primary Failure').parameters.jsCode;
 const run=(status,message='',code='')=>new Function('$input','console',classify)({first:()=>({json:{statusCode:status,error:{message,code}}})},{log:()=>{}})[0].json;
 assert.equal(run(429).geminiRetryable,false,'429 must not trigger quota-consuming retry/fallback');
 assert.equal(run(120).geminiRetryable,true,'n8n transport status 120 is a timeout, not an HTTP error');
 assert.equal(run(120).upstreamStatus,null,'transport status 120 must not be exposed as an HTTP status');
 const context={indicator:'1.1.1.1',indicatorType:'ip_address',stats:{malicious:1,suspicious:0,harmless:57,undetected:34,total:92,detectionRatio:'1/92'},severity:'MEDIUM',severityScore:5,severityExplanation:'fixture'};
 const normalized=execute('Normalize Gemini Fallback Error',{statusCode:120,error:{statusCode:120}},{'Build Gemini AI Prompt':context});
 assert.equal(normalized.error.code,'GEMINI_UNAVAILABLE');assert.equal(normalized.statusCode,undefined);assert.equal(normalized.partial_results.severity.score,5);
 for(const status of [500,502,503,504]) assert.equal(run(status).geminiRetryable,true,String(status));
 assert.equal(run(0,'socket hang up','ECONNRESET').geminiRetryable,true);
 for(const status of [400,401,403,404]) assert.equal(run(status).geminiRetryable,false,String(status));
});
test('Gemini failures retain VirusTotal partial results and remain error responses',()=>{
 const partial={indicator_type:'ip_address',detection_statistics:{malicious:1,suspicious:0,harmless:57,undetected:34,total:92},severity:{level:'MEDIUM',score:5}};
 const result=errorResponse({indicator:'1.1.1.1',service:'Gemini',nodeName:'Gemini AI: Generate Investigation Report',status:429,partial_results:partial});
 assert.equal(result.status,'error');assert.equal(result.httpStatus,429);assert.deepEqual(result.partial_results,partial);assert.equal(result.ai_investigation,undefined);
});
test('VirusTotal rate limit/server and credential failures map to safe HTTP errors',()=>{
 const rate=errorResponse({indicator:'1.1.1.1',service:'VirusTotal',nodeName:'VirusTotal API v3: Query Indicator',status:429});
 assert.equal(rate.httpStatus,503);assert.equal(rate.error.code,'VIRUSTOTAL_RATE_LIMIT');assert.equal(rate.indicator,'1.1.1.1');
 const server=errorResponse({service:'VirusTotal',nodeName:'VirusTotal API v3: Query Indicator',status:502}); assert.equal(server.httpStatus,503);
 const auth=errorResponse({service:'VirusTotal',nodeName:'VirusTotal API v3: Query Indicator',status:401,message:'WrongCredentialsError: secret-like text'}); assert.equal(auth.httpStatus,502);assert.equal(auth.error.code,'VIRUSTOTAL_INVALID_CREDENTIAL');assert.doesNotMatch(JSON.stringify(auth),/secret-like/);
});
test('Gemini 429 is preserved, 503 is temporary, and invalid credentials are not retried',()=>{
 const rate=errorResponse({indicator:'x',service:'Gemini',nodeName:'Gemini AI: Generate Investigation Report',status:429});assert.equal(rate.httpStatus,429);assert.equal(rate.error.code,'GEMINI_RATE_LIMITED');
 const temp=errorResponse({indicator:'x',service:'Gemini',nodeName:'Gemini AI: Fallback Investigation Report',status:503});assert.equal(temp.httpStatus,503);assert.equal(temp.error.code,'GEMINI_UNAVAILABLE');
 const auth=errorResponse({service:'Gemini',nodeName:'Gemini AI: Generate Investigation Report',status:401,message:'WrongCredentialsError'});assert.equal(auth.httpStatus,502);assert.equal(auth.error.code,'GEMINI_AUTHENTICATION_FAILED');
});
test('Gemini report assembly requires valid JSON fields and emits complete report',()=>{
 const payload={indicator:'1.1.1.1',indicatorType:'ip_address',vtLink:'https://www.virustotal.com/gui/ip-address/1.1.1.1',stats:{malicious:1,suspicious:2,harmless:50,undetected:10,timeout:0,total:63,detectionRatio:'1/63'},meta:{country:'AU'},severity:'MEDIUM',severityScore:5,severityExplanation:'fixture',severityColor:'#FFCC00',detectedBy:['Vendor: Bad']};
 const built=execute('Assemble Final Report',{candidates:[{content:{parts:[{text:JSON.stringify({summary:'Observed facts.',threat_context:'Suspicious indicator.',potential_impact:'Potential access attempts.',recommended_actions:['Block','Monitor','Review'],confidence:'MEDIUM'})}]}}]}, {'Build Gemini AI Prompt':payload});
 assert.equal(built.status,'success');assert.equal(built.threat_classification,'Suspicious indicator.');assert.equal(built.detection_statistics.malicious,1);assert.equal(built.severity.level,'MEDIUM');assert.equal(built.confidence,'MEDIUM');assert.equal(built.ai_investigation.recommended_actions.length,3);
 assert.throws(()=>execute('Assemble Final Report',{candidates:[]},{'Build Gemini AI Prompt':payload}),/empty investigation report/);
});
test('workflow code nodes all compile; no credential values are embedded',()=>{
 for(const n of workflow.nodes) if(n.type==='n8n-nodes-base.code') assert.doesNotThrow(()=>new Function('$input','$','Buffer','URL',n.parameters.jsCode),n.name);
 const serialized=JSON.stringify(workflow); assert.doesNotMatch(serialized,/AIza[0-9A-Za-z_-]{20,}|AQ\.[0-9A-Za-z_-]{10,}/);
});
test('workflow identity and webhook path are preserved',()=>{
 assert.equal(workflow.id,'GM0ALrohVXA9C7ZV');
 assert.equal(node('Webhook: Receive Indicator').parameters.path,'threat-intel');
 assert.equal(workflow.nodes.length,16);
});

test('fallback success produces a complete report; total failure returns structured 503',()=>{
 const data={indicator:'cloudflare.com',indicatorType:'domain',vtLink:'https://www.virustotal.com/gui/domain/cloudflare.com',stats:{malicious:0,suspicious:1,harmless:20,undetected:2,timeout:0,total:23,detectionRatio:'0/23'},meta:{registrar:'fixture'},severity:'LOW',severityScore:2,severityExplanation:'fixture severity',severityColor:'#00CC00',detectedBy:[]};
 const fallbackBody=node('Gemini AI: Fallback Investigation Report').parameters.jsonBody;
 assert.match(fallbackBody,/Build Gemini AI Prompt/);
 const success=execute('Assemble Final Report',{candidates:[{content:{parts:[{text:JSON.stringify({summary:'Fixture report.',threat_context:'Limited evidence.',potential_impact:'Unknown without context.',recommended_actions:['Review','Monitor','Escalate'],confidence:'LOW'})}]}}]},{'Build Gemini AI Prompt':data});
 assert.equal(success.status,'success');assert.equal(success.indicator.value,'cloudflare.com');
 const failed=errorResponse({indicator:'cloudflare.com',service:'Gemini',nodeName:'Gemini AI: Fallback Investigation Report',status:503});
 assert.equal(failed.httpStatus,503);assert.equal(failed.error.code,'GEMINI_UNAVAILABLE');assert.equal(failed.status,'error');assert.equal(failed.indicator,'cloudflare.com');
});

test('string and object error payloads preserve the original indicator and redact secrets',()=>{
 const stringErr=execute('Error Handler',{service:'Gemini',node:'Gemini AI: Generate Investigation Report',error:'Request failed with HTTP 503',statusCode:503},{'Webhook: Receive Indicator':{body:{indicator:'http://secure-account-paypal-check.com/login'}}});
 assert.equal(stringErr.indicator,'http://secure-account-paypal-check.com/login');assert.equal(stringErr.httpStatus,503);assert.doesNotMatch(JSON.stringify(stringErr),/sensitive-detail|API_KEY=|AIza[0-9A-Za-z_-]{20,}/);
 const objectErr=execute('Error Handler',{service:'Gemini',node:'Gemini AI: Generate Investigation Report',error:{message:'WrongCredentialsError (sensitive-detail)',statusCode:401}},{'Webhook: Receive Indicator':{body:{indicator:'1.1.1.1'}}});
 assert.equal(objectErr.indicator,'1.1.1.1');assert.equal(objectErr.httpStatus,502);assert.doesNotMatch(JSON.stringify(objectErr),/sensitive-detail/);
});
test('VirusTotal statistics extraction maps counts and URL report links',()=>{
 const request=validation('https://www.cloudflare.com/login');
 const raw={data:{id:request.vtId,attributes:{last_analysis_stats:{malicious:3,suspicious:2,harmless:10,undetected:4,timeout:1},last_analysis_results:{VendorA:{category:'malicious',result:'phishing'}}}}};
 const result=execute('Extract Detection Statistics',raw,{'Validate and Classify Indicator':request});
 assert.equal(result.stats.total,20);assert.equal(result.stats.detectionRatio,'3/20');assert.deepEqual(result.detectedBy,['VendorA: phishing']);assert.match(result.vtLink,/gui\/url\//);
});
test('severity calculation is deterministic and reports unknown data honestly',()=>{
 const run=(malicious,suspicious,harmless,total)=>execute('Calculate Threat Severity',{stats:{malicious,suspicious,harmless,total}});
 assert.equal(run(10,0,0,10).severity,'CRITICAL');assert.equal(run(5,0,0,5).severity,'HIGH');assert.equal(run(1,0,0,1).severity,'MEDIUM');assert.equal(run(0,1,0,1).severity,'LOW');assert.equal(run(0,0,0,0).severity,'UNKNOWN');
 assert.match(run(0,0,0,10).severityExplanation,/not proof of safety/);
});

test('invalid and blocked indicators produce HTTP 400 validation errors',()=>{
 for(const message of ['MISSING_INDICATOR','INVALID_INDICATOR','BLOCKED_PRIVATE_OR_RESERVED_DESTINATION']) {
  const r=errorResponse({indicator:'not-an-indicator',service:'validation',nodeName:'Validate and Classify Indicator',message});
  assert.equal(r.httpStatus,400);assert.equal(r.service,'validation');assert.equal(r.indicator,'not-an-indicator');
 }
});
