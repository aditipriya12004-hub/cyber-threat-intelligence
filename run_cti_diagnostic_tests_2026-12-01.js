'use strict';
const fs=require('node:fs');
const endpoint='http://localhost:5678/webhook/threat-intel';
const tests=[
 {test:'public_ip',indicator:'1.1.1.1',valid:true},
 {test:'legitimate_url',indicator:'https://www.cloudflare.com/',valid:true},
 {test:'eicar_sha256',indicator:'275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f',valid:true},
 {test:'phishing_test_url',indicator:'http://testsafebrowsing.appspot.com/s/phishing.html',valid:true},
 {test:'invalid_url',indicator:'javascript:alert(1)',expectedCode:'INVALID_INDICATOR',expectedStatus:400},
 {test:'blocked_private_ip',indicator:'10.0.0.1',expectedCode:'BLOCKED_PRIVATE_OR_RESERVED_DESTINATION',expectedStatus:400},
];
const out={testedAt:new Date().toISOString(),endpoint,workflowId:'GM0ALrohVXA9C7ZV',live:true,tests:[]};
const sanitize=b=>b&&typeof b==='object'?{
 status:b.status||null,indicator:b.indicator?.value||b.indicator||null,service:b.service||null,
 errorCode:b.error?.code||b.errorCode||null,node:b.error?.node||b.node||null,
 upstreamStatus:b.error?.upstream_status??b.upstreamStatus??null,httpStatus:b.httpStatus||null,
 severity:b.severity||null,detectionStatistics:b.detection_statistics||null,partialResults:b.partial_results||null,
 reportPresent:!!(b.ai_investigation?.summary||b.investigation_summary),
 confidence:b.confidence||b.ai_investigation?.confidence||null,
 investigationSummaryPresent:!!b.ai_investigation?.summary,
 potentialImpactPresent:!!b.ai_investigation?.potential_impact,
 recommendedActionsCount:Array.isArray(b.ai_investigation?.recommended_actions)?b.ai_investigation.recommended_actions.length:0
}:{parseable:false};
(async()=>{for(const t of tests){const start=Date.now();let row;try{
 const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indicator:t.indicator}),signal:AbortSignal.timeout(180000)});
 let b;try{b=await r.json()}catch{b=null;}
 const response=sanitize(b);
 const validPass=t.valid? r.status===200&&response.status==='success'&&response.reportPresent&&!!response.severity&&!!response.detectionStatistics&&response.investigationSummaryPresent&&response.potentialImpactPresent&&response.recommendedActionsCount>=3 : r.status===t.expectedStatus&&response.errorCode===t.expectedCode;
 row={test:t.test,indicator:t.indicator,httpStatus:r.status,elapsedMs:Date.now()-start,response,pass:validPass};
 }catch(e){row={test:t.test,indicator:t.indicator,elapsedMs:Date.now()-start,transportError:e?.cause?.code||e?.name||'request_failed',pass:false};}
 out.tests.push(row);fs.writeFileSync('cti_diagnostic_live_tests_2026-12-01.json',JSON.stringify(out,null,2)+'\n');
 console.log(JSON.stringify({test:row.test,httpStatus:row.httpStatus||null,errorCode:row.response?.errorCode||null,upstreamStatus:row.response?.upstreamStatus??null,reportPresent:row.response?.reportPresent||false,pass:row.pass,elapsedMs:row.elapsedMs}));
 }
 out.summary={passed:out.tests.filter(t=>t.pass).length,failed:out.tests.filter(t=>!t.pass).length,allPass:out.tests.every(t=>t.pass)};
 fs.writeFileSync('cti_diagnostic_live_tests_2026-12-01.json',JSON.stringify(out,null,2)+'\n');
 console.log(JSON.stringify(out.summary));if(!out.summary.allPass)process.exitCode=1;
})().catch(e=>{console.error('test_harness_failure',e.name);process.exitCode=2;});
