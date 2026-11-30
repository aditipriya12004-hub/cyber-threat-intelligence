'use strict';
const fs=require('node:fs');
const endpoint='http://localhost:5678/webhook/threat-intel';
const tests=[
 {test:'legitimate_url',indicator:'https://www.cloudflare.com/'},
 {test:'eicar_sha256',indicator:'275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f'},
 {test:'public_ip',indicator:'1.1.1.1'},
 {test:'invalid_url',indicator:'javascript:alert(1)'},
 {test:'blocked_private_ip',indicator:'10.0.0.1'}
];
const out={testedAt:new Date().toISOString(),endpoint,workflowId:'GM0ALrohVXA9C7ZV',live:true,tests:[]};
const sanitize=b=>b&&typeof b==='object'?{
 status:b.status||null,indicator:b.indicator||null,service:b.service||null,
 errorCode:b.error?.code||b.errorCode||null,node:b.error?.node||b.node||null,
 upstreamStatus:b.error?.upstream_status??b.upstreamStatus??null,httpStatus:b.httpStatus||null,
 severity:b.severity||null,
 detectionStatistics:b.detection_statistics||null,
 reportPresent:!!(b.ai_investigation?.summary||b.investigation_summary),
 summaryPresent:!!b.ai_investigation?.summary
}:{parseable:false};
(async()=>{for(const t of tests){const start=Date.now();let row;try{
 const r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({indicator:t.indicator}),signal:AbortSignal.timeout(300000)});
 let b;try{b=await r.json()}catch{b=null;}
 row={test:t.test,indicator:t.indicator,httpStatus:r.status,elapsedMs:Date.now()-start,response:sanitize(b)};
 }catch(e){row={test:t.test,indicator:t.indicator,elapsedMs:Date.now()-start,transportError:e?.cause?.code||e?.name||'request_failed'};}
 out.tests.push(row);fs.writeFileSync('cti_diagnostic_live_tests_2026-12-01.json',JSON.stringify(out,null,2)+'\n');
 console.log(JSON.stringify({test:row.test,httpStatus:row.httpStatus||null,errorCode:row.response?.errorCode||null,upstreamStatus:row.response?.upstreamStatus??null,reportPresent:row.response?.reportPresent||false,elapsedMs:row.elapsedMs}));
 }}
)().catch(e=>{console.error('test_harness_failure',e.name);process.exitCode=2;});
