'use strict';
const fs = require('node:fs');
const crypto = require('node:crypto');
const endpoint = 'http://localhost:5678/webhook/threat-intel';
const output = 'cti_live_test_results_2026-12-01.json';
const cases = [
  { label: 'legitimate_url', indicator: 'https://www.cloudflare.com/' },
  { label: 'eicar_test_sha256', indicator: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f' },
  { label: 'invalid_url', indicator: 'javascript:alert(1)', expectedStatus: 400 },
  { label: 'public_ip', indicator: '1.1.1.1' },
  { label: 'private_ip', indicator: '10.0.0.1', expectedStatus: 400 },
  { label: 'reserved_ip', indicator: '192.0.2.1', expectedStatus: 400 },
];
const results = { testedAt: new Date().toISOString(), endpoint, workflowId: 'GM0ALrohVXA9C7ZV', live: true, cases: [] };
function save() { fs.writeFileSync(output, JSON.stringify(results, null, 2) + '\n'); }
function sanitize(body) {
  if (!body || typeof body !== 'object') return { parseable: false };
  if (body.status === 'error') return {
    status: body.status,
    indicator: body.indicator,
    service: body.service,
    errorCode: body.error?.code || null,
    node: body.error?.node || null,
    upstreamStatus: body.error?.upstream_status ?? null,
    httpStatus: body.httpStatus || null,
  };
  if (body.status === 'success') return {
    status: body.status,
    indicator: body.indicator,
    threatClassificationPresent: typeof body.threat_classification === 'string' && !!body.threat_classification,
    detectionStatistics: body.detection_statistics || null,
    severity: body.severity || null,
    confidence: body.confidence || body.ai_investigation?.confidence || null,
    investigationSummary: body.ai_investigation?.summary || null,
    potentialImpact: body.ai_investigation?.potential_impact || null,
    recommendedActions: Array.isArray(body.ai_investigation?.recommended_actions) ? body.ai_investigation.recommended_actions : [],
    reportHash: crypto.createHash('sha256').update(JSON.stringify(body.ai_investigation || {})).digest('hex'),
  };
  return { status: body.status || 'unknown', responseKeys: Object.keys(body).slice(0, 20) };
}
(async () => {
  for (const c of cases) {
    const started = Date.now();
    let item;
    try {
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ indicator: c.indicator }),
        signal: AbortSignal.timeout(300000),
      });
      const raw = await response.text();
      let body; try { body = JSON.parse(raw); } catch { body = null; }
      const safe = sanitize(body);
      item = { test: c.label, indicator: c.indicator, httpStatus: response.status, elapsedMs: Date.now() - started, result: safe };
      if (c.expectedStatus) item.expectedStatus = c.expectedStatus;
      item.pass = c.expectedStatus ? response.status === c.expectedStatus : (response.status === 200 && safe.status === 'success');
    } catch (e) {
      item = { test: c.label, indicator: c.indicator, elapsedMs: Date.now() - started, transportError: e?.cause?.code || e?.name || 'request_failed', pass: false };
    }
    results.cases.push(item); save(); console.log(JSON.stringify({ test: item.test, pass: item.pass, httpStatus: item.httpStatus || null, errorCode: item.result?.errorCode || null, severity: item.result?.severity?.level || null, reportPresent: !!item.result?.reportHash }));
  }
  results.summary = { passed: results.cases.filter(x => x.pass).length, failed: results.cases.filter(x => !x.pass).length, allPassed: results.cases.every(x => x.pass) };
  save(); console.log(JSON.stringify(results.summary));
  if (!results.summary.allPassed) process.exitCode = 1;
})();
