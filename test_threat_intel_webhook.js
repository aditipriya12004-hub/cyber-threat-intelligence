// Run only after the VirusTotal credential is corrected and the Error Handler
// repair is saved in the published workflow. This script sends live webhook
// requests but prints only a whitelisted, secret-safe summary.
const endpoint = process.env.CTI_WEBHOOK_URL || 'http://localhost:5678/webhook/threat-intel';
const cases = [
  { label: 'valid-ip', indicator: '1.1.1.1', expect: 'success' },
  { label: 'eicar-test-hash', indicator: '275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f', expect: 'success' },
  { label: 'invalid-indicator', indicator: 'not-an-indicator', expect: 'invalid' },
];

function redact(value) {
  return String(value ?? '')
    .replace(/AIza[0-9A-Za-z_-]{20,}/g, '[REDACTED]')
    .replace(/AQ\.[0-9A-Za-z_-]{10,}/g, '[REDACTED]');
}

async function run(testCase) {
  try {
    const response = await fetch(endpoint, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ indicator: testCase.indicator }),
      signal: AbortSignal.timeout(240_000),
    });
    const text = await response.text();
    let body;
    try { body = JSON.parse(text); } catch { body = {}; }

    const isSuccess = response.status === 200
      && body.status === 'success'
      && body.detection_statistics
      && typeof body.severity?.level === 'string'
      && typeof body.ai_investigation?.summary === 'string';
    const isInvalid = response.status === 400
      && body.status === 'error'
      && body.error?.code === 'INVALID_INDICATOR'
      && body.indicator === testCase.indicator;
    const passed = testCase.expect === 'success' ? isSuccess : isInvalid;

    const result = {
      test: testCase.label,
      result: passed ? 'PASS' : 'FAIL',
      httpStatus: response.status,
      workflowStatus: body.status || 'unparseable-response',
    };
    if (isSuccess) {
      result.detectionStatistics = body.detection_statistics;
      result.severity = body.severity;
      result.aiReportPresent = true;
      result.aiSummary = redact(body.ai_investigation.summary).slice(0, 400);
      result.recommendedActionCount = Array.isArray(body.ai_investigation.recommended_actions)
        ? body.ai_investigation.recommended_actions.length : 0;
    } else if (body.error) {
      result.error = {
        code: redact(body.error.code),
        node: redact(body.error.node),
        message: redact(body.error.message),
        upstreamStatus: body.error.upstream_status ?? null,
      };
    }
    console.log(JSON.stringify(result));
    return passed;
  } catch (error) {
    console.log(JSON.stringify({
      test: testCase.label,
      result: 'FAIL',
      error: redact(error?.message || 'request failed'),
    }));
    return false;
  }
}

(async () => {
  let allPassed = true;
  for (const testCase of cases) {
    const passed = await run(testCase);
    allPassed = allPassed && passed;
  }
  console.log(allPassed
    ? 'All three webhook checks passed.'
    : 'One or more webhook checks failed; inspect the sanitized response summaries above.');
  if (!allPassed) process.exitCode = 1;
})();
