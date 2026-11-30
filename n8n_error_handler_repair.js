// Paste into the published workflow's Error Handler Code node.
// This handler accepts n8n error-output items where `error` is either a
// string or an object. It returns only sanitized, user-safe diagnostic text.
const item = $input.first();
const data = item?.json && typeof item.json === 'object' ? item.json : {};
const rawError = data.error;

const errorText = typeof rawError === 'string'
  ? rawError
  : (typeof rawError?.message === 'string'
      ? rawError.message
      : (typeof data.message === 'string' ? data.message : ''));
const errorCode = typeof rawError?.code === 'string'
  ? rawError.code
  : (typeof data.code === 'string' ? data.code : '');

let indicator = data.indicator;
try {
  const request = $('Webhook: Receive Indicator').first().json;
  const body = request?.body || request;
  indicator = body?.indicator || body?.ioc || body?.value || indicator;
} catch (_) {}
if (indicator === undefined || indicator === null || indicator === '') indicator = 'unknown';
else indicator = String(indicator);

const metadataNode = item?.metadata?.nodeName || item?.metadata?.node?.name || '';
const nodeHint = metadataNode || data.node?.name || rawError?.node?.name || '';
const statusFromFields = Number(
  data.statusCode || data.httpStatus || data.status ||
  rawError?.statusCode || rawError?.httpStatus || rawError?.status || 0
);
const statusMatch = errorText.match(/^\s*(?:HTTP\s*)?([1-5][0-9]{2})\s*[-:]/i);
const upstreamStatus = statusFromFields >= 100 && statusFromFields <= 599
  ? statusFromFields
  : (statusMatch ? Number(statusMatch[1]) : null);
const combined = `${errorCode} ${errorText}`;

const missingIndicator = /Missing required field/i.test(combined);
const invalidIndicator = /Invalid indicator/i.test(combined);
const isVirusTotal = /WrongCredentialsError|virustotal\.com/i.test(combined)
  || nodeHint === 'VirusTotal API v3: Query Indicator';
const isGemini = /generativelanguage\.googleapis\.com|Gemini|UNAVAILABLE/i.test(combined)
  || nodeHint === 'Gemini AI: Generate Investigation Report';

let service = 'workflow';
let node = nodeHint || 'unknown';
let code = 'INTERNAL_ERROR';
let message = 'An unexpected internal error occurred.';
let hint = 'Inspect the failed node in the n8n execution details.';
let httpStatus = 500;

if (missingIndicator || invalidIndicator) {
  service = 'validation';
  node = node === 'unknown' ? 'Validate and Classify Indicator' : node;
  code = missingIndicator ? 'MISSING_INDICATOR' : 'INVALID_INDICATOR';
  message = missingIndicator
    ? 'The indicator field is required.'
    : 'The supplied indicator is not a supported IP address, domain, or file hash.';
  hint = 'Provide an IPv4/IPv6 address, domain, or MD5/SHA-1/SHA-256 hash.';
  httpStatus = 400;
} else if (isVirusTotal && /WrongCredentialsError/i.test(combined)) {
  service = 'VirusTotal';
  node = 'VirusTotal API v3: Query Indicator';
  code = 'VIRUSTOTAL_INVALID_CREDENTIAL';
  message = 'VirusTotal rejected the configured API key.';
  hint = 'Check the selected VirusTotal Header Auth credential. Its header name must be x-apikey and its value must be a valid VirusTotal API key.';
  httpStatus = 502;
} else if (isGemini && (upstreamStatus === 503 || /UNAVAILABLE|temporarily unavailable/i.test(combined))) {
  service = 'Gemini';
  node = 'Gemini AI: Generate Investigation Report';
  code = 'GEMINI_UNAVAILABLE';
  message = 'Gemini remained temporarily unavailable after the configured retries.';
  hint = 'Retry later. VirusTotal may have returned data, but no Gemini report was generated.';
  httpStatus = 503;
} else if (isGemini) {
  service = 'Gemini';
  node = 'Gemini AI: Generate Investigation Report';
  code = 'GEMINI_UPSTREAM_ERROR';
  message = upstreamStatus
    ? `Gemini request failed with HTTP ${upstreamStatus}.`
    : 'Gemini request failed.';
  hint = 'Check the Gemini Header Auth credential and inspect the Gemini node execution details.';
  httpStatus = upstreamStatus >= 500 ? 503 : 502;
} else if (isVirusTotal) {
  service = 'VirusTotal';
  node = 'VirusTotal API v3: Query Indicator';
  code = 'VIRUSTOTAL_UPSTREAM_ERROR';
  message = upstreamStatus
    ? `VirusTotal request failed with HTTP ${upstreamStatus}.`
    : 'VirusTotal request failed.';
  hint = 'Check the VirusTotal Header Auth credential and inspect the VirusTotal node execution details.';
  httpStatus = upstreamStatus >= 500 ? 503 : 502;
} else if (upstreamStatus) {
  service = 'upstream';
  code = 'UPSTREAM_ERROR';
  message = `An upstream request failed with HTTP ${upstreamStatus}.`;
  hint = 'Inspect the failed HTTP Request node in the n8n execution details.';
  httpStatus = upstreamStatus >= 500 ? 503 : 502;
}

return [{ json: {
  status: 'error',
  timestamp: new Date().toISOString(),
  indicator,
  service,
  error: { message, node, code, upstream_status: upstreamStatus },
  hint,
  httpStatus,
} }];
