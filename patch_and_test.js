#!/usr/bin/env node
/**
 * n8n Workflow Patcher & Credential Creator
 * ==========================================
 * This script:
 *   1. Logs in to n8n with your credentials
 *   2. Updates the workflow with all fixes applied
 *   3. Creates the two required credentials (VirusTotal & Gemini)
 *   4. Activates the workflow
 *   5. Runs a test call to 1.1.1.1 and prints the result
 *
 * Usage:
 *   node patch_and_test.js --password "YOUR_N8N_PASSWORD" \
 *                           --vtkey   "YOUR_VIRUSTOTAL_API_KEY" \
 *                           --gemkey  "YOUR_GEMINI_API_KEY"
 *
 * Your n8n owner email: aditipriya12004@gmail.com
 * Your n8n URL:         http://localhost:5678
 * Workflow ID:          7gpWIWbJMHICl33m
 */

const https = require('https');
const http  = require('http');
const fs    = require('fs');
const path  = require('path');

// ── Config ──────────────────────────────────────────────────────────────────
const N8N_URL     = 'http://localhost:5678';
const EMAIL       = 'aditipriya12004@gmail.com';
const WORKFLOW_ID = '7gpWIWbJMHICl33m';

// Parse CLI args
const args = {};
process.argv.slice(2).forEach((v, i, a) => {
  if (v.startsWith('--')) args[v.slice(2)] = a[i + 1];
});

const N8N_PASSWORD = args.password;
const VT_API_KEY   = args.vtkey;
const GEM_API_KEY  = args.gemkey;

if (!N8N_PASSWORD) {
  console.error('ERROR: --password is required');
  console.error('Usage: node patch_and_test.js --password "yourpassword" --vtkey "vt_key" --gemkey "gem_key"');
  process.exit(1);
}

// ── HTTP helper ──────────────────────────────────────────────────────────────
let sessionCookie = '';

function request(method, urlPath, body, extraHeaders = {}) {
  return new Promise((resolve, reject) => {
    const url     = new URL(N8N_URL + urlPath);
    const isHttps = url.protocol === 'https:';
    const lib     = isHttps ? https : http;

    const bodyStr = body ? JSON.stringify(body) : '';
    const headers = {
      'Content-Type':   'application/json',
      'Accept':         'application/json',
      'Content-Length': Buffer.byteLength(bodyStr),
      ...extraHeaders
    };
    if (sessionCookie) headers['Cookie'] = sessionCookie;

    const req = lib.request({
      hostname: url.hostname,
      port:     url.port || (isHttps ? 443 : 80),
      path:     url.pathname + url.search,
      method,
      headers
    }, (res) => {
      // Capture Set-Cookie
      const setCookie = res.headers['set-cookie'];
      if (setCookie) {
        sessionCookie = setCookie.map(c => c.split(';')[0]).join('; ');
      }

      let data = '';
      res.on('data', d => data += d);
      res.on('end', () => {
        try {
          resolve({ status: res.statusCode, body: JSON.parse(data) });
        } catch (_) {
          resolve({ status: res.statusCode, body: data });
        }
      });
    });

    req.on('error', reject);
    if (bodyStr) req.write(bodyStr);
    req.end();
  });
}

// ── Fixed workflow payload (all bugs corrected) ──────────────────────────────
const FIXED_WORKFLOW = JSON.parse(fs.readFileSync(
  path.join(__dirname, 'cyber_threat_intelligence_workflow_FIXED_v2.json'), 'utf8'
));

// ── Main ─────────────────────────────────────────────────────────────────────
async function main() {
  console.log('\n╔══════════════════════════════════════════════════════════╗');
  console.log('║   n8n Workflow Patcher — Cyber Threat Intelligence        ║');
  console.log('╚══════════════════════════════════════════════════════════╝\n');

  // STEP 1 — Login
  console.log('① Logging in as', EMAIL, '...');
  const loginRes = await request('POST', '/rest/login', {
    emailOrLdapLoginId: EMAIL,
    password: N8N_PASSWORD
  });
  if (loginRes.status !== 200) {
    console.error('✗ Login failed:', JSON.stringify(loginRes.body));
    console.error('  Check your --password argument.');
    process.exit(1);
  }
  console.log('  ✓ Logged in. Session cookie acquired.\n');

  // STEP 2 — Fetch existing workflow to verify ID
  console.log('② Fetching existing workflow', WORKFLOW_ID, '...');
  const wfGet = await request('GET', '/rest/workflows/' + WORKFLOW_ID);
  if (wfGet.status !== 200) {
    console.error('✗ Could not fetch workflow:', JSON.stringify(wfGet.body));
    process.exit(1);
  }
  const existingWf = wfGet.body.data || wfGet.body;
  console.log('  ✓ Found workflow:', existingWf.name);
  console.log('  Current active state:', existingWf.active);
  console.log('  Nodes in DB:', (existingWf.nodes || []).length, '\n');

  // STEP 3 — Create / update VirusTotal credential
  if (VT_API_KEY) {
    console.log('③ Creating VirusTotal API Key credential...');
    const vtCredPayload = {
      name: 'VirusTotal API Key',
      type: 'httpHeaderAuth',
      data: { name: 'x-apikey', value: VT_API_KEY }
    };
    // Check if it already exists
    const credList = await request('GET', '/rest/credentials');
    const existing = (credList.body?.data || []).find(c => c.name === 'VirusTotal API Key');
    let vtCredId = '';
    if (existing) {
      console.log('  ℹ️  Credential already exists, ID:', existing.id);
      vtCredId = existing.id;
    } else {
      const vtCred = await request('POST', '/rest/credentials', vtCredPayload);
      if (vtCred.status === 200 || vtCred.status === 201) {
        vtCredId = (vtCred.body.data || vtCred.body).id;
        console.log('  ✓ Created VirusTotal credential, ID:', vtCredId);
      } else {
        console.warn('  ⚠ Could not create VT credential:', JSON.stringify(vtCred.body));
      }
    }
    // Inject credential ID into the workflow payload
    if (vtCredId) {
      FIXED_WORKFLOW.nodes.forEach(n => {
        if (n.name === 'VirusTotal API v3: Query Indicator' && n.credentials?.httpHeaderAuth) {
          n.credentials.httpHeaderAuth.id = vtCredId;
        }
      });
    }
  } else {
    console.log('③ ⚠ --vtkey not provided. VirusTotal credential NOT created.');
    console.log('   You must create it manually: Settings > Credentials > HTTP Header Auth');
    console.log('   Name: "VirusTotal API Key"  |  Header: x-apikey  |  Value: <your VT key>\n');
  }

  // STEP 4 — Create / update Gemini credential
  if (GEM_API_KEY) {
    console.log('④ Creating Gemini API Key credential...');
    const gemCredPayload = {
      name: 'Gemini API Key',
      type: 'httpQueryAuth',
      data: { name: 'key', value: GEM_API_KEY }
    };
    const credList = await request('GET', '/rest/credentials');
    const existing = (credList.body?.data || []).find(c => c.name === 'Gemini API Key');
    let gemCredId = '';
    if (existing) {
      console.log('  ℹ️  Credential already exists, ID:', existing.id);
      gemCredId = existing.id;
    } else {
      const gemCred = await request('POST', '/rest/credentials', gemCredPayload);
      if (gemCred.status === 200 || gemCred.status === 201) {
        gemCredId = (gemCred.body.data || gemCred.body).id;
        console.log('  ✓ Created Gemini credential, ID:', gemCredId);
      } else {
        console.warn('  ⚠ Could not create Gemini credential:', JSON.stringify(gemCred.body));
      }
    }
    if (gemCredId) {
      FIXED_WORKFLOW.nodes.forEach(n => {
        if (n.name === 'Gemini AI: Generate Investigation Report' && n.credentials?.httpQueryAuth) {
          n.credentials.httpQueryAuth.id = gemCredId;
        }
      });
    }
  } else {
    console.log('④ ⚠ --gemkey not provided. Gemini credential NOT created.');
    console.log('   You must create it manually: Settings > Credentials > HTTP Query Auth');
    console.log('   Name: "Gemini API Key"  |  Param: key  |  Value: <your Gemini key>\n');
  }

  // STEP 5 — PATCH the workflow with fixed nodes & connections
  console.log('⑤ Patching workflow with all fixes...');
  const patchPayload = {
    name:        FIXED_WORKFLOW.name,
    nodes:       FIXED_WORKFLOW.nodes,
    connections: FIXED_WORKFLOW.connections,
    settings:    FIXED_WORKFLOW.settings,
    staticData:  null
  };

  const patchRes = await request('PATCH', '/rest/workflows/' + WORKFLOW_ID, patchPayload);
  if (patchRes.status === 200) {
    console.log('  ✓ Workflow patched successfully!');
    const updated = patchRes.body.data || patchRes.body;
    console.log('  Nodes now in workflow:', (updated.nodes || []).length);
  } else {
    console.error('  ✗ Patch failed (status', patchRes.status + '):', JSON.stringify(patchRes.body).substring(0, 400));
    process.exit(1);
  }

  // STEP 6 — Activate the workflow
  console.log('\n⑥ Activating workflow...');
  const activateRes = await request('PATCH', '/rest/workflows/' + WORKFLOW_ID + '/activate');
  if (activateRes.status === 200) {
    console.log('  ✓ Workflow is now ACTIVE. Webhook ready at:');
    console.log('    POST http://localhost:5678/webhook/threat-intel\n');
  } else {
    console.warn('  ⚠ Activation response:', activateRes.status, JSON.stringify(activateRes.body));
    console.log('  (Workflow was saved. Activate manually in the UI if needed.)\n');
  }

  // STEP 7 — Test with 1.1.1.1
  if (VT_API_KEY) {
    console.log('⑦ Testing workflow with indicator: 1.1.1.1...');
    console.log('  (Waiting 2s for webhook to register...)\n');
    await new Promise(r => setTimeout(r, 2000));

    try {
      const testRes = await request('POST', '/webhook/threat-intel', { indicator: '1.1.1.1' });
      console.log('  HTTP Status:', testRes.status);
      if (testRes.status === 200 || testRes.status === 201) {
        const output = testRes.body;
        console.log('\n  ════════════════════════════════════════');
        console.log('  TEST RESULT — 1.1.1.1');
        console.log('  ════════════════════════════════════════');
        if (output.status === 'success') {
          console.log('  ✅ STATUS:     SUCCESS');
          console.log('  indicator:   ', output.indicator?.value);
          console.log('  type:        ', output.indicator?.type);
          console.log('  severity:    ', output.severity?.level, '(' + output.severity?.score + '/10)');
          console.log('  detections:  ', output.detection_statistics?.detection_ratio);
          console.log('  malicious:   ', output.detection_statistics?.malicious);
          console.log('  suspicious:  ', output.detection_statistics?.suspicious);
          console.log('  harmless:    ', output.detection_statistics?.harmless);
          console.log('  AI summary:  ', output.ai_investigation?.summary);
          console.log('  confidence:  ', output.ai_investigation?.confidence);
          console.log('\n  ✅ WORKFLOW TEST PASSED — All systems operational.\n');
        } else {
          console.log('  ⚠ Workflow returned error response:');
          console.log('  ', JSON.stringify(output, null, 2));
        }
      } else {
        console.log('  ⚠ Unexpected HTTP status. Response:', JSON.stringify(testRes.body).substring(0, 400));
      }
    } catch (testErr) {
      console.error('  ✗ Test request failed:', testErr.message);
      console.log('  Try manually: curl -X POST http://localhost:5678/webhook/threat-intel -H "Content-Type: application/json" -d \'{"indicator":"1.1.1.1"}\'');
    }
  } else {
    console.log('⑦ ⚠ Skipping live test (no --vtkey provided).');
    console.log('   After adding credentials, test with:');
    console.log('   curl -X POST http://localhost:5678/webhook/threat-intel \\');
    console.log('        -H "Content-Type: application/json" \\');
    console.log('        -d \'{"indicator":"1.1.1.1"}\'\n');
  }

  console.log('══════════════════════════════════════════════════════════');
  console.log('  Credential setup reminder (if not done via --vtkey/--gemkey):');
  console.log('  1. VirusTotal: Settings > Credentials > New > HTTP Header Auth');
  console.log('     Name: "VirusTotal API Key"  |  Header Name: x-apikey');
  console.log('  2. Gemini: Settings > Credentials > New > HTTP Query Auth');
  console.log('     Name: "Gemini API Key"  |  Param Name: key');
  console.log('  Get a free VirusTotal key at: https://www.virustotal.com/gui/join-us');
  console.log('  Get a free Gemini key at:     https://aistudio.google.com/app/apikey');
  console.log('══════════════════════════════════════════════════════════\n');
}

main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(1);
});
