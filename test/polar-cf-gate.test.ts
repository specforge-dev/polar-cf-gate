import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createLicenseGate,
  signStandardWebhook,
  verifyStandardWebhook
} from '../src/index.ts';

test('verifyStandardWebhook accepts valid signatures and rejects tampering/stale timestamps', async () => {
  const secret = 'whsec_' + btoa('polar-gate-secret-123456');
  const nowMs = 1_797_200_000_000;
  const ts = Math.floor(nowMs / 1000);
  const body = '{"type":"order.paid"}';
  const sig = await signStandardWebhook('msg_1', ts, body, secret);

  const ok = await verifyStandardWebhook(
    body,
    new Headers({ 'webhook-id': 'msg_1', 'webhook-timestamp': String(ts), 'webhook-signature': sig }),
    secret,
    { nowMs }
  );
  assert.equal(ok.ok, true);

  const bad = await verifyStandardWebhook(
    body,
    new Headers({ 'webhook-id': 'msg_1', 'webhook-timestamp': String(ts), 'webhook-signature': 'v1,bad==' }),
    secret,
    { nowMs }
  );
  assert.equal(bad.ok, false);

  const stale = await verifyStandardWebhook(
    body,
    new Headers({ 'webhook-id': 'msg_1', 'webhook-timestamp': String(ts - 999), 'webhook-signature': sig }),
    secret,
    { nowMs }
  );
  assert.equal(stale.ok, false);
});

test('createLicenseGate handles CORS preflight, validates keys, and verifies offline grace tokens', async () => {
  const nowMs = 1_797_200_000_000;
  const gate = createLicenseGate({
    organizationId: 'org_test',
    tokenSecret: 'super-secret-token-key-12345',
    graceDays: 7,
    now: () => nowMs,
    fetchFn: async (_url, init) => {
      const parsed = JSON.parse(String(init?.body)) as { key: string };
      if (parsed.key === 'GOOD-KEY') {
        return new Response(JSON.stringify({ status: 'granted' }), { status: 200 });
      }
      return new Response(JSON.stringify({ detail: 'Not found' }), { status: 404 });
    }
  });

  const opt = await gate.handleVerifyRequest(new Request('https://x.dev/verify', { method: 'OPTIONS' }));
  assert.equal(opt.status, 204);

  const okRes = await gate.handleVerifyRequest(
    new Request('https://x.dev/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: 'GOOD-KEY' })
    })
  );
  assert.equal(okRes.status, 200);
  const okData = (await okRes.json()) as { valid: boolean; offlineToken: string };
  assert.equal(okData.valid, true);

  const verified = await gate.verifyOfflineToken(okData.offlineToken, nowMs + 1000);
  assert.equal(verified?.tier, 'pro');
  const expired = await gate.verifyOfflineToken(okData.offlineToken, nowMs + 8 * 86400_000);
  assert.equal(expired, null);

  const badRes = await gate.handleVerifyRequest(
    new Request('https://x.dev/verify', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ key: 'BAD-KEY' })
    })
  );
  assert.equal(badRes.status, 403);
});
