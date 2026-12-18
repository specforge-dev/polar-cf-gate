const encoder = new TextEncoder();
const decoder = new TextDecoder();
const POLAR_VALIDATE_URL = 'https://api.polar.sh/v1/customer-portal/license-keys/validate';

const CORS_HEADERS: Record<string, string> = {
  'access-control-allow-origin': '*',
  'access-control-allow-methods': 'POST, OPTIONS',
  'access-control-allow-headers': 'content-type, authorization'
};

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export interface OfflineTokenPayload {
  sub: string;
  tier: string;
  iat: number;
  exp: number;
}

export interface LicenseGateOptions {
  organizationId: string;
  tokenSecret: string;
  accessToken?: string;
  graceDays?: number;
  fetchFn?: FetchLike;
  now?: () => number;
}

function bytesToBase64(bytes: Uint8Array): string {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}

function base64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function base64UrlEncode(bytes: Uint8Array): string {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function base64UrlDecode(input: string): Uint8Array {
  const padLen = (4 - (input.length % 4)) % 4;
  return base64ToBytes(input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen));
}

function timingSafeEqual(a: string, b: string): boolean {
  const ab = encoder.encode(a);
  const bb = encoder.encode(b);
  if (ab.length !== bb.length) return false;
  let diff = 0;
  for (let i = 0; i < ab.length; i++) diff |= ab[i] ^ bb[i];
  return diff === 0;
}

async function hmacSha256(keyBytes: Uint8Array, message: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    'raw',
    keyBytes as BufferSource,
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign']
  );
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(message)));
}

async function sha256Short(input: string): Promise<string> {
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(input)));
  return Array.from(digest.slice(0, 8))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export async function signStandardWebhook(
  webhookId: string,
  timestampSeconds: number,
  rawBody: string,
  secret: string
): Promise<string> {
  const keyBytes = secret.startsWith('whsec_') ? base64ToBytes(secret.slice(6)) : encoder.encode(secret);
  const sig = await hmacSha256(keyBytes, `${webhookId}.${timestampSeconds}.${rawBody}`);
  return `v1,${bytesToBase64(sig)}`;
}

export async function verifyStandardWebhook(
  rawBody: string,
  headers: Headers,
  secret: string,
  options: { toleranceSeconds?: number; nowMs?: number } = {}
): Promise<{ ok: boolean; webhookId?: string; reason?: string }> {
  const webhookId = headers.get('webhook-id')?.trim();
  const timestampRaw = headers.get('webhook-timestamp')?.trim();
  const sigHeader = headers.get('webhook-signature')?.trim();
  if (!webhookId || !timestampRaw || !sigHeader) {
    return { ok: false, reason: 'Missing Standard Webhooks headers' };
  }
  const ts = Number(timestampRaw);
  const nowSec = Math.floor((options.nowMs ?? Date.now()) / 1000);
  const tolerance = options.toleranceSeconds ?? 300;
  if (!Number.isFinite(ts) || Math.abs(nowSec - ts) > tolerance) {
    return { ok: false, reason: 'Timestamp outside replay window' };
  }
  const expected = (await signStandardWebhook(webhookId, ts, rawBody, secret)).slice(3);
  const matched = sigHeader.split(/\s+/).some((part) => {
    const [ver, sig] = part.split(',');
    return ver === 'v1' && sig && timingSafeEqual(sig, expected);
  });
  return matched ? { ok: true, webhookId } : { ok: false, reason: 'Signature mismatch' };
}

export async function signOfflineLicenseToken(payload: OfflineTokenPayload, secret: string): Promise<string> {
  const bodyB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const sig = await hmacSha256(encoder.encode(secret), bodyB64);
  return `${bodyB64}.${base64UrlEncode(sig)}`;
}

export async function verifyOfflineLicenseToken(
  token: string,
  secret: string,
  nowMs: number = Date.now()
): Promise<OfflineTokenPayload | null> {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  try {
    const expected = base64UrlEncode(await hmacSha256(encoder.encode(secret), parts[0]));
    if (!timingSafeEqual(parts[1], expected)) return null;
    const payload = JSON.parse(decoder.decode(base64UrlDecode(parts[0]))) as OfflineTokenPayload;
    if (typeof payload.exp === 'number' && payload.exp <= Math.floor(nowMs / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export function createLicenseGate(options: LicenseGateOptions) {
  const fetchImpl = options.fetchFn ?? fetch;
  const getNow = options.now ?? (() => Date.now());
  const graceDays = options.graceDays ?? 7;

  async function verifyKey(key: string) {
    const trimmed = key.trim();
    if (!trimmed) return { valid: false, tier: 'free', error: 'Missing license key' };

    const headers: Record<string, string> = {
      'content-type': 'application/json',
      accept: 'application/json'
    };
    if (options.accessToken) headers.authorization = `Bearer ${options.accessToken}`;

    const res = await fetchImpl(POLAR_VALIDATE_URL, {
      method: 'POST',
      headers,
      body: JSON.stringify({ key: trimmed, organization_id: options.organizationId })
    });

    if (!res.ok) {
      return { valid: false, tier: 'free', error: `Polar returned HTTP ${res.status}` };
    }

    const data = (await res.json()) as { status?: string };
    if (data.status && data.status !== 'granted') {
      return { valid: false, tier: 'free', error: `License status is ${data.status}` };
    }

    const nowSec = Math.floor(getNow() / 1000);
    const expSec = nowSec + graceDays * 24 * 60 * 60;
    const sub = await sha256Short(trimmed);
    const offlineToken = await signOfflineLicenseToken(
      { sub, tier: 'pro', iat: nowSec, exp: expSec },
      options.tokenSecret
    );

    return {
      valid: true,
      tier: 'pro',
      offlineToken,
      expiresAt: new Date(expSec * 1000).toISOString()
    };
  }

  async function handleVerifyRequest(request: Request): Promise<Response> {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    if (request.method !== 'POST') {
      return new Response(JSON.stringify({ valid: false, error: 'Method Not Allowed' }), {
        status: 405,
        headers: { 'content-type': 'application/json', ...CORS_HEADERS }
      });
    }
    let body: { key?: string };
    try {
      body = (await request.json()) as { key?: string };
    } catch {
      return new Response(JSON.stringify({ valid: false, error: 'Invalid JSON body' }), {
        status: 400,
        headers: { 'content-type': 'application/json', ...CORS_HEADERS }
      });
    }
    const result = await verifyKey(typeof body.key === 'string' ? body.key : '');
    return new Response(JSON.stringify(result), {
      status: result.valid ? 200 : 403,
      headers: { 'content-type': 'application/json', ...CORS_HEADERS }
    });
  }

  return {
    verifyKey,
    verifyOfflineToken: (token: string, nowMs?: number) =>
      verifyOfflineLicenseToken(token, options.tokenSecret, nowMs ?? getNow()),
    handleVerifyRequest
  };
}
