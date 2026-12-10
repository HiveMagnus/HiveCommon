import { describe, expect, it } from 'vitest';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  canonicalLinkRequest, createInstallationDirectory, createLinkJoinRequest, createLinkJoinToken, formatLinkAudience, generateLinkKey,
  isLinkJoinToken, isLinkOrigin, isLinkPublicKey, isServerId, LINK_HEADERS, LINK_JOIN_TOKEN_MAX_LENGTH, LINK_MAX_SKEW_MS, LINK_NONCE_TTL_MS,
  LINK_PROOF_PROTOCOL, LINK_PROTOCOL_VERSION, LINK_REQUEST_PROTOCOL, linkCertificateSha256, linkJoinTokenSha256, linkKeyFingerprint, linkKeyId,
  linkPathWithQuery, linkProofPayload, linkPublicKeyOf, LinkNonceCache, newLinkNonce, parseLinkAudience, parseLinkJoinToken,
  readLinkRequestHeaders, signLinkProof, signLinkRequest, validateLinkDocument, validateLinkJoinRequest, verifyLinkJoinRequest,
  verifyLinkProof, verifyLinkRequest,
  type LinkDocument, type LinkProofInput, type LinkRequestHeaderValues, type VerifyLinkRequestInput,
} from '../src/link/index.js';
import { isInstallationId, INSTALLATION_KINDS } from '../src/contracts/index.js';
import { HiveError } from '../src/errors/index.js';
import { stubFetch } from './helpers.js';

interface Vectors {
  linkProtocol: number; proofProtocol: string; requestProtocol: string; now: string; publicKey: string; keyId: string;
  serverIds: { valid: string[]; invalid: string[] };
  audiences: Array<{ value: string; product: string | null; serverId: string | null }>;
  joinTokens: Array<{ name: string; value: string; expect: { ok: boolean; origin?: string; caSha256?: string; sha256?: string } }>;
  proofs: Array<{ name: string; payload: string; input: LinkProofInput & { signature: string }; expect: { ok: boolean; keyId?: string; reason?: string } }>;
  requests: Array<{
    name: string; canonical: string;
    input: Omit<VerifyLinkRequestInput, 'headers'> & { headers: Record<string, string> };
    expect: { ok: boolean; reason?: string };
  }>;
}

const vectors = JSON.parse(readFileSync(new URL('../test-vectors/link/vectors.json', import.meta.url), 'utf8')) as Vectors;
const NOW = Date.parse(vectors.now);
const OPS = 'https://ops.example.test';
const AGENTS = 'https://agents-1.example.test';
const CA_SHA256 = 'ab'.repeat(32);
const PEM = '-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n';

describe('published vectors', () => {
  it('name this package\'s protocol and hold no private key', () => {
    expect(vectors.linkProtocol).toBe(LINK_PROTOCOL_VERSION);
    expect(vectors.proofProtocol).toBe(LINK_PROOF_PROTOCOL);
    expect(vectors.requestProtocol).toBe(LINK_REQUEST_PROTOCOL);
    expect(vectors.now).toBe('2026-01-01T00:00:00.000Z');
    expect(linkKeyId(vectors.publicKey)).toBe(vectors.keyId);
    expect(JSON.stringify(vectors)).not.toMatch(/PRIVATE KEY|"d":/);
  });

  it.each(vectors.proofs.map(vector => [vector.name, vector] as const))('proof %s', (_name, vector) => {
    const result = verifyLinkProof(vector.input, { now: NOW });
    expect(result).toEqual(vector.expect);
    // An accepted proof was signed over exactly the text this package builds.
    if (vector.expect.ok) expect(linkProofPayload(vector.input)).toBe(vector.payload);
  });

  it.each(vectors.requests.map(vector => [vector.name, vector] as const))('request %s', (_name, vector) => {
    const headers = readLinkRequestHeaders(vector.input.headers);
    expect(headers.ok).toBe(true);
    if (!headers.ok) return;
    const result = verifyLinkRequest({ ...vector.input, headers: headers.value, now: NOW });
    expect(result).toEqual(vector.expect);
    if (vector.expect.ok) {
      expect(canonicalLinkRequest({ ...vector.input, serverId: headers.value.serverId, timestamp: headers.value.timestamp, nonce: headers.value.nonce }))
        .toBe(vector.canonical);
    }
  });

  it.each(vectors.joinTokens.map(vector => [vector.name, vector] as const))('join token %s', (_name, vector) => {
    const result = parseLinkJoinToken(vector.value);
    expect(result.ok).toBe(vector.expect.ok);
    expect(isLinkJoinToken(vector.value)).toBe(vector.expect.ok);
    if (result.ok) expect(result.value).toEqual({ version: 1, origin: vector.expect.origin, caSha256: vector.expect.caSha256 });
    if (vector.expect.sha256) expect(linkJoinTokenSha256(vector.value)).toBe(vector.expect.sha256);
  });

  it('server IDs and audiences', () => {
    for (const id of vectors.serverIds.valid) expect(isServerId(id), id).toBe(true);
    for (const id of vectors.serverIds.invalid) expect(isServerId(id), id).toBe(false);
    for (const { value, product, serverId } of vectors.audiences) {
      expect(parseLinkAudience(value), value).toEqual(product === null ? undefined : { product, serverId });
      if (product !== null && serverId !== null) expect(formatLinkAudience(product, serverId)).toBe(value);
    }
  });
});

describe('identifiers', () => {
  it('a server ID is an installation ID without a double dash', () => {
    expect(isInstallationId('agents--1')).toBe(true);
    expect(isServerId('agents--1')).toBe(false);
    expect(isInstallationId(7)).toBe(false);
    expect(isServerId(undefined)).toBe(false);
    expect(INSTALLATION_KINDS).toEqual(['ops', 'agents']);
  });

  it('formats and parses audiences strictly', () => {
    expect(formatLinkAudience('hivemem', 'agents-1')).toBe('hivemem@agents-1');
    expect(() => formatLinkAudience('HiveMem', 'agents-1')).toThrow(TypeError);
    expect(() => formatLinkAudience('hivemem', 'agents--1')).toThrow(TypeError);
    expect(parseLinkAudience(42)).toBeUndefined();
    expect(parseLinkAudience('hivemem@')).toBeUndefined();
  });

  it('accepts only canonical https origins', () => {
    for (const origin of [OPS, 'https://ops.example.test:8443', 'https://[2001:db8::1]']) expect(isLinkOrigin(origin), origin).toBe(true);
    for (const origin of ['http://ops.example.test', 'https://OPS.example.test', 'https://ops.example.test/', 'https://ops.example.test:443',
      'https://user@ops.example.test', 'not a url', '', 7, `https://${'a'.repeat(250)}.test`]) expect(isLinkOrigin(origin), String(origin)).toBe(false);
  });
});

describe('keys', () => {
  it('generates an Ed25519 key with a stable ID and fingerprint', () => {
    const key = generateLinkKey();
    expect(isLinkPublicKey(key.publicKey)).toBe(true);
    expect(key.keyId).toMatch(/^[a-f0-9]{64}$/);
    expect(linkKeyId(key.publicKey)).toBe(key.keyId);
    expect(linkPublicKeyOf(key.privateKey)).toBe(key.publicKey);
    expect(linkKeyFingerprint(key.keyId)).toBe(`${key.keyId.slice(0, 4)}:${key.keyId.slice(4, 8)}:${key.keyId.slice(8, 12)}:${key.keyId.slice(12, 16)}`);
    expect(() => linkKeyFingerprint('short')).toThrow(TypeError);
    expect(newLinkNonce()).toMatch(/^[A-Za-z0-9_-]{24}$/);
  });

  it('refuses keys that are not Ed25519', () => {
    const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const x25519 = generateKeyPairSync('x25519');
    expect(() => linkPublicKeyOf(rsa.publicKey)).toThrow(/Ed25519/);
    expect(() => signLinkProof(rsa.privateKey, { purpose: 'rotate', origin: AGENTS, binding: 'agents-1' })).toThrow(/Ed25519 private key/);
    expect(() => signLinkProof(generateLinkKey().privateKey && generateKeyPairSync('ed25519').publicKey, { purpose: 'rotate', origin: AGENTS, binding: 'agents-1' }))
      .toThrow(/Ed25519 private key/);
    // Same length as an Ed25519 SPKI, another algorithm.
    const other = x25519.publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
    expect(other).toHaveLength(60);
    expect(isLinkPublicKey(other)).toBe(false);
    expect(isLinkPublicKey('nope')).toBe(false);
    expect(isLinkPublicKey(undefined)).toBe(false);
    expect(() => linkKeyId(other)).toThrow(TypeError);
  });

  it('fingerprints a certificate as the join token names it', () => {
    const directory = mkdtempSync(join(tmpdir(), 'hive-common-link-'));
    try {
      execFileSync('openssl', ['req', '-x509', '-newkey', 'ed25519', '-nodes', '-days', '1', '-subj', '/CN=link.example.test',
        '-keyout', join(directory, 'key.pem'), '-out', join(directory, 'cert.pem')], { stdio: 'ignore' });
      const pem = readFileSync(join(directory, 'cert.pem'), 'utf8');
      const sha256 = linkCertificateSha256(pem);
      expect(sha256).toMatch(/^[a-f0-9]{64}$/);
      expect(linkCertificateSha256(new X509Certificate(pem).raw)).toBe(sha256);
      expect(() => createLinkJoinToken({ origin: OPS, caSha256: sha256 })).not.toThrow();
    } finally {
      rmSync(directory, { recursive: true, force: true });
    }
    expect(() => linkCertificateSha256('not a certificate')).toThrow();
  });
});

describe('proof of possession', () => {
  const key = generateLinkKey();
  const token = createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 });
  const base = { purpose: 'join' as const, origin: AGENTS, binding: linkJoinTokenSha256(token) };

  it('signs and verifies a join proof', () => {
    const proof = signLinkProof(key.privateKey, base, { now: NOW, nonce: 'n'.repeat(16) });
    expect(proof).toMatchObject({ timestamp: String(NOW), nonce: 'n'.repeat(16) });
    expect(proof.signature).toMatch(/^[A-Za-z0-9_-]{86}$/);
    expect(verifyLinkProof({ ...base, publicKey: key.publicKey, ...proof }, { now: NOW + LINK_MAX_SKEW_MS })).toEqual({ ok: true, keyId: key.keyId });
    expect(linkProofPayload({ ...base, publicKey: key.publicKey, ...proof }).split('\n')).toEqual(
      [LINK_PROOF_PROTOCOL, 'join', key.keyId, AGENTS, base.binding, String(NOW), 'n'.repeat(16)]);
  });

  it('uses the clock and a fresh nonce by default', () => {
    const first = signLinkProof(key.privateKey, base);
    const second = signLinkProof(key.privateKey, base);
    expect(first.nonce).not.toBe(second.nonce);
    expect(verifyLinkProof({ ...base, publicKey: key.publicKey, ...first })).toEqual({ ok: true, keyId: key.keyId });
  });

  it('refuses a proof outside the window, from another key or for another binding', () => {
    const proof = signLinkProof(key.privateKey, base, { now: NOW });
    const input = { ...base, publicKey: key.publicKey, ...proof };
    expect(verifyLinkProof(input, { now: NOW + LINK_MAX_SKEW_MS + 1 })).toEqual({ ok: false, reason: 'skew' });
    expect(verifyLinkProof(input, { now: NOW + 5_000, maxSkewMs: 1_000 })).toEqual({ ok: false, reason: 'skew' });
    expect(verifyLinkProof({ ...input, publicKey: generateLinkKey().publicKey }, { now: NOW })).toEqual({ ok: false, reason: 'signature' });
    expect(verifyLinkProof({ ...input, binding: linkJoinTokenSha256('hjt_other') }, { now: NOW })).toEqual({ ok: false, reason: 'signature' });
  });

  it('never throws on untrusted input', () => {
    const proof = signLinkProof(key.privateKey, base, { now: NOW });
    const input = { ...base, publicKey: key.publicKey, ...proof };
    const bad: Array<Record<string, unknown>> = [
      { purpose: 'enroll' }, { origin: 'http://agents-1.example.test' }, { binding: 'agents-1' }, { binding: 7 }, { publicKey: 'x' },
      { timestamp: '12' }, { timestamp: NOW }, { nonce: 'short' }, { nonce: null }, { signature: 'x' }, { signature: 9 },
    ];
    for (const change of bad) expect(verifyLinkProof({ ...input, ...change } as never, { now: NOW }), JSON.stringify(change)).toEqual({ ok: false, reason: 'malformed' });
    expect(verifyLinkProof({ ...input, purpose: 'rotate', binding: 'agents--1' }, { now: NOW })).toEqual({ ok: false, reason: 'malformed' });
    expect(() => signLinkProof(key.privateKey, { ...base, origin: `${AGENTS}/` })).toThrow(TypeError);
  });
});

describe('signed requests', () => {
  const key = generateLinkKey();
  const body = '{"products":["hivemem"]}';
  const input = { method: 'POST', pathWithQuery: '/installations/self/products?x=1', audience: OPS, serverId: 'agents-1', body };
  const signed = signLinkRequest(key.privateKey, input, { now: NOW });
  const read = (headers: Record<string, string>): LinkRequestHeaderValues => {
    const result = readLinkRequestHeaders(headers);
    if (!result.ok) throw new Error(result.reason);
    return result.value;
  };
  const check = (change: Partial<VerifyLinkRequestInput> = {}, headers = signed) => verifyLinkRequest({
    headers: read(headers), publicKey: key.publicKey, expectedServerId: 'agents-1', audience: OPS, method: 'POST',
    pathWithQuery: input.pathWithQuery, body, now: NOW, ...change,
  });

  it('signs five headers and verifies them', () => {
    expect(Object.keys(signed).sort()).toEqual(Object.values(LINK_HEADERS).sort());
    expect(signed[LINK_HEADERS.keyId]).toBe(key.keyId);
    expect(signed[LINK_HEADERS.serverId]).toBe('agents-1');
    expect(check()).toEqual({ ok: true });
    expect(check({ body: new TextEncoder().encode(body) })).toEqual({ ok: true });
    expect(check({ method: 'post' })).toEqual({ ok: true });
  });

  it('treats an absent body as empty and uses the clock by default', () => {
    const get = { method: 'GET', pathWithQuery: linkPathWithQuery('https://ops.example.test/installations/self?full=1'), audience: OPS, serverId: 'agents-1' };
    expect(get.pathWithQuery).toBe('/installations/self?full=1');
    expect(linkPathWithQuery(new URL('https://ops.example.test/a'))).toBe('/a');
    const headers = read(signLinkRequest(key.privateKey, get));
    const verify = { headers, publicKey: key.publicKey, expectedServerId: 'agents-1', audience: OPS, method: 'GET', pathWithQuery: get.pathWithQuery };
    expect(verifyLinkRequest(verify)).toEqual({ ok: true });
    expect(verifyLinkRequest({ ...verify, body: '' })).toEqual({ ok: true });
    expect(verifyLinkRequest({ ...verify, body: 'x' })).toEqual({ ok: false, reason: 'signature' });
  });

  it('refuses a request for another server, key, audience, path, body or time', () => {
    expect(check({ expectedServerId: 'agents-2' })).toEqual({ ok: false, reason: 'server_mismatch' });
    expect(check({ publicKey: generateLinkKey().publicKey })).toEqual({ ok: false, reason: 'key_mismatch' });
    expect(check({ publicKey: 'not a key' })).toEqual({ ok: false, reason: 'key_mismatch' });
    expect(check({ audience: 'https://ops-2.example.test' })).toEqual({ ok: false, reason: 'signature' });
    expect(check({ pathWithQuery: '/installations/self/products' })).toEqual({ ok: false, reason: 'signature' });
    expect(check({ body: `${body} ` })).toEqual({ ok: false, reason: 'signature' });
    expect(check({ now: NOW - LINK_MAX_SKEW_MS - 1 })).toEqual({ ok: false, reason: 'skew' });
    expect(check({ audience: 'ops' })).toEqual({ ok: false, reason: 'malformed' });
    expect(check({ pathWithQuery: 'installations' })).toEqual({ ok: false, reason: 'malformed' });
    expect(check({ method: 'GET /' })).toEqual({ ok: false, reason: 'malformed' });
    // A key swapped under the same key ID header is still refused.
    const other = generateLinkKey();
    expect(check({ publicKey: other.publicKey }, { ...signed, [LINK_HEADERS.keyId]: other.keyId })).toEqual({ ok: false, reason: 'signature' });
  });

  it('refuses to sign what it could not verify', () => {
    expect(() => signLinkRequest(key.privateKey, { ...input, serverId: 'agents--1' })).toThrow(/server ID/);
    expect(() => signLinkRequest(key.privateKey, { ...input, pathWithQuery: '/a b' })).toThrow(/path/);
    expect(() => signLinkRequest(key.privateKey, { ...input, audience: `${OPS}/` })).toThrow(/audience/);
    expect(() => canonicalLinkRequest({ ...input, timestamp: 'now', nonce: newLinkNonce() })).toThrow(/timestamp/);
    expect(() => canonicalLinkRequest({ ...input, timestamp: String(NOW), nonce: 'x' })).toThrow(/nonce/);
  });

  it('reads headers from any header source and tells missing from malformed', () => {
    expect(readLinkRequestHeaders(new Headers(signed))).toEqual({ ok: true, value: read(signed) });
    expect(readLinkRequestHeaders(name => signed[name])).toEqual({ ok: true, value: read(signed) });
    expect(readLinkRequestHeaders({})).toEqual({ ok: false, reason: 'missing' });
    expect(readLinkRequestHeaders({ authorization: 'Bearer fixture-token' })).toEqual({ ok: false, reason: 'missing' });
    for (const name of Object.values(LINK_HEADERS)) {
      const { [name]: _dropped, ...rest } = signed;
      expect(readLinkRequestHeaders(rest), name).toEqual({ ok: false, reason: 'malformed' });
      expect(readLinkRequestHeaders({ ...signed, [name]: 'x y' }), name).toEqual({ ok: false, reason: 'malformed' });
    }
    expect(readLinkRequestHeaders({ ...signed, [LINK_HEADERS.nonce]: [signed[LINK_HEADERS.nonce] as string, 'second-nonce-value'] })).toEqual({ ok: false, reason: 'malformed' });
  });
});

describe('LinkNonceCache', () => {
  it('accepts a pair once inside the TTL', () => {
    const cache = new LinkNonceCache();
    expect(cache.claim('key-a', 'nonce-1', 1_000)).toBe(true);
    expect(cache.claim('key-a', 'nonce-1', 2_000)).toBe(false);
    expect(cache.claim('key-b', 'nonce-1', 2_000)).toBe(true);
    expect(cache.size).toBe(2);
    // Past the TTL the entry is gone, whether or not a sweep ran in between.
    expect(cache.claim('key-a', 'nonce-1', 1_000 + LINK_NONCE_TTL_MS)).toBe(true);
    expect(cache.claim('key-c', 'nonce-2', 2_000 + LINK_NONCE_TTL_MS + 10_001)).toBe(true);
    expect(cache.size).toBe(2);
  });

  it('refuses new pairs while it is full of live ones', () => {
    const cache = new LinkNonceCache({ ttlMs: 1_000, maxEntries: 2 });
    expect(cache.claim('k', 'a', 0)).toBe(true);
    expect(cache.claim('k', 'b', 0)).toBe(true);
    expect(cache.claim('k', 'c', 500)).toBe(false);
    expect(cache.claim('k', 'c', 1_000)).toBe(true);
    expect(cache.size).toBe(1);
    const short = new LinkNonceCache({ ttlMs: 5 });
    expect(short.claim('k', 'a', 20_000)).toBe(true);
    expect(short.claim('k', 'a', 20_006)).toBe(true);
  });
});

describe('join token', () => {
  it('carries the Ops origin and CA fingerprint, and keeps its secret to itself', () => {
    const token = createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 });
    expect(token).toMatch(/^hjt_1\.[A-Za-z0-9_-]+\.[a-f0-9]{64}\.[A-Za-z0-9_-]{43}$/);
    expect(token.length).toBeLessThan(LINK_JOIN_TOKEN_MAX_LENGTH);
    expect(parseLinkJoinToken(token)).toEqual({ ok: true, value: { version: 1, origin: OPS, caSha256: CA_SHA256 } });
    expect(createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 })).not.toBe(token);
    expect(createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256, secret: new Uint8Array(32) }))
      .toBe(createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256, secret: new Uint8Array(32) }));
    expect(linkJoinTokenSha256(token)).toMatch(/^[a-f0-9]{64}$/);
  });

  it('refuses bad parts and never echoes a refused token', () => {
    expect(() => createLinkJoinToken({ origin: 'http://ops.example.test', caSha256: CA_SHA256 })).toThrow(/origin/);
    expect(() => createLinkJoinToken({ origin: OPS, caSha256: 'AB'.repeat(32) })).toThrow(/caSha256/);
    expect(() => createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256, secret: new Uint8Array(8) })).toThrow(/32 bytes/);
    expect(() => linkJoinTokenSha256('')).toThrow(TypeError);
    const token = createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 });
    const [version, origin, ca, secret] = token.split('.') as [string, string, string, string];
    // A second spelling of the same origin bytes (non-canonical base64url) is refused.
    const withPort = Buffer.from(`${OPS}:8443`).toString('base64url');
    expect(parseLinkJoinToken([version, withPort, ca, secret].join('.')).ok).toBe(true);
    const padded = withPort.replace(/.$/, last => String.fromCharCode(last.charCodeAt(0) + 1));
    expect(Buffer.from(padded, 'base64url').toString()).toBe(`${OPS}:8443`);
    for (const bad of [7, 'mne_x', `${token}x`, `hjt_1.${'A'.repeat(600)}.${ca}.${secret}`, [version, padded, ca, secret].join('.'),
      [version, origin, ca].join('.')]) {
      const result = parseLinkJoinToken(bad);
      expect(result.ok, String(bad).slice(0, 20)).toBe(false);
      if (!result.ok) expect(result.issues.join(' ')).not.toContain(secret);
    }
  });
});

describe('join request', () => {
  const key = generateLinkKey();
  const token = createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 });
  const fields = {
    token, serverId: 'agents-1', origin: AGENTS, products: ['hivemem', 'emberpath'], ca: PEM,
    clientSecretHashes: { hivemem: '11'.repeat(32), emberpath: '22'.repeat(32) },
  };
  const request = createLinkJoinRequest(key.privateKey, fields, { now: NOW });

  it('is built, validated and verified end to end', () => {
    expect(request).toMatchObject({ ...fields, linkProtocol: 1, publicKey: key.publicKey });
    expect(validateLinkJoinRequest(JSON.parse(JSON.stringify(request)), { strict: true })).toEqual({ ok: true, value: request });
    const verified = verifyLinkJoinRequest(JSON.parse(JSON.stringify(request)), { now: NOW });
    expect(verified).toEqual({ ok: true, request, keyId: key.keyId, tokenSha256: linkJoinTokenSha256(token) });
  });

  it('drops unknown fields unless strict', () => {
    const extra = { ...request, note: 'x', proof: { ...request.proof, extra: 1 } };
    expect(validateLinkJoinRequest(extra)).toEqual({ ok: true, value: request });
    const strict = validateLinkJoinRequest(extra, { strict: true });
    expect(strict).toEqual({ ok: false, issues: ['note: unknown field', 'proof.extra: unknown field'] });
  });

  it('refuses a proof made for another token, origin or time', () => {
    const otherToken = createLinkJoinToken({ origin: OPS, caSha256: CA_SHA256 });
    expect(verifyLinkJoinRequest({ ...request, token: otherToken }, { now: NOW })).toMatchObject({ ok: false, reason: 'signature' });
    expect(verifyLinkJoinRequest({ ...request, origin: 'https://agents-2.example.test' }, { now: NOW })).toMatchObject({ ok: false, reason: 'signature' });
    expect(verifyLinkJoinRequest({ ...request, publicKey: generateLinkKey().publicKey }, { now: NOW })).toMatchObject({ ok: false, reason: 'signature' });
    expect(verifyLinkJoinRequest(request, { now: NOW + 61_000 })).toEqual({ ok: false, reason: 'skew', issues: ['proof: skew'] });
    expect(verifyLinkJoinRequest({ ...request, serverId: 'agents--1' })).toMatchObject({ ok: false, reason: 'malformed', issues: ['serverId: expected an installation ID without "--"'] });
  });

  it('names every problem without echoing values', () => {
    expect(validateLinkJoinRequest('x')).toEqual({ ok: false, issues: ['$: expected an object'] });
    const result = validateLinkJoinRequest({
      linkProtocol: 2, token: 'hjt_bad', serverId: 'A', origin: 'http://x.example.test', publicKey: 'k', products: ['hivemem', 'hivemem'],
      ca: 'none', clientSecretHashes: { hivemem: 'secret-value', other: '11'.repeat(32) }, proof: null,
    });
    expect(result.ok).toBe(false);
    if (result.ok) return;
    expect(result.issues).toEqual([
      'linkProtocol: expected 1', 'token: expected a join token (hjt_...)', 'serverId: expected an installation ID without "--"',
      'origin: expected a canonical https origin', 'publicKey: expected a base64 Ed25519 SPKI', 'products: expected 1-32 distinct product IDs',
      'ca: expected PEM certificates', 'clientSecretHashes.hivemem: expected 64 lowercase hex characters', 'proof: expected an object',
    ]);
    expect(result.issues.join(' ')).not.toContain('secret-value');
    const issuesFor = (change: Record<string, unknown>): readonly string[] => {
      const outcome = validateLinkJoinRequest({ ...request, ...change });
      return outcome.ok ? [] : outcome.issues;
    };
    expect(issuesFor({ clientSecretHashes: { hivemem: '11'.repeat(32), hiveskills: '11'.repeat(32) } })).toEqual(['clientSecretHashes.hiveskills: unexpected name']);
    expect(issuesFor({ clientSecretHashes: [] })).toEqual(['clientSecretHashes: expected an object']);
    expect(issuesFor({ products: [] })).toEqual(['products: expected 1-32 distinct product IDs']);
    expect(issuesFor({ ca: 5 })).toEqual(['ca: expected PEM certificates']);
    expect(issuesFor({ proof: { ...request.proof, timestamp: 1 } })).toEqual(['proof.timestamp: expected epoch milliseconds as digits']);
    expect(issuesFor({ proof: { ...request.proof, nonce: 'x' } })).toEqual(['proof.nonce: expected 16-64 base64url characters']);
    expect(issuesFor({ proof: { ...request.proof, signature: 'x' } })).toEqual(['proof.signature: expected a base64url Ed25519 signature']);
    expect(() => createLinkJoinRequest(key.privateKey, { ...fields, products: [] })).toThrow(/Invalid join request: products/);
  });
});

describe('link document', () => {
  const document: LinkDocument = {
    linkProtocol: 1, serverId: 'agents-1', issuer: 'https://ops.example.test/api/iam',
    endpoints: {
      jwks: 'https://ops.example.test/api/iam/.well-known/jwks.json', token: 'https://ops.example.test/api/iam/oauth2/token',
      userinfo: 'https://ops.example.test/api/iam/userinfo', authorization: 'https://ops.example.test/api/iam/oauth2/authorize',
    },
    audiences: { hivemem: 'hivemem@agents-1', emberpath: 'emberpath@agents-1' },
    clientIds: { hivemem: 'hivemem--agents-1', hivexui: 'hivexui-agents--agents-1' },
    registry: { recordId: 'agents-1', url: 'https://ops.example.test/api/registry' },
  };

  it('accepts a document and returns only known fields', () => {
    expect(validateLinkDocument(document, { strict: true })).toEqual({ ok: true, value: document });
    expect(validateLinkDocument({ ...document, later: true, registry: { ...document.registry, later: 1 } })).toEqual({ ok: true, value: document });
    expect(validateLinkDocument({ ...document, later: true, registry: { recordId: 'r1', later: 1 } }, { strict: true }))
      .toEqual({ ok: false, issues: ['later: unknown field', 'registry.later: unknown field'] });
    const { url: _url, ...registry } = document.registry;
    expect(validateLinkDocument({ ...document, registry })).toEqual({ ok: true, value: { ...document, registry } });
  });

  it('keeps map entries as own properties only', () => {
    const result = validateLinkDocument({ ...document, clientIds: { constructor: 'client-1' } });
    expect(result.ok && Object.keys(result.value.clientIds)).toEqual(['constructor']);
    const polluted = validateLinkDocument({ ...document, clientIds: JSON.parse('{"__proto__":"client-1"}') as unknown });
    expect(polluted).toEqual({ ok: false, issues: ['clientIds.__proto__: unexpected name'] });
  });

  it('refuses a document it may misread', () => {
    const issues = (change: Record<string, unknown>): readonly string[] => {
      const result = validateLinkDocument({ ...document, ...change });
      return result.ok ? [] : result.issues;
    };
    expect(validateLinkDocument(null)).toEqual({ ok: false, issues: ['$: expected an object'] });
    expect(issues({ linkProtocol: 2 })).toEqual(['linkProtocol: expected 1']);
    expect(issues({ serverId: 'agents--1' })).toContain('serverId: expected an installation ID without "--"');
    expect(issues({ issuer: 'http://ops.example.test' })).toEqual(['issuer: expected an https URL']);
    expect(issues({ issuer: 7 })).toEqual(['issuer: expected an https URL']);
    expect(issues({ endpoints: { ...document.endpoints, token: 'ftp://ops.example.test' } })).toEqual(['endpoints.token: expected an https URL']);
    expect(issues({ endpoints: { jwks: document.endpoints['jwks'] } })).toEqual(['endpoints.token: required', 'endpoints.userinfo: required']);
    expect(issues({ endpoints: 'x' })).toEqual(['endpoints: expected an object']);
    expect(issues({ endpoints: { ...document.endpoints, 'Bad Name': 'https://ops.example.test' } })).toEqual(['endpoints.Bad Name: unexpected name']);
    // An audience for another server or another product is the mistake this check exists for.
    expect(issues({ audiences: { hivemem: 'hivemem@agents-2' } })).toEqual(['audiences.hivemem: expected <product>@<serverId> for this product and server']);
    expect(issues({ audiences: { hivemem: 'emberpath@agents-1' } })).toHaveLength(1);
    expect(issues({ audiences: { hivemem: 'hivemem' } })).toHaveLength(1);
    expect(issues({ clientIds: { hivemem: 'has space' } })).toEqual(['clientIds.hivemem: expected a client ID']);
    expect(issues({ registry: 'agents-1' })).toEqual(['registry: expected an object']);
    expect(issues({ registry: { recordId: '' } })).toEqual(['registry.recordId: expected a record ID']);
    expect(issues({ registry: { recordId: 'r1', url: 'http://ops.example.test' } })).toEqual(['registry.url: expected an https URL']);
  });
});

describe('createInstallationDirectory', () => {
  const BASE = 'https://ops.example.test/api/iam';
  const one = {
    id: 'agents-1', kind: 'agents', status: 'active', origin: AGENTS, products: ['hivemem', 'emberpath'], keyId: 'cd'.repeat(32), ca: PEM,
    linkProtocol: 1, registryRecordId: 'agents-1', createdAt: '2026-01-01T00:00:00Z', updatedAt: '2026-01-01T00:00:01Z',
  };
  const two = { id: 'agents-2', status: 'pending', origin: 'https://agents-2.example.test', products: [] };
  const json = (body: unknown, status = 200, headers: Record<string, string> = {}) => new Response(JSON.stringify(body), { status, headers });
  function directory(routes: Parameters<typeof stubFetch>[0], options: Partial<Parameters<typeof createInstallationDirectory>[0]> = {}) {
    const stub = stubFetch(routes);
    return { stub, directory: createInstallationDirectory({ baseUrl: `${BASE}/`, token: 'fixture-token', fetch: stub.fetch, ...options }) };
  }

  it('checks its configuration', () => {
    const make = (options: Record<string, unknown>) => () => createInstallationDirectory({ baseUrl: BASE, token: 'fixture-token', ...options } as never);
    expect(make({ baseUrl: 'http://ops.example.test' })).toThrow(/https/);
    expect(make({ baseUrl: `${BASE}?x=1` })).toThrow(/query/);
    expect(make({ baseUrl: 'http://127.0.0.1:8080', allowInsecureLoopback: true })).not.toThrow();
    expect(make({ token: 'two words' })).toThrow(/single bearer/);
    expect(make({ token: undefined })).toThrow(/single bearer/);
    expect(make({ timeoutMs: 0 })).toThrow(RangeError);
    expect(make({ maxResponseBytes: -1 })).toThrow(RangeError);
    expect(make({ maxPages: 0 })).toThrow(RangeError);
    expect(make({ ca: PEM })).not.toThrow();
    expect(make({})).not.toThrow();
  });

  it('lists installations with a bearer token, no redirects and extra headers', async () => {
    const { directory: client, stub } = directory({ [`${BASE}/installations`]: () => json({ data: [one, two], nextCursor: null }) },
      { token: async () => 'fixture-service-token', headers: () => ({ 'x-request-id': 'r1', authorization: 'Bearer wrong' }) });
    expect(await client.list()).toEqual([one, two]);
    const init = stub.calls[0]?.init;
    expect(init?.redirect).toBe('error');
    expect(init?.headers).toEqual({ accept: 'application/json', 'x-request-id': 'r1', authorization: 'Bearer fixture-service-token' });
  });

  it('follows pages and applies the status filter itself as well', async () => {
    const { directory: client, stub } = directory({
      [`${BASE}/installations?status=active`]: () => json({ data: [one, two], nextCursor: 'c 1' }),
      [`${BASE}/installations?status=active&cursor=c+1`]: () => json({ data: [{ ...one, id: 'agents-3' }] }),
    });
    expect((await client.list({ status: 'active' })).map(item => item.id)).toEqual(['agents-1', 'agents-3']);
    expect(stub.calls).toHaveLength(2);
    await expect(client.list({ status: 'Active!' })).rejects.toThrow(TypeError);
  });

  it('stops after maxPages', async () => {
    const { directory: client, stub } = directory({
      [`${BASE}/installations`]: () => json({ data: [], nextCursor: 'again' }),
      [`${BASE}/installations?cursor=again`]: () => json({ data: [], nextCursor: 'again' }),
    }, { maxPages: 3 });
    await expect(client.list()).rejects.toMatchObject({ code: 'invalid_directory_response', status: 502 });
    expect(stub.calls).toHaveLength(3);
  });

  it('keeps well-formed optional fields only', async () => {
    const messy = { ...two, kind: 'Agents!', keyId: 'short', ca: 'none', linkProtocol: 0, registryRecordId: '', createdAt: 'yesterday', updatedAt: 5, secret: 'x' };
    const { directory: client } = directory({ [`${BASE}/installations`]: () => json({ data: [messy], nextCursor: null }) });
    expect(await client.list()).toEqual([two]);
  });

  it('refuses malformed answers', async () => {
    const answers: Array<() => Response> = [
      () => json({ installations: [] }),
      () => json([one]),
      () => new Response('not json'),
      () => json({ data: [one], nextCursor: '' }),
      () => json({ data: [one], nextCursor: 5 }),
      () => json({ data: ['agents-1'] }),
      () => json({ data: [{ ...one, id: 'agents--1' }] }),
      () => json({ data: [{ ...one, status: 'Not A Status' }] }),
      () => json({ data: [{ ...one, status: 5 }] }),
      () => json({ data: [{ ...one, origin: 'http://agents-1.example.test' }] }),
      () => json({ data: [{ ...one, origin: 'nope' }] }),
      () => json({ data: [{ ...one, products: ['Bad Product'] }] }),
      () => json({ data: [{ ...one, products: 'hivemem' }] }),
      () => json({ data: [one], nextCursor: null, padding: 'x'.repeat(4096) }),
    ];
    for (const answer of answers) {
      const { directory: client } = directory({ [`${BASE}/installations`]: answer }, { maxResponseBytes: 2048 });
      await expect(client.list()).rejects.toMatchObject({ code: 'invalid_directory_response', status: 502 });
    }
  });

  it('keeps the suite error of an error status', async () => {
    const { directory: client } = directory({
      [`${BASE}/installations`]: () => json({ error: { code: 'forbidden', message: 'No access' } }, 403, { 'x-request-id': 'r-9' }),
    });
    const error = await client.list().catch((caught: unknown) => caught);
    expect(error).toBeInstanceOf(HiveError);
    expect(error).toMatchObject({ code: 'forbidden', status: 403, requestId: 'r-9' });
    const big = directory({ [`${BASE}/installations`]: () => new Response('x'.repeat(4096), { status: 500 }) }, { maxResponseBytes: 16 });
    await expect(big.directory.list()).rejects.toMatchObject({ status: 500 });
    const plain = directory({ [`${BASE}/installations`]: () => new Response('', { status: 503 }) });
    await expect(plain.directory.list()).rejects.toMatchObject({ status: 503 });
  });

  it('passes transport failures through and refuses a bad token from the provider', async () => {
    const failing = createInstallationDirectory({ baseUrl: BASE, token: 'fixture-token', fetch: (async () => { throw new Error('offline'); }) as typeof fetch });
    await expect(failing.list()).rejects.toThrow('offline');
    const broken = new Response(new ReadableStream<Uint8Array>({ start(controller) { controller.error(new Error('reset')); } }));
    const reset = directory({ [`${BASE}/installations`]: () => broken });
    await expect(reset.directory.list()).rejects.toThrow('reset');
    const { directory: client, stub } = directory({}, { token: () => 'two words' });
    await expect(client.list()).rejects.toThrow(/single bearer/);
    expect(stub.calls).toHaveLength(0);
  });
});
