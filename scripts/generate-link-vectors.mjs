#!/usr/bin/env node
// Regenerates test-vectors/link/vectors.json: signed join proofs and signed link requests with
// the outcome every implementation of the suite v4 link must produce.
//
// The signed texts are built here by hand, not with the package's own code, so the vectors check
// the package instead of repeating it. Keys are generated in memory for each run and discarded;
// only public keys and signatures are written. Everything is evaluated at the fixed time in
// `now`. Regenerating replaces every key and signature, so commit the result as one change and
// note it in the changelog.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(root, 'test-vectors/link');

const PROOF_PROTOCOL = 'hive.link-proof.v1';
const REQUEST_PROTOCOL = 'hive.link-request.v1';
const NOW = Date.UTC(2026, 0, 1, 0, 0, 0); // 2026-01-01T00:00:00Z
const OPS_ORIGIN = 'https://ops.example.test';
const AGENTS_ORIGIN = 'https://agents-1.example.test';
const SERVER_ID = 'agents-1';

const sha256 = data => createHash('sha256').update(data).digest('hex');
const spki = key => key.export({ format: 'der', type: 'spki' }).toString('base64');
const signText = (key, text) => sign(null, Buffer.from(text, 'utf8'), key).toString('base64url');
// Fixed nonces: synthetic, and the same on every run so only keys and signatures change.
const nonce = label => sha256(`link vector nonce ${label}`).slice(0, 24);

const trusted = generateKeyPairSync('ed25519');
const other = generateKeyPairSync('ed25519');
const publicKey = spki(trusted.publicKey);
const otherPublicKey = spki(other.publicKey);
const keyId = sha256(Buffer.from(publicKey, 'base64'));

// A synthetic join token: the CA fingerprint and the secret are hashes of fixed text.
const caSha256 = sha256('link vector certificate authority');
const secret = createHash('sha256').update('link vector join token secret').digest().toString('base64url');
const joinToken = `hjt_1.${Buffer.from(OPS_ORIGIN).toString('base64url')}.${caSha256}.${secret}`;
const joinBinding = sha256(joinToken);

function proof(name, description, expect, fields = {}, change = {}) {
  const signed = { purpose: 'join', publicKey, origin: AGENTS_ORIGIN, binding: joinBinding, timestamp: String(NOW), nonce: nonce(name), ...fields };
  const payload = [PROOF_PROTOCOL, signed.purpose, sha256(Buffer.from(signed.publicKey, 'base64')), signed.origin, signed.binding, signed.timestamp, signed.nonce].join('\n');
  const signature = signText(change.key ?? trusted.privateKey, payload);
  // `payload` is the text that was signed; `input` is what the verifier is given.
  return { name, description, payload, input: { ...signed, signature, ...change.present }, expect };
}

const proofs = [
  proof('valid-join', 'A join proof bound to the SHA-256 of the join token', { ok: true, keyId }),
  proof('valid-rotate', 'A rotation proof bound to the server ID', { ok: true, keyId }, { purpose: 'rotate', binding: SERVER_ID }),
  proof('stale', 'Signed 61 seconds before the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW - 61_000) }),
  proof('from-the-future', 'Signed 61 seconds after the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW + 61_000) }),
  proof('at-the-skew-limit', 'Signed exactly 60 seconds before the clock', { ok: true, keyId }, { timestamp: String(NOW - 60_000) }),
  proof('wrong-key', 'Signed with another key than the one presented', { ok: false, reason: 'signature' }, {}, { key: other.privateKey }),
  proof('other-token', 'Signed for one join token, presented with another', { ok: false, reason: 'signature' }, {}, { present: { binding: sha256('another join token') } }),
  proof('other-origin', 'Signed for one origin, presented for another', { ok: false, reason: 'signature' }, {}, { present: { origin: 'https://agents-2.example.test' } }),
  proof('other-nonce', 'The nonce was changed after signing', { ok: false, reason: 'signature' }, {}, { present: { nonce: nonce('changed') } }),
  proof('join-as-rotate', 'A rotation proof presented as a join proof', { ok: false, reason: 'malformed' }, { purpose: 'rotate', binding: SERVER_ID }, { present: { purpose: 'join' } }),
  proof('origin-not-canonical', 'The origin has a trailing slash', { ok: false, reason: 'malformed' }, {}, { present: { origin: `${AGENTS_ORIGIN}/` } }),
  proof('short-signature', 'The signature is cut short', { ok: false, reason: 'malformed' }, {}, { present: { signature: 'AAAA' } }),
];

function request(name, description, expect, fields = {}, change = {}) {
  const signed = { method: 'GET', pathWithQuery: '/installations/self', audience: OPS_ORIGIN, serverId: SERVER_ID, timestamp: String(NOW), nonce: nonce(name), body: '', ...fields };
  const canonical = [REQUEST_PROTOCOL, signed.method.toUpperCase(), signed.pathWithQuery, signed.audience, signed.serverId, signed.timestamp, signed.nonce, sha256(signed.body)].join('\n');
  const headers = {
    'x-hive-link-server': signed.serverId,
    'x-hive-link-key-id': keyId,
    'x-hive-link-timestamp': signed.timestamp,
    'x-hive-link-nonce': signed.nonce,
    'x-hive-link-signature': signText(trusted.privateKey, canonical),
  };
  // `canonical` is the text that was signed; `input` is what the verifier is given.
  return {
    name, description, canonical,
    input: { method: signed.method, pathWithQuery: signed.pathWithQuery, audience: signed.audience, expectedServerId: signed.serverId, publicKey, body: signed.body, headers, ...change },
    expect,
  };
}

const body = JSON.stringify({ products: ['hivemem', 'emberpath'] });
const requests = [
  request('valid-get', 'A request without a body', { ok: true }),
  request('valid-post', 'A request with a JSON body and a query', { ok: true }, { method: 'POST', pathWithQuery: '/installations/self/products?dry-run=true', body }),
  request('lowercase-method', 'The method is signed in upper case whatever its spelling', { ok: true }, { method: 'post', body }, { method: 'POST' }),
  request('other-ops-server', 'Signed for one Ops origin, received by another', { ok: false, reason: 'signature' }, {}, { audience: 'https://ops-2.example.test' }),
  request('other-path', 'Signed for one path, sent to another', { ok: false, reason: 'signature' }, {}, { pathWithQuery: '/installations/self/key' }),
  request('other-method', 'Signed as GET, sent as DELETE', { ok: false, reason: 'signature' }, {}, { method: 'DELETE' }),
  request('changed-body', 'The body was changed after signing', { ok: false, reason: 'signature' }, { method: 'POST', body }, { body: `${body} ` }),
  request('other-server', 'The key belongs to another server than the one named', { ok: false, reason: 'server_mismatch' }, {}, { expectedServerId: 'agents-2' }),
  request('other-key', 'The verifier holds another key for this server', { ok: false, reason: 'key_mismatch' }, {}, { publicKey: otherPublicKey }),
  request('stale', 'Signed 61 seconds before the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW - 61_000) }),
];

const b64 = text => Buffer.from(text).toString('base64url');
// The field is `value`, not `token`: secret scanners flag any long string under a name like `token`.
const joinTokens = [
  { name: 'valid', value: joinToken, expect: { ok: true, origin: OPS_ORIGIN, caSha256, sha256: joinBinding } },
  { name: 'valid-with-port', value: `hjt_1.${b64('https://ops.example.test:8443')}.${caSha256}.${secret}`, expect: { ok: true, origin: 'https://ops.example.test:8443', caSha256 } },
  { name: 'wrong-prefix', value: joinToken.replace('hjt_', 'mne_'), expect: { ok: false } },
  { name: 'unknown-version', value: joinToken.replace('hjt_1.', 'hjt_2.'), expect: { ok: false } },
  { name: 'http-origin', value: `hjt_1.${b64('http://ops.example.test')}.${caSha256}.${secret}`, expect: { ok: false } },
  { name: 'origin-with-path', value: `hjt_1.${b64('https://ops.example.test/join')}.${caSha256}.${secret}`, expect: { ok: false } },
  { name: 'uppercase-fingerprint', value: `hjt_1.${b64(OPS_ORIGIN)}.${caSha256.toUpperCase()}.${secret}`, expect: { ok: false } },
  { name: 'short-secret', value: `hjt_1.${b64(OPS_ORIGIN)}.${caSha256}.${secret.slice(0, 20)}`, expect: { ok: false } },
];

const vectors = {
  schema: 1,
  linkProtocol: 1,
  proofProtocol: PROOF_PROTOCOL,
  requestProtocol: REQUEST_PROTOCOL,
  now: new Date(NOW).toISOString(),
  publicKey,
  keyId,
  serverIds: {
    valid: ['agents-1', 'home', 'a', 'lab-agents-east-2'],
    invalid: ['agents--1', 'Agents-1', '1-agents', '-agents', 'agents_1', '', 'a'.repeat(49)],
  },
  audiences: [
    { value: 'hivemem@agents-1', product: 'hivemem', serverId: 'agents-1' },
    { value: 'hive-skills@home', product: 'hive-skills', serverId: 'home' },
    { value: 'hivemem', product: null, serverId: null },
    { value: 'hivemem@agents--1', product: null, serverId: null },
    { value: '@agents-1', product: null, serverId: null },
    { value: 'hivemem@agents-1@agents-2', product: null, serverId: null },
  ],
  joinTokens,
  proofs,
  requests,
};

mkdirSync(out, { recursive: true });
writeFileSync(resolve(out, 'vectors.json'), `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`Wrote ${proofs.length} proofs, ${requests.length} requests and ${joinTokens.length} join tokens to ${out}`);
