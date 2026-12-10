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
const joinTokenSha256 = sha256(joinToken);

// Canonical JSON, written out here on its own: sorted keys, no whitespace, integers only.
function canonicalJson(value) {
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(',')}]`;
  if (value !== null && typeof value === 'object') {
    return `{${Object.keys(value).sort().map(key => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(',')}}`;
  }
  return JSON.stringify(value);
}

// A join request without its proof. `ca` is a placeholder, not a certificate: these vectors check
// the canonical text and its digest, not the validation of a join request.
const joinBody = {
  linkProtocol: 1,
  token: joinToken,
  serverId: SERVER_ID,
  origin: AGENTS_ORIGIN,
  publicKey,
  products: ['hivemem', 'emberpath'],
  ca: '-----BEGIN CERTIFICATE-----\n(placeholder)\n-----END CERTIFICATE-----\n',
  clientSecretHashes: { hivemem: sha256('link vector client secret hivemem'), emberpath: sha256('link vector client secret emberpath') },
};
const joinRequestSha256 = sha256(canonicalJson(joinBody));
const rotateBody = { serverId: SERVER_ID, publicKey: otherPublicKey };
const canonical = (name, description, value) => ({ name, description, value, canonical: canonicalJson(value), sha256: sha256(canonicalJson(value)) });
// Secret scanners flag a long string under the name `token`, so the join-request vector leaves
// `token` out of `value` and names the `joinTokens` entry to put there (`joinToken`).
const { token: _token, ...joinBodyWithoutToken } = joinBody;
const canonicalJsonVectors = [
  { ...canonical('join-request', 'A join request without its proof: what a join proof is bound to', joinBody), value: joinBodyWithoutToken, joinToken: 'valid' },
  canonical('rotate-request', 'A small body: keys are sorted', rotateBody),
  canonical('nested', 'Nested objects are sorted too; arrays keep their order', { b: [3, 1, 2], a: { z: null, y: true, x: 'text' } }),
  canonical('escapes', 'Strings are escaped as JSON.stringify writes them', { text: 'line\nbreak "quoted" \\ \u00e9 \u0001' }),
  canonical('empty', 'An empty object', {}),
];

function proof(name, description, expect, fields = {}, change = {}) {
  const signed = { purpose: 'join', publicKey, serverId: SERVER_ID, origin: AGENTS_ORIGIN, requestSha256: joinRequestSha256, timestamp: String(NOW), nonce: nonce(name), ...fields };
  const payload = [PROOF_PROTOCOL, signed.purpose, sha256(Buffer.from(signed.publicKey, 'base64')), signed.serverId, signed.origin, signed.requestSha256,
    signed.timestamp, signed.nonce].join('\n');
  const signature = signText(change.key ?? trusted.privateKey, payload);
  // `payload` is the text that was signed; `input` is what the verifier is given.
  return { name, description, payload, input: { ...signed, signature, ...change.present }, expect };
}

// One of the three other base64 spellings of the same key bytes: the last character before the
// padding carries two unused bits.
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const respelled = `${publicKey.slice(0, 58)}${ALPHABET[ALPHABET.indexOf(publicKey[58]) + 1]}=`;
if (!Buffer.from(respelled, 'base64').equals(Buffer.from(publicKey, 'base64'))) throw new Error('The respelled key must decode to the same bytes');

const rotate = { purpose: 'rotate', requestSha256: sha256(canonicalJson(rotateBody)) };
const proofs = [
  proof('valid-join', 'A join proof bound to the server ID and the SHA-256 of the canonical join request', { ok: true, keyId }),
  proof('valid-rotate', 'A rotation proof bound to the canonical rotation request', { ok: true, keyId }, rotate),
  proof('stale', 'Signed 60.001 seconds before the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW - 60_001) }),
  proof('from-the-future', 'Signed 60.001 seconds after the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW + 60_001) }),
  proof('at-the-skew-limit', 'Signed exactly 60 seconds before the clock', { ok: true, keyId }, { timestamp: String(NOW - 60_000) }),
  proof('at-the-future-skew-limit', 'Signed exactly 60 seconds after the clock', { ok: true, keyId }, { timestamp: String(NOW + 60_000) }),
  proof('wrong-key', 'Signed with another key than the one presented', { ok: false, reason: 'signature' }, {}, { key: other.privateKey }),
  proof('other-request', 'Signed for one request, presented with another (a changed product list, CA, secret hash or token)', { ok: false, reason: 'signature' }, {},
    { present: { requestSha256: sha256(canonicalJson({ ...joinBody, products: ['hivemem'] })) } }),
  proof('other-server', 'Signed for one server ID, presented for another', { ok: false, reason: 'signature' }, {}, { present: { serverId: 'agents-2' } }),
  proof('other-origin', 'Signed for one origin, presented for another', { ok: false, reason: 'signature' }, {}, { present: { origin: 'https://agents-2.example.test' } }),
  proof('other-nonce', 'The nonce was changed after signing', { ok: false, reason: 'signature' }, {}, { present: { nonce: nonce('changed') } }),
  proof('rotate-as-join', 'A rotation proof presented as a join proof', { ok: false, reason: 'signature' }, rotate, { present: { purpose: 'join' } }),
  proof('origin-not-canonical', 'The origin has a trailing slash', { ok: false, reason: 'malformed' }, {}, { present: { origin: `${AGENTS_ORIGIN}/` } }),
  proof('key-not-canonical', 'The same key bytes in another base64 spelling', { ok: false, reason: 'malformed' }, {}, { present: { publicKey: respelled } }),
  proof('server-id-trailing-dash', 'The server ID ends in a dash', { ok: false, reason: 'malformed' }, {}, { present: { serverId: 'agents-' } }),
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
  request('stale', 'Signed 60.001 seconds before the clock', { ok: false, reason: 'skew' }, { timestamp: String(NOW - 60_001) }),
  request('at-the-future-skew-limit', 'Signed exactly 60 seconds after the clock: accepted, and its nonce is remembered until 60 seconds past its timestamp', { ok: true }, { timestamp: String(NOW + 60_000) }),
];

const b64 = text => Buffer.from(text).toString('base64url');
// The field is `value`, not `token`: secret scanners flag any long string under a name like `token`.
const joinTokens = [
  { name: 'valid', value: joinToken, expect: { ok: true, origin: OPS_ORIGIN, caSha256, sha256: joinTokenSha256 } },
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
    invalid: ['agents--1', 'agents-', 'a-', 'Agents-1', '1-agents', '-agents', 'agents_1', '', 'a'.repeat(49)],
  },
  audiences: [
    { value: 'hivemem@agents-1', product: 'hivemem', serverId: 'agents-1' },
    { value: 'hive-skills@home', product: 'hive-skills', serverId: 'home' },
    { value: 'hivemem', product: null, serverId: null },
    { value: 'hivemem@agents--1', product: null, serverId: null },
    { value: 'hivemem@agents-', product: null, serverId: null },
    { value: '@agents-1', product: null, serverId: null },
    { value: 'hivemem@agents-1@agents-2', product: null, serverId: null },
  ],
  joinTokens,
  canonicalJson: canonicalJsonVectors,
  proofs,
  requests,
};

mkdirSync(out, { recursive: true });
writeFileSync(resolve(out, 'vectors.json'), `${JSON.stringify(vectors, null, 2)}\n`);
console.log(`Wrote ${canonicalJsonVectors.length} canonical JSON texts, ${proofs.length} proofs, ${requests.length} requests and ${joinTokens.length} join tokens to ${out}`);
