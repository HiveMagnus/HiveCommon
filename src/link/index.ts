/**
 * The link between an Agent server and the Ops server (suite v4).
 *
 * An Agent server holds an Ed25519 link key. It joins by sending its public key with a proof of
 * possession that is bound to a one-time join token, and afterwards signs its self-service
 * requests to the Ops identity service with the same key. This module holds what both sides
 * share: the signed texts, the join token format, validators for the join request and the link
 * document, and a client for the list of linked installations.
 *
 * A proof signs
 *
 *   hive.link-proof.v1 \n purpose \n keyId \n serverId \n origin \n requestSha256 \n timestamp \n nonce
 *
 * where `requestSha256` is the SHA-256 of the canonical JSON of the request the proof travels
 * in, without the proof itself: a proof holds for that one request and nothing else.
 *
 * and a request signs
 *
 *   hive.link-request.v1 \n METHOD \n path?query \n audience \n serverId \n timestamp \n nonce \n sha256(body)
 *
 * Verification never throws on untrusted input and never says more than a stable reason. Replay
 * protection is separate: claim the nonce and timestamp in a `LinkNonceCache` (or a shared store)
 * after a request verifies. Uses `node:crypto`; reads no environment.
 */
import {
  createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, timingSafeEqual, verify, X509Certificate,
  type KeyObject,
} from 'node:crypto';
import {
  isProductId, isServerId, LINK_HEADERS, LINK_JOIN_TOKEN_PREFIX, LINK_MAX_SKEW_MS, LINK_PROOF_PROTOCOL,
  LINK_PROOF_PURPOSES, LINK_PROTOCOL_VERSION, LINK_REQUEST_PROTOCOL, readHeader,
  type HeaderSource, type LinkProofPurpose, type ValidationResult,
} from '../contracts/index.js';
import { endpointProblem } from '../oathweave/endpoint.js';
import { isLinkCa } from './pem.js';

export {
  formatLinkAudience, INSTALLATION_ID_PATTERN, INSTALLATION_KINDS, isInstallationId, isServerId, LINK_HEADERS,
  LINK_JOIN_TOKEN_PREFIX, LINK_MAX_SKEW_MS, LINK_NONCE_TTL_MS, LINK_PROOF_PROTOCOL, LINK_PROOF_PURPOSES,
  LINK_PROTOCOL_VERSION, LINK_REQUEST_PROTOCOL, parseLinkAudience, SERVER_ID_PATTERN,
  type InstallationKind, type LinkProofPurpose,
} from '../contracts/index.js';
export {
  createInstallationDirectory, LINKED_INSTALLATION_STATUSES,
  type InstallationDirectory, type InstallationDirectoryOptions, type LinkedInstallation, type LinkedInstallationStatus,
} from './directory.js';
export { isLinkCa, LINK_CA_MAX_CERTIFICATES, LINK_CA_MAX_LENGTH } from './pem.js';

const SHA256_HEX = /^[a-f0-9]{64}$/;
const NONCE = /^[A-Za-z0-9_-]{16,64}$/;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/;
const TIMESTAMP = /^[1-9][0-9]{12,13}$/;
const SPKI_BASE64 = /^[A-Za-z0-9+/]{59}=$/;
// DER prefix of an Ed25519 SubjectPublicKeyInfo; the 32 key bytes follow.
const ED25519_SPKI_PREFIX = Buffer.from('302a300506032b6570032100', 'hex');
const JOIN_TOKEN = /^hjt_1\.([A-Za-z0-9_-]{1,344})\.([a-f0-9]{64})\.([A-Za-z0-9_-]{43})$/;
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const ENDPOINT_NAME = /^[a-z][a-z0-9_-]{0,47}$/;

/** Longest accepted join token. A real one is under 200 characters. */
export const LINK_JOIN_TOKEN_MAX_LENGTH = 512;
/** Most products one join request names. */
export const LINK_MAX_PRODUCTS = 32;
/** The endpoints every link document names. It may name more. */
export const LINK_REQUIRED_ENDPOINTS = ['jwks', 'token', 'userinfo'] as const;

/** Why a proof or a signed request was refused. */
export type LinkAuthFailure = 'malformed' | 'skew' | 'signature' | 'server_mismatch' | 'key_mismatch';

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function sha256Hex(data: string | Uint8Array): string {
  return createHash('sha256').update(data).digest('hex');
}

/** Constant-time comparison of two strings of any length. */
function sameText(a: string, b: string): boolean {
  return timingSafeEqual(createHash('sha256').update(a).digest(), createHash('sha256').update(b).digest());
}

// ---------------------------------------------------------------------------------------
// Keys

function publicKeyFromSpki(publicKey: unknown): KeyObject {
  if (typeof publicKey !== 'string' || !SPKI_BASE64.test(publicKey)) throw new TypeError('A link public key is a base64 Ed25519 SPKI');
  const der = Buffer.from(publicKey, 'base64');
  // One spelling only: base64 leaves unused bits in the last character, and a key ID or a signed
  // request body must not depend on how the same key was written.
  if (der.toString('base64') !== publicKey) throw new TypeError('A link public key must be canonical base64');
  if (!der.subarray(0, 12).equals(ED25519_SPKI_PREFIX)) throw new TypeError('A link public key must be Ed25519');
  return createPublicKey({ key: der, format: 'der', type: 'spki' });
}

function signingKey(privateKey: KeyObject): KeyObject {
  if (privateKey?.type !== 'private' || privateKey.asymmetricKeyType !== 'ed25519') throw new TypeError('A link key must be an Ed25519 private key');
  return privateKey;
}

/** True for a base64 SPKI DER Ed25519 public key, the form a link key travels in. */
export function isLinkPublicKey(value: unknown): value is string {
  try {
    publicKeyFromSpki(value);
    return true;
  } catch {
    return false;
  }
}

/** The public half of a link key (private or public `KeyObject`) as base64 SPKI DER. */
export function linkPublicKeyOf(key: KeyObject): string {
  const publicKey = key.type === 'private' ? createPublicKey(key) : key;
  if (publicKey.asymmetricKeyType !== 'ed25519') throw new TypeError('A link key must be Ed25519');
  return publicKey.export({ format: 'der', type: 'spki' }).toString('base64');
}

/** The key ID: the SHA-256 of the SPKI DER, lowercase hex. Throws a TypeError for anything but a link public key. */
export function linkKeyId(publicKey: string): string {
  publicKeyFromSpki(publicKey);
  return sha256Hex(Buffer.from(publicKey, 'base64'));
}

/** A short form of a key ID for people to compare: its first 16 hex characters in groups of four. */
export function linkKeyFingerprint(keyId: string): string {
  if (typeof keyId !== 'string' || !SHA256_HEX.test(keyId)) throw new TypeError('A link key ID is 64 lowercase hex characters');
  return (keyId.slice(0, 16).match(/.{4}/g) as string[]).join(':');
}

/** A new link key. The private key never leaves the Agent server; store it as PKCS#8 with `privateKey.export()`. */
export function generateLinkKey(): { readonly privateKey: KeyObject; readonly publicKey: string; readonly keyId: string } {
  const pair = generateKeyPairSync('ed25519');
  const publicKey = linkPublicKeyOf(pair.publicKey);
  return { privateKey: pair.privateKey, publicKey, keyId: linkKeyId(publicKey) };
}

/** A new nonce for a proof or a signed request. */
export function newLinkNonce(): string {
  return randomBytes(18).toString('base64url');
}

/**
 * True for a canonical https origin (`https://agents.example.com`, `https://ops.example.com:8443`):
 * lowercase, no path, no default port, no credentials. Both sides sign origins, so only the one
 * spelling is accepted.
 */
export function isLinkOrigin(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 255) return false;
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.origin === value;
  } catch {
    return false;
  }
}

/** The SHA-256 of one certificate (PEM or DER), lowercase hex: how a join token names the Ops CA. */
export function linkCertificateSha256(certificate: string | Uint8Array): string {
  return new X509Certificate(certificate).fingerprint256.replace(/:/g, '').toLowerCase();
}

/**
 * Canonical JSON: object keys sorted by code unit, no whitespace, strings as `JSON.stringify`
 * writes them. Only strings, safe integers, booleans, null, arrays and plain objects are
 * accepted, so the same value has one text on both sides. Throws a TypeError for anything else.
 */
export function linkCanonicalJson(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number') {
    if (!Number.isSafeInteger(value)) throw new TypeError('Canonical JSON holds integers only');
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(linkCanonicalJson).join(',')}]`;
  if (typeof value === 'object' && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null)) {
    const record = value as Record<string, unknown>;
    return `{${Object.keys(record).sort().map(key => `${JSON.stringify(key)}:${linkCanonicalJson(record[key])}`).join(',')}}`;
  }
  throw new TypeError('Canonical JSON holds strings, integers, booleans, null, arrays and plain objects only');
}

/**
 * What a proof is bound to: the SHA-256 (lowercase hex) of the canonical JSON of a request body
 * without its `proof` field. Throws a TypeError when the body is not a plain object of
 * canonical JSON values.
 */
export function linkRequestBodySha256(body: Readonly<Record<string, unknown>>): string {
  if (!isRecord(body)) throw new TypeError('A link request body is an object');
  const { proof: _proof, ...rest } = body;
  return sha256Hex(linkCanonicalJson(rest));
}

// ---------------------------------------------------------------------------------------
// Proof of possession

export interface LinkProofInput {
  readonly purpose: LinkProofPurpose;
  /** Base64 SPKI of the key being bound; the proof is signed with its private key. */
  readonly publicKey: string;
  /** The server the proof is made for. */
  readonly serverId: string;
  /** The origin the Agent server reports for itself. */
  readonly origin: string;
  /**
   * The SHA-256 (lowercase hex) of the canonical request the proof travels in, without the proof:
   * `linkJoinRequestSha256()` for a join, `linkRequestBodySha256()` for another body. It covers
   * every field of the request, so none can be changed under a valid proof.
   */
  readonly requestSha256: string;
  /** Epoch milliseconds, as decimal digits. */
  readonly timestamp: string;
  readonly nonce: string;
}

/** What travels with the public key: when the proof was made, its nonce and the signature. */
export interface LinkProof {
  readonly timestamp: string;
  readonly nonce: string;
  /** Ed25519 signature, base64url without padding. */
  readonly signature: string;
}

export interface LinkSignOptions {
  /** Clock in epoch milliseconds. */
  readonly now?: number;
  readonly nonce?: string;
}

export interface LinkVerifyOptions {
  /** Clock in epoch milliseconds. */
  readonly now?: number;
  /** Accepted distance from the clock. `LINK_MAX_SKEW_MS`. */
  readonly maxSkewMs?: number;
}

function stamp(timestamp: unknown, nonce: unknown): void {
  if (typeof timestamp !== 'string' || !TIMESTAMP.test(timestamp)) throw new TypeError('Invalid link timestamp');
  if (typeof nonce !== 'string' || !NONCE.test(nonce)) throw new TypeError('Invalid link nonce');
}

/**
 * A timestamp is accepted up to and including `maxSkewMs` from the clock. `LinkNonceCache` keeps
 * a nonce through that same last millisecond, so no instant is both accepted and forgotten.
 */
function withinSkew(timestamp: string, options: LinkVerifyOptions): boolean {
  const maxSkewMs = options.maxSkewMs ?? LINK_MAX_SKEW_MS;
  if (!(Number.isFinite(maxSkewMs) && maxSkewMs >= 0)) return false;
  return Math.abs((options.now ?? Date.now()) - Number(timestamp)) <= maxSkewMs;
}

function signatureBytes(signature: unknown): Buffer {
  if (typeof signature !== 'string' || !SIGNATURE.test(signature)) throw new TypeError('Invalid link signature');
  return Buffer.from(signature, 'base64url');
}

/** The text a proof signs. Throws a TypeError when a field is not in its signed form. */
export function linkProofPayload(input: LinkProofInput): string {
  if (!LINK_PROOF_PURPOSES.includes(input.purpose)) throw new TypeError('Invalid link proof purpose');
  if (!isServerId(input.serverId)) throw new TypeError('Invalid link server ID');
  if (!isLinkOrigin(input.origin)) throw new TypeError('A link origin is a canonical https origin');
  if (typeof input.requestSha256 !== 'string' || !SHA256_HEX.test(input.requestSha256)) throw new TypeError('Invalid link proof request digest');
  stamp(input.timestamp, input.nonce);
  return [LINK_PROOF_PROTOCOL, input.purpose, linkKeyId(input.publicKey), input.serverId, input.origin, input.requestSha256, input.timestamp,
    input.nonce].join('\n');
}

/** Proof of possession: the holder of the private key signs the one request it asks the Ops server to act on. */
export function signLinkProof(privateKey: KeyObject, input: Pick<LinkProofInput, 'purpose' | 'serverId' | 'origin' | 'requestSha256'>, options: LinkSignOptions = {}): LinkProof {
  const key = signingKey(privateKey);
  const timestamp = String(Math.trunc(options.now ?? Date.now()));
  const nonce = options.nonce ?? newLinkNonce();
  const payload = linkProofPayload({ ...input, publicKey: linkPublicKeyOf(key), timestamp, nonce });
  return { timestamp, nonce, signature: sign(null, Buffer.from(payload, 'utf8'), key).toString('base64url') };
}

/** Check a proof against the public key it names. On success, `keyId` is the ID of that key. */
export function verifyLinkProof(input: LinkProofInput & { readonly signature: string }, options: LinkVerifyOptions = {}):
  { readonly ok: true; readonly keyId: string } | { readonly ok: false; readonly reason: 'malformed' | 'skew' | 'signature' } {
  let payload: string;
  let key: KeyObject;
  let signature: Buffer;
  try {
    payload = linkProofPayload(input);
    key = publicKeyFromSpki(input.publicKey);
    signature = signatureBytes(input.signature);
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (!withinSkew(input.timestamp, options)) return { ok: false, reason: 'skew' };
  return verify(null, Buffer.from(payload, 'utf8'), key, signature) ? { ok: true, keyId: linkKeyId(input.publicKey) } : { ok: false, reason: 'signature' };
}

// ---------------------------------------------------------------------------------------
// Signed requests

export interface LinkRequestInput {
  readonly method: string;
  /** `pathname + search` exactly as sent, for example `/installations/self`. See `linkPathWithQuery()`. */
  readonly pathWithQuery: string;
  /** The origin of the Ops server the request is for, so a request made for one is not valid on another. */
  readonly audience: string;
  readonly serverId: string;
  /** The exact body bytes. Absent means an empty body. */
  readonly body?: string | Uint8Array;
}

/** The values of the five link headers. */
export interface LinkRequestHeaderValues {
  readonly serverId: string;
  readonly keyId: string;
  readonly timestamp: string;
  readonly nonce: string;
  readonly signature: string;
}

/** `pathname + search` of a request URL: what both sides sign. */
export function linkPathWithQuery(url: string | URL): string {
  const parsed = typeof url === 'string' ? new URL(url) : url;
  return parsed.pathname + parsed.search;
}

/** The text a request signs. Throws a TypeError when a field is not in its signed form. */
export function canonicalLinkRequest(input: LinkRequestInput & { readonly timestamp: string; readonly nonce: string }): string {
  if (typeof input.method !== 'string' || !/^[A-Za-z]{1,16}$/.test(input.method)) throw new TypeError('Invalid link request method');
  const path = input.pathWithQuery;
  if (typeof path !== 'string' || !path.startsWith('/') || path.length > 4096 || /[\s\0]/.test(path)) throw new TypeError('Invalid link request path');
  if (!isLinkOrigin(input.audience)) throw new TypeError('A link request audience is a canonical https origin');
  if (!isServerId(input.serverId)) throw new TypeError('Invalid link server ID');
  stamp(input.timestamp, input.nonce);
  return [LINK_REQUEST_PROTOCOL, input.method.toUpperCase(), path, input.audience, input.serverId, input.timestamp, input.nonce,
    sha256Hex(input.body ?? '')].join('\n');
}

/** Sign a request with the link key. Returns the five headers to send with it. */
export function signLinkRequest(privateKey: KeyObject, input: LinkRequestInput, options: LinkSignOptions = {}): Record<string, string> {
  const key = signingKey(privateKey);
  const timestamp = String(Math.trunc(options.now ?? Date.now()));
  const nonce = options.nonce ?? newLinkNonce();
  const canonical = canonicalLinkRequest({ ...input, timestamp, nonce });
  return {
    [LINK_HEADERS.serverId]: input.serverId,
    [LINK_HEADERS.keyId]: linkKeyId(linkPublicKeyOf(key)),
    [LINK_HEADERS.timestamp]: timestamp,
    [LINK_HEADERS.nonce]: nonce,
    [LINK_HEADERS.signature]: sign(null, Buffer.from(canonical, 'utf8'), key).toString('base64url'),
  };
}

/**
 * Read the link headers of a request. `missing` when none of them is present (the request is not
 * signed), `malformed` when some are absent, repeated or not in their wire form.
 */
export function readLinkRequestHeaders(headers: HeaderSource):
  { readonly ok: true; readonly value: LinkRequestHeaderValues } | { readonly ok: false; readonly reason: 'missing' | 'malformed' } {
  const read = (name: string): string | undefined => readHeader(headers, name)?.trim();
  const value = {
    serverId: read(LINK_HEADERS.serverId), keyId: read(LINK_HEADERS.keyId), timestamp: read(LINK_HEADERS.timestamp),
    nonce: read(LINK_HEADERS.nonce), signature: read(LINK_HEADERS.signature),
  };
  if (Object.values(value).every(item => item === undefined)) return { ok: false, reason: 'missing' };
  if (!isServerId(value.serverId) || !SHA256_HEX.test(value.keyId ?? '') || !TIMESTAMP.test(value.timestamp ?? '')
    || !NONCE.test(value.nonce ?? '') || !SIGNATURE.test(value.signature ?? '')) return { ok: false, reason: 'malformed' };
  return { ok: true, value: value as LinkRequestHeaderValues };
}

export interface VerifyLinkRequestInput extends LinkVerifyOptions {
  readonly headers: LinkRequestHeaderValues;
  /** Base64 SPKI of the key the verifier holds for `headers.keyId`. */
  readonly publicKey: string;
  /** The server that key belongs to; the request must name it. */
  readonly expectedServerId: string;
  /** The verifier's own origin, as the Agent server knows it. */
  readonly audience: string;
  readonly method: string;
  readonly pathWithQuery: string;
  readonly body?: string | Uint8Array;
}

/**
 * Check a signed request against a key the verifier already trusts for that server. Replay
 * protection is separate: claim `headers.nonce` with `headers.timestamp` after this returns `ok`.
 */
export function verifyLinkRequest(input: VerifyLinkRequestInput): { readonly ok: true } | { readonly ok: false; readonly reason: LinkAuthFailure } {
  const { headers } = input;
  let key: KeyObject;
  try {
    if (!sameText(linkKeyId(input.publicKey), headers.keyId)) return { ok: false, reason: 'key_mismatch' };
    key = publicKeyFromSpki(input.publicKey);
  } catch {
    return { ok: false, reason: 'key_mismatch' };
  }
  let canonical: string;
  let signature: Buffer;
  try {
    if (!sameText(headers.serverId, input.expectedServerId)) return { ok: false, reason: 'server_mismatch' };
    canonical = canonicalLinkRequest({
      method: input.method, pathWithQuery: input.pathWithQuery, audience: input.audience, serverId: headers.serverId,
      timestamp: headers.timestamp, nonce: headers.nonce, ...(input.body !== undefined ? { body: input.body } : {}),
    });
    signature = signatureBytes(headers.signature);
  } catch {
    return { ok: false, reason: 'malformed' };
  }
  if (!withinSkew(headers.timestamp, input)) return { ok: false, reason: 'skew' };
  return verify(null, Buffer.from(canonical, 'utf8'), key, signature) ? { ok: true } : { ok: false, reason: 'signature' };
}

export interface LinkNonceCacheOptions {
  /** The verifier's skew. It must be the `maxSkewMs` the requests are verified with. `LINK_MAX_SKEW_MS`. */
  readonly maxSkewMs?: number;
  /** Most pairs remembered at once, over all keys. 100000. */
  readonly maxEntries?: number;
  /** Most pairs remembered at once for one key, so one server cannot fill the cache for the others. 1024. */
  readonly maxEntriesPerKey?: number;
}

const SWEEP_INTERVAL_MS = 10_000;
// When the cache or one key is full, expired entries are looked for at most this often.
const FULL_SWEEP_INTERVAL_MS = 1_000;

interface NonceBucket { readonly nonces: Map<string, number>; swept: number }

/**
 * In-process replay cache: a (key, nonce) pair is accepted once for as long as its request can
 * verify. An entry lives until the request's own timestamp plus the skew, the last instant
 * `verifyLinkRequest()` accepts it, so a pair is never forgotten while it is still valid. Use a
 * shared store with the same rule when several processes verify.
 */
export class LinkNonceCache {
  private readonly keys = new Map<string, NonceBucket>();
  private entries = 0;
  private lastSweep = 0;
  private readonly maxSkewMs: number;
  private readonly maxEntries: number;
  private readonly maxEntriesPerKey: number;

  constructor(options: LinkNonceCacheOptions = {}) {
    this.maxSkewMs = options.maxSkewMs ?? LINK_MAX_SKEW_MS;
    this.maxEntries = options.maxEntries ?? 100_000;
    this.maxEntriesPerKey = options.maxEntriesPerKey ?? 1_024;
    if (!(Number.isFinite(this.maxSkewMs) && this.maxSkewMs >= 0)) throw new RangeError('maxSkewMs must be a non-negative number');
    if (!(Number.isInteger(this.maxEntries) && this.maxEntries >= 1)) throw new RangeError('maxEntries must be a positive integer');
    if (!(Number.isInteger(this.maxEntriesPerKey) && this.maxEntriesPerKey >= 1)) throw new RangeError('maxEntriesPerKey must be a positive integer');
  }

  private sweep(now: number): void {
    this.lastSweep = now;
    for (const [keyId, bucket] of this.keys) this.sweepKey(keyId, bucket, now);
  }

  private sweepKey(keyId: string, bucket: NonceBucket, now: number): void {
    bucket.swept = now;
    for (const [nonce, expires] of bucket.nonces) {
      if (expires < now) { bucket.nonces.delete(nonce); this.entries--; }
    }
    if (!bucket.nonces.size) this.keys.delete(keyId);
  }

  /**
   * Claim the nonce of a verified request or proof, with its signed timestamp. True when the pair
   * is new (and now remembered). False for a replay, for a timestamp outside the skew (which
   * should not have verified), and when the cache or this key's share of it is full of live
   * entries: a request is refused, never forgotten.
   */
  claim(keyId: string, nonce: string, timestamp: string | number, now = Date.now()): boolean {
    const signedAt = typeof timestamp === 'number' ? timestamp : TIMESTAMP.test(String(timestamp)) ? Number(timestamp) : Number.NaN;
    if (!Number.isSafeInteger(signedAt) || Math.abs(now - signedAt) > this.maxSkewMs) return false;
    // A clock that went backwards sweeps at once instead of waiting to catch up.
    const due = (last: number, interval: number): boolean => now - last >= interval || now < last;
    if (due(this.lastSweep, SWEEP_INTERVAL_MS)) this.sweep(now);
    const existing = this.keys.get(keyId);
    const known = existing?.nonces.get(nonce);
    if (known !== undefined && known >= now) return false;
    if (existing && known === undefined && existing.nonces.size >= this.maxEntriesPerKey) {
      if (due(existing.swept, FULL_SWEEP_INTERVAL_MS)) this.sweepKey(keyId, existing, now);
      if (existing.nonces.size >= this.maxEntriesPerKey) return false;
    }
    if (known === undefined && this.entries >= this.maxEntries) {
      if (due(this.lastSweep, FULL_SWEEP_INTERVAL_MS)) this.sweep(now);
      if (this.entries >= this.maxEntries) return false;
    }
    // A sweep may have dropped this key's emptied bucket.
    let bucket = this.keys.get(keyId);
    if (!bucket) {
      bucket = { nonces: new Map(), swept: now };
      this.keys.set(keyId, bucket);
    }
    if (!bucket.nonces.has(nonce)) this.entries++;
    bucket.nonces.set(nonce, signedAt + this.maxSkewMs);
    return true;
  }

  get size(): number { return this.entries; }
}

// ---------------------------------------------------------------------------------------
// Join token

/** What a join token says in the clear. The secret part is never returned. */
export interface LinkJoinToken {
  readonly version: 1;
  /** The Ops origin to join. */
  readonly origin: string;
  /** SHA-256 of the Ops CA certificate (DER), lowercase hex: what the Agent installer pins. */
  readonly caSha256: string;
}

/**
 * A one-time join token: `hjt_1.<base64url(origin)>.<caSha256>.<secret>`. The Ops server stores
 * only `linkJoinTokenSha256()` of it. `secret` is 32 random bytes unless given (tests).
 */
export function createLinkJoinToken(input: { readonly origin: string; readonly caSha256: string; readonly secret?: Uint8Array }): string {
  if (!isLinkOrigin(input.origin)) throw new TypeError('A join token origin is a canonical https origin');
  if (typeof input.caSha256 !== 'string' || !SHA256_HEX.test(input.caSha256)) throw new TypeError('A join token caSha256 is 64 lowercase hex characters');
  const secret = input.secret ?? randomBytes(32);
  if (!(secret instanceof Uint8Array) || secret.length !== 32) throw new TypeError('A join token secret is 32 bytes');
  return `${LINK_JOIN_TOKEN_PREFIX}1.${Buffer.from(input.origin, 'utf8').toString('base64url')}.${input.caSha256}.${Buffer.from(secret).toString('base64url')}`;
}

/** Read a join token. The value is never echoed in an issue. */
export function parseLinkJoinToken(value: unknown): ValidationResult<LinkJoinToken> {
  if (typeof value !== 'string' || !value.startsWith(LINK_JOIN_TOKEN_PREFIX)) return { ok: false, issues: ['token: expected a join token (hjt_...)'] };
  const match = value.length <= LINK_JOIN_TOKEN_MAX_LENGTH ? JOIN_TOKEN.exec(value) : null;
  if (!match) return { ok: false, issues: ['token: not a version 1 join token'] };
  const origin = Buffer.from(match[1] as string, 'base64url').toString('utf8');
  // One spelling only: the origin must be canonical and must encode back to the same text.
  if (!isLinkOrigin(origin) || Buffer.from(origin, 'utf8').toString('base64url') !== match[1]) return { ok: false, issues: ['token: origin is not a canonical https origin'] };
  return { ok: true, value: { version: 1, origin, caSha256: match[2] as string } };
}

export function isLinkJoinToken(value: unknown): value is string {
  return parseLinkJoinToken(value).ok;
}

/** The SHA-256 of a join token, lowercase hex: what the Ops server stores and looks a join request's token up by. */
export function linkJoinTokenSha256(token: string): string {
  if (typeof token !== 'string' || !token) throw new TypeError('A join token is required');
  return sha256Hex(token);
}

// ---------------------------------------------------------------------------------------
// Join request

/** The body an Agent server sends to join. It holds no secret of the Agent server except the one-time token. */
export interface LinkJoinRequest {
  readonly linkProtocol: number;
  readonly token: string;
  /** The ID the Agent server asks for: its installation ID. */
  readonly serverId: string;
  /** The Agent server's own origin. */
  readonly origin: string;
  /** Base64 SPKI of the Agent server's link key. */
  readonly publicKey: string;
  /** IDs of the products installed on the Agent server. */
  readonly products: readonly string[];
  /** PEM CA certificate(s) the Agent server's endpoints are signed by: certificates only (`isLinkCa()`). */
  readonly ca: string;
  /**
   * Per product, the SHA-256 (lowercase hex) of the client secret the Agent server made for it:
   * exactly one entry for every product in `products`, and none for any other name.
   */
  readonly clientSecretHashes: Readonly<Record<string, string>>;
  readonly proof: LinkProof;
}

export interface LinkValidationOptions {
  /** Reject unknown fields instead of dropping them. Producers should validate strictly. */
  readonly strict?: boolean;
}

function unknownFields(value: Record<string, unknown>, known: readonly string[], prefix: string, issues: string[]): void {
  for (const key of Object.keys(value)) if (!known.includes(key)) issues.push(`${prefix}${key}: unknown field`);
}

/** A clean copy of a string map whose keys and values pass, or undefined after recording issues. */
function stringMap(value: unknown, field: string, key: (name: string) => boolean, item: (name: string, entry: unknown) => string | undefined,
  issues: string[]): Record<string, string> | undefined {
  if (!isRecord(value)) { issues.push(`${field}: expected an object`); return undefined; }
  const clean: Record<string, string> = {};
  const before = issues.length;
  for (const [name, entry] of Object.entries(value)) {
    const problem = key(name) ? item(name, entry) : 'unexpected name';
    if (problem) issues.push(`${field}.${name.slice(0, 64)}: ${problem}`);
    else Object.defineProperty(clean, name, { value: entry, enumerable: true, writable: true, configurable: true });
  }
  return issues.length === before ? clean : undefined;
}

const JOIN_FIELDS = ['linkProtocol', 'token', 'serverId', 'origin', 'publicKey', 'products', 'ca', 'clientSecretHashes', 'proof'];

/**
 * Validate the shape of a join request. This does not check the proof: use
 * `verifyLinkJoinRequest()` for that. The returned value holds only known fields.
 */
export function validateLinkJoinRequest(value: unknown, options: LinkValidationOptions = {}): ValidationResult<LinkJoinRequest> {
  if (!isRecord(value)) return { ok: false, issues: ['$: expected an object'] };
  const issues: string[] = [];
  if (options.strict) unknownFields(value, JOIN_FIELDS, '', issues);
  const { linkProtocol, token, serverId, origin, publicKey, products, ca, clientSecretHashes, proof } = value;
  if (linkProtocol !== LINK_PROTOCOL_VERSION) issues.push(`linkProtocol: expected ${LINK_PROTOCOL_VERSION}`);
  if (!isLinkJoinToken(token)) issues.push('token: expected a join token (hjt_...)');
  if (!isServerId(serverId)) issues.push('serverId: expected a server ID (no "--", no trailing "-")');
  if (!isLinkOrigin(origin)) issues.push('origin: expected a canonical https origin');
  if (!isLinkPublicKey(publicKey)) issues.push('publicKey: expected a base64 Ed25519 SPKI');
  const productList = Array.isArray(products) && products.length >= 1 && products.length <= LINK_MAX_PRODUCTS && products.every(isProductId)
    && new Set(products).size === products.length ? products as string[] : undefined;
  if (!productList) issues.push(`products: expected 1-${LINK_MAX_PRODUCTS} distinct product IDs`);
  if (!isLinkCa(ca)) issues.push('ca: expected PEM certificates');
  const hashes = stringMap(clientSecretHashes, 'clientSecretHashes', name => productList === undefined || productList.includes(name),
    (_name, entry) => typeof entry === 'string' && SHA256_HEX.test(entry) ? undefined : 'expected 64 lowercase hex characters', issues);
  // One entry per product: the Ops server never has to guess whether a missing hash was meant.
  if (hashes && productList) for (const product of productList) if (!Object.hasOwn(hashes, product)) issues.push(`clientSecretHashes.${product}: required`);
  let cleanProof: LinkProof | undefined;
  if (!isRecord(proof)) issues.push('proof: expected an object');
  else {
    if (options.strict) unknownFields(proof, ['timestamp', 'nonce', 'signature'], 'proof.', issues);
    const { timestamp, nonce, signature } = proof;
    if (typeof timestamp !== 'string' || !TIMESTAMP.test(timestamp)) issues.push('proof.timestamp: expected epoch milliseconds as digits');
    else if (typeof nonce !== 'string' || !NONCE.test(nonce)) issues.push('proof.nonce: expected 16-64 base64url characters');
    else if (typeof signature !== 'string' || !SIGNATURE.test(signature)) issues.push('proof.signature: expected a base64url Ed25519 signature');
    else cleanProof = { timestamp, nonce, signature };
  }
  if (issues.length) return { ok: false, issues };
  return {
    ok: true,
    value: {
      linkProtocol: LINK_PROTOCOL_VERSION, token: token as string, serverId: serverId as string, origin: origin as string, publicKey: publicKey as string,
      products: [...productList as string[]], ca: ca as string, clientSecretHashes: hashes as Record<string, string>, proof: cleanProof as LinkProof,
    },
  };
}

/**
 * The SHA-256 a join proof is bound to: the canonical JSON of the join request without its
 * proof. It covers the token, server ID, origin, public key, products (in the order sent), CA
 * and client secret hashes. Unknown fields are not part of a join request and are left out.
 */
export function linkJoinRequestSha256(request: Omit<LinkJoinRequest, 'proof'>): string {
  const { linkProtocol, token, serverId, origin, publicKey, products, ca, clientSecretHashes } = request;
  return sha256Hex(linkCanonicalJson({ linkProtocol, token, serverId, origin, publicKey, products: [...products], ca, clientSecretHashes: { ...clientSecretHashes } }));
}

/** Build and sign a join request with the Agent server's link key. Throws a TypeError when a field is invalid. */
export function createLinkJoinRequest(privateKey: KeyObject, input: Omit<LinkJoinRequest, 'linkProtocol' | 'publicKey' | 'proof'>,
  options: LinkSignOptions = {}): LinkJoinRequest {
  const timestamp = String(Math.trunc(options.now ?? Date.now()));
  const nonce = options.nonce ?? newLinkNonce();
  // Validate first (with a placeholder signature), so the proof signs exactly the validated fields.
  const result = validateLinkJoinRequest({
    ...input, linkProtocol: LINK_PROTOCOL_VERSION, publicKey: linkPublicKeyOf(signingKey(privateKey)), proof: { timestamp, nonce, signature: 'A'.repeat(86) },
  }, { strict: true });
  if (!result.ok) throw new TypeError(`Invalid join request: ${result.issues.join('; ')}`);
  const request = result.value;
  const proof = signLinkProof(privateKey, { purpose: 'join', serverId: request.serverId, origin: request.origin, requestSha256: linkJoinRequestSha256(request) },
    { now: Number(timestamp), nonce });
  return { ...request, proof };
}

export type VerifiedLinkJoinRequest =
  | { readonly ok: true; readonly request: LinkJoinRequest; readonly keyId: string; /** What to look the token up by. */ readonly tokenSha256: string }
  | { readonly ok: false; readonly reason: 'malformed' | 'skew' | 'signature'; readonly issues: readonly string[] };

/**
 * Validate a join request and check its proof of possession: the key in the request signed this
 * whole request (token, server ID, origin, products, CA and client secret hashes), so no field
 * can be changed under it. The caller still has to claim the proof's nonce, spend the token,
 * compare its origin with its own, and keep the record pending until an operator approves the key.
 */
export function verifyLinkJoinRequest(value: unknown, options: LinkVerifyOptions = {}): VerifiedLinkJoinRequest {
  const parsed = validateLinkJoinRequest(value);
  if (!parsed.ok) return { ok: false, reason: 'malformed', issues: parsed.issues };
  const request = parsed.value;
  const tokenSha256 = linkJoinTokenSha256(request.token);
  const proof = verifyLinkProof({
    purpose: 'join', publicKey: request.publicKey, serverId: request.serverId, origin: request.origin,
    requestSha256: linkJoinRequestSha256(request), ...request.proof,
  }, options);
  return proof.ok ? { ok: true, request, keyId: proof.keyId, tokenSha256 } : { ok: false, reason: proof.reason, issues: [`proof: ${proof.reason}`] };
}

// ---------------------------------------------------------------------------------------
// Link document

/** What the Ops identity service tells a linked Agent server about itself (`GET /installations/self`). */
export interface LinkDocument {
  readonly linkProtocol: number;
  readonly serverId: string;
  /** The https issuer of the tenant's identity service. */
  readonly issuer: string;
  /** Endpoint URLs by name: at least `jwks`, `token` and `userinfo`. */
  readonly endpoints: Readonly<Record<string, string>>;
  /** Per product on this server, the audience its tokens carry: `<product>@<serverId>`. */
  readonly audiences: Readonly<Record<string, string>>;
  /** Client IDs issued to this server, by product ID or by another lowercase name. */
  readonly clientIds: Readonly<Record<string, string>>;
  /** This server's record in the tenant's Hive Registry. */
  readonly registry: { readonly recordId: string; readonly url?: string };
}

const DOCUMENT_FIELDS = ['linkProtocol', 'serverId', 'issuer', 'endpoints', 'audiences', 'clientIds', 'registry'];

function urlProblem(value: unknown): string | undefined {
  return typeof value === 'string' && value.length <= 2048 && endpointProblem(value) === undefined ? undefined : 'expected an https URL';
}

/**
 * Validate a link document. A document of a link protocol this package does not know is refused,
 * so an Agent server never configures products from fields it may misread. The returned value
 * holds only known fields.
 */
export function validateLinkDocument(value: unknown, options: LinkValidationOptions = {}): ValidationResult<LinkDocument> {
  if (!isRecord(value)) return { ok: false, issues: ['$: expected an object'] };
  const issues: string[] = [];
  if (options.strict) unknownFields(value, DOCUMENT_FIELDS, '', issues);
  const { linkProtocol, serverId, issuer, endpoints, audiences, clientIds, registry } = value;
  if (linkProtocol !== LINK_PROTOCOL_VERSION) issues.push(`linkProtocol: expected ${LINK_PROTOCOL_VERSION}`);
  if (!isServerId(serverId)) issues.push('serverId: expected a server ID (no "--", no trailing "-")');
  const issuerProblem = urlProblem(issuer);
  if (issuerProblem) issues.push(`issuer: ${issuerProblem}`);
  const cleanEndpoints = stringMap(endpoints, 'endpoints', name => ENDPOINT_NAME.test(name), (_name, entry) => urlProblem(entry), issues);
  for (const name of LINK_REQUIRED_ENDPOINTS) if (cleanEndpoints && !Object.hasOwn(cleanEndpoints, name)) issues.push(`endpoints.${name}: required`);
  const cleanAudiences = stringMap(audiences, 'audiences', isProductId,
    (name, entry) => entry === `${name}@${String(serverId)}` ? undefined : 'expected <product>@<serverId> for this product and server', issues);
  const cleanClientIds = stringMap(clientIds, 'clientIds', name => ENDPOINT_NAME.test(name),
    (_name, entry) => typeof entry === 'string' && CLIENT_ID.test(entry) ? undefined : 'expected a client ID', issues);
  let cleanRegistry: { recordId: string; url?: string } | undefined;
  if (!isRecord(registry)) issues.push('registry: expected an object');
  else {
    if (options.strict) unknownFields(registry, ['recordId', 'url'], 'registry.', issues);
    const registryUrlProblem = registry['url'] === undefined ? undefined : urlProblem(registry['url']);
    if (typeof registry['recordId'] !== 'string' || !CLIENT_ID.test(registry['recordId'])) issues.push('registry.recordId: expected a record ID');
    else if (registryUrlProblem) issues.push(`registry.url: ${registryUrlProblem}`);
    else cleanRegistry = { recordId: registry['recordId'], ...(registry['url'] !== undefined ? { url: registry['url'] as string } : {}) };
  }
  if (issues.length) return { ok: false, issues };
  return {
    ok: true,
    value: {
      linkProtocol: LINK_PROTOCOL_VERSION, serverId: serverId as string, issuer: issuer as string, endpoints: cleanEndpoints as Record<string, string>,
      audiences: cleanAudiences as Record<string, string>, clientIds: cleanClientIds as Record<string, string>,
      registry: cleanRegistry as { recordId: string; url?: string },
    },
  };
}
