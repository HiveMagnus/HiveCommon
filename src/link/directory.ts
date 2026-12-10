/**
 * The installation directory: which Agent servers are linked to this tenant's Ops server, read
 * from the identity service's `GET /installations`. For Ops-side callers (Magnus, Studio, the
 * Cindertrace collector) that need to know where the Agent servers are.
 */
import { isProductId, isRfc3339Utc, isServerId } from '../contracts/index.js';
import { HiveError, parseHiveError } from '../errors/index.js';
import { DEFAULT_MAX_RESPONSE_BYTES, isBoundedFetchError, parseJsonBytes, readBodyBounded } from '../fetch/index.js';
import { assertOathweaveEndpoint } from '../oathweave/endpoint.js';
import { createCaFetch } from '../registry/index.js';

/** The states a linked installation moves through. A newer identity service may name others. */
export const LINKED_INSTALLATION_STATUSES = ['pending', 'active', 'suspended', 'revoked', 'left'] as const;
export type LinkedInstallationStatus = (typeof LINKED_INSTALLATION_STATUSES)[number];

export interface LinkedInstallation {
  /** The server ID. */
  readonly id: string;
  readonly status: LinkedInstallationStatus | (string & {});
  /** The Agent server's https origin. */
  readonly origin: string;
  /** IDs of the products installed there. */
  readonly products: readonly string[];
  readonly kind?: string;
  /** The ID of the server's current link key. */
  readonly keyId?: string;
  /** PEM CA certificate(s) the server's endpoints are signed by. */
  readonly ca?: string;
  readonly linkProtocol?: number;
  /** The server's record in the Hive Registry. */
  readonly registryRecordId?: string;
  readonly createdAt?: string;
  readonly updatedAt?: string;
}

export interface InstallationDirectoryOptions {
  /** The identity service's base URL, for example `https://ops.example.com/api/iam`. https only. */
  readonly baseUrl: string;
  /** The caller's access token, or where to get one (for example a service token provider's `token`). */
  readonly token: string | (() => string | Promise<string>);
  readonly fetch?: typeof fetch;
  /** PEM CA for an identity service signed by a private CA. Ignored when `fetch` is given. */
  readonly ca?: string | readonly string[];
  /** Deadline for one page. 5000 ms. */
  readonly timeoutMs?: number;
  /** The largest response read, success or error. 1 MiB. */
  readonly maxResponseBytes?: number;
  /** The most pages one `list()` follows; more is an `invalid_directory_response`. 20. */
  readonly maxPages?: number;
  /** Extra headers on every request, such as `outboundHeaders()` from `/context`. */
  readonly headers?: () => Record<string, string>;
  /** Allow an `http:` `baseUrl` on loopback, for tests. */
  readonly allowInsecureLoopback?: boolean;
}

export interface InstallationDirectory {
  /** Every linked installation, optionally only those in one status (for example `active`). */
  list(filter?: { readonly status?: string }): Promise<LinkedInstallation[]>;
}

function invalid(what: string): HiveError {
  return new HiveError('invalid_directory_response', `The installation directory returned an unexpected ${what}`, { status: 502 });
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function httpsOrigin(value: unknown): value is string {
  try {
    return typeof value === 'string' && new URL(value).protocol === 'https:' && new URL(value).origin === value;
  } catch {
    return false;
  }
}

/** A clean copy of one record: required fields checked, optional ones kept only when well-formed. */
function checkInstallation(value: unknown): LinkedInstallation {
  if (!isRecord(value) || !isServerId(value['id']) || typeof value['status'] !== 'string' || !/^[a-z][a-z_-]{0,31}$/.test(value['status'])
    || !httpsOrigin(value['origin']) || !Array.isArray(value['products']) || !value['products'].every(isProductId)) throw invalid('installation');
  const text = (name: string, test: (item: string) => boolean): Record<string, string> => {
    const item = value[name];
    return typeof item === 'string' && test(item) ? { [name]: item } : {};
  };
  return {
    id: value['id'], status: value['status'], origin: value['origin'], products: [...value['products'] as string[]],
    ...text('kind', item => /^[a-z][a-z-]{0,31}$/.test(item)),
    ...text('keyId', item => /^[a-f0-9]{64}$/.test(item)),
    ...text('ca', item => item.length <= 65_536 && item.includes('-----BEGIN CERTIFICATE-----')),
    ...(Number.isInteger(value['linkProtocol']) && (value['linkProtocol'] as number) > 0 ? { linkProtocol: value['linkProtocol'] as number } : {}),
    ...text('registryRecordId', item => /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(item)),
    ...text('createdAt', isRfc3339Utc),
    ...text('updatedAt', isRfc3339Utc),
  };
}

/**
 * A client for the list of linked installations. Pages are `{ data, nextCursor }`, the suite's
 * list contract; every record is validated and a malformed answer is a 502
 * `invalid_directory_response`. An error status keeps its suite error (`parseHiveError`).
 */
export function createInstallationDirectory(options: InstallationDirectoryOptions): InstallationDirectory {
  assertOathweaveEndpoint(options.baseUrl, 'installation directory baseUrl', { allowInsecureLoopback: options.allowInsecureLoopback ?? false });
  const base = new URL(options.baseUrl);
  if (base.search) throw new TypeError('Oathweave installation directory baseUrl must not contain a query');
  if (typeof options.token !== 'function' && (typeof options.token !== 'string' || !/^[^\s,]+$/.test(options.token))) {
    throw new TypeError('Installation directory token must be a single bearer credential or a function');
  }
  const prefix = base.href.replace(/\/+$/, '');
  const timeoutMs = options.timeoutMs ?? 5_000;
  const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  const maxPages = options.maxPages ?? 20;
  if (!(Number.isFinite(timeoutMs) && timeoutMs > 0)) throw new RangeError('timeoutMs must be a positive number');
  if (!(Number.isFinite(maxBytes) && maxBytes >= 0)) throw new RangeError('maxResponseBytes must be a non-negative number');
  if (!(Number.isInteger(maxPages) && maxPages >= 1)) throw new RangeError('maxPages must be a positive integer');
  const { token } = options;
  const request: typeof fetch = options.fetch
    ?? (options.ca ? createCaFetch({ ca: options.ca, timeoutMs: 0 }) : (input, init) => fetch(input, init));

  async function page(query: URLSearchParams): Promise<{ data: unknown[]; nextCursor: string | null }> {
    const bearer = typeof token === 'function' ? await token() : token;
    if (typeof bearer !== 'string' || !/^[^\s,]+$/.test(bearer)) throw new TypeError('Installation directory token must be a single bearer credential');
    const signal = AbortSignal.timeout(timeoutMs);
    const suffix = query.size ? `?${query.toString()}` : '';
    const response = await request(`${prefix}/installations${suffix}`, {
      method: 'GET',
      headers: { accept: 'application/json', ...options.headers?.(), authorization: `Bearer ${bearer}` },
      redirect: 'error',
      signal,
    });
    let body: Uint8Array;
    try {
      body = await readBodyBounded(response, maxBytes, { signal });
    } catch (error) {
      if (!response.ok) body = new Uint8Array();
      else if (isBoundedFetchError(error, 'response_too_large')) throw invalid('body');
      else throw error;
    }
    if (!response.ok) {
      const requestId = response.headers.get('x-request-id') ?? undefined;
      throw parseHiveError(response.status, body, requestId ? { requestId } : {});
    }
    let json: unknown;
    try {
      json = parseJsonBytes(body);
    } catch {
      throw invalid('body');
    }
    if (!isRecord(json) || !Array.isArray(json['data'])) throw invalid('page');
    const next = json['nextCursor'];
    if (next !== null && next !== undefined && (typeof next !== 'string' || !next || next.length > 1024)) throw invalid('page');
    return { data: json['data'], nextCursor: next ?? null };
  }

  return {
    async list(filter = {}) {
      if (filter.status !== undefined && !/^[a-z][a-z_-]{0,31}$/.test(filter.status)) throw new TypeError('status must be a lowercase status name');
      const installations: LinkedInstallation[] = [];
      let cursor: string | null = null;
      for (let pages = 0; pages < maxPages; pages++) {
        const query = new URLSearchParams();
        if (filter.status !== undefined) query.set('status', filter.status);
        if (cursor !== null) query.set('cursor', cursor);
        const result = await page(query);
        for (const item of result.data) installations.push(checkInstallation(item));
        cursor = result.nextCursor;
        if (cursor === null) {
          // The filter is also applied here, so an identity service that ignores it cannot widen the answer.
          return filter.status === undefined ? installations : installations.filter(item => item.status === filter.status);
        }
      }
      throw invalid('number of pages');
    },
  };
}
