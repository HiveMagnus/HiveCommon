/** PEM CA bundles as the link carries them: certificates only, each one parsed. */
import { X509Certificate } from 'node:crypto';

/** Largest CA bundle a join request carries. */
export const LINK_CA_MAX_LENGTH = 65_536;
/** Most certificates one CA bundle holds. */
export const LINK_CA_MAX_CERTIFICATES = 16;

const BLOCK = /-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+?-----END CERTIFICATE-----/g;

/**
 * True for a PEM bundle of 1 to `LINK_CA_MAX_CERTIFICATES` X.509 certificates and nothing else:
 * every block must parse as a certificate, and only whitespace may stand between blocks.
 */
export function isLinkCa(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > LINK_CA_MAX_LENGTH) return false;
  const blocks = value.match(BLOCK) ?? [];
  if (blocks.length < 1 || blocks.length > LINK_CA_MAX_CERTIFICATES || value.replace(BLOCK, '').trim() !== '') return false;
  try {
    for (const block of blocks) new X509Certificate(block);
    return true;
  } catch {
    return false;
  }
}
