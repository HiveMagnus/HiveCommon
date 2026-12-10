# Test vectors

## Oathweave conformance vectors

`oathweave/vectors.json` holds a test JWKS and pre-signed Oathweave access tokens with the
outcome every suite verifier must produce. `oathweave/jwks.json` is the same JWKS on its own.

All tokens are synthetic: the issuer is `https://oathweave.example.test`, the native issuer
(`nativeIssuers`) is `conformance-iam`, the audience is `conformance`, and the signing keys were discarded after generation. Evaluate them at the fixed
time in `now` (`2026-01-01T00:00:00Z`), because Oathweave tokens live at most fifteen minutes.

| Vector | Expected |
| --- | --- |
| `valid-user` | accept, user principal |
| `valid-service` | accept, service principal (client ID equals subject) |
| `expired` | 401 `expired` |
| `not-yet-valid` | 401 `not_yet_valid` |
| `wrong-audience` | 401 `invalid_audience` |
| `wrong-issuer` | 401 `invalid_issuer` |
| `bad-signature` | 401 `invalid_signature` |
| `unknown-kid` | 401 `unknown_key` |
| `alg-none` | 401 `algorithm_not_allowed` |
| `hs256-confusion` | 401 `algorithm_not_allowed` |
| `lifetime-too-long` | 401 `invalid_lifetime` |
| `user-without-session` | 401 `invalid_claims` |
| `valid-delegated-user` | accept, user principal with `actor` chain `conformance-agent`, then `conformance-gateway` (RFC 8693 `act`) |
| `malformed-actor` | 401 `invalid_claims` |
| `valid-native-service` | accept, service principal signed with the native issuer |
| `unconfigured-native-issuer` | 401 `invalid_issuer` |
| `native-service-lifetime-too-long` | 401 `invalid_lifetime` |

Configure the verifier under test with `nativeIssuers` from the file (the runner passes them as
`ctx.nativeIssuers`). Run them with `runOathweaveConformance()` from `@hivemagnus/hive-common/oathweave/conformance`.
Regenerate with `npm run vectors:generate` in the HiveCommon repository; that replaces every
token and key, so it is a changelog-worthy change.

## Link vectors

`link/vectors.json` holds signed proofs and signed requests of the suite v4 link between an Agent
server and the Ops server, with the outcome every implementation must produce. Everything is
synthetic: the hosts are `example.test` names, the join token's CA fingerprint and secret are
hashes of fixed text, and the Ed25519 signing keys were discarded after generation. Evaluate the
proofs and requests at the fixed time in `now` (`2026-01-01T00:00:00Z`): they are accepted only
up to and including 60 seconds from the clock.

| Section | What it holds |
| --- | --- |
| `proofs` | `input` for `verifyLinkProof()`, the signed text in `payload`, and `expect` (`{ ok: true, keyId }` or `{ ok: false, reason }`) |
| `requests` | `input` for `verifyLinkRequest()` (its `headers` are the five `x-hive-link-*` headers), the signed text in `canonical`, and `expect` |
| `canonicalJson` | A `value`, its canonical JSON text in `canonical` and the `sha256` a proof is bound to (`linkCanonicalJson()`, `linkRequestBodySha256()`); in the join-request vector, `joinToken` names the `joinTokens` entry whose `value` goes in the `token` field, and `ca` is a placeholder, not a certificate |
| `joinTokens` | Tokens (`value`) with `expect.ok`, and for a valid one its `origin`, `caSha256` and (first vector) `sha256` |
| `serverIds` | `valid` and `invalid` server IDs |
| `audiences` | `<product>@<serverId>` values with their parts, or `null` parts for a value that is not one |

Where a vector's `expect` is a refusal, `payload` or `canonical` is what was really signed and
`input` is what the verifier is shown. Regenerate with `npm run vectors:generate:link`; that
replaces every key and signature, so it is a changelog-worthy change.
