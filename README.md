# @tenkaicloud/acme

An ACME client for Node.js ([RFC 8555](https://www.rfc-editor.org/rfc/rfc8555)) with ACME Renewal Information ([RFC 9773](https://www.rfc-editor.org/rfc/rfc9773)) and certificate profiles. Built for [Tenkai](https://tenkai.cloud) and limited to what Tenkai needs (see [Scope and limitations](#scope-and-limitations)). It is pure TypeScript with no dependencies, built on `node:crypto` and `fetch`, and exposes a promise-based ESM API.

## Install

Requires Node.js 24 or later (ESM).

```sh
npm install @tenkaicloud/acme
```

## Usage

```ts
import { generateKeyPairSync } from 'node:crypto';
import { setTimeout as sleep } from 'node:timers/promises';
import { AcmeClient, createCsr } from '@tenkaicloud/acme';

const newKey = () => generateKeyPairSync('ec', { namedCurve: 'P-384' }).privateKey;

const client = new AcmeClient({ directoryUrl: 'https://acme-v02.api.letsencrypt.org/directory' });
const account = await client.createAccount({
	key: newKey(),
	contact: ['mailto:ops@example.com'],
	termsOfServiceAgreed: true,
});

const order = await account.newOrder({
	identifiers: [{ type: 'dns', value: 'example.com' }],
	profile: 'classic',
});
let authorization = await account.getAuthorization(order.authorizations[0]);
const challenge = authorization.challenges.find(({ type }) => type === 'dns-01');

// Publish TXT record `_acme-challenge.example.com.` with `account.dns01TxtValue(challenge.token)`.
await account.answerChallenge(challenge.url);
while (authorization.status === 'pending') {
	await sleep(authorization.retryAfterMs ?? 1000);
	authorization = await account.getAuthorization(authorization.url);
}

const certificateKey = newKey();
let finalized = await account.finalizeOrder(order, createCsr({ key: certificateKey, names: ['example.com'] }));
while (finalized.status === 'processing') {
	await sleep(finalized.retryAfterMs ?? 1000);
	finalized = await account.getOrder(finalized.url);
}
if (finalized.status !== 'valid' || !finalized.certificate) {
	throw new Error(`Order ended with status ${finalized.status}`);
}

const chain = await account.downloadCertificate(finalized.certificate);
```

The client does not poll and has no automatic mode. Your code decides when to re-read an authorization or order, using the `retryAfterMs` delay returned on each read.

### Client

- `new AcmeClient({ directoryUrl, requestTimeout })` creates a client for one CA. It fetches and caches the directory on the first request, and reuses the `Replay-Nonce` from each response for the next signed request. `requestTimeout` limits each HTTP request in milliseconds (default `30000`; `0` disables the timeout).
- `client.directory({ signal })` reads the CA directory: `{ newNonce, newAccount, newOrder, renewalInfo }`. Concurrent calls share one read, and a failed read is not cached. Other methods call it as needed. Call it first if you need to tell an unreadable directory apart from an unreadable answer to the next request, since both reject with `INVALID_RESPONSE`.
- `client.createAccount({ key, contact, termsOfServiceAgreed, signal })` creates an account for `key`, or returns the existing account for that key, and resolves to an `Account`. Rejects with `INVALID_KEY` before making any request if `key` is invalid.
- `client.account({ key, url })` returns an `Account` for an existing account URL and key without making a request. Throws `INVALID_KEY` synchronously if `key` is invalid.
- `client.renewalInfo(certificateId, { signal })` fetches the suggested renewal window for a certificate: `{ suggestedWindow: { start, end }, explanationUrl, retryAfterMs }`, where `start` and `end` are `Date` instances. Resolves to `null` if the CA does not advertise renewal information. This request is unsigned. If the window cannot be parsed or does not end after it starts, the call rejects with `INVALID_RESPONSE`. Per RFC 9773 section 4.3.3, retry after your default polling interval.

Keys must be ECDSA P-256 or P-384 private keys, passed as a `KeyObject` or PEM string.

### Account

- `account.url` is the account URL assigned by the CA.
- `account.newOrder({ identifiers, profile, replaces, signal })` creates a certificate order. `profile` names a certificate profile listed in the CA directory's `meta.profiles`. `replaces` takes a `certificateId()` value for the certificate the order replaces (RFC 9773, section 5). It is only sent when the CA advertises `renewalInfo`.
- `account.getOrder(url, { signal })` and `account.getAuthorization(url, { signal })` fetch the current state of an order or authorization.
- `account.answerChallenge(url, { signal })` notifies the CA that the challenge response is ready for validation.
- `account.deactivateAuthorization(url, { signal })` deactivates an authorization so the next order for its identifier must validate it again.
- `account.finalizeOrder(order, csr, { signal })` submits a DER-encoded CSR to finalize a `ready` order and resolves to the updated `Order`.
- `account.downloadCertificate(url, { signal })` resolves to the PEM certificate chain, with the leaf certificate first and its issuers after.
- `account.keyAuthorization(token)` returns the value to serve at `/.well-known/acme-challenge/<token>` for HTTP-01. `account.dns01TxtValue(token)` returns the `_acme-challenge` TXT record value for DNS-01.

Orders, authorizations, and challenges match the RFC 8555 objects, decoded and validated. A response missing a required field rejects with `INVALID_RESPONSE`. Optional fields sent as `null` are read as absent. Every `Order` and `Authorization` also includes its `url` and the `retryAfterMs` delay from the response that produced it. `authorization.challenges` includes only `http-01` and `dns-01` challenges; other types are omitted.

### Certificates

- `createCsr({ key, names })` returns a DER-encoded certificate signing request (`Buffer`) for a non-empty list of ASCII DNS names (use the IDNA A-label of an internationalized name), signed with the certificate's ECDSA P-256 or P-384 private key. All names go in the Subject Alternative Name extension. The first name is also set as the Common Name when it fits in 64 characters. Throws `INVALID_KEY` if `key` is invalid.
- `certificateId(certificate)` returns the ARI identifier for a certificate (RFC 9773, section 4.1). Accepts a PEM string, a DER `Uint8Array`, or a PEM chain (uses the first certificate). Throws `INVALID_CERTIFICATE` if the certificate cannot be read or lacks a serial number or Authority Key Identifier.

### Retries

The client sends each request once and never follows a redirect: a 3xx rejects with `INVALID_RESPONSE`. The only exception is a signed request refused with `badNonce`, which the client retries once using the nonce from that refusal (RFC 8555, section 6.5). Rate limits (`429`), server errors (`5xx`), and timeouts reject immediately. Any `Retry-After` delay is available on `error.retryAfterMs` so your code can schedule retries.

### Cancellation

Every method that sends HTTP requests accepts a `signal` (`AbortSignal`). Once aborted, the call sends no further requests, cancels any request in flight, and rejects with `ABORTED`. The error's `name` is `'AbortError'` and its `cause` is `signal.reason`.

## Errors

All errors are instances of `AcmeError` with a `code` property:

| Code                  | Meaning                                                                                                                                         |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------- |
| `REFUSED`             | CA responded with 4xx, such as a rejected identifier, rate limit, or unknown certificate                                                        |
| `UNAVAILABLE`         | CA responded with 5xx (`status` is set), could not be reached, or timed out past `requestTimeout` (`status` is `null`)                          |
| `INVALID_RESPONSE`    | CA returned a response the client cannot use, such as an unexpected status, a missing required field, or an invalid renewal window              |
| `ABORTED`             | Call was cancelled by `signal` (`name` is `'AbortError'`, `cause` is `signal.reason`)                                                           |
| `INVALID_KEY`         | Key is not a readable ECDSA P-256 or P-384 private key (rejected by `createAccount()` or thrown synchronously by `account()` and `createCsr()`) |
| `INVALID_CERTIFICATE` | Certificate passed to `certificateId()` cannot be read, or has no serial number or Authority Key Identifier                                     |

Each `AcmeError` also has:

- `status`: HTTP status code from the CA, or `null` if no response was received or the error happened locally.
- `problem`: ACME problem document returned by the CA (`type`, `detail`, `status`, `identifier`, `subproblems`), or `null`. When `problem.detail` is present, it is used as `error.message`.
- `retryAfterMs`: delay in milliseconds parsed from the CA's `Retry-After` header, or `null`.

## Scope and limitations

This package is the ACME client of [Tenkai](https://tenkai.cloud), which uses it to issue and renew certificates for the hostnames it serves. Its scope follows what Tenkai needs, and it stays that way: support for other keys, challenges, or parts of the protocol is out of scope, so please do not open issues or pull requests to add them. Bug reports and fixes within this scope are welcome.

In practice:

- **Keys:** ECDSA P-256 and P-384 only, for both accounts and certificates. No RSA.
- **Challenges:** `http-01` and `dns-01` only. No `tls-alpn-01`.
- **Accounts:** creation only. No External Account Binding, key rollover, account updates, or deactivation.
- **Certificates:** no revocation.
- **Identifiers:** DNS names only.
- **No automatic mode or polling:** the caller drives each step, as shown in [Usage](#usage).

## Development and testing

The test suite runs against [Pebble](https://github.com/letsencrypt/pebble) and its challenge test server in Docker (Linux, host networking):

```sh
yarn install
test/start-pebble.sh
yarn test
yarn typecheck
yarn lint
```

Pebble serves its API using a test CA certificate at `test/pebble/pebble.minica.pem`, which the tests trust automatically. Set `PEBBLE_DIRECTORY_URL`, `PEBBLE_MANAGEMENT_URL`, and `CHALLTESTSRV_URL` if Pebble runs at different addresses.

## License

MIT
