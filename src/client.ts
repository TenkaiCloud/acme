import { createHash } from 'node:crypto';
import { privateKeyOf, type PrivateKey, type SigningKey } from './crypto.js';
import {
	answeredChallenge,
	authorization,
	decodeAnswer,
	order,
	renewalInfo,
	type Authorization,
	type Challenge,
	type Directory,
	type Identifier,
	type Order,
	type RenewalInfo,
} from './decode.js';
import { AcmeError } from './errors.js';
import { Signer, Transport, type Answer } from './transport.js';

export interface ClientOptions {
	/** ACME directory URL of the CA, such as `https://acme-v02.api.letsencrypt.org/directory`. */
	directoryUrl: string;
	/** Per-request timeout in milliseconds before rejecting with `UNAVAILABLE`. Defaults to `30000`; `0` disables the timeout. */
	requestTimeout?: number;
}

export interface CallOptions {
	/** Aborts the call, cancels any request in flight, and rejects with `ABORTED`. */
	signal?: AbortSignal;
}

export interface NewAccountOptions extends CallOptions {
	/** Account ECDSA P-256 or P-384 private key. */
	key: PrivateKey;
	/** Contact URIs for the account, such as `mailto:ops@example.com`. */
	contact?: string[];
	termsOfServiceAgreed?: boolean;
}

export interface NewOrderOptions extends CallOptions {
	identifiers: Identifier[];
	/** Certificate profile name from the CA directory's `meta.profiles`. Omit to use the CA default. */
	profile?: string;
	/** ARI identifier from `certificateId()` for the certificate this order replaces (RFC 9773, section 5). */
	replaces?: string;
}

/** Request payload for creating an account (RFC 8555, section 7.3). */
interface NewAccountPayload {
	contact?: string[];
	termsOfServiceAgreed?: boolean;
}

/** Request payload for creating an order (RFC 8555, section 7.4). */
interface NewOrderPayload {
	identifiers: Identifier[];
	profile?: string;
	replaces?: string;
}

/**
 * ACME client for a single CA. Fetches and caches the directory on the first request, and reuses each
 * response's `Replay-Nonce` for the next signed request. Use `createAccount()` or `account()` to get an
 * `Account` for managing orders.
 */
export class AcmeClient {
	readonly #transport: Transport;

	constructor(options: ClientOptions) {
		this.#transport = new Transport(options.directoryUrl, options.requestTimeout ?? 30_000);
	}

	/**
	 * Creates an account for `key`, or returns the existing account for that key. Rejects with `INVALID_KEY`
	 * before making any request if `key` is not an ECDSA P-256 or P-384 private key.
	 */
	async createAccount(options: NewAccountOptions): Promise<Account> {
		const key = privateKeyOf(options.key);
		const signer = new Signer(key, null);
		const { newAccount } = await this.#transport.directory(options.signal);
		const payload: NewAccountPayload = {};

		if (options.contact) {
			payload.contact = options.contact;
		}

		if (options.termsOfServiceAgreed) {
			payload.termsOfServiceAgreed = true;
		}

		const answer = await this.#transport.post(
			signer,
			{ url: newAccount, payload: JSON.stringify(payload) },
			options.signal,
		);

		return new Account(this.#transport, key, location(answer, newAccount));
	}

	/**
	 * Reads the directory of the CA, once: later calls, and calls made while the first read is in flight,
	 * share its result. A failed read is not kept, so the next call reads again. Every other method reads
	 * it as needed; call it first to tell an unreadable directory from an unreadable answer to the request
	 * that follows.
	 */
	directory(options: CallOptions = {}): Promise<Directory> {
		return this.#transport.directory(options.signal);
	}

	/** Returns an `Account` for an existing account `url` and `key` without making a request. Throws `INVALID_KEY` synchronously if `key` is invalid. */
	account(options: { key: PrivateKey; url: string }): Account {
		return new Account(this.#transport, privateKeyOf(options.key), options.url);
	}

	/**
	 * Fetches the suggested renewal window for a certificate from `certificateId()` (RFC 9773). This request
	 * is unsigned. Returns `null` if the CA does not advertise a `renewalInfo` endpoint. Rejects with
	 * `INVALID_RESPONSE` if the window cannot be parsed or does not end after it starts; per RFC 9773
	 * section 4.3.3, retry after your default polling interval.
	 */
	async renewalInfo(certificateId: string, options: CallOptions = {}): Promise<RenewalInfo | null> {
		const directory = await this.#transport.directory(options.signal);

		if (!directory.renewalInfo) {
			return null;
		}

		const url = `${directory.renewalInfo.replace(/\/$/u, '')}/${certificateId}`;
		const answer = await this.#transport.send(url, { method: 'GET' }, options.signal);

		return decodeAnswer(answer, url, (body) => renewalInfo(body, answer.retryAfterMs));
	}
}

/** Reads and resolves the `Location` header for a newly created resource. */
function location(answer: Answer, url: string) {
	const created = answer.headers.get('location');

	const metadata = { status: answer.status, retryAfterMs: answer.retryAfterMs };

	if (!created || !URL.canParse(created, url)) {
		throw new AcmeError('INVALID_RESPONSE', `CA responded to ${url} without a valid Location header`, metadata);
	}

	return new URL(created, url).href;
}

/** An ACME account bound to a CA. Signs each request with its key and identifies itself by `url`. */
export class Account {
	/** Account URL assigned by the CA. */
	readonly url: string;
	readonly #transport: Transport;
	readonly #signer: Signer;

	/** @internal Use `AcmeClient.createAccount()` or `AcmeClient.account()`. */
	constructor(transport: Transport, key: SigningKey, url: string) {
		this.url = url;
		this.#transport = transport;
		this.#signer = new Signer(key, url);
	}

	/** Creates a new certificate order for the given identifiers. */
	async newOrder(options: NewOrderOptions): Promise<Order> {
		const { newOrder, renewalInfo: ari } = await this.#transport.directory(options.signal);
		const payload: NewOrderPayload = { identifiers: options.identifiers };

		if (options.profile) {
			payload.profile = options.profile;
		}

		// RFC 9773 (section 5): a CA that publishes no renewal information does not expect `replaces`.
		if (options.replaces && ari) {
			payload.replaces = options.replaces;
		}

		const answer = await this.#post(newOrder, JSON.stringify(payload), options.signal);
		const url = location(answer, newOrder);

		return decodeAnswer(answer, url, (body) => order(body, { url, retryAfterMs: answer.retryAfterMs }));
	}

	/** Fetches the current state of an order. */
	async getOrder(url: string, options: CallOptions = {}): Promise<Order> {
		const answer = await this.#post(url, '', options.signal);

		return decodeAnswer(answer, url, (body) => order(body, { url, retryAfterMs: answer.retryAfterMs }));
	}

	/** Fetches the current state of an authorization. */
	async getAuthorization(url: string, options: CallOptions = {}): Promise<Authorization> {
		const answer = await this.#post(url, '', options.signal);

		return decodeAnswer(answer, url, (body) => authorization(body, { url, retryAfterMs: answer.retryAfterMs }));
	}

	/**
	 * Notifies the CA that the challenge response is ready for validation. Poll the authorization with
	 * `getAuthorization()` until its status is no longer `pending`, waiting `retryAfterMs` between reads.
	 */
	async answerChallenge(url: string, options: CallOptions = {}): Promise<Challenge> {
		const answer = await this.#post(url, '{}', options.signal);

		return decodeAnswer(answer, url, answeredChallenge);
	}

	/** Deactivates an authorization so future orders for its identifier must validate it again. */
	async deactivateAuthorization(url: string, options: CallOptions = {}): Promise<Authorization> {
		const answer = await this.#post(url, JSON.stringify({ status: 'deactivated' }), options.signal);

		return decodeAnswer(answer, url, (body) => authorization(body, { url, retryAfterMs: answer.retryAfterMs }));
	}

	/**
	 * Finalizes a `ready` order using a DER-encoded CSR from `createCsr()`. If the returned order status is
	 * `processing`, poll `getOrder()` until it is no longer `processing`, waiting `retryAfterMs` between reads.
	 */
	async finalizeOrder(
		ready: Pick<Order, 'url' | 'finalize'>,
		csr: Uint8Array,
		options: CallOptions = {},
	): Promise<Order> {
		const payload = JSON.stringify({ csr: Buffer.from(csr).toString('base64url') });
		const answer = await this.#post(ready.finalize, payload, options.signal);
		const url = ready.url;

		return decodeAnswer(answer, url, (body) => order(body, { url, retryAfterMs: answer.retryAfterMs }));
	}

	/** Downloads the PEM certificate chain (leaf certificate followed by issuers) for a `valid` order. */
	async downloadCertificate(url: string, options: CallOptions = {}): Promise<string> {
		const request = { url, payload: '', accept: 'application/pem-certificate-chain' };
		const answer = await this.#transport.post(this.#signer, request, options.signal);

		if (!answer.body.trimStart().startsWith('-----BEGIN CERTIFICATE-----')) {
			throw new AcmeError('INVALID_RESPONSE', `CA responded to ${url} with something other than a PEM chain`, {
				status: answer.status,
				retryAfterMs: answer.retryAfterMs,
			});
		}

		return answer.body;
	}

	/** Returns the key authorization string for a challenge token (RFC 8555, section 8.1), served as the HTTP-01 response body. */
	keyAuthorization(token: string): string {
		return `${token}.${this.#signer.thumbprint()}`;
	}

	/** Returns the `_acme-challenge` TXT record value for a DNS-01 challenge token (RFC 8555, section 8.4). */
	dns01TxtValue(token: string): string {
		return createHash('sha256').update(this.keyAuthorization(token)).digest('base64url');
	}

	#post(url: string, payload: string, signal: AbortSignal | undefined) {
		return this.#transport.post(this.#signer, { url, payload }, signal);
	}
}
