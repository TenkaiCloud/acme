import { createHash, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { decodeAnswer, decodeProblem, directory, type Directory } from './decode.js';
import { AcmeError } from './errors.js';

/** A 2xx answer of the CA. */
export interface Answer {
	status: number;
	headers: Headers;
	body: string;
	retryAfterMs: number | null;
}

/** The public key of an account, as a JWK (RFC 7518, section 6.2.1). */
interface Jwk {
	crv: string;
	kty: string;
	x: string;
	y: string;
}

/** A signed request: its URL, the JSON text of its payload (`''` for a POST-as-GET), and what it accepts. */
export interface SignedRequest {
	url: string;
	payload: string;
	accept?: string;
}

const badNonce = 'urn:ietf:params:acme:error:badNonce';
const encode = (text: string) => Buffer.from(text).toString('base64url');

/**
 * The key that signs the requests of an account. A request names the account by its URL once the CA gave
 * one (`kid`), and by its public key before (`jwk`).
 */
export class Signer {
	readonly #key: KeyObject;
	readonly #jwk: Jwk;
	/** The URL of the account. Null until the CA gave one. */
	readonly kid: string | null;

	constructor(key: KeyObject, kid: string | null) {
		this.#key = key;
		this.kid = kid;
		// SAFETY: the public half of an EC key exports as a JWK with these members.
		const { crv, kty, x, y } = createPublicKey(key).export({ format: 'jwk' }) as Jwk;
		this.#jwk = { crv, kty, x, y };
	}

	/** The JWK thumbprint of the key (RFC 7638): the SHA-256 of its required members, in lexical order. */
	thumbprint() {
		const { crv, kty, x, y } = this.#jwk;

		return createHash('sha256').update(JSON.stringify({ crv, kty, x, y })).digest('base64url');
	}

	/** The request as a flattened JWS (RFC 8555, section 6.2). */
	jws(url: string, nonce: string, payload: string) {
		const name = this.kid ? { kid: this.kid } : { jwk: this.#jwk };
		const protectedHeader = encode(JSON.stringify({ alg: 'ES256', nonce, url, ...name }));
		const encodedPayload = encode(payload);

		const signature = sign('sha256', Buffer.from(`${protectedHeader}.${encodedPayload}`), {
			key: this.#key,
			dsaEncoding: 'ieee-p1363',
		});

		return JSON.stringify({
			protected: protectedHeader,
			payload: encodedPayload,
			signature: signature.toString('base64url'),
		});
	}
}

/**
 * The HTTP side of one CA: its directory, read once, and the nonce of its last answer. It sends each
 * request once, except a signed one the CA refuses with `badNonce`, which it sends again once with the
 * nonce of that refusal (RFC 8555, section 6.5).
 */
export class Transport {
	readonly #directoryUrl: string;
	readonly #requestTimeout: number;
	#directory: Directory | null = null;
	#nonce: string | null = null;

	constructor(directoryUrl: string, requestTimeout: number) {
		this.#directoryUrl = directoryUrl;
		this.#requestTimeout = requestTimeout;
	}

	async directory(signal?: AbortSignal): Promise<Directory> {
		if (!this.#directory) {
			const answer = await this.send(this.#directoryUrl, { method: 'GET' }, signal);
			this.#directory = decodeAnswer(answer.body, this.#directoryUrl, directory);
		}

		return this.#directory;
	}

	/** Sends a request signed by `signer`. */
	async post(signer: Signer, request: SignedRequest, signal?: AbortSignal): Promise<Answer> {
		const { newNonce } = await this.directory(signal);
		const headers = new Headers({ 'content-type': 'application/jose+json' });

		if (request.accept) {
			headers.set('accept', request.accept);
		}

		for (let attempt = 1; ; attempt++) {
			const nonce = this.#nonce ?? (await this.#newNonce(newNonce, signal));
			this.#nonce = null;
			const body = signer.jws(request.url, nonce, request.payload);

			try {
				return await this.send(request.url, { method: 'POST', headers, body }, signal);
			} catch (error) {
				if (attempt === 1 && error instanceof AcmeError && error.problem?.type === badNonce) {
					continue;
				}

				throw error;
			}
		}
	}

	async #newNonce(url: string, signal?: AbortSignal) {
		await this.send(url, { method: 'HEAD' }, signal);
		const nonce = this.#nonce;

		if (!nonce) {
			throw new AcmeError('INVALID_RESPONSE', `CA responded to ${url} without a Replay-Nonce header`);
		}

		return nonce;
	}

	/**
	 * Sends a single HTTP request and stores any returned `Replay-Nonce`. Throws `ABORTED` when the signal
	 * aborts, `UNAVAILABLE` on network errors, timeouts, or 5xx responses, and `REFUSED` on 4xx responses.
	 */
	async send(url: string, init: RequestInit, signal?: AbortSignal): Promise<Answer> {
		if (signal?.aborted) {
			throw aborted(signal);
		}

		const timeout = this.#requestTimeout > 0 ? AbortSignal.timeout(this.#requestTimeout) : undefined;
		const signals = [signal, timeout].filter((candidate) => candidate !== undefined);
		const headers = new Headers(init.headers);
		headers.set('user-agent', '@tenkaicloud/acme');
		let response: Response;
		let body: string;

		try {
			response = await fetch(url, { ...init, headers, signal: AbortSignal.any(signals) });
			body = await response.text();
		} catch (error) {
			if (signal?.aborted) {
				throw aborted(signal);
			}

			const message = timeout?.aborted
				? `CA did not answer ${init.method} ${url} within ${this.#requestTimeout} ms`
				: `Could not reach CA at ${url}`;

			throw new AcmeError('UNAVAILABLE', message, { cause: error });
		}

		this.#nonce = response.headers.get('replay-nonce') ?? this.#nonce;
		const retryAfter = retryAfterMs(response.headers.get('retry-after'), new Date());

		if (response.status >= 400) {
			const problem = decodeProblem(body);
			const message = problem?.detail ?? `CA responded with ${response.status} to ${init.method} ${url}`;
			const code = response.status >= 500 ? 'UNAVAILABLE' : 'REFUSED';

			throw new AcmeError(code, message, { status: response.status, problem, retryAfterMs: retryAfter });
		}

		if (response.status >= 300) {
			throw new AcmeError(
				'INVALID_RESPONSE',
				`CA responded with unexpected status ${response.status} to ${init.method} ${url}`,
				{
					status: response.status,
				},
			);
		}

		return { status: response.status, headers: response.headers, body, retryAfterMs: retryAfter };
	}
}

const aborted = (signal: AbortSignal) =>
	new AcmeError('ABORTED', 'The ACME request was aborted', { cause: signal.reason });

/** Reads a `Retry-After` header, in seconds or as an HTTP date. Null when there is none, or an unreadable one. */
export function retryAfterMs(value: string | null, now: Date): number | null {
	const trimmed = value?.trim() ?? '';

	if (/^\d+$/u.test(trimmed)) {
		return Number(trimmed) * 1000;
	}

	const date = trimmed === '' ? Number.NaN : Date.parse(trimmed);

	return Number.isNaN(date) ? null : Math.max(0, date - now.getTime());
}
