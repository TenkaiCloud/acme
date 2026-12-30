import { createHash, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { createRequire } from 'node:module';
import { decodeAnswer, decodeProblem, directory, type Directory } from './decode.js';
import { AcmeError } from './errors.js';
import type { Curve, SigningKey } from './crypto.js';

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

// A nonce is base64url without padding (RFC 8555, section 6.5.1).
const nonceSyntax = /^[\w-]+$/u;
const encode = (text: string) => Buffer.from(text).toString('base64url');

// SAFETY: package.json sits one level above both src/ and build/, and has a version.
const { version } = createRequire(import.meta.url)('../package.json') as { version: string };
const userAgent = `tenkaicloud-acme/${version} node/${process.versions.node}`;

/**
 * The key that signs the requests of an account. A request names the account by its URL once the CA gave
 * one (`kid`), and by its public key before (`jwk`).
 */
export class Signer {
	readonly #key: KeyObject;
	readonly #curve: Curve;
	readonly #jwk: Jwk;
	/** The URL of the account. Null until the CA gave one. */
	readonly kid: string | null;

	constructor({ key, curve }: SigningKey, kid: string | null) {
		this.#key = key;
		this.#curve = curve;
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
		const name = this.kid === null ? { jwk: this.#jwk } : { kid: this.kid };
		const protectedHeader = encode(JSON.stringify({ alg: this.#curve.alg, nonce, url, ...name }));
		const encodedPayload = encode(payload);

		const signature = sign(this.#curve.hash, Buffer.from(`${protectedHeader}.${encodedPayload}`), {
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
 * The HTTP side of one CA: its directory, read once, and the nonce of the last answer to a signed request.
 * Each signed request takes that nonce, or asks newNonce for its own, so two requests never share one. It
 * sends each request once, except a signed one the CA refuses with `badNonce`, which it sends again once
 * (RFC 8555, section 6.5).
 */
export class Transport {
	readonly #directoryUrl: string;
	readonly #requestTimeout: number;
	/** The directory, or the read of it in flight, so concurrent requests read it once. A failed read is forgotten. */
	#directory: Promise<Directory> | null = null;
	#nonce: string | null = null;

	constructor(directoryUrl: string, requestTimeout: number) {
		this.#directoryUrl = directoryUrl;
		this.#requestTimeout = requestTimeout;
	}

	async directory(signal?: AbortSignal): Promise<Directory> {
		if (signal?.aborted) {
			throw aborted(signal);
		}

		// The read is shared, so it does not take the signal of the call that started it: each call waits
		// for it with its own signal, and the request timeout bounds it.
		const read =
			this.#directory ??
			this.send(this.#directoryUrl, { method: 'GET' }).then((answer) =>
				decodeAnswer(answer, this.#directoryUrl, directory),
			);

		if (!this.#directory) {
			this.#directory = read;
			read.catch(() => {
				if (this.#directory === read) {
					this.#directory = null;
				}
			});
		}

		if (!signal) {
			return read;
		}

		return new Promise((resolve, reject) => {
			const abort = () => reject(aborted(signal));
			signal.addEventListener('abort', abort, { once: true });
			read.then(resolve, reject).finally(() => signal.removeEventListener('abort', abort));
		});
	}

	/** Sends a request signed by `signer`. */
	async post(signer: Signer, request: SignedRequest, signal?: AbortSignal): Promise<Answer> {
		const { newNonce } = await this.directory(signal);
		const headers = new Headers({ 'content-type': 'application/jose+json' });

		if (request.accept) {
			headers.set('accept', request.accept);
		}

		for (let attempt = 1; ; attempt++) {
			// Taken before any await, so a concurrent request cannot take the same nonce.
			const spare = this.#nonce;
			this.#nonce = null;
			const nonce = spare ?? (await this.#newNonce(newNonce, signal));
			const body = signer.jws(request.url, nonce, request.payload);

			try {
				return await this.send(request.url, { method: 'POST', headers, body }, signal);
			} catch (error) {
				const refusedNonce = error instanceof AcmeError && error.status === 400 && error.problem?.type === badNonce;

				if (attempt === 1 && refusedNonce) {
					continue;
				}

				throw error;
			}
		}
	}

	/** A nonce of its own, from newNonce: it is never left for another request. */
	async #newNonce(url: string, signal?: AbortSignal) {
		const answer = await this.send(url, { method: 'HEAD' }, signal);
		const nonce = answer.headers.get('replay-nonce');

		if (!nonce || !nonceSyntax.test(nonce)) {
			throw new AcmeError('INVALID_RESPONSE', `CA responded to ${url} without a valid Replay-Nonce header`, {
				status: answer.status,
				retryAfterMs: answer.retryAfterMs,
			});
		}

		return nonce;
	}

	/**
	 * Sends a single HTTP request, without following redirects, and keeps the `Replay-Nonce` of the answer to
	 * a signed request for the next one. Throws `ABORTED` when the signal
	 * aborts, `UNAVAILABLE` on network errors, timeouts, or 5xx responses, and `REFUSED` on 4xx responses.
	 */
	async send(url: string, init: RequestInit, signal?: AbortSignal): Promise<Answer> {
		if (signal?.aborted) {
			throw aborted(signal);
		}

		const timeout = this.#requestTimeout > 0 ? AbortSignal.timeout(this.#requestTimeout) : undefined;
		const signals = [signal, timeout].filter((candidate) => candidate !== undefined);
		const headers = new Headers(init.headers);
		headers.set('user-agent', userAgent);
		let response: Response;
		let body: string;

		try {
			// A redirect would send the JWS to a URL it was not signed for (RFC 8555, section 6.4): it is refused below.
			response = await fetch(url, { ...init, headers, redirect: 'manual', signal: AbortSignal.any(signals) });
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

		const nonce = response.headers.get('replay-nonce');

		if (init.method === 'POST' && nonce && nonceSyntax.test(nonce)) {
			this.#nonce = nonce;
		}

		const retryAfter = retryAfterMs(response.headers.get('retry-after'), new Date());

		if (response.status >= 400) {
			const problem = decodeProblem(body);
			const message = problem?.detail || `CA responded with ${response.status} to ${init.method} ${url}`;
			const code = response.status >= 500 ? 'UNAVAILABLE' : 'REFUSED';

			throw new AcmeError(code, message, { status: response.status, problem, retryAfterMs: retryAfter });
		}

		if (response.status >= 300) {
			throw new AcmeError(
				'INVALID_RESPONSE',
				`CA responded with unexpected status ${response.status} to ${init.method} ${url}`,
				{ status: response.status, retryAfterMs: retryAfter },
			);
		}

		return { status: response.status, headers: response.headers, body, retryAfterMs: retryAfter };
	}
}

const aborted = (signal: AbortSignal) =>
	new AcmeError('ABORTED', 'The ACME request was aborted', { cause: signal.reason });

const httpDate = /^(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2} GMT$/u;

/** Reads a `Retry-After` header, in seconds or as an HTTP date. Null when there is none, or an unreadable one. */
export function retryAfterMs(value: string | null, now: Date): number | null {
	const trimmed = value?.trim() ?? '';

	if (/^\d+$/u.test(trimmed)) {
		return Number(trimmed) * 1000;
	}

	// Only an IMF-fixdate, as RFC 9110 (section 5.6.7) asks a server to send: `Date.parse()` alone reads `-1` as a date.
	const date = httpDate.test(trimmed) ? Date.parse(trimmed) : Number.NaN;

	return Number.isNaN(date) ? null : Math.max(0, date - now.getTime());
}
