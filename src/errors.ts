/** An ACME problem document returned by the CA (RFC 8555, section 6.7). */
export interface Problem {
	/** Problem type URI, such as `urn:ietf:params:acme:error:rateLimited`. */
	type: string;
	detail?: string;
	status?: number;
	/** Identifier associated with a subproblem. */
	identifier?: { type: string; value: string };
	subproblems?: Problem[];
}

/**
 * - `REFUSED`: the CA responded with 4xx. `problem` holds the details when present.
 * - `UNAVAILABLE`: the CA responded with 5xx (`status` is set), could not be reached, or timed out past
 *   `requestTimeout` (`status` is `null`).
 * - `INVALID_RESPONSE`: the CA returned a response the client cannot use, such as an unexpected status or a
 *   body missing a required field.
 * - `ABORTED`: the call's `signal` aborted (`name` is `'AbortError'`, `cause` is `signal.reason`).
 * - `INVALID_KEY`: the key is not a readable ECDSA P-256 or P-384 private key.
 * - `INVALID_CERTIFICATE`: the certificate cannot be read, or has no serial number or Authority Key Identifier.
 */
export type AcmeErrorCode =
	| 'REFUSED'
	| 'UNAVAILABLE'
	| 'INVALID_RESPONSE'
	| 'ABORTED'
	| 'INVALID_KEY'
	| 'INVALID_CERTIFICATE';

export interface AcmeErrorOptions extends ErrorOptions {
	status?: number | null;
	problem?: Problem | null;
	retryAfterMs?: number | null;
}

/** Error thrown by this package. `code` identifies the failure; the other fields carry details from the CA response. */
export class AcmeError extends Error {
	readonly code: AcmeErrorCode;
	/** HTTP status returned by the CA, or `null` if no response was received or the error happened locally. */
	readonly status: number | null;
	/** ACME problem document returned by the CA, or `null` if none was sent. */
	readonly problem: Problem | null;
	/** Delay in milliseconds from the CA's `Retry-After` header, or `null` if absent or unreadable. */
	readonly retryAfterMs: number | null;

	constructor(code: AcmeErrorCode, message: string, options: AcmeErrorOptions = {}) {
		super(message, options);
		this.code = code;
		this.name = code === 'ABORTED' ? 'AbortError' : 'AcmeError';
		this.status = options.status ?? null;
		this.problem = options.problem ?? null;
		this.retryAfterMs = options.retryAfterMs ?? null;
	}
}
