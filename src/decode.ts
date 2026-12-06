// oxlint-disable anti-slop/no-runtime-typeof, anti-slop/no-unknown-parameters, anti-slop/no-unsafe-dictionary-type -- the I/O boundary of the package: it decodes the JSON the CA answers into its types.
import { AcmeError, type Problem } from './errors.js';
import type { Answer } from './transport.js';

export interface Identifier {
	type: string;
	value: string;
}

/** ACME directory endpoints returned by the CA (RFC 8555, section 7.1.1). */
export interface Directory {
	newNonce: string;
	newAccount: string;
	newOrder: string;
	/** ARI endpoint URL (RFC 9773), or `null` if the CA does not advertise one. */
	renewalInfo: string | null;
}

/** Resource URL and `Retry-After` delay from the response that produced it. */
interface Read {
	url: string;
	/** Delay in milliseconds from the CA's `Retry-After` header, or `null` if absent or unreadable. */
	retryAfterMs: number | null;
}

const orderStatuses = ['pending', 'ready', 'processing', 'valid', 'invalid'] as const;

/** An ACME order (RFC 8555, section 7.1.3). */
export interface Order extends Read {
	status: (typeof orderStatuses)[number];
	expires?: string;
	identifiers: Identifier[];
	/** Certificate profile requested for the order (draft-ietf-acme-profiles). */
	profile?: string;
	/** ARI identifier of the certificate this order replaces (RFC 9773, section 5). */
	replaces?: string;
	error?: Problem;
	authorizations: string[];
	finalize: string;
	/** URL to download the issued certificate once the order is `valid`. */
	certificate?: string;
}

const authorizationStatuses = ['pending', 'valid', 'invalid', 'deactivated', 'expired', 'revoked'] as const;

/** An ACME authorization (RFC 8555, section 7.1.4). */
export interface Authorization extends Read {
	identifier: Identifier;
	status: (typeof authorizationStatuses)[number];
	expires?: string;
	/** Supported challenges (`http-01` and `dns-01`). Other challenge types are omitted. */
	challenges: Challenge[];
	wildcard?: boolean;
}

const challengeTypes = ['http-01', 'dns-01'] as const;
const challengeStatuses = ['pending', 'processing', 'valid', 'invalid'] as const;

/** An `http-01` or `dns-01` challenge (RFC 8555, section 8). */
export interface Challenge {
	type: (typeof challengeTypes)[number];
	url: string;
	status: (typeof challengeStatuses)[number];
	token: string;
	validated?: string;
	/** Problem document explaining why the CA rejected the challenge. */
	error?: Problem;
}

/** Suggested renewal window for a certificate (RFC 9773, section 4.2). */
export interface RenewalInfo {
	suggestedWindow: { start: Date; end: Date };
	explanationUrl: string | null;
	/** Delay in milliseconds before checking again, from `Retry-After`, or `null` if absent or unreadable. */
	retryAfterMs: number | null;
}

/** A member the CA answered without, or with a value of another type. */
class Malformed extends Error {}

type Fields = Readonly<Record<string, unknown>>;

function fields(value: unknown, path: string): Fields {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) {
		throw new Malformed(`${path} is not an object`);
	}

	// SAFETY: an object that is not an array, checked above.
	return value as Fields;
}

function text(value: unknown, path: string): string {
	if (typeof value !== 'string') {
		throw new Malformed(`${path} is not a string`);
	}

	return value;
}

function optional<T>(value: unknown, path: string, decode: (value: unknown, path: string) => T): T | undefined {
	// Some CAs send `null` for a member they leave empty.
	return value === undefined || value === null ? undefined : decode(value, path);
}

function list<T>(value: unknown, path: string, decode: (value: unknown, path: string) => T): T[] {
	if (!Array.isArray(value)) {
		throw new Malformed(`${path} is not an array`);
	}

	return value.map((item, index) => decode(item, `${path}[${index}]`));
}

function oneOf<T extends string>(allowed: readonly T[]) {
	return (value: unknown, path: string): T => {
		const found = allowed.find((candidate) => candidate === value);

		if (found === undefined) {
			throw new Malformed(`${path} is not one of ${allowed.join(', ')}`);
		}

		return found;
	};
}

function identifier(value: unknown, path: string): Identifier {
	const body = fields(value, path);

	return { type: text(body.type, `${path}.type`), value: text(body.value, `${path}.value`) };
}

function problem(value: unknown, path: string): Problem {
	const body = fields(value, path);
	const status = body.status;

	return {
		// A problem without a type is `about:blank` (RFC 7807, section 4.2).
		type: optional(body.type, `${path}.type`, text) ?? 'about:blank',
		detail: optional(body.detail, `${path}.detail`, text),
		status: typeof status === 'number' ? status : undefined,
		identifier: optional(body.identifier, `${path}.identifier`, identifier),
		subproblems: optional(body.subproblems, `${path}.subproblems`, (items, at) => list(items, at, problem)),
	};
}

function challenge(value: unknown, path: string): Challenge | null {
	const body = fields(value, path);
	const type = challengeTypes.find((candidate) => candidate === text(body.type, `${path}.type`));

	if (!type) {
		return null;
	}

	return {
		type,
		url: text(body.url, `${path}.url`),
		status: oneOf(challengeStatuses)(body.status, `${path}.status`),
		token: text(body.token, `${path}.token`),
		validated: optional(body.validated, `${path}.validated`, text),
		error: optional(body.error, `${path}.error`, problem),
	};
}

/** Parses a JSON response body and decodes it with `decode`. Throws `INVALID_RESPONSE` on malformed input. */
export function decodeAnswer<T>(answer: Answer, url: string, decode: (body: Fields) => T): T {
	try {
		return decode(fields(JSON.parse(answer.body), 'body'));
	} catch (error) {
		if (error instanceof Malformed || error instanceof SyntaxError) {
			throw new AcmeError('INVALID_RESPONSE', `CA returned an invalid response body for ${url}: ${error.message}`, {
				cause: error,
				status: answer.status,
				retryAfterMs: answer.retryAfterMs,
			});
		}

		throw error;
	}
}

/** Parses an ACME problem document from an error response body, or returns `null` if it is not one. */
export function decodeProblem(body: string): Problem | null {
	try {
		return problem(JSON.parse(body), 'body');
	} catch {
		return null;
	}
}

export function directory(body: Fields): Directory {
	return {
		newNonce: text(body.newNonce, 'newNonce'),
		newAccount: text(body.newAccount, 'newAccount'),
		newOrder: text(body.newOrder, 'newOrder'),
		renewalInfo: optional(body.renewalInfo, 'renewalInfo', text) ?? null,
	};
}

export function order(body: Fields, read: Read): Order {
	return {
		...read,
		status: oneOf(orderStatuses)(body.status, 'status'),
		expires: optional(body.expires, 'expires', text),
		identifiers: list(body.identifiers, 'identifiers', identifier),
		profile: optional(body.profile, 'profile', text),
		replaces: optional(body.replaces, 'replaces', text),
		error: optional(body.error, 'error', problem),
		authorizations: list(body.authorizations, 'authorizations', text),
		finalize: text(body.finalize, 'finalize'),
		certificate: optional(body.certificate, 'certificate', text),
	};
}

export function authorization(body: Fields, read: Read): Authorization {
	const challenges = list(body.challenges, 'challenges', challenge);

	return {
		...read,
		identifier: identifier(body.identifier, 'identifier'),
		status: oneOf(authorizationStatuses)(body.status, 'status'),
		expires: optional(body.expires, 'expires', text),
		challenges: challenges.filter((candidate) => candidate !== null),
		wildcard: body.wildcard === true ? true : undefined,
	};
}

export function answeredChallenge(body: Fields): Challenge {
	const decoded = challenge(body, 'challenge');

	if (!decoded) {
		throw new Malformed('challenge type must be http-01 or dns-01');
	}

	return decoded;
}

const rfc3339 = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/iu;

/** An RFC 3339 date-time. `new Date()` alone reads `2031` as a date, and `2030-02-30` as March 2. */
function timestamp(value: unknown, path: string): Date {
	const parts = rfc3339.exec(text(value, path))?.slice(1).map(Number);
	const [year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0] = parts ?? [];
	// Date.UTC carries an overflowing field over, so a field out of range comes back changed.
	const carried = new Date(Date.UTC(year, month - 1, day, hour, minute, second));

	const inRange =
		[carried.getUTCMonth(), carried.getUTCDate(), carried.getUTCHours(), carried.getUTCMinutes()].join() ===
		[month - 1, day, hour, minute].join();

	// The offset is not checked above: `+99:99` matches the syntax, and reads as an invalid date.
	const date = new Date(text(value, path));

	if (!parts || !inRange || Number.isNaN(date.getTime())) {
		throw new Malformed(`${path} is not an RFC 3339 date-time`);
	}

	return date;
}

/**
 * Decodes renewal information with a valid window: both bounds must be valid dates with `end` after `start`
 * (RFC 9773, section 4.2).
 */
export function renewalInfo(body: Fields, retryAfterMs: number | null): RenewalInfo {
	const window = fields(body.suggestedWindow, 'suggestedWindow');
	const start = timestamp(window.start, 'suggestedWindow.start');
	const end = timestamp(window.end, 'suggestedWindow.end');

	if (!(end.getTime() > start.getTime())) {
		throw new Malformed('suggestedWindow must have valid dates with end after start');
	}

	return {
		suggestedWindow: { start, end },
		explanationUrl: optional(body.explanationURL, 'explanationURL', text) ?? null,
		retryAfterMs,
	};
}
