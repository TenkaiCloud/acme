// Pebble, the test CA of Let's Encrypt, and its challenge test server, as `test/start-pebble.sh` starts them.
import { generateKeyPairSync } from 'node:crypto';
import { readFileSync } from 'node:fs';
import tls from 'node:tls';
import { AcmeError, createCsr, type Account, type Authorization, type Order } from '../src/index.js';

export const directoryUrl = process.env.PEBBLE_DIRECTORY_URL ?? 'https://localhost:14000/dir';
const managementUrl = process.env.PEBBLE_MANAGEMENT_URL ?? 'https://localhost:15000';
const challengeServerUrl = process.env.CHALLTESTSRV_URL ?? 'http://localhost:8055';

// Pebble serves its API with a certificate of its test CA, which `fetch` then trusts.
tls.setDefaultCACertificates([
	...tls.getCACertificates('default'),
	readFileSync(new URL('pebble/pebble.minica.pem', import.meta.url), 'utf8'),
]);

/** A new ECDSA private key, as PEM. */
export function newKey(namedCurve: 'P-256' | 'P-384' = 'P-256') {
	return generateKeyPairSync('ec', { namedCurve }).privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
}

/** A hostname no other test ordered, so Pebble holds no authorization for it. */
export function aHostname() {
	return `web-${Math.random().toString(36).slice(2, 10)}.acme.test`;
}

export const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Reads `read` until `done` holds, as a client polls an authorization or an order. */
export async function until<T>(read: () => Promise<T>, done: (value: T) => boolean) {
	for (let attempt = 1; ; attempt++) {
		const value = await read();

		if (done(value) || attempt === 100) {
			return value;
		}

		await sleep(100);
	}
}

/** A request to the management interface of the challenge test server. */
interface Management {
	host?: string;
	value?: string;
	token?: string;
	content?: string;
}

async function manage(operation: string, body: Management) {
	const response = await fetch(`${challengeServerUrl}/${operation}`, { method: 'POST', body: JSON.stringify(body) });

	if (!response.ok) {
		throw new Error(`The challenge test server answered ${response.status} to ${operation}`);
	}
}

/** Makes the nameservers Pebble asks serve the TXT record of a DNS-01 challenge. */
export function serveTxt(hostname: string, value: string) {
	return manage('set-txt', { host: `_acme-challenge.${hostname}.`, value });
}

/** Makes the challenge test server answer the HTTP-01 challenge of `token`, on the port Pebble reads. */
export function serveHttp01(token: string, content: string) {
	return manage('add-http01', { token, content });
}

/** Overrides the renewal information Pebble answers for a certificate: anything, even malformed JSON. */
export async function setRenewalInfo(certificate: string, answer: string) {
	const response = await fetch(`${managementUrl}/set-renewal-info/`, {
		method: 'POST',
		body: JSON.stringify({ Certificate: certificate, ARIResponse: answer }),
	});

	if (!response.ok) {
		throw new Error(`Pebble answered ${response.status} to set-renewal-info`);
	}
}

/** Proves the hostname of an authorization with DNS-01, and reads the authorization until Pebble decided. */
export async function proveWithDns01(account: Account, authorization: Authorization) {
	const challenge = authorization.challenges.find((candidate) => candidate.type === 'dns-01');

	if (!challenge) {
		throw new Error('Pebble offered no dns-01 challenge');
	}

	await serveTxt(authorization.identifier.value, account.dns01TxtValue(challenge.token));
	await account.answerChallenge(challenge.url);

	return until(
		() => account.getAuthorization(authorization.url),
		(read) => read.status !== 'pending',
	);
}

/**
 * Opens an order for the names. Pebble indexes a certificate it just issued a moment after it answers, and
 * answers a `replaces` that names it before with a 500 "could not find an order": the test waits for it.
 */
async function newOrder(account: Account, names: string[], options: { profile?: string; replaces?: string }) {
	const identifiers = names.map((value) => ({ type: 'dns', value }));

	for (let attempt = 1; ; attempt++) {
		try {
			return await account.newOrder({ identifiers, ...options });
		} catch (error) {
			const notIndexed = error instanceof AcmeError && /could not find an order/u.test(error.message);

			if (!notIndexed || attempt === 20) {
				throw error;
			}

			await sleep(100);
		}
	}
}

/** Finalizes an order whose names are proven, with a new key (or the given one), and downloads the chain. */
export async function finish(
	account: Account,
	order: Order,
	names: [string, ...string[]],
	options: { key?: string } = {},
) {
	const key = options.key ?? newKey();

	const ready = await until(
		() => account.getOrder(order.url),
		(read) => read.status !== 'pending',
	);

	const finalized = await account.finalizeOrder(ready, createCsr({ key, names }));

	const valid = await until(
		() => account.getOrder(order.url),
		(read: Order) => read.status !== 'processing',
	);

	const chain = await account.downloadCertificate(valid.certificate ?? '');

	return { key, chain, finalized, valid };
}

/**
 * Orders a certificate for the names, proves each with DNS-01, finalizes with a new key (or the given one),
 * and downloads the chain. Returns the key of the certificate, the chain, and the orders it went through.
 */
export async function issue(
	account: Account,
	names: [string, ...string[]],
	options: { profile?: string; replaces?: string; key?: string } = {},
) {
	const order = await newOrder(account, names, options);

	for (const url of order.authorizations) {
		const authorization = await account.getAuthorization(url);

		if (authorization.status === 'pending') {
			await proveWithDns01(account, authorization);
		}
	}

	return { order, ...(await finish(account, order, names, { key: options.key })) };
}
