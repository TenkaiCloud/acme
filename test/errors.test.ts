// How the client fails, against a CA scripted by each test.
import assert from 'node:assert/strict';
import { generateKeyPairSync, verify } from 'node:crypto';
import { test } from 'node:test';
import { AcmeClient } from '../src/index.js';
import { fakeCa, problem } from './fake_ca.js';
import { rejection } from './rejection.js';

const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;

const identifiers = [{ type: 'dns', value: 'a.test' }];
const signedRequests = (received: { method: string }[]) => received.filter(({ method }) => method === 'POST');

for (const answer of [
	{ status: 503, type: 'serverInternal', code: 'UNAVAILABLE' },
	{ status: 403, type: 'unauthorized', code: 'REFUSED' },
	{ status: 429, type: 'rateLimited', code: 'REFUSED' },
]) {
	test(`reports a ${answer.status} as ${answer.code}, with its problem, without sending it again`, async (t) => {
		const ca = await fakeCa(t, (request, response) => {
			if (request.path === '/account') {
				problem(response, answer.status, answer.type, { 'Retry-After': '7200' });
			}
		});

		const error = await rejection(new AcmeClient(ca).createAccount({ key }));

		assert.equal(error.code, answer.code);
		assert.equal(error.status, answer.status);
		assert.equal(error.problem?.type, `urn:ietf:params:acme:error:${answer.type}`);
		assert.equal(error.message, `${answer.type} from the fake CA`);
		assert.equal(error.retryAfterMs, 2 * 60 * 60 * 1000);
		assert.equal(signedRequests(ca.received).length, 1);
	});
}

test('reports a 500 without a problem document as UNAVAILABLE', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			response.writeHead(500, { 'Content-Type': 'text/html' });
			response.end('<html>Bad gateway</html>');
		}
	});

	const error = await rejection(new AcmeClient(ca).createAccount({ key }));

	assert.deepEqual([error.code, error.status, error.problem], ['UNAVAILABLE', 500, null]);
	assert.match(error.message, /500 to POST/u);
});

test('reads a Retry-After given as an HTTP date, and ignores one it cannot read', async (t) => {
	const inTwoHours = new Date(Date.now() + 2 * 60 * 60 * 1000).toUTCString();
	const retryAfters = [inTwoHours, 'later', '-1', '1.5'];

	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			problem(response, 429, 'rateLimited', { 'Retry-After': retryAfters.shift() ?? '' });
		}
	});

	const client = new AcmeClient(ca);

	const dated = await rejection(client.createAccount({ key }));
	const unreadable = await Promise.all([1, 2, 3].map(() => rejection(client.createAccount({ key }))));

	// The HTTP date counts whole seconds.
	assert.ok(Math.abs((dated.retryAfterMs ?? 0) - 2 * 60 * 60 * 1000) < 2000, String(dated.retryAfterMs));
	// `Date.parse()` alone reads `-1` and `1.5` as dates in the past, which would mean "retry now".
	assert.deepEqual(
		unreadable.map((error) => error.retryAfterMs),
		[null, null, null],
	);
});

test('sends a request refused with badNonce once more, with the nonce of the refusal', async (t) => {
	let refusals = 0;

	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account' && refusals++ === 0) {
			problem(response, 400, 'badNonce');
		} else if (request.path === '/account') {
			response.writeHead(201, { 'Content-Type': 'application/json', 'Location': '/account/1' });
			response.end('{}');
		}
	});

	const account = await new AcmeClient(ca).createAccount({ key });

	assert.equal(account.url, `${ca.url}/account/1`);
	assert.deepEqual(ca.received, [
		{ method: 'GET', path: '/dir', nonce: null },
		{ method: 'HEAD', path: '/nonce', nonce: null },
		{ method: 'POST', path: '/account', nonce: 'nonce-1' },
		{ method: 'POST', path: '/account', nonce: 'nonce-2' },
	]);
});

test('reports a second badNonce in a row as REFUSED', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			problem(response, 400, 'badNonce');
		}
	});

	const error = await rejection(new AcmeClient(ca).createAccount({ key }));

	assert.equal(error.code, 'REFUSED');
	assert.equal(error.problem?.type, 'urn:ietf:params:acme:error:badNonce');
	assert.equal(signedRequests(ca.received).length, 2);
});

test('signs each request with the nonce of the previous answer, and reads the directory once', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			response.writeHead(201, { 'Content-Type': 'application/json', 'Location': '/account/1' });
			response.end('{}');
		}

		if (request.path === '/authz/1') {
			response.writeHead(200, { 'Content-Type': 'application/json', 'Retry-After': '3' });
			response.end(
				JSON.stringify({
					identifier: { type: 'dns', value: 'a.test' },
					status: 'pending',
					challenges: [
						{ type: 'tls-alpn-01', url: '/chall/0', status: 'pending', token: 't0' },
						{ type: 'dns-01', url: '/chall/1', status: 'pending', token: 't1' },
						{ type: 'dns-persist-01', url: '/chall/2', status: 'pending' },
					],
				}),
			);
		}
	});

	const client = new AcmeClient(ca);

	const account = await client.createAccount({ key });
	const authorization = await account.getAuthorization(`${ca.url}/authz/1`);

	assert.deepEqual(
		ca.received.map(({ method, path, nonce }) => `${method} ${path} ${nonce}`),
		['GET /dir null', 'HEAD /nonce null', 'POST /account nonce-1', 'POST /authz/1 nonce-2'],
	);
	// Only the challenges the client answers are kept.
	assert.deepEqual(authorization.challenges, [
		{ type: 'dns-01', url: '/chall/1', status: 'pending', token: 't1', validated: undefined, error: undefined },
	]);
	assert.equal(authorization.retryAfterMs, 3000);
	assert.equal(authorization.url, `${ca.url}/authz/1`);
});

test('reports a CA it cannot reach as UNAVAILABLE, without a status', async () => {
	const error = await rejection(new AcmeClient({ directoryUrl: 'http://127.0.0.1:1/dir' }).createAccount({ key }));

	assert.deepEqual([error.code, error.status], ['UNAVAILABLE', null]);
	assert.ok(error.cause);
});

test('reports a CA that does not answer within requestTimeout as UNAVAILABLE, and never sends its nonce again', async (t) => {
	let silent = true;

	const ca = await fakeCa(t, async (request, response) => {
		if (request.path === '/account' && silent) {
			silent = false;
			await new Promise(() => {});
		}

		if (request.path === '/account') {
			response.writeHead(201, { 'Content-Type': 'application/json', 'Location': '/account/1' });
			response.end('{}');
		}
	});

	const client = new AcmeClient({ ...ca, requestTimeout: 200 });
	const started = Date.now();

	const error = await rejection(client.createAccount({ key }));
	await client.createAccount({ key });

	assert.deepEqual([error.code, error.status], ['UNAVAILABLE', null]);
	assert.match(error.message, /did not answer POST .* within 200 ms/u);
	assert.ok(Date.now() - started < 5000);
	// The nonce of the request without an answer may have been used: the next request asks for a new one.
	assert.deepEqual(
		ca.received.map(({ method, path, nonce }) => `${method} ${path} ${nonce}`),
		['GET /dir null', 'HEAD /nonce null', 'POST /account nonce-1', 'HEAD /nonce null', 'POST /account nonce-3'],
	);
});

test('sends nothing more once the signal aborts between two requests of one call', async (t) => {
	const directoryAsked = Promise.withResolvers<void>();
	const directoryHeld = Promise.withResolvers<void>();

	const ca = await fakeCa(t, async (request) => {
		if (request.path === '/dir') {
			directoryAsked.resolve();
			await directoryHeld.promise;
		}
	});

	const lock = new AbortController();
	const lockLost = new Error('The lock was lost');

	const creating = rejection(new AcmeClient(ca).createAccount({ key, signal: lock.signal }));
	await directoryAsked.promise;
	lock.abort(lockLost);
	directoryHeld.resolve();
	const error = await creating;

	assert.deepEqual([error.code, error.name], ['ABORTED', 'AbortError']);
	assert.equal(error.cause, lockLost);
	assert.deepEqual(
		ca.received.map(({ path }) => path),
		['/dir'],
	);
});

test('reads the directory once for concurrent calls, and again after a failed read', async (t) => {
	let failures = 1;

	const ca = await fakeCa(t, async (request, response) => {
		if (request.path === '/dir' && failures > 0) {
			failures -= 1;
			response.writeHead(503);
			response.end();
		} else if (request.path === '/dir') {
			// Holds the answer, so every call below asks while the read is in flight.
			await new Promise((resolve) => setTimeout(resolve, 50));
		}
	});

	const client = new AcmeClient(ca);
	const failed = await rejection(client.directory());
	const controller = new AbortController();
	const reading = client.directory();
	const abortedReading = rejection(client.directory({ signal: controller.signal }));
	const informationReading = rejection(client.renewalInfo('a.b'));
	controller.abort(new Error('stop'));
	const [read, aborted, information] = await Promise.all([reading, abortedReading, informationReading]);

	assert.equal(failed.code, 'UNAVAILABLE');
	assert.equal(read.newOrder, `${ca.url}/order`);
	// Its own signal stops one call, not the read the others wait for.
	assert.equal(aborted.code, 'ABORTED');
	// The fake CA has no window: the call got past the shared directory.
	assert.equal(information.code, 'REFUSED');
	assert.deepEqual(
		ca.received.map(({ path }) => path),
		['/dir', '/dir', '/renewal-info/a.b'],
	);
});

test('an aborted signal sends no request at all', async (t) => {
	const ca = await fakeCa(t, () => {});

	const error = await rejection(new AcmeClient(ca).renewalInfo('a.b', { signal: AbortSignal.abort() }));

	assert.equal(error.code, 'ABORTED');
	assert.deepEqual(ca.received, []);
});

test('reports an answer it cannot use as INVALID_RESPONSE', async (t) => {
	const order = { status: 'pending', identifiers: [], authorizations: [] };

	const answers = new Map([
		['/account', { headers: {}, body: '{}' }],
		['/order', { headers: { Location: '/order/1' }, body: JSON.stringify(order) }],
	]);

	const ca = await fakeCa(t, (request, response) => {
		const answer = answers.get(request.path);

		if (answer) {
			response.writeHead(201, { 'Content-Type': 'application/json', ...answer.headers });
			response.end(answer.body);
		}
	});

	const client = new AcmeClient(ca);

	const broken = await fakeCa(t, (request, response) => {
		response.writeHead(200, { 'Content-Type': 'text/html' });
		response.end('<html>Welcome</html>');
	});

	const noLocation = await rejection(client.createAccount({ key }));

	const noFinalize = await rejection(
		client.account({ key, url: `${ca.url}/account/1` }).newOrder({ identifiers: [{ type: 'dns', value: 'a.test' }] }),
	);

	const notADirectory = await rejection(new AcmeClient(broken).createAccount({ key }));

	assert.equal(noLocation.code, 'INVALID_RESPONSE');
	assert.match(noLocation.message, /without a valid Location/u);
	assert.equal(noLocation.status, 201);
	assert.equal(noFinalize.code, 'INVALID_RESPONSE');
	assert.equal(noFinalize.status, 201);
	assert.match(noFinalize.message, /finalize is not a string/u);
	assert.equal(notADirectory.code, 'INVALID_RESPONSE');
});

test('answers no renewal information for a CA that publishes none', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/dir') {
			response.writeHead(200, { 'Content-Type': 'application/json' });
			response.end(
				JSON.stringify({ newNonce: `${ca.url}/nonce`, newAccount: `${ca.url}/account`, newOrder: `${ca.url}/order` }),
			);
		}
	});

	const client = new AcmeClient(ca);
	const information = await client.renewalInfo('a.b');
	const aborted = await rejection(client.renewalInfo('a.b', { signal: AbortSignal.abort() }));
	await client
		.account({ key, url: `${ca.url}/account/1` })
		.newOrder({ identifiers, replaces: 'a.b' })
		.catch(() => null);

	assert.equal(information, null);
	assert.equal(aborted.code, 'ABORTED');
	// RFC 9773 (section 5): no `replaces` for a CA that publishes no renewal information.
	assert.deepEqual(ca.payloads, [JSON.stringify({ identifiers })]);
	assert.deepEqual(
		ca.received.map(({ path }) => path),
		['/dir', '/nonce', '/order'],
	);
});

test('refuses a redirect instead of sending its JWS to another URL', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			response.writeHead(307, { Location: '/elsewhere' });
			response.end();
		}
	});

	const error = await rejection(new AcmeClient(ca).createAccount({ key }));

	assert.deepEqual([error.code, error.status], ['INVALID_RESPONSE', 307]);
	assert.ok(!ca.received.some(({ path }) => path === '/elsewhere'));
});

test('reads members a CA sends as null as absent', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		response.writeHead(200, { 'Content-Type': 'application/json' });

		if (request.path === '/dir') {
			response.end(
				JSON.stringify({ newNonce: `${ca.url}/nonce`, newAccount: '/a', newOrder: '/o', renewalInfo: null }),
			);
		} else if (request.path === '/authz/1') {
			const challenge = {
				type: 'dns-01',
				url: '/chall/1',
				status: 'pending',
				token: 't1',
				error: null,
				validated: null,
			};

			response.end(
				JSON.stringify({ identifier: identifiers[0], status: 'pending', expires: null, challenges: [challenge] }),
			);
		} else if (request.path === '/order/1') {
			const error = { detail: 'no type, so about:blank', subproblems: null };
			response.end(
				JSON.stringify({
					status: 'invalid',
					identifiers,
					authorizations: [],
					finalize: '/f',
					certificate: null,
					error,
				}),
			);
		} else {
			response.end();
		}
	});

	const client = new AcmeClient(ca);
	const account = client.account({ key, url: `${ca.url}/account/1` });

	const authorization = await account.getAuthorization(`${ca.url}/authz/1`);
	const order = await account.getOrder(`${ca.url}/order/1`);

	const information = await client.renewalInfo('a.b');

	assert.equal(information, null);
	assert.equal(authorization.expires, undefined);
	assert.equal(authorization.challenges[0]?.error, undefined);
	assert.equal(order.certificate, undefined);
	assert.deepEqual(order.error?.type, 'about:blank');
});

test('refuses a certificate download that is not a PEM chain', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/cert/1') {
			response.writeHead(200, { 'Content-Type': 'text/html' });
			response.end('<html>Welcome</html>');
		}
	});

	const error = await rejection(
		new AcmeClient(ca).account({ key, url: `${ca.url}/account/1` }).downloadCertificate(`${ca.url}/cert/1`),
	);

	assert.deepEqual([error.code, error.status], ['INVALID_RESPONSE', 200]);
});

test('refuses a Location it cannot read', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			response.writeHead(201, { 'Content-Type': 'application/json', 'Location': 'http://[::1' });
			response.end('{}');
		}
	});

	const error = await rejection(new AcmeClient(ca).createAccount({ key }));

	assert.equal(error.code, 'INVALID_RESPONSE');
});

for (const { namedCurve, alg, hash, signatureBytes } of [
	{ namedCurve: 'P-256', alg: 'ES256', hash: 'sha256', signatureBytes: 64 },
	{ namedCurve: 'P-384', alg: 'ES384', hash: 'sha384', signatureBytes: 96 },
]) {
	test(`signs JWS requests with ${alg} and ${hash} for ${namedCurve} keys`, async (t) => {
		const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve });

		const ca = await fakeCa(t, (request, response) => {
			if (request.path === '/account') {
				response.writeHead(201, { 'Content-Type': 'application/json', 'Location': '/account/1' });
				response.end('{}');
			} else if (request.path === '/order/1') {
				response.writeHead(200, { 'Content-Type': 'application/json' });
				response.end(JSON.stringify({ status: 'pending', identifiers, authorizations: [], finalize: '/f' }));
			}
		});

		const account = await new AcmeClient(ca).createAccount({ key: privateKey });
		await account.getOrder(`${ca.url}/order/1`);

		assert.equal(ca.signed.length, 2);
		assert.equal(ca.signed[0]?.header.jwk?.crv, namedCurve);
		assert.equal(ca.signed[1]?.header.kid, account.url);

		for (const jws of ca.signed) {
			assert.equal(jws.header.alg, alg);
			const signature = Buffer.from(jws.signature, 'base64url');
			assert.equal(signature.length, signatureBytes);
			assert.ok(
				verify(
					hash,
					Buffer.from(`${jws.protected}.${jws.payload}`),
					{ key: publicKey, dsaEncoding: 'ieee-p1363' },
					signature,
				),
			);
		}
	});
}
