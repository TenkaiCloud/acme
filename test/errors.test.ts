// How the client fails, against a CA scripted by each test.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import { test } from 'node:test';
import { AcmeClient } from '../src/index.js';
import { fakeCa, problem } from './fake_ca.js';
import { rejection } from './rejection.js';

const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;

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
	const retryAfters = [inTwoHours, 'later'];

	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/account') {
			problem(response, 429, 'rateLimited', { 'Retry-After': retryAfters.shift() ?? '' });
		}
	});

	const client = new AcmeClient(ca);

	const dated = await rejection(client.createAccount({ key }));
	const unreadable = await rejection(client.createAccount({ key }));

	// The HTTP date counts whole seconds.
	assert.ok(Math.abs((dated.retryAfterMs ?? 0) - 2 * 60 * 60 * 1000) < 2000, String(dated.retryAfterMs));
	assert.equal(unreadable.retryAfterMs, null);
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
	assert.match(noLocation.message, /without a Location/u);
	assert.equal(noFinalize.code, 'INVALID_RESPONSE');
	assert.match(noFinalize.message, /finalize is not a string/u);
	assert.equal(notADirectory.code, 'INVALID_RESPONSE');
});

test('answers no renewal information for a CA that publishes none', async (t) => {
	const ca = await fakeCa(t, (request, response) => {
		if (request.path === '/dir') {
			response.writeHead(200, { 'Content-Type': 'application/json' });
			response.end(JSON.stringify({ newNonce: '/nonce', newAccount: '/account', newOrder: '/order' }));
		}
	});

	const information = await new AcmeClient(ca).renewalInfo('a.b');

	assert.equal(information, null);
	assert.deepEqual(
		ca.received.map(({ path }) => path),
		['/dir'],
	);
});
