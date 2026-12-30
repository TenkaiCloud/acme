// The client against Pebble and its challenge test server: run `test/start-pebble.sh` first.
import assert from 'node:assert/strict';
import { createPrivateKey, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { test } from 'node:test';
import { AcmeClient, certificateId } from '../src/index.js';
import {
	aHostname,
	directoryUrl,
	finish,
	issue,
	newKey,
	proveWithDns01,
	serveHttp01,
	setRenewalInfo,
	until,
} from './pebble.js';
import { rejection } from './rejection.js';

const client = new AcmeClient({ directoryUrl });
const day = 24 * 60 * 60 * 1000;

function anAccount() {
	return client.createAccount({ key: newKey(), contact: ['mailto:ops@acme.test'], termsOfServiceAgreed: true });
}

test('creates an account, and finds the same one again for its key', async () => {
	const key = newKey();

	const created = await client.createAccount({ key, contact: ['mailto:ops@acme.test'], termsOfServiceAgreed: true });
	const found = await new AcmeClient({ directoryUrl }).createAccount({ key, termsOfServiceAgreed: true });
	const other = await anAccount();

	assert.ok(created.url.startsWith(new URL('/my-account/', directoryUrl).href), created.url);
	assert.equal(found.url, created.url);
	assert.notEqual(other.url, created.url);
});

test('issues a certificate through DNS-01, for several names and with the key of its CSR', async () => {
	const account = await anAccount();
	// The second name is longer than the 64 characters a common name holds: it lives only in the SANs.
	const names: [string, string] = [aHostname(), `${'a'.repeat(60)}.${aHostname()}`];

	const { key, chain, order, finalized, valid } = await issue(account, names, { profile: 'default' });
	const certificate = new X509Certificate(chain);

	assert.equal(order.status, 'pending');
	assert.equal(order.profile, 'default');
	assert.deepEqual(order.identifiers.map(({ value }) => value).sort(), [...names].sort());
	assert.ok(['processing', 'valid'].includes(finalized.status));
	assert.equal(valid.status, 'valid');
	assert.deepEqual(certificate.subjectAltName?.split(', ').sort(), names.map((name) => `DNS:${name}`).sort());
	assert.ok(certificate.checkPrivateKey(createPrivateKey(key)));
	// The chain holds the certificate, then the one of its issuer, which signed it.
	const certificates = chain.match(/-----BEGIN CERTIFICATE-----[^-]+-----END CERTIFICATE-----/gu) ?? [];
	assert.equal(certificates.length, 2);
	assert.ok(certificate.verify(new X509Certificate(certificates[1] ?? '').publicKey));
	// The default profile of the Pebble configuration issues for 90 days.
	assert.equal(Math.round((certificate.validToDate.getTime() - certificate.validFromDate.getTime()) / day), 90);
});

test('issues a certificate through HTTP-01, with the profile the order names', async () => {
	const account = await anAccount();
	const hostname = aHostname();
	const order = await account.newOrder({ identifiers: [{ type: 'dns', value: hostname }], profile: 'shortlived' });
	const authorization = await account.getAuthorization(order.authorizations[0] ?? '');
	const challenge = authorization.challenges.find((candidate) => candidate.type === 'http-01');
	assert.ok(challenge);
	await serveHttp01(challenge.token, account.keyAuthorization(challenge.token));

	const answered = await account.answerChallenge(challenge.url);

	const validated = await until(
		() => account.getAuthorization(authorization.url),
		(read) => read.status !== 'pending',
	);

	const { chain } = await finish(account, order, [hostname]);
	const certificate = new X509Certificate(chain);

	assert.equal(order.profile, 'shortlived');
	assert.deepEqual(authorization.identifier, { type: 'dns', value: hostname });
	assert.equal(answered.url, challenge.url);
	assert.equal(validated.status, 'valid');
	assert.equal(validated.challenges.find((candidate) => candidate.url === challenge.url)?.status, 'valid');
	// The short-lived profile of the Pebble configuration issues for 6 days.
	assert.equal(Math.round((certificate.validToDate.getTime() - certificate.validFromDate.getTime()) / day), 6);
});

test('reads why the CA refused a challenge', async () => {
	const account = await anAccount();
	const order = await account.newOrder({ identifiers: [{ type: 'dns', value: aHostname() }] });
	const authorization = await account.getAuthorization(order.authorizations[0] ?? '');
	const challenge = authorization.challenges.find((candidate) => candidate.type === 'dns-01');
	assert.ok(challenge);

	// No TXT record is served for the hostname.
	await account.answerChallenge(challenge.url);

	const refused = await until(
		() => account.getAuthorization(authorization.url),
		(read) => read.status !== 'pending',
	);

	const failed = await account.getOrder(order.url);

	assert.equal(refused.status, 'invalid');
	const error = refused.challenges.find((candidate) => candidate.url === challenge.url)?.error;
	assert.equal(error?.type, 'urn:ietf:params:acme:error:unauthorized');
	assert.match(error?.detail ?? '', /TXT/u);
	assert.equal(failed.status, 'invalid');
});

test('finds a hostname still authorized, until its authorization is deactivated', async () => {
	const account = await anAccount();
	const hostname = aHostname();
	const identifiers = [{ type: 'dns', value: hostname }];
	const first = await account.newOrder({ identifiers });
	const authorization = await account.getAuthorization(first.authorizations[0] ?? '');
	await proveWithDns01(account, authorization);

	const whileAuthorized = await account.newOrder({ identifiers });
	const deactivated = await account.deactivateAuthorization(authorization.url);
	const afterwards = await account.newOrder({ identifiers });
	const reproved = await account.getAuthorization(afterwards.authorizations[0] ?? '');

	assert.equal(whileAuthorized.status, 'ready');
	assert.deepEqual(whileAuthorized.authorizations, first.authorizations);
	assert.equal(deactivated.status, 'deactivated');
	assert.equal(afterwards.status, 'pending');
	assert.equal(reproved.status, 'pending');
	assert.notEqual(reproved.url, authorization.url);
});

test('reads the renewal window of a certificate, and orders its replacement once', async () => {
	const account = await anAccount();
	const hostname = aHostname();
	const { chain } = await issue(account, [hostname]);
	const certificate = new X509Certificate(chain);
	const id = certificateId(chain);

	const information = await client.renewalInfo(id);
	// The hostname is still authorized: the replacement needs no new proof.
	const replacement = await issue(account, [hostname], { replaces: id });
	const again = await rejection(account.newOrder({ identifiers: [{ type: 'dns', value: hostname }], replaces: id }));

	assert.ok(information);
	const { start, end } = information.suggestedWindow;
	assert.ok(certificate.validFromDate < start && start < end && end < certificate.validToDate);
	// Pebble asks to come back in 6 hours, as Let's Encrypt does.
	assert.equal(information.retryAfterMs, 6 * 60 * 60 * 1000);
	assert.equal(replacement.order.replaces, id);
	assert.equal(replacement.order.status, 'ready');
	assert.notEqual(new X509Certificate(replacement.chain).serialNumber, certificate.serialNumber);
	assert.equal(again.code, 'REFUSED');
	assert.equal(again.status, 409);
	assert.equal(again.problem?.type, 'urn:ietf:params:acme:error:alreadyReplaced');
});

test('rejects a renewal window the CA answers unusable as INVALID_RESPONSE', async () => {
	const account = await anAccount();
	const { chain } = await issue(account, [aHostname()]);
	const id = certificateId(chain);

	const answers = [
		'not json',
		JSON.stringify({ suggestedWindow: { start: '2030-01-02T00:00:00Z', end: '2030-01-01T00:00:00Z' } }),
		JSON.stringify({ suggestedWindow: { start: 'soon', end: '2030-01-01T00:00:00Z' } }),
		JSON.stringify({}),
		JSON.stringify({ suggestedWindow: { start: '2030-01-01T00:00:00Z', end: '2030-01-01T00:00:00Z' } }),
		JSON.stringify({ suggestedWindow: { start: '2030-02-30T00:00:00Z', end: '2030-03-05T00:00:00Z' } }),
		JSON.stringify({ suggestedWindow: { start: '2030', end: '2031' } }),
		// The syntax of RFC 3339, with an offset no date can have.
		JSON.stringify({ suggestedWindow: { start: '2030-01-01T00:00:00+99:99', end: '2030-01-02T00:00:00Z' } }),
		JSON.stringify({ suggestedWindow: { start: '2030-01-01T00:00:00Z', end: '2030-01-02T00:00:00+25:00' } }),
	];

	for (const answer of answers) {
		await setRenewalInfo(chain, answer);
		const error = await rejection(client.renewalInfo(id));
		assert.equal(error.code, 'INVALID_RESPONSE', answer);
		// The error keeps the Retry-After; RFC 9773 (section 4.3.3) tells the caller to wait its own default instead.
		assert.deepEqual([error.status, error.retryAfterMs], [200, 6 * 60 * 60 * 1000], answer);
	}

	await setRenewalInfo(
		chain,
		JSON.stringify({
			suggestedWindow: { start: '2030-01-01T00:00:00Z', end: '2030-01-02T00:00:00Z' },
			explanationURL: 'https://acme.test/why',
		}),
	);
	const usable = await client.renewalInfo(id);

	assert.deepEqual(usable, {
		suggestedWindow: { start: new Date('2030-01-01T00:00:00Z'), end: new Date('2030-01-02T00:00:00Z') },
		explanationUrl: 'https://acme.test/why',
		retryAfterMs: 6 * 60 * 60 * 1000,
	});
});

test('reports what the CA refuses with its status and problem', async () => {
	const account = await anAccount();

	const badName = await rejection(account.newOrder({ identifiers: [{ type: 'dns', value: 'not a hostname' }] }));

	const blocked = await rejection(
		account.newOrder({ identifiers: [{ type: 'dns', value: 'www.blocked-domain.example' }] }),
	);

	const unknownProfile = await rejection(
		account.newOrder({ identifiers: [{ type: 'dns', value: aHostname() }], profile: 'eternal' }),
	);

	const { chain } = await issue(account, [aHostname()]);
	const [issuerKey] = certificateId(chain).split('.');
	// A serial Pebble never issued, under the key identifier of its issuer.
	const unknownCertificate = await rejection(client.renewalInfo(`${issuerKey}.AQID`));

	assert.deepEqual([badName.code, badName.status], ['REFUSED', 400]);
	assert.equal(badName.problem?.type, 'urn:ietf:params:acme:error:malformed');
	assert.equal(badName.message, badName.problem?.detail);
	assert.deepEqual([blocked.code, blocked.status], ['REFUSED', 400]);
	assert.equal(blocked.problem?.type, 'urn:ietf:params:acme:error:rejectedIdentifier');
	assert.deepEqual(blocked.problem?.subproblems?.[0]?.identifier, { type: 'dns', value: 'www.blocked-domain.example' });
	assert.deepEqual([unknownProfile.code, unknownProfile.status], ['REFUSED', 400]);
	assert.equal(unknownProfile.problem?.type, 'urn:ietf:params:acme:error:invalidProfile');
	assert.deepEqual([unknownCertificate.code, unknownCertificate.status], ['REFUSED', 404]);
});

test('an account of another key type is refused before any request', async () => {
	const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
	const p521 = generateKeyPairSync('ec', { namedCurve: 'P-521' }).privateKey;
	const unreachable = new AcmeClient({ directoryUrl: 'https://localhost:1/dir' });

	for (const key of [rsa, p521, 'not a key']) {
		const error = await rejection(unreachable.createAccount({ key }));
		assert.equal(error.code, 'INVALID_KEY');
	}

	assert.throws(() => client.account({ key: rsa, url: 'https://localhost:14000/my-account/1' }), {
		code: 'INVALID_KEY',
	});
});

test('creates a P-384 account, restores it by URL, and issues a P-384 certificate', async () => {
	const accountKey = newKey('P-384');
	const created = await client.createAccount({ key: accountKey, termsOfServiceAgreed: true });
	const restored = new AcmeClient({ directoryUrl }).account({ key: accountKey, url: created.url });
	const hostname = aHostname();

	const { key, chain } = await issue(restored, [hostname], { key: newKey('P-384') });
	const certificate = new X509Certificate(chain);

	assert.equal(certificate.publicKey.asymmetricKeyDetails?.namedCurve, 'secp384r1');
	assert.ok(certificate.checkPrivateKey(createPrivateKey(key)));
});

test('issues a P-384 certificate from an existing P-256 account', async () => {
	const account = await anAccount();
	const { key, chain } = await issue(account, [aHostname()], { key: newKey('P-384') });
	const certificate = new X509Certificate(chain);

	assert.equal(certificate.publicKey.asymmetricKeyDetails?.namedCurve, 'secp384r1');
	assert.ok(certificate.checkPrivateKey(createPrivateKey(key)));
});

test('an account given by its key and URL signs for the account the CA created', async () => {
	const key = newKey();
	const created = await client.createAccount({ key, termsOfServiceAgreed: true });
	const restored = new AcmeClient({ directoryUrl }).account({ key, url: created.url });

	const order = await restored.newOrder({ identifiers: [{ type: 'dns', value: aHostname() }] });
	const authorization = await restored.getAuthorization(order.authorizations[0] ?? '');
	const [challenge] = authorization.challenges;

	assert.equal(order.status, 'pending');
	assert.ok(challenge);
	assert.equal(restored.keyAuthorization(challenge.token), created.keyAuthorization(challenge.token));
});
