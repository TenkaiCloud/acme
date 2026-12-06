// The certificate identifiers of ARI, on certificates made by OpenSSL (`test/fixtures`).
import assert from 'node:assert/strict';
import { generateKeyPairSync, X509Certificate } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { certificateId, createCsr } from '../src/index.js';

const fixture = (name: string) => readFileSync(new URL(`fixtures/${name}`, import.meta.url), 'utf8');

// `openssl x509 -noout -ext authorityKeyIdentifier` of the fixtures, all issued by `fixtures/ca.pem`.
const keyIdentifier = Buffer.from('ccf8079d81d8499973a3d2a015159cf208af591b', 'hex').toString('base64url');

test('names a certificate by the key identifier of its issuer and the DER of its serial', () => {
	// Serial 0x7f3a01 encodes as is; 0x8f3a01 sets the first bit, so DER puts a zero byte before it.
	assert.equal(
		certificateId(fixture('low-serial.pem')),
		`${keyIdentifier}.${Buffer.from('7f3a01', 'hex').toString('base64url')}`,
	);
	assert.equal(
		certificateId(fixture('high-serial.pem')),
		`${keyIdentifier}.${Buffer.from('008f3a01', 'hex').toString('base64url')}`,
	);
});

test('names the first certificate of a chain', () => {
	assert.equal(
		certificateId(`${fixture('high-serial.pem')}${fixture('ca.pem')}`),
		certificateId(fixture('high-serial.pem')),
	);
});

test('refuses a certificate without an Authority Key Identifier, or that is not one', () => {
	assert.throws(() => certificateId(fixture('no-aki.pem')), {
		code: 'INVALID_CERTIFICATE',
		message: /Authority Key Identifier/u,
	});
	assert.throws(() => certificateId('not a certificate'), { code: 'INVALID_CERTIFICATE', message: /cannot be read/u });
});

test('names a certificate given as DER', () => {
	const der = new X509Certificate(fixture('high-serial.pem')).raw;

	assert.equal(certificateId(der), certificateId(fixture('high-serial.pem')));
});

const key = generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey;

// The common name attribute (2.5.4.3), as DER.
const commonName = Buffer.from('0603550403', 'hex');

test('puts the first name in the common name only when it fits its 64 characters', () => {
	const fits = `${'a'.repeat(60)}.com`;
	const tooLong = `${'a'.repeat(61)}.com`;

	assert.ok(createCsr({ key, names: [fits] }).includes(commonName));
	assert.ok(!createCsr({ key, names: [tooLong, fits] }).includes(commonName));
	assert.ok(createCsr({ key, names: [tooLong] }).includes(Buffer.from(tooLong)));
});

test('refuses a name that is not ASCII, and a key that is not ECDSA P-256', () => {
	const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;

	assert.throws(() => createCsr({ key, names: ['café.example'] }), TypeError);
	assert.throws(() => createCsr({ key: rsa, names: ['a.example'] }), { code: 'INVALID_KEY' });
});
