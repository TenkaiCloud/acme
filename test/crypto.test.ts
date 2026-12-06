// The certificate identifiers of ARI, on certificates made by OpenSSL (`test/fixtures`).
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { certificateId } from '../src/index.js';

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
