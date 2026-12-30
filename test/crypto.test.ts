// The certificate identifiers of ARI, on certificates made by OpenSSL (`test/fixtures`).
import assert from 'node:assert/strict';
import { createPublicKey, generateKeyPairSync, verify, X509Certificate } from 'node:crypto';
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

/** Splits a DER SEQUENCE into its raw TLV elements so a CSR can be verified independently. */
function derElements(sequence: Buffer): Buffer[] {
	assert.equal(sequence.readUInt8(0), 0x30);
	let offset = 2;
	let length = sequence.readUInt8(1);

	if (length > 0x7f) {
		const size = length & 0x7f;
		length = sequence.readUIntBE(offset, size);
		offset += size;
	}

	const end = offset + length;
	const elements: Buffer[] = [];

	while (offset < end) {
		const start = offset;
		let itemLength = sequence.readUInt8(offset + 1);
		offset += 2;

		if (itemLength > 0x7f) {
			const size = itemLength & 0x7f;
			itemLength = sequence.readUIntBE(offset, size);
			offset += size;
		}

		offset += itemLength;
		elements.push(sequence.subarray(start, offset));
	}

	return elements;
}

for (const { namedCurve, hash, algorithm } of [
	// RFC 5758 section 3.2: AlgorithmIdentifier omits parameters for ecdsa-with-SHA256 / ecdsa-with-SHA384.
	{ namedCurve: 'P-256', hash: 'sha256', algorithm: Buffer.from('300a06082a8648ce3d040302', 'hex') },
	{ namedCurve: 'P-384', hash: 'sha384', algorithm: Buffer.from('300a06082a8648ce3d040303', 'hex') },
]) {
	test(`signs a ${namedCurve} CSR with ${hash} and its signature algorithm OID`, () => {
		const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve });
		const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();

		for (const input of [privateKey, pem]) {
			const csr = createCsr({ key: input, names: ['example.com'] });
			const [info, signatureAlgorithm, bitString] = derElements(csr);

			assert.ok(info && signatureAlgorithm && bitString);
			assert.deepEqual(signatureAlgorithm, algorithm);
			// BIT STRING: tag 0x03, length (1 or 2 bytes for ECDSA DER signatures), then 0x00 unused-bits byte.
			const headerLength = bitString.readUInt8(1) > 0x7f ? 2 + (bitString.readUInt8(1) & 0x7f) : 2;
			assert.equal(bitString.readUInt8(0), 0x03);
			assert.equal(bitString.readUInt8(headerLength), 0x00);
			const signature = bitString.subarray(headerLength + 1);
			assert.ok(verify(hash, info, publicKey, signature));
		}
	});
}

test('refuses a name that is not ASCII, and a key that is not ECDSA P-256 or P-384', () => {
	const rsa = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
	const p521 = generateKeyPairSync('ec', { namedCurve: 'P-521' }).privateKey;
	const publicKey = createPublicKey(key);

	assert.throws(() => createCsr({ key, names: ['café.example'] }), TypeError);
	assert.throws(() => createCsr({ key: rsa, names: ['a.example'] }), { code: 'INVALID_KEY' });
	assert.throws(() => createCsr({ key: p521, names: ['a.example'] }), { code: 'INVALID_KEY' });
	assert.throws(() => createCsr({ key: publicKey, names: ['a.example'] }), { code: 'INVALID_KEY' });
});
