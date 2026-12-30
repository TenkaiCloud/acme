import { createPrivateKey, createPublicKey, KeyObject, sign, X509Certificate } from 'node:crypto';
import { AcmeError } from './errors.js';

/** An ECDSA P-256 or P-384 private key, as a `KeyObject` or PEM string. */
export type PrivateKey = KeyObject | string;

/** Signing parameters for a supported ECDSA curve. */
export interface Curve {
	/** JWS `alg` header value (RFC 7518, section 3.1). */
	alg: 'ES256' | 'ES384';
	/** Hash algorithm paired with this curve for JWS and CSR signatures. */
	hash: 'sha256' | 'sha384';
	/** DER-encoded signature algorithm OID for a CSR (RFC 5758, section 3.2). */
	signatureAlgorithm: Buffer;
}

/** A validated ECDSA P-256 or P-384 private key paired with its curve's signing parameters. */
export interface SigningKey {
	key: KeyObject;
	curve: Curve;
}

const oid = (hex: string) => Buffer.from(hex, 'hex');
const ecdsaWithSha256 = oid('06082a8648ce3d040302');
const ecdsaWithSha384 = oid('06082a8648ce3d040303');
const extensionRequest = oid('06092a864886f70d01090e');
const subjectAltName = oid('0603551d11');
const commonName = oid('0603550403');

const curves = new Map<string, Curve>([
	['prime256v1', { alg: 'ES256', hash: 'sha256', signatureAlgorithm: ecdsaWithSha256 }],
	['secp384r1', { alg: 'ES384', hash: 'sha384', signatureAlgorithm: ecdsaWithSha384 }],
]);

/** Parses and validates `key` as an ECDSA P-256 or P-384 private key. Throws `INVALID_KEY` otherwise. */
export function privateKeyOf(key: PrivateKey): SigningKey {
	let object: KeyObject;

	try {
		object = key instanceof KeyObject ? key : createPrivateKey(key);
	} catch (error) {
		throw new AcmeError('INVALID_KEY', 'Private key could not be read', { cause: error });
	}

	const curve =
		object.type === 'private' && object.asymmetricKeyType === 'ec'
			? curves.get(object.asymmetricKeyDetails?.namedCurve ?? '')
			: undefined;

	if (!curve) {
		throw new AcmeError('INVALID_KEY', 'Key must be an ECDSA P-256 or P-384 private key');
	}

	return { key: object, curve };
}

/** The DER of an element: its tag, its length, then its contents. */
function der(tag: number, ...contents: Uint8Array[]) {
	const body = Buffer.concat(contents);
	const length = [];

	for (let rest = body.length; rest > 0; rest >>= 8) {
		length.unshift(rest & 0xff);
	}

	// A length under 128 takes one byte; a longer one says first how many bytes it takes (X.690, 8.1.3).
	const head = body.length > 0x7f ? [0x80 | length.length, ...length] : [body.length];

	return Buffer.concat([Buffer.from([tag, ...head]), body]);
}

const sequence = (...contents: Uint8Array[]) => der(0x30, ...contents);

/**
 * Builds a DER-encoded certificate signing request (RFC 2986) for the given DNS names, signed with the
 * certificate's ECDSA P-256 or P-384 private key. All names go in the Subject Alternative Name extension. The
 * first name is also set as the Common Name when it fits in 64 characters. Throws `INVALID_KEY` if `key` is
 * invalid.
 */
export function createCsr({ key, names }: { key: PrivateKey; names: [string, ...string[]] }): Buffer {
	const { key: privateKey, curve } = privateKeyOf(key);
	const [first] = names;

	// A dNSName is an IA5String: an internationalized name goes in as its A-label (`xn--…`).
	if (names.some((name) => !/^[\x21-\x7e]+$/u.test(name))) {
		throw new TypeError('Each name of a certificate signing request must be ASCII, such as an IDNA A-label');
	}

	const cn = sequence(der(0x31, sequence(commonName, der(0x0c, Buffer.from(first)))));
	const subject = first.length <= 64 ? cn : sequence();
	// Each name is a dNSName, the [2] choice of GeneralName, as an IA5String.
	const sans = sequence(...names.map((name) => der(0x82, Buffer.from(name))));
	const extensions = sequence(sequence(subjectAltName, der(0x04, sans)));
	const attributes = der(0xa0, sequence(extensionRequest, der(0x31, extensions)));
	const publicKey = createPublicKey(privateKey).export({ type: 'spki', format: 'der' });
	const info = sequence(Buffer.from([0x02, 0x01, 0x00]), subject, publicKey, attributes);
	// Node signs ECDSA as a DER `Ecdsa-Sig-Value`, which the signature of a CSR holds.
	const signature = sign(curve.hash, info, privateKey);

	return sequence(info, sequence(curve.signatureAlgorithm), der(0x03, Buffer.from([0x00]), signature));
}

/** An element read from DER: its tag and its contents. */
interface Element {
	tag: number;
	contents: Buffer;
}

/** The elements one after the other in `bytes`, as the contents of a SEQUENCE hold them. Throws `RangeError`. */
function elements(bytes: Buffer): Element[] {
	const read: Element[] = [];

	for (let at = 0; at < bytes.length;) {
		const tag = bytes.readUInt8(at);
		let length = bytes.readUInt8(at + 1);
		at += 2;

		if (length > 0x7f) {
			const size = length & 0x7f;
			length = bytes.readUIntBE(at, size);
			at += size;
		}

		if (at + length > bytes.length) {
			throw new RangeError('The DER ends inside an element');
		}

		read.push({ tag, contents: bytes.subarray(at, at + length) });
		at += length;
	}

	return read;
}

/** The elements inside a SEQUENCE. Throws `RangeError` when there is no SEQUENCE. */
function inside(element: Element | undefined): Element[] {
	if (element?.tag !== 0x30) {
		throw new RangeError('The DER lacks a SEQUENCE');
	}

	return elements(element.contents);
}

const authorityKeyIdentifier = Buffer.from('551d23', 'hex');

/** The key identifier of the Authority Key Identifier among the fields of a TBSCertificate. Null when it has none. */
function keyIdentifierOf(fields: Element[]) {
	// The extensions are the last field, tagged [3], and hold a SEQUENCE of extensions.
	const extensions = fields.find((field) => field.tag === 0xa3);

	if (!extensions) {
		return null;
	}

	const extension = inside(elements(extensions.contents)[0])
		.map(inside)
		.find(([id]) => id?.contents.equals(authorityKeyIdentifier));

	// The value of an extension is its last field, an OCTET STRING, after the optional `critical`.
	const value = extension?.at(-1);

	if (!value) {
		return null;
	}

	return inside(elements(value.contents)[0]).find((field) => field.tag === 0x80) ?? null;
}

/**
 * Computes the ARI certificate identifier (RFC 9773, section 4.1) for use with `renewalInfo()` and the
 * `replaces` option of `newOrder()`. Accepts a PEM string, a DER buffer, or a PEM chain (uses the first
 * certificate). Throws `INVALID_CERTIFICATE` if the certificate cannot be read or lacks a serial number or
 * Authority Key Identifier.
 */
export function certificateId(certificate: string | Uint8Array): string {
	let serial: Element | undefined;
	let keyIdentifier: Element | null;

	try {
		const [tbs] = inside(elements(new X509Certificate(certificate).raw)[0]);
		const fields = inside(tbs);
		// The version, tagged [0], comes before the serial in a v3 certificate.
		serial = fields.find((field) => field.tag === 0x02);
		keyIdentifier = keyIdentifierOf(fields);
	} catch (error) {
		throw new AcmeError('INVALID_CERTIFICATE', 'Certificate cannot be read', { cause: error });
	}

	if (!serial?.contents.length || !keyIdentifier?.contents.length) {
		throw new AcmeError('INVALID_CERTIFICATE', 'Certificate is missing a serial number or an Authority Key Identifier');
	}

	return `${keyIdentifier.contents.toString('base64url')}.${serial.contents.toString('base64url')}`;
}
