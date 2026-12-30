// A CA scripted by each test, for the answers Pebble never gives: failures, limits, silence, bad nonces.
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import type { TestContext } from 'node:test';

/** A request the fake CA received: its method, path, and the protected header of its JWS when it is signed. */
export interface Received {
	method: string;
	path: string;
	nonce: string | null;
}

/** Answers one request. Returns nothing to leave it to the defaults: the directory, then nonces. */
type Handler = (request: Received, response: ServerResponse) => void | Promise<void>;

/** A decoded flattened JWS received by the fake CA. */
export interface ReceivedJws {
	protected: string;
	payload: string;
	signature: string;
	header: {
		alg: string;
		nonce: string;
		url: string;
		kid?: string;
		jwk?: { crv: string; kty: string; x: string; y: string };
	};
}

/**
 * Starts a CA on a free local port. The directory and the nonce endpoint answer by themselves, unless the
 * handler answers them. Each answer but a GET carries a new nonce, `nonce-1`, `nonce-2`, and so on.
 */
export async function fakeCa(t: TestContext, handle: Handler) {
	const received: Received[] = [];
	// The payload of each signed request, as JSON text.
	const payloads: string[] = [];
	const signedRequests: ReceivedJws[] = [];
	let nonces = 0;

	const server = createServer(async (request: IncomingMessage, response: ServerResponse) => {
		const body = await new Response(request).text().catch(() => '');
		const signed = body ? jwsOf(body) : null;
		const nonce = signed?.header.nonce ?? null;

		if (signed) {
			payloads.push(Buffer.from(signed.payload, 'base64url').toString());
			signedRequests.push(signed);
		}

		const entry = { method: request.method ?? '', path: request.url ?? '', nonce };
		received.push(entry);

		// As Let's Encrypt, nonces come with the answers to HEAD newNonce and to signed requests.
		if (request.method !== 'GET') {
			nonces += 1;
			response.setHeader('Replay-Nonce', `nonce-${nonces}`);
		}

		await handle(entry, response);

		if (response.headersSent || response.writableEnded) {
			return;
		}

		if (entry.path === '/dir') {
			const url = `http://${request.headers.host}`;
			response.writeHead(200, { 'Content-Type': 'application/json' });
			response.end(
				JSON.stringify({
					newNonce: `${url}/nonce`,
					newAccount: `${url}/account`,
					newOrder: `${url}/order`,
					renewalInfo: `${url}/renewal-info`,
				}),
			);

			return;
		}

		response.writeHead(entry.path === '/nonce' ? 200 : 404);
		response.end();
	});

	await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
	t.after(() => {
		server.closeAllConnections();
		server.close();
	});
	// SAFETY: a server that listens on a TCP port has an address with that port.
	const { port } = server.address() as AddressInfo;

	return {
		directoryUrl: `http://127.0.0.1:${port}/dir`,
		url: `http://127.0.0.1:${port}`,
		received,
		payloads,
		signed: signedRequests,
	};
}

/** The protected header, encoded fields, and signature of a flattened JWS. */
function jwsOf(jws: string): ReceivedJws {
	// SAFETY: the client signs every request with a body as a flattened JWS.
	const parsed = JSON.parse(jws) as { protected: string; payload: string; signature: string };
	// SAFETY: the protected header of every signed request holds alg, nonce, and url (RFC 8555, section 6.2).
	const header = JSON.parse(Buffer.from(parsed.protected, 'base64url').toString()) as ReceivedJws['header'];

	return { ...parsed, header };
}

/** Answers a problem document. */
export function problem(response: ServerResponse, status: number, type: string, headers: Record<string, string> = {}) {
	response.writeHead(status, { 'Content-Type': 'application/problem+json', ...headers });
	response.end(JSON.stringify({ type: `urn:ietf:params:acme:error:${type}`, detail: `${type} from the fake CA` }));
}
