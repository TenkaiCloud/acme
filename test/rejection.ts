import assert from 'node:assert/strict';
import { AcmeError } from '../src/index.js';

/** The `AcmeError` the promise rejects with. Fails the test when it resolves, or rejects with anything else. */
export async function rejection<T>(promise: Promise<T>): Promise<AcmeError> {
	try {
		await promise;
	} catch (error) {
		assert.ok(error instanceof AcmeError, String(error));

		return error;
	}

	return assert.fail('it resolved');
}
