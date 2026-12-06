// @tenkaicloud/acme: an ACME client for Node.js (RFC 8555, with ARI from RFC 9773), built on node:crypto and fetch.
//
//   const client = new AcmeClient({ directoryUrl })
//   const account = await client.createAccount({ key, contact: ['mailto:ops@example.com'], termsOfServiceAgreed: true })
//   const order = await account.newOrder({ identifiers: [{ type: 'dns', value: 'example.com' }] })
//   const authorization = await account.getAuthorization(order.authorizations[0])
//   // publish account.dns01TxtValue(challenge.token), call answerChallenge(challenge.url),
//   // and poll the authorization until it is no longer `pending`
//   let finalized = await account.finalizeOrder(order, createCsr({ key: certificateKey, names: ['example.com'] }))
//   // poll account.getOrder(finalized.url) until finalized.status is no longer `processing`
//   const chain = await account.downloadCertificate(finalized.certificate)
export { Account, AcmeClient } from './client.js';

export { certificateId, createCsr } from './crypto.js';

export { AcmeError } from './errors.js';

export type { CallOptions, ClientOptions, NewAccountOptions, NewOrderOptions } from './client.js';

export type { PrivateKey } from './crypto.js';

export type { Authorization, Challenge, Directory, Identifier, Order, RenewalInfo } from './decode.js';

export type { AcmeErrorCode, Problem } from './errors.js';
