import { configure, run, assertZeroAddressTarget } from './meta_core.mjs';

export { assertZeroAddressTarget, ValunMetaFetchError, detect402Protocol } from './meta_core.mjs';

export function createValunMetaFetch(options = {}) {
  const client = configure(options);
  return async function valunMetaFetch(identity, call = {}) {
    const name = assertZeroAddressTarget(identity, { localTest: true });
    const route = client.routes.get(name);
    const sessionId = call.sessionId ?? client.sessionId;
    return run(client, route, sessionId, call);
  };
}
