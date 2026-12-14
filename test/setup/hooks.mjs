// Map EdgeWorkers built-in modules (and the EdgeKV helper) to local stubs,
// only for imports from our src/ code.
const STUBS = new Set(['crypto', 'encoding', 'log', 'create-response', 'http-request']);
const SRC = new URL('../../src/', import.meta.url).href;
export async function resolve(specifier, context, next) {
  if (context.parentURL?.startsWith(SRC)) {
    if (STUBS.has(specifier)) {
      return { url: new URL(`./stubs/${specifier}.mjs`, import.meta.url).href, shortCircuit: true };
    }
    if (specifier.endsWith('/edgekv.js')) {
      return { url: new URL('./stubs/edgekv.mjs', import.meta.url).href, shortCircuit: true };
    }
  }
  return next(specifier, context);
}
