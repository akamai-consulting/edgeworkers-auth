/**
 * Node's WebCrypto, with one EdgeWorkers-runtime strictness added: the `hash`
 * member of an algorithm must be a string ("SHA-256"). Node also accepts the
 * object form ({ name: "SHA-256" }), but the EdgeWorkers runtime rejects it
 * with "DataError: Missing `hash` property in algorithm", which only shows up
 * on the edge. Failing here keeps that class of bug out of production.
 */

const subtle = globalThis.crypto.subtle;

function requireStringHash(algorithm) {
  if (algorithm && typeof algorithm === 'object' && 'hash' in algorithm && typeof algorithm.hash !== 'string') {
    throw new DOMException('Missing `hash` property in algorithm (EdgeWorkers requires a string)', 'DataError');
  }
}

const strictSubtle = new Proxy(subtle, {
  get(target, prop) {
    const value = Reflect.get(target, prop, target);
    if (typeof value !== 'function') return value;
    if (prop === 'importKey') {
      return (format, keyData, algorithm, ...rest) => {
        requireStringHash(algorithm);
        return value.call(target, format, keyData, algorithm, ...rest);
      };
    }
    if (prop === 'sign' || prop === 'verify') {
      return (algorithm, ...rest) => {
        requireStringHash(algorithm);
        return value.call(target, algorithm, ...rest);
      };
    }
    return value.bind(target);
  },
});

export const crypto = {
  subtle: strictSubtle,
  getRandomValues: (array) => globalThis.crypto.getRandomValues(array),
  randomUUID: () => globalThis.crypto.randomUUID(),
};
