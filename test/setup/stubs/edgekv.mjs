// In-memory stand-in for Akamai's edgekv.js helper (same contract:
// getJson returns null on 404; errors throw { failed, status, body }).
export const store = new Map(); // "namespace/group/item" -> value
export const calls = []; // { op, key, timeout }
export const failures = new Set(); // keys that fail with status 500
export const failingNamespaces = new Set(); // namespaces where every call fails

export class EdgeKV {
  constructor({ namespace = 'default', group = 'default' } = {}) {
    this.namespace = namespace;
    this.group = group;
  }

  #check(op, item, timeout) {
    const key = `${this.namespace}/${this.group}/${item}`;
    calls.push({ op, key, timeout });
    if (failures.has(key) || failingNamespaces.has(this.namespace)) {
      throw { failed: `${op.toUpperCase()} FAILED`, status: 500, body: 'boom', toString: () => `${op} failed` };
    }
    return key;
  }

  async getJson({ item, timeout } = {}) {
    const key = this.#check('get', item, timeout);
    return store.has(key) ? structuredClone(store.get(key)) : null;
  }

  async putJson({ item, value, timeout } = {}) {
    const key = this.#check('put', item, timeout);
    store.set(key, structuredClone(value));
    return 'OK';
  }
}
