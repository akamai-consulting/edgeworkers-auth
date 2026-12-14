// Placeholder bundled when Akamai's EdgeKV helper is not present in src/.
// IdP configuration via raw PMUSER variables works without it; EdgeKV
// references fail closed. To enable EdgeKV, add src/edgekv.js and
// src/edgekv_tokens.js (see README) and rebuild.
export class EdgeKV {
  async getJson() {
    const body = 'EdgeKV helper not bundled (add src/edgekv.js and src/edgekv_tokens.js and rebuild)';
    throw { failed: 'GET JSON FAILED', status: 0, body, toString: () => body };
  }
}
