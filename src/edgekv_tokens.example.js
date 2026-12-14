// Template for src/edgekv_tokens.js (which is git-ignored and bundled by `npm run build`).
//
// Only needed when tenants or the replay cache live in EdgeKV. Create an access token
// with the Akamai CLI, then list every namespace the EdgeWorker may use here:
//
//   akamai edgekv create token <token-name> --save_path=src \
//     --staging=allow --production=allow --ewids=<edgeworker-id> --namespace=<namespace>+r
//
// IMPORTANT: Akamai's EdgeKV helper (src/edgekv.js) looks tokens up under the key
// "namespace-<name>". The CLI may write the plain "<name>" instead; rename the key by hand
// (`npm run build` fails with a clear message if the keys don't match).
//
// "reference" is the token's UUID, not a secret value, but treat the file as private anyway.

var edgekv_access_tokens = {
  "namespace-default": {
    "name": "<token-name>",
    "reference": "<token-uuid>"
  }
};

export { edgekv_access_tokens };
