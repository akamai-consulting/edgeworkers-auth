// Stand-in for the EdgeWorkers http-request module. Tests register handlers
// keyed by URL; each receives (url, options) and returns { status, body }.
export const routes = new Map();
export const requests = [];

export async function httpRequest(url, options = {}) {
  requests.push({ url, ...options });
  const handler = routes.get(url.split('?')[0]);
  if (!handler) {
    // Mimic EdgeWorkers: non-Akamai hosts fail with HTTP 400.
    return response(400, 'not served by Akamai');
  }
  const { status = 200, body = '' } = await handler(url, options);
  return response(status, typeof body === 'string' ? body : JSON.stringify(body));
}

function response(status, text) {
  return { status, ok: status >= 200 && status < 300, text: async () => text, json: async () => JSON.parse(text) };
}
