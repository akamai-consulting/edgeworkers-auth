/** Misconfiguration or unavailable configuration. `status` is the HTTP status to return. */
export class ConfigError extends Error {
  constructor(message, status = 500) {
    super(message);
    this.name = 'ConfigError';
    this.status = status;
  }
}

/** The IdP's response failed validation (rejected sign-in, HTTP 403). */
export class AuthError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AuthError';
  }
}
