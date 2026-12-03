import type { Claims } from './vault';

type Field = keyof Claims;
type Request = {
  audience: string;
  purpose: string;
  retention: string;
  fields: Field[];
  nonce: string;
  expires: number;
};
type Reply = Pick<Request, 'nonce' | 'audience'> & { claims: Claims };

// Called by the trusted holder after showing the request and recording the user's selection.
export function present(origin: string, request: Request, approved: Field[], values: Claims): Reply | null {
  if (origin !== request.audience || request.expires <= Date.now())
    throw new Error('invalid recipient or expired request');
  if (!approved.length) return null;
  const claims: Claims = {};
  for (const field of approved) {
    if (
      !request.fields.includes(field) ||
      !['language', 'displayName'].includes(field) ||
      typeof values[field] !== 'string'
    ) {
      throw new Error('unavailable or unrequested field');
    }
    claims[field] = values[field];
  }
  return { audience: origin, nonce: request.nonce, claims };
}

// One instance belongs to one authenticated client session; each client owns its own profile.
export class ClaimSession {
  #pending?: Request;
  constructor(readonly origin: string) {}
  request(fields: Field[], purpose: string, retention: string): Request {
    this.#pending = {
      audience: this.origin,
      fields: [...fields],
      purpose,
      retention,
      nonce: crypto.randomUUID(),
      expires: Date.now() + 60000,
    };
    return structuredClone(this.#pending);
  }
  accept(reply: Reply): Claims {
    const req = this.#pending;
    if (!req || req.expires <= Date.now() || reply.nonce !== req.nonce || reply.audience !== this.origin)
      throw new Error('wrong session');
    const fields = Object.keys(reply.claims) as Field[];
    const accepted = present(this.origin, req, fields, reply.claims);
    if (!accepted) throw new Error('empty presentation');
    this.#pending = undefined;
    return accepted.claims;
  }
}
