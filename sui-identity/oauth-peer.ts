// Disposable protocol peer. The broker and the client IdP run in separate processes.
import { createServer } from 'node:http';
import { randomBytes } from 'node:crypto';
import Provider, { errors, interactionPolicy } from 'oidc-provider';
import * as oidc from 'openid-client';
import { memoryAdapter, Transient } from './oauth-memory';

const cfg = JSON.parse(await Bun.stdin.text());
const broker = cfg.role === 'broker';
const issuer = broker ? cfg.broker : cfg.client;
const resource = cfg.client + '/mcp';
const host = 'synthetic-host';
const scope = 'profile:read';
const callback = cfg.broker + '/interaction/callback';
const fresh = () => randomBytes(32).toString('base64url');
const flowTTLSeconds = 300;

const handles = new Transient<string>(); // provider grant ID -> client-issued handle
const flows = new Transient<{ uid: string, nonce: string, verifier: string }>();
const policy = interactionPolicy.base();
policy.get('login').checks.add(new interactionPolicy.Check('fresh_client_approval',
  'A new client authorization is required', ctx => !ctx.oidc.result?.login));
const provider = new Provider(issuer, {
  adapter: memoryAdapter(broker),
  clients: [broker
    ? { client_id: host, application_type: 'native', redirect_uris: [cfg.redirect],
      token_endpoint_auth_method: 'none', grant_types: ['authorization_code'], response_types: ['code'] }
    : { client_id: 'brickhouse', client_secret: cfg.upstreamSecret, redirect_uris: [callback],
      token_endpoint_auth_method: 'client_secret_basic', grant_types: ['authorization_code'], response_types: ['code'] }],
  jwks: { keys: [cfg.jwk] },
  cookies: { keys: [fresh()], short: { secure: true }, long: { secure: true } },
  clockTolerance: 0,
  ttl: { Interaction: flowTTLSeconds, Session: flowTTLSeconds, Grant: flowTTLSeconds, AuthorizationCode: 60,
    AccessToken: flowTTLSeconds, IdToken: 60 },
  scopes: ['openid'],
  claims: broker ? { openid: ['sub'] } : { openid: ['sub', 'grant_handle'] },
  responseTypes: ['code'], pkce: { required: () => true },
  issueRefreshToken: () => false,
  features: { devInteractions: { enabled: false }, userinfo: { enabled: false },
    resourceIndicators: { enabled: broker, getResourceServerInfo(_ctx, requested) {
      if (requested !== resource) throw new errors.InvalidTarget();
      return { scope, audience: resource, accessTokenFormat: 'jwt', jwt: { sign: { alg: 'ES256' } } };
    } } },
  clientDefaults: { id_token_signed_response_alg: 'ES256' },
  interactions: { policy, url: () => '/interaction' },
  findAccount: (ctx, sub) => ({ accountId: sub, claims: () => ({
    sub, ...(!broker && { grant_handle: handles.get(ctx.oidc.entities.Grant?.jti) }),
  }) }),
  extraTokenClaims: (_ctx, token) => {
    if (!broker || token.kind !== 'AccessToken') return;
    const handle = handles.get(token.grantId);
    if (!handle) throw new Error('client grant expired');
    return { grant_handle: handle };
  },
});
provider.proxy = true; // private Unix listener, HTTPS terminates in the Go harness
provider.on('authorization.error', (_ctx, err) => console.error(cfg.role, 'authorization', err.error));
provider.on('grant.error', (_ctx, err) => console.error(cfg.role, 'token', err.error));
const endpoint = provider.callback();
let upstream;
async function upstreamConfig() {
  if (!upstream) {
    upstream = await oidc.discovery(new URL(cfg.client), 'brickhouse', cfg.upstreamSecret,
      oidc.ClientSecretBasic(cfg.upstreamSecret));
    oidc.enableNonRepudiationChecks(upstream);
  }
  return upstream;
}

async function completeGrant(req, res, subject, handle) {
  const { params } = await provider.interactionDetails(req, res);
  const grant = new provider.Grant({ accountId: subject, clientId: params.client_id });
  if (broker) grant.addResourceScope(resource, scope);
  else grant.addOIDCScope('openid');
  const grantId = await grant.save();
  handles.set(grantId, handle);
  return provider.interactionResult(req, res, { login: { accountId: subject, remember: false },
    consent: { grantId } }, { mergeWithLastSubmission: false });
}
async function jsonBody(req) {
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 32768) throw new Error('request too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString());
}
async function interaction(req, res, url) {
  const { uid, params } = await provider.interactionDetails(req, res);
  res.setHeader('Cache-Control', 'no-store');
  if (broker) {
    if (params.client_id !== host || params.resource !== resource || params.scope !== scope)
      throw new Error('unregistered host, resource or scope');
    const config = await upstreamConfig();
    if (url.pathname === '/interaction' && req.method === 'GET') {
      const state = oidc.randomState(), nonce = oidc.randomNonce(), verifier = oidc.randomPKCECodeVerifier();
      flows.set(state, { uid, nonce, verifier });
      const location = oidc.buildAuthorizationUrl(config, { redirect_uri: callback, scope: 'openid',
        prompt: 'login', state, nonce, code_challenge_method: 'S256',
        code_challenge: await oidc.calculatePKCECodeChallenge(verifier) });
      res.writeHead(303, { location: location.href }).end();
      return;
    }
    if (url.pathname !== '/interaction/callback' || req.method !== 'GET') throw new Error('invalid callback');
    const state = url.searchParams.get('state');
    const flow = flows.get(state);
    if (!flow || flow.uid !== uid) throw new Error('authorization expired');
    flows.remove(state);
    let tokens;
    try {
      tokens = await oidc.authorizationCodeGrant(config, url, { expectedState: state,
        expectedNonce: flow.nonce, pkceCodeVerifier: flow.verifier, idTokenExpected: true });
    } catch (error) {
      if (!(error instanceof oidc.AuthorizationResponseError) || error.error !== 'access_denied') throw error;
      await provider.interactionFinished(req, res, { error: 'access_denied' }, { mergeWithLastSubmission: false });
      return;
    }
    const claims = tokens.claims();
    if (!claims?.sub || typeof claims.grant_handle !== 'string' || !claims.grant_handle)
      throw new Error('missing client authorization');
    const location = await completeGrant(req, res, claims.sub, claims.grant_handle);
    res.writeHead(303, { location }).end();
    return;
  }
  if (params.client_id !== 'brickhouse' || params.scope !== 'openid') throw new Error('invalid relying party');
  if (req.method === 'GET' && url.pathname === '/interaction') {
    await clientPage(res);
    return;
  }
  if (req.method !== 'POST' || req.headers.origin !== issuer || !req.headers['content-type']?.startsWith('application/json'))
    throw new Error('invalid ceremony request');
  if (url.pathname === '/interaction/decline') {
    const next = await provider.interactionResult(req, res, { error: 'access_denied' }, { mergeWithLastSubmission: false });
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ next }));
    return;
  }
  if (!['/interaction/begin','/interaction/finish'].includes(url.pathname)) throw new Error('unknown ceremony');
  const input = await jsonBody(req);
  // This socket belongs to the client MCP, and is never configured at the broker.
  const result = await fetch('http://localhost' + url.pathname, { unix: cfg.ceremonySocket,
    method: 'POST', body: JSON.stringify({
      uid, action: input.action, credential: input.credential,
    }),
  });
  if (!result.ok) throw new Error('client ceremony failed');
  const data = await result.json();
  if (url.pathname.endsWith('/finish') && input.action === 'login') {
    // A fetch request must not follow the provider redirects across origins.
    const next = await completeGrant(req, res, data.subject, data.handle);
    res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ next }));
  } else res.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify(data));
}
async function clientPage(res) {
  res.writeHead(200, { 'Content-Type': 'text/html', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer',
    'Content-Security-Policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'" });
  const html = await Bun.file(new URL('./consent.html', import.meta.url)).text();
  res.end(html);
}

createServer(async (req, res) => {
  try {
    const url = new URL(req.url, issuer);
    if (!broker && url.pathname === '/ceremony.js') {
      res.writeHead(200, { 'Content-Type': 'text/javascript' });
      res.end(await Bun.file(new URL('./ceremony.js', import.meta.url)).text());
    } else if (url.pathname === '/interaction' || url.pathname.startsWith('/interaction/')) {
      await interaction(req, res, url);
    } else endpoint(req, res);
  } catch (e) {
    // Diagnostic classification only. Protocol request URLs and payloads carry secrets.
    console.error(cfg.role, e.name, e.code ?? '', e.cause?.code ?? '');
    if (!res.headersSent) res.writeHead(400);
    res.end('Authorization could not be completed.');
  }
}).listen(cfg.socket, () => console.log('ready'));
