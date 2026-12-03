// Test driver. All WebAuthn operations use a disposable virtual authenticator.
import { createPublicKey } from 'node:crypto';
import { createInterface } from 'node:readline';
import { PasskeyPublicKey } from '@mysten/sui/keypairs/passkey';
import { chromium } from 'playwright-core';

const origin = 'https://member.client.test';
const browser = await chromium.launch();
try {
  const context = await browser.newContext({ offline: true, serviceWorkers: 'block' });
  await context.route('**/*', route => route.request().url() === `${origin}/`
    ? route.fulfill({ contentType: 'text/html', body: '<title>Synthetic identity proof</title>' })
    : route.abort());
  const page = await context.newPage();
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
  } });

  let enrolled: { compressed: number[]; credentialId: number[] } | undefined;
  for await (const line of createInterface({ input: process.stdin })) {
    const { operation, publicKey } = JSON.parse(line);
    if (operation === 'local-transfer') {
      if (!enrolled) throw new Error('No enrolled passkey');
      const { transferOnLocalnet } = await import('./local-transfer');
      console.log(JSON.stringify(await transferOnLocalnet(page, enrolled)));
      continue;
    }
    // Navigate anew on each ceremony. Discoverable sign-in needs no cached account ID.
    await page.goto(origin);
    if (publicKey.user) {
      const registration = await page.evaluate(async options => {
        const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(options);
        const credential = await navigator.credentials.create({ publicKey }) as PublicKeyCredential;
        return credential.toJSON() as RegistrationResponseJSON;
      }, publicKey);
      // An independent SDK reference from Chromium's SPKI. Go uses the enrolled COSE key.
      const spki = Buffer.from(registration.response.publicKey!, 'base64url');
      const jwk = createPublicKey({ key: spki, format: 'der', type: 'spki' }).export({ format: 'jwk' });
      if (jwk.crv !== 'P-256' || !jwk.x || !jwk.y) throw new Error('Expected an ES256 credential');
      const y = Buffer.from(jwk.y, 'base64url');
      const compressed = Buffer.concat([Buffer.of(2 + (y[y.length - 1] & 1)), Buffer.from(jwk.x, 'base64url')]);
      const suiAddress = new PasskeyPublicKey(compressed).toSuiAddress();
      enrolled = { compressed: [...compressed], credentialId: [...Buffer.from(registration.rawId, 'base64url')] };
      console.log(JSON.stringify({ registration, suiAddress }));
    } else {
      const assertion = await page.evaluate(async options => {
        const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(options);
        const credential = await navigator.credentials.get({ publicKey }) as PublicKeyCredential;
        return credential.toJSON();
      }, publicKey);
      console.log(JSON.stringify(assertion));
    }
  }
} finally {
  await browser.close();
}
