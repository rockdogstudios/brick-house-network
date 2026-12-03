import { test, expect } from 'bun:test';
import { chromium } from 'playwright-core';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { LocalCommittee } from './local-seal';
import { sealRevision, unlock } from '../vault';

test('browser passkey opens Seal and sends one checked claim to the authenticated browser origin', async () => {
  const bundle = await Bun.build({ entrypoints: ['./test/browser-entry.ts'], target: 'browser' });
  if (!bundle.success) throw new Error('browser fixture build failed');
  const js = await bundle.outputs[0].text(),
    browser = await chromium.launch();
  try {
    const context = await browser.newContext({ offline: true, serviceWorkers: 'block' });
    context.setDefaultTimeout(5500);
    const origins = ['https://a.example.test', 'https://b.example.test', 'https://vault.example.test'];
    await context.route('**/*', (r) => {
      const u = new URL(r.request().url());
      if (!origins.includes(u.origin)) return r.abort();
      if (u.pathname === '/app.js') return r.fulfill({ contentType: 'application/javascript', body: js });
      if (u.pathname !== '/') return r.abort();
      const controls =
        u.origin === origins[2] ? '<main></main>' : '<button>Use vault</button><output></output>';
      return r.fulfill({
        contentType: 'text/html',
        body: controls + '<script type="module" src="/app.js"></script>',
      });
    });
    const a = await context.newPage();
    await a.goto(origins[0]);
    const popup = a.waitForEvent('popup');
    await a.getByRole('button').click();
    const holder = await popup;
    await holder.getByText('Unlock and preview').waitFor();
    const cdp = await context.newCDPSession(holder);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    const addr = await holder.evaluate(() => window.enroll());
    const policy = new LocalCommittee(Ed25519Keypair.generate());
    policy.controller = addr;
    const revision = await sealRevision(policy, policy.identity, {
      language: 'en',
      displayName: 'Synthetic Person',
    });
    await holder.exposeBinding('readSyntheticVault', async ({ frame }) => {
      if (new URL(frame.url()).origin !== origins[2]) throw new Error('wrong origin');
      const session = await policy.externalSession(addr);
      const signature = await holder.evaluate(
        (bytes) => window.sign(bytes),
        Array.from(session.getPersonalMessage()),
      );
      await session.setPersonalMessageSignature(signature);
      return unlock(
        policy,
        session,
        { ...revision.descriptor, blobId: 'local', maintenance: 'fixture', endEpoch: 2 },
        revision.ciphertext,
      );
    });
    await holder.getByText('Unlock and preview').click();
    await holder.getByLabel('language — en').check();
    await holder.getByText('Share selected').click();
    await a.getByText('{"language":"en"}', { exact: true }).waitFor();
    await holder.close();
    const b = await context.newPage();
    await b.goto(origins[1]);
    const next = b.waitForEvent('popup');
    await b.getByRole('button').click();
    const refused = await next;
    await refused.getByText('Decline', { exact: true }).click();
    await b.getByText('Declined', { exact: true }).waitFor();
    expect(await b.locator('output').innerText()).toBe('Declined');
  } finally {
    await browser.close();
  }
}, 30000);
