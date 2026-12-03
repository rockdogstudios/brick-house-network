import { chromium } from 'playwright-core';
import { createInterface } from 'node:readline';
const browser = await chromium.launch({ args: ['--ignore-certificate-errors-spki-list=' + process.env.FIXTURE_SPKI] });
try {
  const context = await browser.newContext({ serviceWorkers: 'block' });
  const page = await context.newPage();
  page.on('response', r => {
    const path = new URL(r.url()).pathname;
    // Print endpoint classes and status only, omitting path IDs and query strings.
    if (r.status() >= 400) console.error('Browser HTTP', r.status(), path.split('/')[1]);
  });
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const {authenticatorId} = await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
    protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  for await (const line of createInterface({ input: process.stdin })) {
    const { url, action, redirect, client } = JSON.parse(line);
    await page.goto(url);
    await page.waitForURL(client + '/interaction');
    if (action === 'enroll') {
      await cdp.send('WebAuthn.clearCredentials', {authenticatorId});
      await page.getByRole('button', {name:'Create identity with a passkey'}).click();
      await page.getByText('Passkey enrolled', {exact:true}).waitFor();
    }
    const choice = action === 'decline' ? 'Decline' : 'Sign in and allow profile read';
    await page.getByRole('button', {name:choice, exact:true}).click();
    await page.waitForURL(u => u.origin + u.pathname === redirect);
    console.log('complete');
  }
} catch {
  console.error('The local browser did not reach its next expected step.');
  process.exitCode = 1;
} finally { await browser.close(); }
