import { expect, test } from 'bun:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { LocalCommittee } from './local-seal';
import { newRecoverySecret, protectManifest, restoreManifest, sealRevision, unlock } from '../vault';
import { ClaimSession, present } from '../sharing';

test('owner and recovered controller open a portable Seal vault; strangers and an unavailable quorum cannot', async () => {
  const owner = Ed25519Keypair.generate(),
    backup = Ed25519Keypair.generate();
  const policy = new LocalCommittee(owner);
  const prefs = { language: 'fr', displayName: 'Synthetic Rowan' };
  const first = await sealRevision(policy, policy.identity, prefs);
  const second = await sealRevision(policy, policy.identity, prefs);
  expect(second.ciphertext).not.toEqual(first.ciphertext);
  expect(first.ciphertext.length).toBe(4096);
  const secret = newRecoverySecret();
  const file = await protectManifest(
    { ...first.descriptor, blobId: 'local', maintenance: 'synthetic', endEpoch: 2 },
    secret,
  );
  await expect(restoreManifest(file, newRecoverySecret())).rejects.toThrow();
  const manifest = await restoreManifest(file, secret);
  policy.down.add(policy.servers[0]);
  const values = await unlock(policy, await policy.session(owner), manifest, first.ciphertext);
  expect(values).toEqual(prefs);
  await expect(unlock(policy, await policy.session(backup), manifest, first.ciphertext)).rejects.toThrow();
  policy.controller = backup.toSuiAddress(); // The separately executed Move scenario tests the authorized transition.
  await expect(unlock(policy, await policy.session(owner), manifest, first.ciphertext)).rejects.toThrow();
  expect(await unlock(policy, await policy.session(backup), manifest, first.ciphertext)).toEqual(prefs);
  policy.down.add(policy.servers[1]);
  await expect(unlock(policy, await policy.session(backup), manifest, first.ciphertext)).rejects.toThrow();
  await expect(unlock(policy, await policy.session(backup), manifest, second.ciphertext)).rejects.toThrow();
}, 15000);

test('two independent client sessions receive only user-approved claims', () => {
  const a = new ClaimSession('https://a.example.test'),
    b = new ClaimSession('https://b.example.test');
  const ra = a.request(['language', 'displayName'], 'Set language', 'Until removed');
  const rb = b.request(['language'], 'Set language', 'Current visit');
  const values = { language: 'fr', displayName: 'Synthetic Rowan' };
  expect(present(b.origin, rb, [], values)).toBeNull();
  const reply = present(a.origin, ra, ['language'], values)!;
  expect(Object.keys(reply).sort()).toEqual(['audience', 'claims', 'nonce']);
  expect(() => b.accept(reply)).toThrow();
  expect(a.accept(reply)).toEqual({ language: 'fr' });
  expect(() => a.accept(reply)).toThrow();
  expect(() => present(b.origin, rb, ['displayName'], values)).toThrow();
});

test('a holder can revise a Vibe and remove its scope without exposing it as a client claim', async () => {
  const holder = Ed25519Keypair.generate();
  const policy = new LocalCommittee(holder);
  const audience = 'https://network.example.test';
  const session = await policy.session(holder);
  for (const vibe of [
    { text: 'Gardening' },
    { text: 'Gardening', access: { audience, scope: 'vibe:read' as const } },
    { text: 'Native flowers' },
  ]) {
    const sealed = await sealRevision(policy, policy.identity, { language: 'fr', vibe });
    const backup = { ...sealed.descriptor, blobId: 'fixture', maintenance: 'fixture', endEpoch: 2 };
    const current = await unlock(policy, session, backup, sealed.ciphertext);
    expect(current.vibe).toEqual(vibe);
    const client = new ClaimSession('https://a.example.test');
    const req = client.request(['language'], 'Language', 'This visit');
    expect(present(client.origin, req, ['language'], current)?.claims).toEqual({ language: 'fr' });
    // Exercise an untyped caller requesting an internal field.
    const forged = { ...req, fields: ['vibe'] } as unknown as typeof req;
    expect(() => present(client.origin, forged, forged.fields, current)).toThrow();
  }
  await expect(sealRevision(policy, policy.identity, {
    vibe: { text: 'Gardening', access: { audience: 'http://network.example.test', scope: 'vibe:read' } },
  })).rejects.toThrow('invalid vibe grant');
}, 15000);
