import { test, expect } from 'bun:test';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomBytes, createHmac } from 'node:crypto';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { LocalCommittee } from './local-seal';
import { newRecoverySecret, protectManifest, restoreManifest, sealRevision, unlock } from '../vault';
import { ClaimSession, present } from '../sharing';

test('sponsored Seal backup round-trips through the local Walrus model and selectively restores', async () => {
  const dir = mkdtempSync(join(tmpdir(), 'brickhouse-vault-'));
  try {
    const key = randomBytes(32),
      keyFile = join(dir, 'service-key');
    writeFileSync(keyFile, key, { mode: 0o600 });
    const binary = process.env.LOCAL_VAULT_SPONSOR || join(dir, 'sponsor');
    if (!process.env.LOCAL_VAULT_SPONSOR) {
      const build = Bun.spawnSync(['go', 'build', '-o', binary, './sponsor']);
      if (build.exitCode !== 0) throw new Error(build.stderr.toString());
    }
    function ticket() {
      const body = Math.floor(Date.now() / 1000 + 180) + '.' + randomBytes(16).toString('hex');
      return (
        body +
        '.' +
        createHmac('sha256', key)
          .update('local-testnet-model/spend|' + body)
          .digest('hex')
      );
    }
    function operate(op: string, fields: Record<string, unknown> = {}) {
      const r = Bun.spawnSync([binary, '--local-state', dir, '--local-key', keyFile], {
        stdin: Buffer.from(JSON.stringify({ network: 'local-testnet-model', op, ...fields })),
      });
      if (r.exitCode !== 0) throw new Error(r.stderr.toString().trim());
      return JSON.parse(r.stdout.toString());
    }
    const owner = Ed25519Keypair.generate(),
      policy = new LocalCommittee(owner);
    const { ciphertext, descriptor } = await sealRevision(policy, policy.identity, {
      language: 'es',
      displayName: 'Synthetic reader',
    });
    const lease = operate('write', {
      ticket: ticket(),
      ciphertext: Buffer.from(ciphertext).toString('base64'),
    });
    const secret = newRecoverySecret();
    const file = await protectManifest(
      { ...descriptor, blobId: lease.BlobID, maintenance: lease.Maintenance, endEpoch: lease.EndEpoch },
      secret,
    );
    const restored = await restoreManifest(file, secret);
    const stored = operate('read', { blobID: restored.blobId });
    const retainedCopy = Buffer.from(stored.Ciphertext, 'base64');
    const claims = await unlock(policy, await policy.session(owner), restored, retainedCopy);
    const a = new ClaimSession('https://a.example.test'),
      b = new ClaimSession('https://b.example.test');
    const req = a.request(['language'], 'Use preferred language', 'This visit');
    expect(a.accept(present(a.origin, req, ['language'], claims)!)).toEqual({ language: 'es' });
    expect(present(b.origin, b.request(['language'], 'Use language', 'This visit'), [], claims)).toBeNull();
    const maintenance = { blobID: restored.blobId, maintenance: restored.maintenance };
    const renewal = operate('renew', { ...maintenance, ticket: ticket() });
    expect(renewal.EndEpoch).toBe(lease.EndEpoch + 2);
    const updated = await protectManifest({ ...restored, endEpoch: renewal.EndEpoch }, secret);
    const reopened = await restoreManifest(updated, secret);
    expect(reopened.endEpoch).toBe(operate('read', { blobID: reopened.blobId }).EndEpoch);
    operate('delete', { ...maintenance, ticket: ticket() });
    expect(() => operate('read', { blobID: restored.blobId })).toThrow('unavailable');
    expect(await unlock(policy, await policy.session(owner), reopened, retainedCopy)).toEqual(claims);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}, 20000);
