import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { Transaction } from '@mysten/sui/transactions';

export const moduleHash = '36fc7732aebc7a2775db891cbc22b7a5e0d15a4a59677411750738f459b40694';
export const gasCeiling = 100_000_000n;

export function publication() {
  const result = Bun.spawnSync(['sui', 'move', 'build', '--path', import.meta.dir + '/../move',
    '--build-env', 'local', '--dump-bytecode-as-base64', '--no-tree-shaking']);
  assert.equal(result.exitCode, 0, 'Build failed. Check Sui 1.79.0 and the locked framework cache.');
  const { modules, dependencies } = JSON.parse(result.stdout.toString());
  assert.equal(modules.length, 1);
  assert.equal(createHash('sha256').update(Buffer.from(modules[0], 'base64')).digest('hex'), moduleHash);
  assert.deepEqual(dependencies.map((id: string) => BigInt(id)), [1n, 2n]);
  const tx = new Transaction();
  const [cap] = tx.publish({ modules, dependencies });
  tx.moveCall({ target: '0x2::package::make_immutable', arguments: [cap] });
  return tx;
}
