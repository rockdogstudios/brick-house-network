import { cpSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import assert from 'node:assert/strict';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { requestSuiFromFaucetV2 } from '@mysten/sui/faucet';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { Transaction } from '@mysten/sui/transactions';
import { publication, gasCeiling } from './package';

const rpc = new SuiGrpcClient({ network: 'localnet', baseUrl: 'http://127.0.0.1:9000' });
const { response: node } = await rpc.ledgerService.getServiceInfo({});
assert.ok(node.chainId && ['unknown', 'local', 'localnet', undefined].includes(node.chain));
const signer = Ed25519Keypair.generate();
const sender = signer.toSuiAddress();
const payout = await requestSuiFromFaucetV2({ host: 'http://127.0.0.1:9123', recipient: sender });
await rpc.waitForTransaction({ digest: payout.coins_sent![0].transferTxDigest });
const publish = publication();
publish.setGasBudget(gasCeiling);
const local = await rpc.signAndExecuteTransaction({ transaction: publish, signer, include: { effects: true } });
assert.ok(local.Transaction);
const id = local.Transaction.effects.changedObjects.find(object => object.outputState === 'PackageWrite')!.objectId;
await rpc.waitForTransaction({ digest: local.Transaction.digest });
const create = new Transaction();
create.setSender(sender);
create.setGasBudget(gasCeiling);
create.moveCall({ target: `${id}::identity::create` });
const bytes = await create.build({ client: rpc });
const dry = await rpc.simulateTransaction({ transaction: bytes, include: { effects: true } });
assert.ok(dry.Transaction && !dry.gasPaymentMocked);
assert.ok(dry.Transaction.effects.changedObjects.some(o => o.idOperation === 'Created' && o.outputOwner?.$kind === 'Shared'));
console.log(JSON.stringify({ operation: 'identity::create', network: 'disposable-localnet',
  ...(await rpc.getReferenceGasPrice()), ...dry.Transaction.effects.gasUsed }, null, 2));

// Compile the optional policy against this rehearsal's published identity.
const dir = mkdtempSync(join(tmpdir(), 'policy-'));
for (const name of ['sui-identity', 'portable-vault']) {
  const target = join(dir, name, 'move');
  mkdirSync(target, { recursive: true });
  for (const item of ['sources', 'Move.lock', 'Move.toml'])
    cpSync(join(import.meta.dir, '../..', name, 'move', item), join(target, item), { recursive: true });
}
writeFileSync(join(dir, 'sui-identity/move/Published.toml'),
  `[published.local]\nchain-id = "00000000"\noriginal-id = "${id}"\npublished-at = "${id}"\nversion = 1\n`);
const build = Bun.spawnSync(['sui', 'move', 'build', '--path', join(dir, 'portable-vault/move'),
  '--build-env', 'local', '--dump-bytecode-as-base64', '--no-tree-shaking']);
assert.equal(build.exitCode, 0);
const policy = JSON.parse(build.stdout.toString());
assert.ok(policy.modules.length === 1 && policy.dependencies.includes(id));
const vault = new Transaction();
vault.setSender(sender);
vault.setGasBudget(gasCeiling);
const [cap] = vault.publish(policy);
vault.moveCall({ target: '0x2::package::make_immutable', arguments: [cap] });
const estimate = await rpc.simulateTransaction({ transaction: await vault.build({ client: rpc }), include: { effects: true } });
assert.ok(estimate.Transaction && !estimate.gasPaymentMocked);
console.log(JSON.stringify({ operation: 'optional immutable policy publication', network: 'disposable-localnet',
  ...(await rpc.getReferenceGasPrice()), ...estimate.Transaction.effects.gasUsed }, null, 2));
