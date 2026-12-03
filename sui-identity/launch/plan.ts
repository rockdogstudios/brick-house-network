import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { parseArgs } from 'node:util';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { requestSuiFromFaucetV3 } from '@mysten/sui/faucet';
import { Transaction, TransactionDataBuilder } from '@mysten/sui/transactions';
import { publication, moduleHash, gasCeiling } from './package';
import { storageQuote, testnetExchange, sealPlan } from './vault';

const { values: options } = parseArgs({ options: {
  network: { type: 'string', default: 'testnet' }, deployer: { type: 'string' }, sponsor: { type: 'string' },
  cohort: { type: 'string', default: '4' }, quota: { type: 'string', default: '1' },
  bytes: { type: 'string', default: '4096' }, epochs: { type: 'string', default: '2' },
  vault: { type: 'boolean' }, faucet: { type: 'string' }, prepare: { type: 'string' },
} });
const network = options.network;
assert.ok(network === 'testnet' || network === 'mainnet', 'Choose testnet or mainnet');
assert.ok(!(options.prepare && options.faucet), 'Select one action per run');
assert.ok(!options.prepare || ['publish', 'wal'].includes(options.prepare), 'Choose publish or wal');
assert.ok(!options.faucet || ['deployer', 'sponsor'].includes(options.faucet), 'Choose deployer or sponsor');
assert.ok(network === 'testnet' || (!options.faucet && !options.prepare), 'Mainnet supports quotes only');
assert.ok(options.prepare !== 'wal' || options.vault, 'WAL requires --vault');

function address(value: string | undefined) {
  assert.ok(value && /^0x[0-9a-f]{64}$/.test(value) && BigInt(value) > 0n, 'Use a full lowercase public address');
  return value;
}
function integer(value: string, max: number) {
  assert.ok(/^[1-9][0-9]*$/.test(value) && Number(value) <= max, 'Quantity outside planning range');
  return Number(value);
}
const deployer = address(options.deployer);
const sponsor = address(options.sponsor);
assert.notEqual(deployer, sponsor, 'Use distinct deployment and sponsor addresses');
const cohort = integer(options.cohort, 100000);
const quota = integer(options.quota, 1000);
const bytes = integer(options.bytes, 1048576);
const epochs = integer(options.epochs, 4);
const rpc = new SuiGrpcClient({ network, baseUrl: `https://fullnode.${network}.sui.io:443` });
const { chainIdentifier } = await rpc.getChainIdentifier();
const genesis = { testnet: '69WiPg3DAQiwdxfncX6wYQ2siKwAe6L9BZthQea3JNMD',
  mainnet: '4btiuiMPvEENsttpZC7CZ53DruC3MAgfznDbASZ7DR6S' };
assert.equal(chainIdentifier, genesis[network], 'Unexpected genesis');
const balance = async (owner: string) => BigInt((await rpc.getBalance({ owner })).balance.balance);
if (options.faucet) {
  const recipient = options.faucet === 'deployer' ? deployer : sponsor;
  if (await balance(recipient) < (options.faucet === 'deployer' ? 2_000_000_000n : 100_000_000n)) {
    const grant = await requestSuiFromFaucetV3({ host: 'https://faucet.testnet.sui.io', recipient });
    console.log('Testnet faucet receipt', grant.digest);
    await rpc.waitForTransaction({ digest: grant.digest });
  }
  console.log('Faucet wallet balance in MIST', (await balance(recipient)).toString());
  process.exit(0);
}
const { response: { epoch } } = await rpc.ledgerService.getEpoch({ readMask: { paths: ['epoch', 'reference_gas_price'] } });
assert.ok(epoch?.epoch !== undefined && epoch.referenceGasPrice);
const price = epoch.referenceGasPrice;
const expires = epoch.epoch;
const withMargin = (gross: bigint) => (gross * 5n + 3n) / 4n;
const shortfall = (needed: bigint, held: bigint) => needed > held ? needed - held : 0n;

async function estimate(tx: Transaction, sender: string, ceiling: bigint) {
  tx.setSender(sender);
  tx.setGasPrice(price);
  tx.setExpiration({ ValidDuring: { minEpoch: expires.toString(), maxEpoch: expires.toString(),
    minTimestamp: null, maxTimestamp: null, chain: chainIdentifier, nonce: crypto.getRandomValues(new Uint32Array(1))[0] } });
  tx.setGasBudget(ceiling);
  const first = await rpc.simulateTransaction({ transaction: tx, include: { effects: true } });
  assert.ok(first.Transaction, JSON.stringify(first.FailedTransaction?.status));
  const gas = first.Transaction.effects.gasUsed;
  const budget = withMargin(BigInt(gas.computationCost) + BigInt(gas.storageCost));
  assert.ok(budget <= ceiling, 'Required gas exceeds transaction ceiling');
  tx.setGasBudget(budget);
  const second = await rpc.simulateTransaction({ transaction: tx, include: { effects: true, balanceChanges: true } });
  assert.ok(second.Transaction, 'Budgeted simulation failed');
  const costs = second.Transaction.effects.gasUsed;
  return { costs, netMist: BigInt(costs.computationCost) + BigInt(costs.storageCost) - BigInt(costs.storageRebate),
    budgetMist: budget, changes: second.Transaction.balanceChanges };
}
async function packet(tx: Transaction, expectedWal = 0n) {
  const bytes = await tx.build({ client: rpc });
  const check = await rpc.simulateTransaction({ transaction: bytes, include: { effects: true, balanceChanges: true } });
  assert.ok(check.Transaction && !check.gasPaymentMocked, 'Funded final simulation required');
  if (expectedWal > 0n) assert.ok(check.Transaction.balanceChanges.some(change =>
    change.address === sponsor && change.coinType === testWal && BigInt(change.amount) >= expectedWal));
  const transaction = Transaction.from(bytes).getData();
  const digest = TransactionDataBuilder.getDigestFromBytes(bytes);
  const costs = check.Transaction.effects.gasUsed;
  const finalNetMist = BigInt(costs.computationCost) + BigInt(costs.storageCost) - BigInt(costs.storageRebate);
  const file = join(mkdtempSync(join(tmpdir(), 'unsigned-testnet-')), 'transaction.json');
  writeFileSync(file, JSON.stringify({ network, chainIdentifier, digest, moduleHash, transaction, simulatedGas: costs,
    bytesBase64: Buffer.from(bytes).toString('base64') }, null, 2), { mode: 0o600, flag: 'wx' });
  return { digest, unsignedPacket: file, finalNetMist };
}
const testWal = '0x8270feb7375eee355e64fdb69c50abb6b5f9393a722883c1cf45f8e26048810a::wal::WAL';
const pub = publication();
const { changes: _changes, ...publicationGas } = await estimate(pub, deployer, 2_000_000_000n);
// Exact local rehearsal gas, repriced at this network's reference gas price.
const identityBudget = withMargin(1000n * price + 2629600n);
const balances = { deployer: await balance(deployer), sponsor: await balance(sponsor) };
const authReserve = identityBudget * BigInt(cohort);
const report: Record<string, unknown> = { network, chainIdentifier, epoch: expires, at: new Date().toISOString(),
  referenceGasPriceMist: price, deployer, sponsor, balancesMist: balances, moduleHash, cohort,
  publicationGas, perIdentityProjectedBudgetMist: identityBudget, authOperatingReserveMist: authReserve,
  authLaunchMist: publicationGas.budgetMist + authReserve,
  deployerShortfallMist: shortfall(publicationGas.budgetMist, balances.deployer),
  sponsorAuthShortfallMist: shortfall(authReserve, balances.sponsor) };
if (options.vault) {
  const storage = await storageQuote(network, rpc, sponsor, cohort * quota, bytes, epochs);
  const { protocolConfig } = await rpc.getProtocolConfig();
  const attr = protocolConfig.attributes;
  const policyCharge = protocolConfig.featureFlags.package_publish_charge
    ? BigInt(attr.package_publish_charge_fixed!) + 3n * BigInt(attr.package_publish_charge_per_dependency!) +
      BigInt(attr.package_publish_charge_per_module!) : 0n;
  const policyBudget = withMargin(1000n * price + 7083200n + policyCharge);
  const vaultGasAllowance = 100_000_000n; // Aggregate vault operating cap, including any exchange gas.
  let exchangeInput = 0n;
  report.vault = { ...storage, projectedPolicyBudgetMist: policyBudget, vaultGasAllowanceMist: vaultGasAllowance,
    seal: await sealPlan(network, rpc),
  };
  if (network === 'testnet' && storage.withinVaultLimits && storage.shortfallFrost > 0n) {
    const swap = await testnetExchange(rpc, sponsor, storage.shortfallFrost);
    exchangeInput = swap.input;
    const { changes, ...quote } = await estimate(swap.tx, sponsor, gasCeiling);
    assert.ok(changes.some(c => c.address === sponsor && c.coinType === testWal && BigInt(c.amount) >= storage.shortfallFrost));
    assert.ok(quote.budgetMist <= vaultGasAllowance);
    report.testnetExchange = { ...quote, inputMist: swap.input, exchange: swap.exchange, target: swap.target, recipient: sponsor };
    if (options.prepare === 'wal') report.ownerReview = await packet(swap.tx, storage.shortfallFrost);
  } else assert.ok(options.prepare !== 'wal', 'Exchange unnecessary or vault quota exceeds approved caps');
  report.vaultPlanExceedsCaps = !storage.withinVaultLimits;
  report.fullLaunchProjectionMist = publicationGas.budgetMist + policyBudget + authReserve + vaultGasAllowance + exchangeInput;
  report.deployerWithVaultShortfallMist = shortfall(publicationGas.budgetMist + policyBudget, balances.deployer);
  report.sponsorWithVaultShortfallMist = shortfall(authReserve + vaultGasAllowance + exchangeInput, balances.sponsor);
}
if (options.prepare === 'publish') report.ownerReview = await packet(pub);
console.log(JSON.stringify(report, (_, value) => typeof value === 'bigint' ? value.toString() : value, 2));
