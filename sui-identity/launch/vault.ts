import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { Transaction } from '@mysten/sui/transactions';

const system = {
  testnet: ['0x6c2547cbbc38025cf3adac45f63cb0a8d12ecf777cdc75a4971612bf97fdf6af',
    '0xbe46180321c30aab2f8b3501e24048377287fa708018a5b7c2792b35fe339ee3'],
  mainnet: ['0x2134d52768ea07e8c43570ef975eb3e4c27a39fa6396bef985b5abc58d03ddd2',
    '0x10b9d30c28448939ce6c4d6c6e0ffce4a7f8a4ada8248bdad09ef8b70e4a3904'],
};
export async function storageQuote(network: keyof typeof system, rpc: SuiGrpcClient,
  sponsor: string, blobs: number, bytes: number, epochs: number) {
  const dir = mkdtempSync(join(tmpdir(), 'vault-quote-'));
  const url = `https://fullnode.${network}.sui.io:443`;
  try {
    // Walrus store --dry-run requires a managed address. Use a fresh unfunded scratch wallet.
    const wallet = join(dir, 'wallet.yaml');
    const config = join(dir, 'walrus.yaml');
    const sample = join(dir, 'synthetic');
    const binary = process.env.WALRUS_BIN || 'walrus';
    const init = Bun.spawnSync([binary, 'generate-sui-wallet', '--sui-network', 'testnet', '--path', wallet]);
    assert.equal(init.exitCode, 0, 'Cannot create disposable Walrus quote wallet');
    const [sys, staking] = system[network];
    writeFileSync(config, `contexts:\n  ${network}:\n    system_object: "${sys}"\n    staking_object: "${staking}"\n    rpc_urls: ["${url}"]\ndefault_context: ${network}\n`);
    writeFileSync(sample, Buffer.alloc(bytes));
    function walrus(...args: string[]) {
      const run = Bun.spawnSync([process.env.WALRUS_BIN || 'walrus', '--config', config, '--context',
        network, '--wallet', wallet, '--json', ...args], { timeout: 60000 });
      assert.equal(run.exitCode, 0, 'Walrus quote failed. Use a gRPC-compatible CLI and current network objects.');
      return JSON.parse(run.stdout.toString());
    }
    const rate = walrus('info', 'price');
    const { coinType } = walrus('info', 'coin');
    const [blob] = walrus('store', '--dry-run', '--epochs', String(epochs), sample);
    const units = BigInt(Math.ceil(blob.encodedSize / 1048576));
    const storage = units * BigInt(rate.storagePricePerUnitSize) * BigInt(epochs);
    const write = units * BigInt(rate.writePricePerUnitSize);
    assert.equal(storage + write, BigInt(blob.storageCost), 'Walrus epoch or prices changed. Re-quote.');
    const required = (storage + write) * BigInt(blobs);
    const { balance } = await rpc.getBalance({ owner: sponsor, coinType });
    const held = BigInt(balance.balance);
    return { blobs, bytes, epochs, encodedBytesPerBlob: blob.encodedSize,
      frostPerMiBEpoch: rate.storagePricePerUnitSize, writeFrostPerMiB: rate.writePricePerUnitSize,
      storageFrost: storage * BigInt(blobs), writeFrost: write * BigInt(blobs), requiredFrost: required,
      heldFrost: held, shortfallFrost: required > held ? required - held : 0n,
      withinVaultLimits: blobs <= 4 && bytes <= 4096 && epochs <= 4 && required <= 250_000_000n };
  } finally { rmSync(dir, { recursive: true, force: true }); }
}

export async function testnetExchange(rpc: SuiGrpcClient, sponsor: string, shortfall: bigint) {
  const id = '0xf4d164ea2def5fe07dc573992a029e010dba09b1a8dcbc44c5c2e79567f39073';
  const pkg = '0x82593828ed3fcb8c6a235eac9abd0adbe9c5f9bbffa9b1e7a45cdd884481ef9f';
  const { object } = await rpc.getObject({ objectId: id, include: { json: true } });
  assert.equal(object.type, pkg + '::wal_exchange::Exchange');
  const pool = object.json as { rate: { sui: string; wal: string }; wal: string };
  const rate = BigInt(pool.rate.wal);
  const input = (shortfall * BigInt(pool.rate.sui) + rate - 1n) / rate;
  assert.ok(input > 0n && input <= 250_000_000n && BigInt(pool.wal) >= shortfall, 'Exchange liquidity or input cap');
  const tx = new Transaction();
  const [coin] = tx.splitCoins(tx.gas, [input]);
  const [wal] = tx.moveCall({ target: pkg + '::wal_exchange::exchange_all_for_wal', arguments: [tx.object(id), coin] });
  tx.transferObjects([wal], sponsor);
  return { tx, input, exchange: id, target: pkg + '::wal_exchange::exchange_all_for_wal' };
}

export async function sealPlan(network: 'testnet' | 'mainnet', rpc: SuiGrpcClient) {
  const threshold = 2;
  if (network === 'mainnet') return { threshold, independentProvidersRequired: 3,
    onboarding: 'Obtain provider account, package allowlisting, server object ID, credential header and monthly/usage fee for each permissioned endpoint.',
    fee: 'Three-provider quote pending. Enoki advertises a limited-time free Seal bundle; eligibility depends on account plan.',
    directory: 'https://docs.sui.io/sui-stack/seal/pricing', enokiRates: 'https://enoki.mystenlabs.com/pricing' };
  const candidates = [
    ['Ruby Nodes', '0x6068c0acb197dddbacd4746a9de7f025b2ed5a5b6c1b1ab44dade4426d141da2'],
    ['Overclock', '0x9c949e53c36ab7a9c484ed9e8b43267a77d4b8d70e79aa6b39042e3d4c434105'],
    ['H2O Nodes', '0x39cef09b24b667bc6ed54f7159d82352fe2d5dd97ca9a5beaa1d21aa774f25a2'],
  ];
  const providers = await Promise.all(candidates.map(async ([provider, objectId]) => {
    const { object } = await rpc.getObject({ objectId });
    assert.ok(object.type.endsWith('::key_server::KeyServer'), 'Unexpected Seal key server object type');
    return { provider, objectId, version: object.version, mode: 'open' };
  }));
  return { threshold, providers, account: 'Public testnet endpoints; no API key',
    fee: 'Development access. Ruby publishes a free tier of 5000 requests/month and 2 requests/second.',
    acceptance: 'Live release, quorum loss and post-rebind access must be tested with synthetic data.' };
}
