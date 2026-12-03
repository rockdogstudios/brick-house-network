import assert from 'node:assert/strict';
import { requestSuiFromFaucetV2 } from '@mysten/sui/faucet';
import { SuiGrpcClient } from '@mysten/sui/grpc';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { PasskeyPublicKey } from '@mysten/sui/keypairs/passkey';
import { Transaction, TransactionDataBuilder } from '@mysten/sui/transactions';
import { normalizeStructTag } from '@mysten/sui/utils';
import { verifyTransactionSignature } from '@mysten/sui/verify';
import type { Page } from 'playwright-core';

type Enrollment = { compressed: number[]; credentialId: number[] };

// Run Mysten's signer inside the same offline browser that performed WebAuthn sign-in.
async function signInBrowser(page: Page, enrolled: Enrollment, bytes: Uint8Array) {
  const bundle = await Bun.build({
    entrypoints: [import.meta.resolveSync('@mysten/sui/keypairs/passkey')],
    target: 'browser', format: 'esm',
  });
  if (!bundle.success) throw new AggregateError(bundle.logs, 'Passkey SDK browser build failed');
  return page.evaluate(async ({ source, enrolled, bytes }) => {
    const url = URL.createObjectURL(new Blob([source], { type: 'text/javascript' }));
    try {
      const sdk: typeof import('@mysten/sui/keypairs/passkey') = await import(url);
      const provider = new sdk.BrowserPasskeyProvider('Brickhouse local proof', {
        authenticatorSelection: { userVerification: 'required' },
      });
      const signer = new sdk.PasskeyKeypair(Uint8Array.from(enrolled.compressed), provider,
        Uint8Array.from(enrolled.credentialId));
      return (await signer.signTransaction(Uint8Array.from(bytes))).signature;
    } finally {
      URL.revokeObjectURL(url);
    }
  }, { source: await bundle.outputs[0].text(), enrolled, bytes: [...bytes] });
}

export async function transferOnLocalnet(page: Page, enrolled: Enrollment) {
  const rpc = new SuiGrpcClient({ network: 'localnet', baseUrl: 'http://127.0.0.1:9000' });
  const { response: node } = await rpc.ledgerService.getServiceInfo({});
  assert.ok(node.chainId, 'Missing genesis checkpoint digest');
  assert.ok(!node.chain || ['unknown', 'local', 'localnet'].includes(node.chain), 'Expected a private local chain');
  const sender = new PasskeyPublicKey(enrolled.compressed).toSuiAddress();
  const recipient = Ed25519Keypair.generate().toSuiAddress();
  const amount = 1_000_000n;
  const before = await rpc.getBalance({ owner: sender });
  assert.equal(before.balance.balance, '0');

  const funding = await requestSuiFromFaucetV2({ host: 'http://127.0.0.1:9123', recipient: sender });
  const fundedCoin = funding.coins_sent?.[0];
  assert.ok(fundedCoin, 'The local faucet did not return a gas coin');
  await rpc.waitForTransaction({ digest: fundedCoin.transferTxDigest, timeout: 15_000 });
  const coins = await rpc.listCoins({ owner: sender });
  const gas = coins.objects.find(coin => coin.objectId === fundedCoin.id);
  assert.ok(gas, 'Faucet coin was not indexed for the passkey address');

  const tx = new Transaction();
  tx.setSender(sender);
  tx.setGasPayment([{ objectId: gas.objectId, version: gas.version, digest: gas.digest }]);
  tx.setGasBudget(10_000_000n);
  const [coin] = tx.splitCoins(tx.gas, [amount]);
  tx.transferObjects([coin], recipient);
  const bytes = await tx.build({ client: rpc });
  const signature = await signInBrowser(page, enrolled, bytes);
  await verifyTransactionSignature(bytes, signature, { offline: true, address: sender });
  const digest = TransactionDataBuilder.getDigestFromBytes(bytes);
  const result = await rpc.executeTransaction({ transaction: bytes, signatures: [signature] });
  assert.equal(result.$kind, 'Transaction', 'Local validator rejected the transfer');
  assert.equal(result.Transaction.digest, digest);
  const readback = await rpc.waitForTransaction({ digest, include: { effects: true }, timeout: 15_000 });
  assert.equal(readback.$kind, 'Transaction');
  const confirmed = readback.Transaction;
  assert.equal(confirmed.sender, sender);
  assert.equal(confirmed.status.success, true);
  assert.deepEqual(confirmed.signatures, [signature]);
  assert.ok(confirmed.checkpoint, 'Missing finalized checkpoint');
  const { response: { checkpoint } } = await rpc.ledgerService.getCheckpoint({
    checkpointId: { oneofKind: 'sequenceNumber', sequenceNumber: BigInt(confirmed.checkpoint) },
    readMask: { paths: ['digest', 'transactions.digest'] },
  });
  assert.ok(checkpoint?.digest && checkpoint.transactions.some(tx => tx.digest === digest),
    'Transfer missing from checkpoint');
  const received = await rpc.listCoins({ owner: recipient });
  assert.equal(received.objects.length, 1);
  const output = received.objects[0];
  assert.equal(output.owner.AddressOwner, recipient);
  assert.equal(output.balance, amount.toString());
  assert.equal(normalizeStructTag(output.type), normalizeStructTag('0x2::coin::Coin<0x2::sui::SUI>'));
  return { sender, digest };
}
