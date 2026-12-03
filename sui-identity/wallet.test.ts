import { expect, test } from 'bun:test';
import { Ed25519Keypair } from '@mysten/sui/keypairs/ed25519';
import { isValidPersonalMessageSignature } from '@mysten/sui/verify';

// Substitute a fresh SDK signer for the optional Wallet Standard prompt.
// The expected address and message belong to the client MCP's pending link record.
test('link proof binds the personal message to one synthetic wallet key', async () => {
  const wallet = Ed25519Keypair.generate();
  const address = wallet.toSuiAddress();
  const message = new TextEncoder().encode([
    'Link this wallet key to the signed-in synthetic account.',
    'Relying party: https://member.client.test',
    'Resource: https://member.client.test/mcp',
    `Wallet: ${address}`,
    `Request: ${crypto.randomUUID()}`,
    `Expires: ${new Date(Date.now() + 60_000).toISOString()}`,
  ].join('\n'));
  const { signature } = await wallet.signPersonalMessage(message);
  const verify = (bytes: Uint8Array, expectedAddress: string) =>
    isValidPersonalMessageSignature(bytes, signature, { offline: true, address: expectedAddress });

  expect(await verify(message, address)).toBe(true);
  expect(await verify(message, Ed25519Keypair.generate().toSuiAddress())).toBe(false);
  expect(await verify(new TextEncoder().encode('Different request'), address)).toBe(false);
});
