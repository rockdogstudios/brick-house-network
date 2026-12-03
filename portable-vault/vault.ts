// Holder-side code. The wallet and the trusted vault origin own the manifest and keys.
import { EncryptedObject, type SealClient, type SessionKey } from '@mysten/seal';
import { Transaction } from '@mysten/sui/transactions';
import { fromBase64, fromHex, toBase64, toHex } from '@mysten/sui/utils';

export const blobBytes = 4096;
export type Claims = Partial<Record<'language' | 'displayName', string>>;
export type VaultContents = Claims & {
  vibe?: { text: string; access?: { audience: string; scope: 'vibe:read' } };
};
export type Identity = { objectId: string; initialSharedVersion: string };
export type Policy = { packageId: string; servers: readonly string[]; client: () => SealClient };
export type Backup = {
  version: 1;
  identity: Identity;
  envelope: string;
  digest: string;
  blobId: string;
  maintenance: string;
  endEpoch: number;
};
const encoder = new TextEncoder();
const decoder = new TextDecoder('utf-8', { fatal: true });
const manifestDomain = encoder.encode('brickhouse/vault/manifest/local/v1');
const random = (length: number) => crypto.getRandomValues(new Uint8Array(length));
export const newRecoverySecret = () => random(32);

function checkedContents(input: unknown): VaultContents {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new Error('invalid claim set');
  const result: VaultContents = {};
  for (const [field, value] of Object.entries(input)) {
    if (field === 'vibe') {
      if (!value || typeof value !== 'object' || Array.isArray(value) ||
          Object.keys(value).some(k => k !== 'text' && k !== 'access') ||
          typeof value.text !== 'string' || !value.text.length || encoder.encode(value.text).length > 1024)
        throw new Error('invalid vibe');
      result.vibe = { text: value.text };
      if (value.access !== undefined) {
        const grant = value.access;
        if (!grant || typeof grant !== 'object' || Object.keys(grant).length !== 2 ||
            grant.scope !== 'vibe:read' || typeof grant.audience !== 'string' ||
            !grant.audience.startsWith('https://') || new URL(grant.audience).origin !== grant.audience)
          throw new Error('invalid vibe grant');
        result.vibe.access = { audience: grant.audience, scope: 'vibe:read' };
      }
      continue;
    }
    if (
      (field !== 'language' && field !== 'displayName') ||
      typeof value !== 'string' ||
      value.length === 0 ||
      encoder.encode(value).length > 128
    )
      throw new Error('unsupported claim');
    result[field] = value;
  }
  return result;
}

function ordinaryBytes(data: Uint8Array): Uint8Array<ArrayBuffer> {
  if (!(data.buffer instanceof ArrayBuffer)) throw new Error('expected private byte storage');
  return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
}

async function crypt(
  mode: 'encrypt' | 'decrypt',
  key: Uint8Array,
  iv: Uint8Array,
  aad: Uint8Array,
  data: Uint8Array,
) {
  const imported = await crypto.subtle.importKey('raw', ordinaryBytes(key), 'AES-GCM', false, [mode]);
  return new Uint8Array(
    await crypto.subtle[mode](
      { name: 'AES-GCM', iv: ordinaryBytes(iv), additionalData: ordinaryBytes(aad) },
      imported,
      ordinaryBytes(data),
    ),
  );
}
async function digest(data: Uint8Array) {
  return toHex(new Uint8Array(await crypto.subtle.digest('SHA-256', ordinaryBytes(data))));
}
export async function approvalBytes(packageId: string, identity: Identity, id: Uint8Array) {
  const tx = new Transaction();
  tx.moveCall({
    target: `${packageId}::vault::seal_approve`,
    arguments: [tx.pure.vector('u8', Array.from(id)), tx.sharedObjectRef({ ...identity, mutable: false })],
  });
  return tx.build({ onlyTransactionKind: true });
}
export async function sealRevision(policy: Policy, identity: Identity, claims: VaultContents) {
  const plain = encoder.encode(JSON.stringify(checkedContents(claims)));
  const padded = new Uint8Array(blobBytes - 12 - 16);
  if (plain.length > padded.length - 2) throw new Error('vault contents exceed the fixed blob size');
  new DataView(padded.buffer).setUint16(0, plain.length);
  padded.set(plain, 2);
  const id = new Uint8Array(64);
  if (!/^0x[0-9a-f]{64}$/.test(identity.objectId)) throw new Error('expected canonical identity');
  id.set(fromHex(identity.objectId));
  id.set(random(32), 32);
  const key = random(32),
    iv = random(12);
  try {
    const ciphertext = new Uint8Array(blobBytes);
    ciphertext.set(iv);
    ciphertext.set(await crypt('encrypt', key, iv, id, padded), iv.length);
    const { encryptedObject, key: sdkKey } = await policy.client().encrypt({
      threshold: 2,
      packageId: policy.packageId,
      id: toHex(id),
      data: key,
    });
    sdkKey.fill(0);
    return {
      ciphertext,
      descriptor: {
        version: 1 as const,
        identity,
        envelope: toBase64(encryptedObject),
        digest: await digest(ciphertext),
      },
    };
  } finally {
    key.fill(0);
    padded.fill(0);
  }
}
export async function protectManifest(backup: Backup, secret: Uint8Array) {
  const iv = random(12);
  return toBase64(
    new Uint8Array([
      ...iv,
      ...(await crypt('encrypt', secret, iv, manifestDomain, encoder.encode(JSON.stringify(backup)))),
    ]),
  );
}
export async function restoreManifest(encoded: string, secret: Uint8Array): Promise<Backup> {
  const data = fromBase64(encoded);
  const backup = JSON.parse(
    decoder.decode(await crypt('decrypt', secret, data.slice(0, 12), manifestDomain, data.slice(12))),
  );
  if (backup.version !== 1) throw new Error('unsupported manifest');
  return backup;
}
export async function unlock(
  policy: Policy,
  session: SessionKey,
  backup: Backup,
  ciphertext: Uint8Array,
): Promise<VaultContents> {
  if (
    session.isExpired() ||
    session.getPackageId() !== policy.packageId ||
    ciphertext.length !== blobBytes ||
    (await digest(ciphertext)) !== backup.digest
  )
    throw new Error('invalid session or ciphertext');
  const data = fromBase64(backup.envelope),
    encrypted = EncryptedObject.parse(data);
  const id = fromHex(encrypted.id);
  if (
    encrypted.packageId !== policy.packageId ||
    id.length !== 64 ||
    toHex(id.slice(0, 32)) !== toHex(fromHex(backup.identity.objectId)) ||
    encrypted.threshold !== 2 ||
    policy.servers.length !== 3 ||
    new Set(policy.servers).size !== 3 ||
    encrypted.services.length !== 3 ||
    new Set(encrypted.services.map(([server]) => server)).size !== 3 ||
    encrypted.services.some(([server]) => !policy.servers.includes(server))
  )
    throw new Error('untrusted envelope');
  const txBytes = await approvalBytes(policy.packageId, backup.identity, id);
  const key = await policy
    .client()
    .decrypt({ data, txBytes, sessionKey: session, checkShareConsistency: true });
  try {
    const padded = await crypt('decrypt', key, ciphertext.slice(0, 12), id, ciphertext.slice(12));
    try {
      const length = new DataView(padded.buffer).getUint16(0);
      return checkedContents(JSON.parse(decoder.decode(padded.slice(2, 2 + length))));
    } finally {
      padded.fill(0);
    }
  } finally {
    key.fill(0);
  }
}
