// Test-only, in-process peers for the SDK wire protocol. No listening socket or network fallback.
import { bcs } from '@mysten/sui/bcs';
import { Ed25519Keypair, Ed25519PublicKey } from '@mysten/sui/keypairs/ed25519';
import { isValidPersonalMessageSignature } from '@mysten/sui/verify';
import { fromBase64, fromHex, toBase64, toHex, normalizeSuiAddress } from '@mysten/sui/utils';
import { SealClient, SessionKey, type SealCompatibleClient } from '@mysten/seal';
import { bls12_381 as bls } from '@noble/curves/bls12-381.js';
import { approvalBytes } from '../vault';

const serverObject = bcs.struct('KeyServer', {
  id: bcs.Address,
  firstVersion: bcs.u64(),
  lastVersion: bcs.u64(),
});
const serverV1 = bcs.struct('KeyServerV1', {
  name: bcs.string(),
  url: bcs.string(),
  keyType: bcs.u8(),
  pk: bcs.byteVector(),
});
const requestFormat = bcs.struct('RequestFormat', {
  ptb: bcs.byteVector(),
  encKey: bcs.byteVector(),
  encVerificationKey: bcs.byteVector(),
});
const scalar = () => BigInt('0x' + toHex(bls.utils.randomSecretKey()));
const text = new TextEncoder();

export class LocalCommittee {
  readonly packageId = normalizeSuiAddress('0x51');
  readonly identity = { objectId: normalizeSuiAddress('0x65'), initialSharedVersion: '1' };
  readonly servers = ['0x81', '0x82', '0x83'].map((x) => normalizeSuiAddress(x));
  readonly down = new Set<string>();
  #secrets = new Map(this.servers.map((id) => [id, scalar()]));
  controller: string;
  constructor(owner: Ed25519Keypair) {
    this.controller = owner.toSuiAddress();
  }
  private rpc = {
    core: {
      verifySignature: async ({
        personalMessage,
        signature,
        address,
      }: {
        personalMessage: Uint8Array;
        signature: string;
        address: string;
      }) => ({
        valid: await isValidPersonalMessageSignature(personalMessage, signature, { address, offline: true }),
      }),
      getObject: async ({ objectId }: { objectId: string }) => {
        if (objectId === this.packageId) return { object: { version: '1' } };
        if (!this.#secrets.has(objectId)) throw new Error('unknown service');
        return {
          object: {
            content: serverObject.serialize({ id: objectId, firstVersion: 1, lastVersion: 1 }).toBytes(),
          },
        };
      },
      getDynamicField: async ({ parentId }: { parentId: string }) => {
        const pk = bls.G2.Point.BASE.multiply(this.#secrets.get(parentId)!).toBytes();
        const value = serverV1
          .serialize({ name: 'local', url: 'https://' + parentId + '.invalid', keyType: 0, pk })
          .toBytes();
        return { dynamicField: { value: { bcs: value } } };
      },
    },
  } as unknown as SealCompatibleClient;

  externalSession(address: string) {
    return SessionKey.create({ address, packageId: this.packageId, ttlMin: 2, suiClient: this.rpc });
  }
  session(signer: Ed25519Keypair) {
    return SessionKey.create({
      address: signer.toSuiAddress(),
      packageId: this.packageId,
      ttlMin: 2,
      signer,
      suiClient: this.rpc,
    });
  }
  client = () =>
    new SealClient({
      suiClient: this.rpc,
      serverConfigs: this.servers.map((objectId) => ({ objectId, weight: 1 })),
      fetch: this.fetch as typeof fetch,
    });

  private fetch = async (input: string, options: RequestInit) => {
    const url = new URL(input),
      server = url.hostname.split('.')[0];
    if (!this.#secrets.has(server) || url.pathname !== '/v1/fetch_key' || this.down.has(server))
      throw new Error('local service unavailable');
    const req = JSON.parse(String(options.body)),
      cert = req.certificate;
    const deny = () =>
      Response.json({ error: 'NoAccess', message: 'local policy declined' }, { status: 403 });
    const utc = new Date(cert.creation_time).toISOString().slice(0, 19).replace('T', ' ') + ' UTC';
    const message = `Accessing keys of package ${this.packageId} for ${cert.ttl_min} mins from ${utc}, session key ${cert.session_vk}`;
    if (
      cert.user !== this.controller ||
      cert.ttl_min !== 2 ||
      cert.creation_time > Date.now() ||
      Date.now() >= cert.creation_time + cert.ttl_min * 60000 ||
      !(await isValidPersonalMessageSignature(message, cert.signature, { address: cert.user, offline: true }))
    )
      return deny();
    const ptb = fromBase64(req.ptb),
      encKey = fromBase64(req.enc_key);
    const signed = requestFormat
      .serialize({ ptb, encKey, encVerificationKey: fromBase64(req.enc_verification_key) })
      .toBytes();
    const vk = new Ed25519PublicKey(fromBase64(cert.session_vk));
    if (!(await vk.verify(signed, fromBase64(req.request_signature)))) return deny();
    const pure = bcs.ProgrammableTransaction.parse(ptb).inputs[0]?.Pure;
    if (!pure) return deny();
    const id = new Uint8Array(bcs.vector(bcs.u8()).parse(fromBase64(pure.bytes)));
    if (id.length !== 64 || toHex(id.slice(0, 32)) !== toHex(fromHex(this.identity.objectId))) return deny();
    const expected = await approvalBytes(this.packageId, this.identity, id);
    if (toBase64(expected.slice(1)) !== req.ptb) return deny();

    // Respond as a synthetic independent Seal server using the SDK's BLS12-381 wire format.
    const fullId = new Uint8Array([...fromHex(this.packageId), ...id]);
    const point = bls.G1.hashToCurve(new Uint8Array([...text.encode('SUI-SEAL-IBE-BLS12381-00'), ...fullId]));
    const share = bls.G1.Point.fromAffine(point.toAffine()).multiply(this.#secrets.get(server)!);
    const nonce = scalar();
    const c0 = bls.G1.Point.BASE.multiply(nonce);
    const c1 = bls.G1.Point.fromBytes(encKey).multiply(nonce).add(share);
    return Response.json(
      {
        decryption_keys: [
          { id: Array.from(fullId), encrypted_key: [toBase64(c0.toBytes()), toBase64(c1.toBytes())] },
        ],
      },
      { headers: { 'X-KeyServer-Version': '0.4.1' } },
    );
  };
}
