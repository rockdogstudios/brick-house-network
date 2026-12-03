import { BrowserPasskeyProvider, PasskeyKeypair } from '@mysten/sui/keypairs/passkey';
import { mountConsent } from '../consent';
import { ClaimSession } from '../sharing';

declare global {
  interface Window {
    enroll(): Promise<string>;
    sign(message: number[]): Promise<string>;
    readSyntheticVault(): Promise<import('../vault').Claims>;
  }
}

// Synthetic browser harness. The wallet never leaves the trusted origin.
const vaultOrigin = 'https://vault.example.test';
if (location.origin === vaultOrigin) {
  let wallet: PasskeyKeypair;
  Object.assign(window, {
    async enroll() {
      wallet = await PasskeyKeypair.getPasskeyInstance(
        new BrowserPasskeyProvider('Brickhouse test vault', {
          rp: { id: location.hostname, name: 'Brickhouse test vault' },
          timeout: 8000,
          authenticatorSelection: {
            authenticatorAttachment: 'platform',
            userVerification: 'required',
            residentKey: 'required',
          },
        }),
      );
      return wallet.toSuiAddress();
    },
    async sign(bytes: number[]) {
      return (await wallet.signPersonalMessage(Uint8Array.from(bytes))).signature;
    },
  });
  mountConsent(document.querySelector('main')!, () => window.readSyntheticVault());
  window.opener.postMessage({ ready: true }, '*'); // No subject, request ID or vault data.
} else {
  const session = new ClaimSession(location.origin);
  let popup: Window | null, pending: ReturnType<ClaimSession['request']>;
  document.querySelector('button')!.onclick = () => {
    pending = session.request(['language', 'displayName'], 'Set preferences', 'Until you remove them');
    popup = window.open(vaultOrigin, '_blank');
  };
  window.onmessage = (e) => {
    if (e.origin !== vaultOrigin || e.source !== popup) return;
    if (e.data.ready) popup?.postMessage(pending, vaultOrigin);
    else if (e.data.declined && pending.nonce === e.data.nonce)
      document.querySelector('output')!.textContent = 'Declined';
    else document.querySelector('output')!.textContent = JSON.stringify(session.accept(e.data));
  };
}
