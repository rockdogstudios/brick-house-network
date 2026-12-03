import { present } from './sharing';
import type { Claims } from './vault';

// Install on the trusted vault origin in the popup opened by the client.
// OAuth clients authenticate their own sessions before requesting a presentation.
export function mountConsent(main: HTMLElement, read: () => Promise<Claims>) {
  const opener = window.opener;
  if (!opener || window.top !== window.self) return;
  let active = false;
  window.addEventListener('message', (event) => {
    const r = event.data;
    if (
      active ||
      event.source !== opener ||
      !event.origin.startsWith('https://') ||
      r?.audience !== event.origin ||
      typeof r.nonce !== 'string' ||
      !Number.isFinite(r.expires) ||
      r.expires <= Date.now() ||
      r.expires > Date.now() + 60000 ||
      typeof r.purpose !== 'string' ||
      typeof r.retention !== 'string' ||
      !Array.isArray(r.fields) ||
      !r.fields.length ||
      r.fields.length > 2 ||
      !r.fields.every((f: string) => f === 'language' || f === 'displayName')
    )
      return;
    active = true;
    let finished = false;
    const paragraph = (value: string) => {
      const p = document.createElement('p');
      p.textContent = value;
      main.append(p);
    };
    const button = (label: string, click: () => void) => {
      const b = document.createElement('button');
      b.textContent = label;
      b.onclick = click;
      main.append(b);
      return b;
    };
    const finish = (value: unknown) => {
      if (finished) return;
      finished = true;
      opener.postMessage(value, event.origin);
      main.replaceChildren();
      paragraph('Finished. You can close this window.');
    };
    paragraph(event.origin + ' requests ' + r.fields.join(', ') + '.');
    paragraph('Purpose — ' + r.purpose);
    paragraph('Retention — ' + r.retention);
    const decline = button('Decline', () => finish({ nonce: r.nonce, declined: true }));
    const preview = button('Unlock and preview', async () => {
      preview.disabled = true;
      try {
        const values = await read();
        if (finished) return;
        if (r.expires <= Date.now()) {
          main.replaceChildren();
          paragraph('Request expired. Start again at the client.');
          return;
        }
        const inputs = new Map<keyof Claims, HTMLInputElement>();
        for (const field of r.fields as (keyof Claims)[]) {
          if (!values[field] || inputs.has(field)) continue;
          const label = document.createElement('label'),
            box = document.createElement('input');
          box.type = 'checkbox';
          label.append(box, field + ' — ' + values[field]);
          main.append(label);
          inputs.set(field, box);
        }
        button('Share selected', () => {
          if (r.expires <= Date.now()) {
            main.replaceChildren();
            paragraph('Request expired.');
            return;
          }
          const fields = [...inputs].filter(([, box]) => box.checked).map(([field]) => field);
          if (fields.length) {
            decline.disabled = true;
            finish(present(event.origin, r, fields, values));
          }
        });
      } catch {
        if (finished) return;
        paragraph('Vault unavailable. You can decline or retry.');
        preview.disabled = false;
      }
    });
  });
}
