const status = document.querySelector('[role=status]');

async function post(path, data) {
  const result = await fetch('/interaction/' + path, {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(data),
  });
  if (!result.ok) throw new Error('The client could not complete this request.');
  return result.json();
}
for (const action of ['register', 'login', 'decline']) {
  const button = document.getElementById(action);
  button.onclick = async () => {
    button.disabled = true;
    try {
      if (action === 'decline') {
        const result = await post('decline', {});
        location.assign(result.next);
        return;
      }
      const options = await post('begin', { action });
      const credential = action === 'register'
        ? await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey) })
        : await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey) });
      const result = await post('finish', { action, credential: credential.toJSON() });
      if (result.next) location.assign(result.next);
      else {
        document.getElementById('register').hidden = true;
        document.getElementById('login').hidden = false;
        status.textContent = 'Passkey enrolled';
      }
    } catch (error) {
      status.textContent = error.message;
    } finally {
      button.disabled = false;
    }
  };
}
