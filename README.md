# Brickhouse Network

A local reference implementation of passkey sign-in for OAuth-protected MCP resources. Start at the participating client application. During its authorization flow, choose to create a passkey, sign in and allow the requested access, or decline. Enrollment requires no invitation. Client registration, redirect validation, PKCE and consent apply. Each MCP manages its profiles, roles and grants.

## Run locally

Use Linux with user and network namespaces, Bash, iproute2 and curl. The reference versions are Go 1.26.10, Bun 1.4.5 and Sui CLI 1.79.0. Install the locked browser dependencies in the module being tested. The first build needs the Move framework revision in its lockfile. Each runner uses a private loopback network for functional tests.

```sh
cd sui-identity
bun install --frozen-lockfile --ignore-scripts
bun ./node_modules/playwright-core/cli.js install chromium --only-shell
./localnet.sh
```

The auth runner uses a virtual passkey and the Go MCP SDK over Streamable HTTP. It exercises code flow with S256 PKCE, resource metadata, client consent, token validation, returning sign-in and revocation. The OAuth provider supports Node LTS upstream. This local harness runs under Bun. The Move VM exercises identity custody. A separate disposable Sui validator confirms a passkey-signed transfer with local faucet gas.

## Identity and issuer

The shared Move object has three fields, `id: UID`, `controller: address` and `successor: Option<address>`. Creation assigns control to the signer. Only the controller may nominate or revoke a successor. Only that successor may accept, which changes control on the same ID and clears the nomination. A designated successor can act immediately. Loss of both signing authorities makes recovery impossible. Public chain history exposes address changes. Package upgrade authority must be eliminated before relying on this custody guarantee.

The issuer keeps service keys and client configuration. Browser interactions, state, nonce, verifier and grant bindings expire in memory within five minutes. Single-use authorization codes expire after 60 seconds. Client profiles and permissions stay at the client MCP. Its resource server checks the grant and custody revision on every request. The sign-in fixture exercises one participating client.

## Optional encrypted vault

The vault has its own dependencies and runner. From `portable-vault`, install the locked dependencies and Chromium as above, then run `./local.sh`. This suite also requires Walrus CLI 1.48.1. Keep both module directories side by side for the vault Move dependency.

The holder encrypts each revision and protects its key with a controller-bound Seal policy. A separate encrypted manifest and its recovery secret locate the backup. The holder selects individual fields for each recipient. Recovery requires the manifest, its secret, a current controller and a key-server quorum. Previously disclosed plaintext and keys can be retained.

The fixture uses three synthetic key servers, real Seal SDK cryptography and offline Walrus blob IDs. A local storage simulator caps four active 4 KiB blobs and total modeled spending of 0.25 WAL and 0.10 SUI. Leases expire after two modeled epochs. Explicit renewal adds two, up to four ahead. Deletion removes access through the simulator; downloaded copies may persist.
