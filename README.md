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

## Quote a launch

Install the locked Bun dependencies in `sui-identity` and use Sui CLI 1.79.0. The optional storage quote was tested with Walrus CLI 1.61.0. Set `WALRUS_BIN` to its executable if needed. The planner reads public addresses. Its normal entry point simulates the immutable identity publication and sizes an enrollment reserve.

Use distinct deployment and sponsor addresses. For testnet, create two new faucet-only wallets outside the checkout. With a private directory for each wallet, `walrus generate-sui-wallet --sui-network testnet --path "$dir/client.yaml" >/dev/null` creates the local configuration. Set a restrictive umask of 077 before wallet creation. Set `SUI_CONFIG_DIR` to the deployment configuration directory for the Move compiler. Set `DEPLOYER` and `SPONSOR` to the corresponding lowercase public addresses.

```sh
cd sui-identity
bun launch/plan.ts --deployer "$DEPLOYER" --sponsor "$SPONSOR"
bun launch/plan.ts --deployer "$DEPLOYER" --sponsor "$SPONSOR" \
  --vault --cohort 4 --quota 1 --bytes 4096 --epochs 2
```

- Add `--faucet deployer` or `--faucet sponsor` for one official testnet faucet request when that wallet is below its preparation threshold. The mode reports the observed balance.
- Add `--prepare publish` for the epoch-limited unsigned identity transaction, or `--vault --prepare wal` for a separate sponsor-owned testnet exchange. Each packet contains the decoded transaction, exact bytes, digest and funded simulation results. Review the network, sender, amount, gas cap, commands and expiry before owner signing. Re-run after expiry or a price change.
- Use `--network mainnet` with public planning addresses for a read-only quote. The WAL shortfall uses the indicated sponsor balance. Production acquisition price and provider contracts require independent quotes.
- Run `./launch/rehearse.sh` to reproduce identity-object creation and optional policy publication measurements on a disposable local validator. This runner needs the framework cache, Bun dependencies and Linux user/network namespaces.

### Worked estimate

Observed December 3, 2026, with four enrollments and four separate synthetic 4 KiB ciphertext blobs retained for two epochs. Each blob encoded to 66,034,000 bytes and billed for 63 MiB. The planner adds 25% to gross gas for each transaction budget. It reprices local object and optional policy measurements at the selected network's gas price and includes the applicable package surcharge. The vault operating allowance is the model's aggregate 0.10 SUI ceiling for the initial period. Actual certification, renewal and deletion gas requires live vault acceptance.

| Initial funding | Testnet epoch 1303 | Mainnet quote, epoch 1330 |
| --- | ---: | ---: |
| Identity publication, simulated gas | 1.0393904 SUI | 0.0094784 SUI |
| Identity publication budget | 1.299238 SUI | 0.011848 SUI |
| Projected budget per identity | 0.004537 SUI | 0.003412 SUI |
| Auth total with four enrollments | 1.317386 SUI | 0.025496 SUI |
| Additional optional policy publication budget | 1.310104 SUI | 0.008979 SUI |
| Four blobs, storage plus write | 0.004763052 WAL | 0.099018864 WAL |
| Combined initial SUI reserve | 2.732253052 SUI | 0.134475 SUI |

The testnet total includes 0.004763052 faucet SUI to exchange for the WAL shortfall. Mainnet WAL is budgeted separately. The observed storage and write prices per encoded MiB were 4,724 FROST per epoch and 9,453 FROST per write on testnet, and 102,911 and 187,110 respectively on mainnet. One WAL is one billion FROST. The mainnet example used zero-balance illustrative addresses. Ordinary sign-in is off-chain. Larger cohorts, replacement blobs, renewals, recovery operations and longer leases need a fresh quote. [Walrus pricing](https://docs.wal.app/docs/system-overview/storage-costs)

Seal is a provider service. The optional vault requires two of three independent key servers. The planner checks three open testnet object IDs. Production onboarding requires provider-specific server IDs, policy registration, credentials, rates and quotas. Ruby Nodes advertises a free test tier of 5,000 requests per month and two requests per second. Enoki lists a limited-time free Seal bundle and requires an account and approved access for its mainnet service. An all-provider production price remains open. Keep credentials in the operator's secret store. [Seal provider directory](https://docs.sui.io/sui-stack/seal/pricing) · [Ruby Nodes terms and limits](https://seal.rubynodes.io/) · [Enoki pricing](https://enoki.mystenlabs.com/pricing)
