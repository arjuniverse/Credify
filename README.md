# Credify

A digital identity vault. Documents (IDs, certificates, marksheets) are encrypted on the server and pinned to a **private IPFS network (Pinata)**. A SHA-256 fingerprint of each document can be **anchored on an EVM chain** from the user's MetaMask wallet. Documents are shared through **expiring, revocable links**, and recipients verify the file in their own browser without an account.

> Status: the code is complete, but only part of it has been executed. See [Test status](#test-status) before relying on anything.

## How it works

1. **Upload.** The browser hashes the file (SHA-256) and uploads it. The server sniffs the real file type, re-hashes, and rejects any mismatch. It encrypts with AES-256-GCM using a random per-file key, wraps that key with `MASTER_KEY`, stores the wrapped key in SQLite, and uploads only the ciphertext (under a random object name) to Pinata. The CID shown is the one Pinata returns.
2. **Read.** Preview and download go through the server: fetch from Pinata via a short-lived signed link, decrypt, re-verify SHA-256 against the recorded hash, then stream. On mismatch nothing is served.
3. **Anchor.** The server returns calldata for `CredifyRegistry.anchor(hash, cid)`. The browser sends the transaction from the linked wallet and reports the tx hash. The **server verifies it over RPC** (receipt succeeded, sent to the contract, enough confirmations, matching `Anchored` event for hash, owner and CID) before marking the document `anchored`.
4. **Share.** A 256-bit random token is generated, only its hash is stored, and the link is shown once. Expiry and revocation are checked on every request (404 unknown, 410 expired or revoked). The recipient page downloads the file, hashes it locally, compares with the record, and queries the chain through the server.

## Requirements

- Node.js 20 or newer
- A [Pinata](https://pinata.cloud) account (private network) for storage
- An RPC endpoint and a deployed `CredifyRegistry` for anchoring (Sepolia by default)
- MetaMask in the browser for wallet features

Storage and anchoring are **independently optional**. If Pinata is not configured, uploads and downloads are disabled in the UI with a message. If the RPC or contract is not configured, anchoring is disabled. Nothing is simulated.

## Setup

```bash
npm install
cp .env.example .env
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"   # paste as MASTER_KEY
npm start                                                                    # http://127.0.0.1:3000
```

The server **refuses to start** without a valid `MASTER_KEY` (64 hex characters). Back it up: losing it makes every stored document undecryptable. Rotating it is not implemented.

### Pinata

1. Create an API key with the `org:files:write` and `org:files:read` scopes. Put the JWT in `PINATA_JWT`.
2. Create a dedicated gateway and put its domain in `PINATA_GATEWAY` (for example `my-gateway.mypinata.cloud`).
3. Restart. The startup log prints `storage (Pinata): enabled`.

The JWT is read only by the server and is never sent to the browser.

### RPC and contract (Sepolia by default)

1. Get an RPC URL (Alchemy, Infura, or your own node) and a funded testnet account.
2. In `.env` set `RPC_URL` and `DEPLOYER_PRIVATE_KEY` (use a throwaway key; it is only read by `chain/`).
3. Deploy:

```bash
cd chain
npm install
npm test                 # contract tests
npm run deploy           # deploys to Sepolia, writes chain/deployments/sepolia.json
```

4. Copy the printed `CONTRACT_ADDRESS` (and `CHAIN_ID`) into the root `.env`, then restart the server.

For another EVM network set `CHAIN_ID`, `CHAIN_NAME`, `EXPLORER_URL` and `RPC_URL`, and run `npx hardhat run scripts/deploy.js --network custom` from `chain/`.

### Production notes

Set `NODE_ENV=production` (enables `Secure` cookies and `upgrade-insecure-requests`), `APP_ORIGIN=https://your.host`, and `TRUST_PROXY=1` behind a TLS-terminating proxy. MetaMask and `crypto.subtle` require HTTPS or localhost.

## Tests

```bash
npm test            # server tests (node:test)
cd chain && npm test   # contract tests (Hardhat/Chai)
```

Server tests use in-test doubles for Pinata and the chain. Those doubles exist only under `server/tests/`; the application never fakes either service.

## Demo script

1. Open the site, click **Get started**, create an account.
2. In **Settings**, click **Link wallet**. Approve the signature in MetaMask (no gas). Switch network if prompted.
3. In **My Vault**, drop a PDF or image. Watch hashing, upload, then "encrypting and pinning". The row shows the real CID.
4. Click **Anchor**, confirm the transaction in MetaMask. The row shows `pending`, then `anchored (block N)` once the server has verified it. Follow the transaction link to the explorer.
5. Click **Share**, choose a recipient label and expiry, and copy the link (shown once).
6. Open the link in a private window. Click **Download and verify** and read the pass/warn/fail rows and the caveat.
7. Back in **Shared**, revoke the link, reload the private window, and see the 410 message.
8. Open **Activity** to see the persisted log of all of the above.

## What it is not

- **Not end-to-end encrypted.** The server holds `MASTER_KEY`, can unwrap every file key, and decrypts files on read. Anyone with server and key access can read your documents. Accounts, metadata (names, sizes, hashes, CIDs) and share permissions live in the Credify database. Pinata sees only ciphertext.
- **Integrity, not authenticity.** An on-chain record shows that a wallet registered these exact bytes at a block time. It does not show the document is genuine or that the registrant is a trusted issuer. Anyone can anchor any file.
- **First-come anchoring.** A hash can be anchored once, by whoever gets there first. If someone else anchors your file's hash first, you cannot anchor it. Wallet link is a convenience; there is no identity verification.
- **Revocation has limits.** Revoking a link stops future access. It cannot recall a copy already downloaded. Deleting a document unpins it and revokes its links but does not erase its on-chain record. `revoke()` on the contract only flags the record; it stays on chain.
- **Single-node SQLite.** One process, one file. No replication, no horizontal scaling, no automatic backups. Back up the database file and `MASTER_KEY` together. In-memory rate limiting resets on restart.
- Not audited. No email verification, password reset, or MFA.

## Test status

See the final report delivered with this project for exactly what has and has not been run.

## Layout

```
server/   Express API (routes/, crypto, db, chain, pinata, tests/)
public/   index.html, styles.css, ES modules (api.js, wallet.js, ui.js, app.js)
chain/    Hardhat project: CredifyRegistry.sol, tests, deploy script
```
# Credify
