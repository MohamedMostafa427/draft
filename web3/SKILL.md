---
name: web3
description: Decentralized application (dApp) and Web3 front-end security. Covers wallet-connection and signing-flow abuse, transaction/approval manipulation, malicious signature requests (eth_sign/personal_sign), and client-side bugs (XSS/content tampering) that amplify into unauthorized on-chain actions. Triggers: web3.js/ethers.js, WalletConnect, token-approval UIs, signing prompts. Use when auditing the browser side of a dApp that bridges user input to wallet signing (distinct from on-chain smart-contract auditing).
---

# web3 — consolidated hunting skill

> **Consolidated skill (card-built).** Folded from the methodology/cards/vuln library; card sources are cited inline. The cards directory under the engagement tree is left intact.

# ═══ Technique cards (folded from methodology/cards/vuln) ═══

_1 technique card folded into this skill:_

- `dapps-decentralizedapplications.md`

## Cards

<!-- card:dapps-decentralizedapplications.md -->
### ▸ DApps - Decentralized Applications
*source: `methodology/cards/vuln/dapps-decentralizedapplications.md`*

# DApps - Decentralized Applications

`pentesting-web/dapps-DecentralizedApplications.md` · **vuln** · [raw HackTricks page](../../../knowledge/raw/pentesting-web/dapps-DecentralizedApplications.md)

> Web3 DApps combine a web frontend, wallet/provider bridge, RPC/indexer infra and often a centralized backend — each a trust boundary where classic Web2 bugs plus Web3-specific signature/finality/relayer abuse let an attacker move or drain on-chain assets.

## Fire when you see (fingerprints)
- window.ethereum usage in frontend JS
- WalletConnect session metadata / wallet connector SDKs
- EIP-6963 multi-wallet discovery (announceProvider events)
- Provider methods: eth_sign, personal_sign, eth_signTypedData_v4, wallet_switchEthereumChain
- permit / permit2 / ERC-2612 signed approvals in frontend or backend
- NFT minting flows, cross-chain bridge components
- Relayer / bundler / paymaster / UserOperation (ERC-4337 account abstraction) APIs
- Backend that credits balances/mints/unlocks from on-chain events or webhooks
- isValidSignature, APIs that store signatures for later broadcast


## Detection
- Map architecture type: API-less (chain only), API-enabled (chain + read API), full-scale (chain + backend that can also transact)
- Grep frontend/backend for permit, permit2, eth_signTypedData, personal_sign, isValidSignature and signature-storing APIs
- Check whether DApp pins a provider by stable wallet metadata or trusts last-injector-wins window.ethereum
- Review accountsChanged / chainChanged handling and whether a transaction is built assuming wallet_switchEthereumChain succeeded
- Inspect whether external wallet metadata is reflected in DOM without sanitization
- Check backend confirmation/finality logic: does it credit on first-seen event vs after enough confirmations
- Test whether event consumers validate the emitting contract address (allowlist) before importing log data


## Exploitation
- Client-side bugs (XSS / content tampering) amplified: tamper the signing modal/calldata/destination/spender/operation right before the wallet prompt
- Supply-chain compromise of wallet SDK, connector, analytics snippet or CDN asset to silently replace transaction parameters
- Injected provider confusion / wallet impersonation (last-injector-wins, spoofed window.ethereum)
- EIP-6963 abuse: provider-object tampering, wallet imitation, malicious SVG icons, duplicate provider identifiers
- WalletConnect phishing: phishing domain presents believable session request when origin isn't validated against claimed metadata
- Blind chain switching: stale provider state / mixed-chain RPC makes user sign against wrong network
- Signature-based authorization abuse: treat off-chain eth_sign/personal_sign/signTypedData/permit as harmless when they grant allowances/approve relayers/authorize gasless actions
- Permit-drainer: request typed-data signature authorizing a spender/relay path instead of a visible approve
- Backend-signs-arbitrary-calldata / arbitrary UserOperation → gas-burn primitive or privileged execution oracle
- Indexer poisoning: feed attacker-controlled data from unvalidated emitted events into DB/leaderboard/bridge/rewards


## Escalation
- Convince victim to sign a transaction performing undesired on-chain operation (asset/NFT theft)
- Steal company keys from backend to access smart-contract funds
- Account takeover via backend to steal user funds/NFTs
- Gas-drain / sponsor-balance drain via relayer/paymaster abuse
- Free-item / free-value via backend<->chain desync race (spend unconfirmed credit before balance reduces)
- Mint/bridge-unlock on a transaction that disappears after a reorg (reorg-sensitive accounting)
- Bridge: deploy fake smart contract, fund it, get backend to credit real tokens (missing contract-address validation)


## Bypasses
- Backend validation of "this looks like our frontend submitted it" defeated by XSS/compromised dependency turning victim browser into signer
- "Signature received == action happened" assumption wrong — relayer has a free option to submit/withhold until deadline
- "Later execution revert undoes impact" false — gas already spent / sponsor already charged
- Inclusion vs finality: a block at chain tip is not finalized (reorg rollback)


## Payloads
```
permit (ERC-2612) typed-data signed approval later broadcast by any relayer
eth_signTypedData_v4 / Permit2 message authorizing a spender or relay path
arbitrary UserOperation object submitted to a sponsoring bundler/paymaster API
```


## Notes
- "Decentralized" describes architecture, not security — most production DApps are hybrid with servers.
- Treat the wallet connection layer as an authentication boundary.
- Validate nonces, deadlines, chain/domain separation, spender binding and intended execution path server-side/on-chain; ERC-2612 and Permit2 use different formats and nonce models — identify the exact verifier first.
- Example scenarios from CertiK: Wasted gas via unrestricted API, Poor transaction-time handling → DoS, → race condition (free items), bridge missing contract-address validation, asset-class confusion (scam NFT counted as 1 MATIC).


## Related
- blockchain-and-crypto-currencies/README.md#basic-concepts
- web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
- erc-4337-smart-account-security-pitfalls.md
- EIP-6963
- EIP-2612
- Uniswap Permit2

---

