# CryptoDropKit — Zero-Fee Self-Hosted Crypto Digital Storefront

[![GitHub Pages Storefront](https://img.shields.io/badge/Live%20Demo-GitHub%20Pages-0ea5e9)](https://thunderkiss52.github.io/new_repo_for_using/)
[![Python](https://img.shields.io/badge/Python-3.10%2B-3b82f6)](free/verify_address.py)

Sell digital products (ZIP archives, boilerplates, templates, CLI tools, license keys) directly wallet-to-wallet in **USDT (TRC20)**, **USDC (Base / Polygon)**, and **BTC** — with **0% platform fees**, no KYC, no custodial balance freezes, and real contract-level on-chain verification.

> **Live Storefront & Browser Address Validator:** https://thunderkiss52.github.io/new_repo_for_using/

## What's Public Here (Free OSS Core)
- [`free/crypto_utils.py`](free/crypto_utils.py) — Zero-dependency pure-Python **Keccak-256** (`0x01` pad, not NIST SHA3), **RIPEMD-160** (works even when OpenSSL 3 disables legacy providers), **Base58Check**, **Bech32/Bech32m**, **EIP-55**, and `secp256k1` derivation verified against canonical `privkey = 1` test vectors.
- [`free/verify_address.py`](free/verify_address.py) — Offline CLI validator for Bitcoin, TRON TRC20, and EVM addresses.

```bash
python3 free/crypto_utils.py
python3 free/verify_address.py tron TVKhVMTwDtjMucZCJRpgsnijCSrhn18ACm
python3 free/verify_address.py evm 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --json
python3 free/verify_address.py btc bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
```

## Paid Bundles (Instant Automated On-Chain Delivery)

Order on the [live storefront](https://thunderkiss52.github.io/new_repo_for_using/#pricing) — paste your confirmed TXID to receive an expiring HMAC-SHA256 download link automatically. Paid ZIP archives are never stored in this public repo.

| Tier | Price | Includes |
|---|---:|---|
| **Starter Pack** | **$29** one-time | `order_server.py` (SQLite atomic txid replay protection), `verify_payment.py` (strict TRC20/ERC20 Transfer log & BTC verification), HMAC-SHA256 expiring download tokens, `wallet_gen_cli.py`, store config template |
| **Pro Bundle** | **$49** one-time | Everything in Starter + `cryptodrop_cli.py` (catalog, deterministic SHA-256 release packer, revenue reports, CSV export), Telegram/Discord/Slack alerts, Docker Compose + Caddy auto-HTTPS + systemd, Cloudflare Worker edge verifier, offline license keygen, EN/RU sweep guides |

### Release Archive SHA-256 Checksums
- `cryptodropkit-starter-v1.0.0.zip`: `7de1cc9655cc01f71609e0af5cc745a84c4206deebc3ea826c3919d9914b722b`
- `cryptodropkit-pro-v1.0.0.zip`: `5622d86b40b0d7be184b5209373e3f200692e8dc676d7d7f0c5c7055d6836e9a`

### Why CryptoDropKit?
| Feature | Hosted Gateways | BTCPay Server | CryptoDropKit |
|---|---|---|---|
| Platform fees | 1–5% + withdrawal fees | 0% | **0%** |
| Custodial freeze risk | Yes | No | **No (direct self-custody)** |
| Stack size | External SaaS | Docker + full node/DB | **Single Python stdlib server (or CF Worker)** |
| TRC20 USDT / Base USDC / Polygon USDC | Varies | Plugin/limited | **Built-in official contract checks** |

### Official Token Contracts Checked
- **USDT (TRON TRC20):** `TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t` (6 decimals)
- **USDC (Base Mainnet):** `0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` (6 decimals)
- **USDC (Polygon PoS):** `0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359` (6 decimals)

## Verification
All cryptographic primitives, spoofed-contract rejections, native-gas dust rejections, replay protection (`409`), tampered tokens (`403`), and path traversal blocks (`403`) pass automated tests (`10/10 OK`).

Order on the [live storefront](https://thunderkiss52.github.io/new_repo_for_using/#pricing).
