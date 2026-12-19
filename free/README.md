# Free OSS Core

MIT-licensed address validation & cryptographic primitives extracted from CryptoDropKit.

## Usage
```bash
# Run canonical test vectors (Keccak-256, RIPEMD-160, Base58Check, Bech32, EIP-55, secp256k1 k=1)
python3 crypto_utils.py

# Validate any BTC, TRON TRC20, or EVM address offline
python3 verify_address.py tron T029e7971448d84e02a67f479d365a422b8
python3 verify_address.py evm 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --json
python3 verify_address.py btc bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
```

Need the full payment verifier, SQLite replay-protected server, HMAC download delivery, Cloudflare Worker template, Docker Compose stack, and webhook alerts? See the [main page](../index.html).
