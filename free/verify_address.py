#!/usr/bin/env python3
"""
CLI validator for Bitcoin (Bech32/P2PKH/P2SH/Taproot), TRON (TRC20 Base58Check),
and EVM (Base/Polygon/Arbitrum/Ethereum EIP-55) addresses.

Usage:
  python3 verify_address.py tron TVKhVMTwDtjMucZCJRpgsnijCSrhn18ACm
  python3 verify_address.py evm 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913 --json
  python3 verify_address.py btc bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from crypto_utils import validate_address  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate BTC, TRON, or EVM crypto addresses offline.")
    parser.add_argument("chain", help="Chain: btc | tron | evm | base | polygon | eth")
    parser.add_argument("address", help="Address to validate")
    parser.add_argument("--json", action="store_true", help="Output structured JSON")
    args = parser.parse_args()

    valid, message = validate_address(args.chain, args.address)
    if args.json:
        print(json.dumps({"chain": args.chain, "address": args.address, "valid": valid, "detail": message}, indent=2))
    else:
        status = "VALID" if valid else "INVALID"
        print(f"[{status}] {args.chain.upper()}: {args.address} — {message}")
    return 0 if valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
