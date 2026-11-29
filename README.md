# Zero-Dependency Solidity Security Scanner

![CI](https://github.com/Eelprofesor14/solidity-zero-dep-scanner/actions/workflows/ci.yml/badge.svg)

Sub-millisecond, pure-Python 3 static security analyzer for Solidity smart contracts with **zero third-party dependencies**.

## Vulnerability Classes Detected
- `SWC-107` (**CRITICAL**): Checks-Effects-Interactions (CEI) reentrancy pattern (state mutation after `.call()`).
- `SWC-115` (**HIGH**): Authorization via `tx.origin`.
- `SWC-112` (**HIGH**): Dangerous `.delegatecall()` usage.
- `SWC-104` (**MEDIUM**): Unchecked low-level `.call()` return value.
- `SWC-103` (**LOW**): Floating `pragma solidity ^...`.

## Usage

```python
from solidity_scanner import scan_solidity

for f in scan_solidity(open("Vault.sol").read()):
    print(f"[{f.severity}] {f.rule_id} (line {f.line}): {f.message}")
```

## Run Tests

```bash
pytest -v
```
