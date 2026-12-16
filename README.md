# Tarn Protocol Core (V2.8.1 Code-Freeze)

Non-custodial, immutable peer-to-peer fiat-to-stablecoin settlement smart contracts designed for deployment on Arbitrum One.

> **Non-Custodial Software Notice:** Tarn Protocol Core consists exclusively of immutable on-chain smart contracts and verification interfaces. Core contributors do not custody user funds, do not touch fiat payment rails, and do not operate as a VASP or exchange. Regional compliance, fiat rail integration, and pool-level risk controls are operated independently by licensed external Curators.

## Architecture Overview

1. **Immutable Escrow Core (`contracts/core/C2CEscrow.sol`)**
   - Non-upgradeable escrow state machine supporting Hot Liquidity Vaults and Atomic JIT quotes.
   - Multi-decimal ERC-20 stablecoin support with additive protocol, channel, and Curator fee routing.
   - Full-path Pull-over-Push accounting to ensure blacklist resilience and strict 1-wei conservation.
   - Bounded rail freeze/unfreeze windows (2-hour post-unfreeze buffer, 7-day absolute maximum order lifetime) and ERC-5564 stealth address commitment hooks.
2. **TEE Attestation Verifier (`contracts/core/UnifiedPaymentVerifier.sol`)**
   - EIP-712 attestation verifier for hardware-isolated TEE enclaves (e.g., AWS Nitro Enclaves).
   - Enforces `operatorId` deduplication across multisig thresholds and Canary single-transaction ($500) + 24-hour rolling ($50,000) circuit breakers across both settlement and pending states.
3. **External Async Stake Vault (`contracts/periphery/AsyncStakeVault.sol`)**
   - Read-only integration with `C2CEscrow.getOrderOutcome` for post-settlement observation windows and chargeback slashing.
   - Enforces on-chain `orderId` and `txNullifier` anti-double-claim locks with cross-decimal USD equivalence checks.

*(Off-chain rail adapters, enclave runtimes, and private Curator risk gateways are maintained in separate private repositories to protect operational integrity and anti-abuse boundaries.)*

## Repository Structure

```text
tarn-core/
├── .gitignore
├── LICENSE
├── README.md
├── foundry.toml
├── contracts/
│   ├── interfaces/IC2CProtocol.sol        # Public protocol interfaces & structs (MIT)
│   ├── libraries/CryptoLib.sol            # EIP-712, malleable-safe ECDSA & decimal normalization (MIT)
│   ├── core/UnifiedPaymentVerifier.sol    # TEE multisig verifier & Canary circuit breakers (BUSL-1.1)
│   ├── core/C2CEscrow.sol                 # Immutable non-custodial escrow core (BUSL-1.1)
│   └── periphery/AsyncStakeVault.sol      # Read-only async bond & slashing vault (BUSL-1.1)
└── test/
    └── C2CEscrow.t.sol                    # 6 code-freeze invariant & adversarial test suites (MIT)
```

## Quick Start (Foundry)

```bash
# Install forge-std dependency
forge install foundry-rs/forge-std --no-commit

# Run the complete invariant and adversarial test suite
forge test -vvv
```

## Licensing

Core settlement and staking contracts (`C2CEscrow.sol`, `UnifiedPaymentVerifier.sol`, `AsyncStakeVault.sol`) are licensed under **Business Source License 1.1 (`BUSL-1.1`)** — see [`LICENSE`](./LICENSE) for full terms and Change Date. Public interfaces, libraries, and tests are licensed under **MIT** to facilitate auditing and ecosystem integration.

## Security & Contact

- **Security Disclosures:** `security@tarnprotocol.com`
- **General & Partnerships:** `founder@tarnprotocol.com`
- **Website:** https://tarnprotocol.com

