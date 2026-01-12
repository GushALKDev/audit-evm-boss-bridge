<p align="center">
<img src="./images/boss-bridge.png" width="400" alt="boss-bridge">
<br/>

# 🔒 Boss Bridge Security Audit

A detailed security audit of the **Boss Bridge** protocol, a centralized token bridge connecting Ethereum L1 to an L2 scalability solution.

**Lead Security Researcher:** [GushALKDev](https://github.com/GushALKDev)

---

## 📋 Table of Contents

- [🔒 Boss Bridge Security Audit](#-boss-bridge-security-audit)
  - [📋 Table of Contents](#-table-of-contents)
  - [Audit Overview](#audit-overview)
  - [📄 Full Audit Report (PDF)](#-full-audit-report-pdf)
  - [Severity Classification](#severity-classification)
  - [Executive Summary](#executive-summary)
    - [Key Metrics](#key-metrics)
    - [Critical Risks](#critical-risks)
  - [Findings](#findings)
    - [🔴 High Severity](#-high-severity)
    - [🟠 Medium Severity](#-medium-severity)
    - [🟡 Low Severity](#-low-severity)
    - [🔵 Informational](#-informational)
  - [🎯 Section 7: Signature Replay Challenge](#-section-7-signature-replay-challenge)
    - [🕵️‍♂️ The Challenge \& Approach](#️️-the-challenge--approach)
    - [💥 The Breakthrough](#-the-breakthrough)
    - [🔓 Exploit Execution](#-exploit-execution)
  - [🛠 Tools Used](#-tools-used)
  - [📚 Lessons Learned](#-lessons-learned)

---

## Audit Overview

| Item | Detail |
|------|--------|
| **Audit Commit Hash** | `07af21653ab3e8a8362bf5f63eb058047f562375` |
| **Solidity Version** | `0.8.20` |
| **Target Chain** | Ethereum / ZKSync Era |
| **Scope** | `src/L1BossBridge.sol`, `src/L1Vault.sol`, `src/L1Token.sol`, `src/TokenFactory.sol` |
| **Methods** | Manual Review, Foundry Testing (Fuzzing/Invariant), Static Analysis |

<br/>
<p align="center">
<img src="./images/boss_bridge_diagram.png" width="800" alt="boss-bridge-diagram">
</p>

---

## 📄 Full Audit Report (PDF)

> **[📥 Download the Complete Audit Report (PDF)](./audit-info/report.pdf)**

The full report contains detailed findings with complete Proof of Concept code, diff patches, and comprehensive recommendations.

---

## Severity Classification

| Severity | Impact |
|----------|--------|
| 🔴 **High** | Critical vulnerabilities leading to direct loss of funds or complete compromise |
| 🟠 **Medium** | Issues causing unexpected behavior or moderate financial impact |
| 🟡 **Low** | Minor issues that don't directly risk funds |
| 🔵 **Info** | Best practices and code quality improvements |

---

## Executive Summary

The **Boss Bridge** protocol was found to contain **critical security flaws** that pose an immediate and catastrophic risk to user funds and the integrity of the bridge. The most severe issues revolve around broken signature verification and arbitrary code execution capabilities.

### Key Metrics

| Severity | Count |
|----------|-------|
| 🔴 High | 5 |
| 🟠 Medium | 0 |
| 🟡 Low | 2 |
| 🔵 Info | 8 |
| **Total** | **17** |

### Critical Risks

- ⚠️ **Signature Replay Attack** — The protocol fails to track used signatures (nonces), allowing an attacker to replay a single withdrawal approval until the vault is empty.
- ⚠️ **Arbitrary Call Execution** — The bridge contract allows signed messages to execute arbitrary calls (`target.call(data)`), enabling attackers to steal approved tokens or hijack the vault.
- ⚠️ **Infinite L2 Minting** — Users can transfer funds *from the vault to the vault*, triggering valid deposit events and minting unlimited tokens on L2 without providing new collateral.
- ⚠️ **ZKSync Incompatibility** — The `TokenFactory` uses standard `CREATE` opcode which is not supported on ZKSync Era, breaking deployment.

---

## Findings

### 🔴 High Severity

| ID | Finding | Location |
|----|---------|----------|
| H-1 | `L1BossBridge::withdrawTokensToL1` is vulnerable to signature replay attacks | `L1BossBridge.sol` |
| H-2 | Arbitrary `from` in `L1BossBridge::depositTokensToL2` allows stealing approved tokens from other users | `L1BossBridge.sol` |
| H-3 | `L1BossBridge::depositTokensToL2` allows infinite L2 minting by transferring from the Vault itself | `L1BossBridge.sol` |
| H-4 | Arbitrary Call Execution & Gas Griefing in `L1BossBridge::sendToL1` | `L1BossBridge.sol` |
| H-5 | `TokenFactory::deployToken` is incompatible with ZKSync and other L2s | `TokenFactory.sol` |

### 🟠 Medium Severity

No medium severity issues found.

### 🟡 Low Severity

| ID | Finding | Location |
|----|---------|----------|
| L-1 | Unsafe ERC20 operations in `withdrawTokensToL1` | `L1BossBridge.sol` |
| L-2 | Missing return value check for `token.approve` in `L1Vault.sol` | `L1Vault.sol` |

### 🔵 Informational

| ID | Finding |
|----|---------|
| I-1 | Solidity version 0.8.20 has known severe issues |
| I-2 | `PUSH0` opcode is not supported by all chains |
| I-3 | Missing indexed fields in events |
| I-4 | Large literal values should use scientific notation or underscores |
| I-5 | Use `immutable` and `constant` to save gas and improve security |
| I-6 | Event emission order |
| I-7 | Discrepancy between NatSpec and code in `sendToL1` |
| I-8 | Missing Fuzz Testing |

---

## 🎯 Section 7: Signature Replay Challenge

![Boss Bridge NFT](./images/S7_NFT.png)

### 🕵️‍♂️ The Challenge & Approach

The challenge involved bypassing the `S7__WrongSigner` error to mint an exclusive NFT. The core issue lay in how the `S7` contract calculated the EIP-712 hash for verification.

### 💥 The Breakthrough

Analysis of the `S7.sol` contract revealed that the `_hashTypedDataV4` function was being called with a struct hash that **did not include the dynamic values** (`nonce` and `twitterHandle`).

```solidity
// Vulnerable Hash Calculation
keccak256(abi.encode(TYPEHASH)) // Parameters are missing!
```

This meant the signature verification hash was constant. By finding **any** valid signature from the authorized `s_signer` on the blockchain (using Sepolia Etherscan), I could replay that signature to pass the check, regardless of the `nonce` or `twitterHandle` I provided.

### 🔓 Exploit Execution

1.  **Identify Signer:** Found `s_signer` address `0x277D26a45Add5775F21256159F089769892CEa5B`.
2.  **Find Signature:** Located a historical transaction where this signer called `solveChallenge`.
3.  **Extract Parameters:** Extracted `v`, `r`, and `s` from that transaction.
4.  **Replay:** Called `solveChallenge` with my own `twitterHandle`, a new `nonce`, and the stolen `v, r, s`.
5.  **Result:** The contract generated the same constant hash, verified the stolen signature, and minted the NFT.

---

## 🛠 Tools Used

| Tool | Purpose |
|------|---------|
| [Foundry](https://github.com/foundry-rs/foundry) | Testing, Fuzzing, & local development |
| [Slither](https://github.com/crytic/slither) | Static analysis for vulnerability detection |
| [Aderyn](https://github.com/Cyfrin/aderyn) | Smart contract analyzer |
| [Etherscan](https://etherscan.io/) | Chain analysis for signature replay |

---

## 📚 Lessons Learned

1.  **Signature Replay Protection**: Nonces are non-negotiable. Every signed message must include a unique nonce that is marked as used on-chain.
2.  **EIP-712 Correctness**: Ensure that *all* parameters in the type signature are actually included in the `abi.encode` call when generating the struct hash.
3.  **Arbitrary Calls are Dangerous**: Giving a contract the ability to make arbitrary calls (`target.call(data)`) is almost always a critical vulnerability unless strictly gated.
4.  **L2 Compatibility**: Don't assume EVM equivalence means 100% compatibility. Opcodes like `PUSH0` and `CREATE` behave differently on ZKSync and other L2s.
5.  **Trusted Setup Risks**: Even with a "centralized" bridge, the smart contract logic must not allow the protocol to be drained by the very mechanisms designed to operate it (e.g., unlimited vault approval).

---

Made with ❤️ by **GushALKDev** | Advancing in Smart Contract Security