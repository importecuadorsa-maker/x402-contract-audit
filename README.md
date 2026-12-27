# x402 Contract Audit

**Deterministic Base Mainnet Smart-Contract Verification, EIP-1967 Proxy Chain Resolver & Privileged ABI Surface Oracle (Paid Remote MCP + x402 v2 on Base Mainnet USDC)**

- **Live Base URL**: `https://x402-contract-audit.xiaolin-tools.workers.dev`
- **Streamable HTTP MCP**: `https://x402-contract-audit.xiaolin-tools.workers.dev/mcp`
- **Payment Rail**: Base Mainnet (`eip155:8453`) Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **Dual Facilitator Failover**: PayAI (`https://facilitator.payai.network`) -> Ultravioleta DAO (`https://facilitator.ultravioletadao.xyz`)
- **ERC-8004 On-Chain Identity**: Base Mainnet Agent `#1241949`

## Endpoints & Pricing

| Endpoint | MCP Tool | Price (Base USDC) | Description |
| :--- | :--- | :---: | :--- |
| `GET /v1/contract/verified-status?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `check_contract_verified` | **FREE** | Base Blockscout + Sourcify verification & bytecode status |
| `GET /v1/contract/proxy-resolve?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `resolve_base_proxy` | **$0.012** | EIP-1967 / EIP-1167 / Blockscout proxy chain resolver (max 3 hops) |
| `GET /v1/contract/abi-surface?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `extract_contract_abi_surface` | **$0.020** | Active implementation ABI surface & privileged control classifier |
| `GET /v1/contract/security-dossier?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913` | `get_contract_security_dossier` | **$0.040** | Full Blockscout + Sourcify + proxy + creator + ABI graded dossier |

## Compliance & Defensive Scope
Strictly read-only Base Mainnet transparency metadata aggregated from public `base.blockscout.com`, `sourcify.dev`, and Base RPC endpoints. Zero exploit generation or offensive probing.
