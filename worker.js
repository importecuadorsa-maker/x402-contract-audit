/**
 * x402 Contract Audit v0.1.1 — Paid Remote MCP Server & Base Mainnet Blockscout + Sourcify Contract Source, Proxy & ABI Verifier
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Cloudflare Workers (`wrangler.toml`) and Node.js.
 *
 * Deterministic read-only smart contract transparency & permission-surface oracle on Base Mainnet (`eip155:8453`):
 * - Free Base contract verification & bytecode status check (`$0`)
 * - EIP-1967 / EIP-1167 / Blockscout proxy chain resolver (hard max 3 hops + cycle guard, `$0.012 USDC`)
 * - Active implementation ABI surface & privileged-function classifier (`$0.020 USDC`)
 * - Full Base contract security & transparency dossier (Blockscout + Sourcify + RPC + ABI, `$0.040 USDC`)
 *
 * 100% public keyless APIs ONLY (base.blockscout.com, sourcify.dev, public Base RPC; strictly defensive read-only transparency).
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const BASE_CHAIN_ID = "8453";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const VERSION = "0.1.1";
const SERVER_DESCRIPTION = "Base Mainnet Blockscout + Sourcify contract verification, EIP-1967 proxy & ABI oracle (MCP + x402).";

const FETCH_TIMEOUT_MS = 8_000;
const MAX_BODY_BYTES = 4_194_304;
const MAX_PROXY_HOPS = 3;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

const BLOCKSCOUT_API = "https://base.blockscout.com/api/v2";
const SOURCIFY_API = "https://sourcify.dev/server";
const DEFAULT_BASE_RPCS = [
  "https://base-rpc.publicnode.com",
  "https://base.drpc.org",
  "https://1rpc.io/base",
  "https://base.meowrpc.com",
  "https://mainnet.base.org",
];

// Standard proxy storage slots (EIP-1967 + OpenZeppelin legacy ZeppelinOS)
export const EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";
export const EIP1967_ADMIN_SLOT = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103";
export const EIP1967_BEACON_SLOT = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50";
export const ZEPPELINOS_IMPL_SLOT = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3";

const DISCLAIMER =
  "Read-only Base Mainnet smart-contract verification & ABI transparency metadata from Blockscout, Sourcify, and public Base RPC ONLY; NOT a formal security audit or financial advice.";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

const PRIVILEGED_FN_PATTERN =
  /^(upgrade|set|update|change|configure|pause|unpause|freeze|unfreeze|blacklist|unblacklist|block|unblock|mint|burn|sweep|rescue|recover|withdraw|drain|emergency|transferownership|renounceownership|acceptownership|grantrole|revokerole|addminter|removeminter|initialize|kill|destroy|selfdestruct|delegatecall)/i;

export const BAZAAR_META = {
  proxyResolve: {
    priceAtomic: "12000", // $0.012 USDC
    priceUsd: "0.012",
    title: "Base Mainnet EIP-1967 / EIP-1167 / Blockscout Proxy Chain Resolver",
    description:
      "Resolves Base Mainnet smart-contract proxy chains (EIP-1967 storage slots, OpenZeppelin legacy slots, EIP-1167 minimal clones, and Blockscout implementations, max 3 hops with cycle detection) and checks verification status of proxy and active implementation ($0.012 Base USDC). Use this when inspecting upgradeable Base contracts.",
    input: { type: "http", method: "GET", queryParams: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
    requiredParams: ["address"],
    paramDocs: {
      address: { type: "string", description: "Base Mainnet contract address (0x followed by 40 hex chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        is_proxy: true,
        hops: 1,
        active_implementation: "0x2ce6311ddae708829bc0784c967b7d87d19fd789",
        implementation_verified: true,
      },
    },
  },
  abiSurface: {
    priceAtomic: "20000", // $0.020 USDC
    priceUsd: "0.020",
    title: "Base Contract Verified ABI Surface & Privileged Function Classifier",
    description:
      "Extracts the verified ABI of any Base Mainnet contract (automatically resolving proxy to active implementation), cataloging read/write/payable functions, events, and privileged admin controls such as mint, pause, blacklist, or upgrade ($0.020 Base USDC). Use this when auditing Base contract permissions before signing transactions.",
    input: { type: "http", method: "GET", queryParams: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
    requiredParams: ["address"],
    paramDocs: {
      address: { type: "string", description: "Base Mainnet contract address (0x followed by 40 hex chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        abi_available: true,
        read_functions_count: 18,
        write_functions_count: 24,
        privileged_functions: ["mint(address,uint256)", "pause()", "blacklist(address)"],
      },
    },
  },
  securityDossier: {
    priceAtomic: "40000", // $0.040 USDC
    priceUsd: "0.040",
    title: "Base Mainnet Full Contract Transparency & Permission-Surface Dossier",
    description:
      "Combines Base Blockscout v2, Sourcify cryptographic verification, direct on-chain EIP-1967 proxy resolution, deployer/creator provenance, and privileged ABI surface analysis into a graded pre-interaction dossier ($0.040 Base USDC). Use this when performing end-to-end Base contract due diligence.",
    input: { type: "http", method: "GET", queryParams: { address: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913" } },
    requiredParams: ["address"],
    paramDocs: {
      address: { type: "string", description: "Base Mainnet contract address (0x followed by 40 hex chars)" },
    },
    outputExample: {
      paid: true,
      result: {
        address: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        transparency_grade: "B_VERIFIED_UPGRADEABLE",
        blockscout_verified: true,
        sourcify_match: "partial",
        is_proxy: true,
      },
    },
  },
};

// Paid tools listed FIRST so MCP buyer probers & LLMs discover paid capabilities immediately.
const MCP_TOOLS = [
  {
    name: "resolve_base_proxy",
    description: `PAID ($${BAZAAR_META.proxyResolve.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.proxyResolve.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Base Mainnet contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
  },
  {
    name: "extract_contract_abi_surface",
    description: `PAID ($${BAZAAR_META.abiSurface.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.abiSurface.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Base Mainnet contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
  },
  {
    name: "get_contract_security_dossier",
    description: `PAID ($${BAZAAR_META.securityDossier.priceUsd} Base USDC via x402 v2): ${BAZAAR_META.securityDossier.description}`,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Base Mainnet contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
  },
  {
    name: "check_contract_verified",
    description:
      "FREE: Check whether a Base Mainnet address is a smart contract and verified on Blockscout and/or Sourcify.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Base Mainnet contract address (0x + 40 hex chars)" },
      },
      required: ["address"],
    },
  },
];

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Json(b64) {
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return JSON.parse(new TextDecoder().decode(bytes));
}

export function normalizeBaseAddress(raw) {
  if (typeof raw !== "string") return { ok: false, reason: "Missing required param: address" };
  const clean = raw.trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(clean)) {
    return { ok: false, reason: "Invalid Base EVM address (expected 0x followed by 40 hex characters)" };
  }
  return { ok: true, address: clean.toLowerCase() };
}

export function extractAddressFromSlot(slotHex) {
  if (typeof slotHex !== "string") return null;
  const clean = slotHex.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40,64}$/.test(clean)) return null;
  const addr = `0x${clean.slice(-40)}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

export function extractEip1167Target(bytecodeHex) {
  if (typeof bytecodeHex !== "string") return null;
  const clean = bytecodeHex.trim().toLowerCase().replace(/^0x/, "");
  // Standard EIP-1167 minimal proxy clone runtime bytecode
  const m = clean.match(/^363d3d373d3d3d363d73([0-9a-f]{40})5af43d82803e903d91602b57fd5bf3$/);
  if (!m) return null;
  const addr = `0x${m[1]}`;
  return addr === ZERO_ADDRESS ? null : addr;
}

export function analyzeAbiSurface(abiList) {
  if (!Array.isArray(abiList) || abiList.length === 0) {
    return {
      abi_available: false,
      total_entries: 0,
      read_functions_count: 0,
      write_functions_count: 0,
      payable_functions_count: 0,
      events_count: 0,
      privileged_functions: [],
      sample_read_functions: [],
      sample_write_functions: [],
      payable_functions: [],
      permission_flags: [],
    };
  }

  const readFns = [];
  const writeFns = [];
  const payableFns = [];
  const privilegedFns = [];
  let eventsCount = 0;

  for (const item of abiList) {
    if (!item || typeof item !== "object") continue;
    if (item.type === "event") {
      eventsCount += 1;
      continue;
    }
    if (item.type !== "function" || !item.name) continue;
    const inputs = Array.isArray(item.inputs) ? item.inputs.map((i) => i?.type || "unknown").join(",") : "";
    const sig = `${item.name}(${inputs})`;
    const mut = String(item.stateMutability || (item.constant ? "view" : "nonpayable")).toLowerCase();

    if (mut === "view" || mut === "pure") {
      readFns.push(sig);
    } else {
      writeFns.push(sig);
      if (mut === "payable") payableFns.push(sig);
      if (PRIVILEGED_FN_PATTERN.test(item.name)) {
        privilegedFns.push(sig);
      }
    }
  }

  const flags = [];
  const privLower = privilegedFns.map((s) => s.toLowerCase());
  if (privLower.some((s) => s.startsWith("upgrade"))) flags.push("HAS_UPGRADE_CONTROL");
  if (privLower.some((s) => s.startsWith("mint"))) flags.push("HAS_MINT_CONTROL");
  if (privLower.some((s) => s.startsWith("pause") || s.startsWith("freeze"))) flags.push("HAS_PAUSE_OR_FREEZE");
  if (privLower.some((s) => s.startsWith("blacklist") || s.startsWith("block"))) flags.push("HAS_BLACKLIST_CONTROL");
  if (privLower.some((s) => s.startsWith("setfee") || s.startsWith("updatefee"))) flags.push("HAS_FEE_MUTATION");
  if (privLower.some((s) => s.startsWith("selfdestruct") || s.startsWith("destroy") || s.startsWith("kill"))) {
    flags.push("HAS_DESTRUCT_SURFACE");
  }
  if (privLower.some((s) => s.startsWith("withdraw") || s.startsWith("sweep") || s.startsWith("drain"))) {
    flags.push("HAS_TREASURY_SWEEP");
  }

  return {
    abi_available: true,
    total_entries: abiList.length,
    read_functions_count: readFns.length,
    write_functions_count: writeFns.length,
    payable_functions_count: payableFns.length,
    events_count: eventsCount,
    privileged_functions: privilegedFns.slice(0, 30),
    sample_read_functions: readFns.slice(0, 20),
    sample_write_functions: writeFns.slice(0, 25),
    payable_functions: payableFns.slice(0, 15),
    permission_flags: flags,
  };
}

export function classifyTransparencyGrade({
  isContract,
  blockscoutVerified,
  sourcifyMatch,
  isProxy,
  implementationVerified,
  isSelfDestructed,
}) {
  const riskFlags = [];
  if (!isContract) {
    return { transparency_grade: "EOA_NOT_CONTRACT", risk_flags: ["NO_BYTECODE_EOA"] };
  }
  if (isSelfDestructed) riskFlags.push("SELF_DESTRUCTED_CONTRACT");
  const primaryVerified = Boolean(blockscoutVerified || sourcifyMatch === "full" || sourcifyMatch === "exact" || sourcifyMatch === "partial");
  if (!primaryVerified) riskFlags.push("UNVERIFIED_HIGH_RISK");
  if (isProxy) {
    riskFlags.push("UPGRADEABLE_PROXY_PATTERN");
    if (!implementationVerified) riskFlags.push("UNVERIFIED_IMPLEMENTATION");
  }

  if (isSelfDestructed || !primaryVerified) {
    return { transparency_grade: "F_UNVERIFIED_HIGH_RISK", risk_flags: riskFlags };
  }
  if (isProxy && !implementationVerified) {
    return { transparency_grade: "C_PARTIAL_OR_UNVERIFIED_IMPL", risk_flags: riskFlags };
  }
  if (isProxy) {
    return { transparency_grade: "B_VERIFIED_UPGRADEABLE", risk_flags: riskFlags };
  }
  return { transparency_grade: "A_VERIFIED_IMMUTABLE", risk_flags: riskFlags };
}

async function fetchJsonSafe(url, fetchFn, init = {}) {
  const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
  const timer = controller ? setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS) : null;
  try {
    const resp = await fetchFn(url, {
      method: init.method || "GET",
      headers: {
        "User-Agent": `x402-contract-audit/${VERSION} (xiaolin-newlife@agentmail.to)`,
        Accept: "application/json",
        ...(init.headers || {}),
      },
      ...(init.body !== undefined ? { body: init.body } : {}),
      ...(controller ? { signal: controller.signal } : {}),
    });
    const text = await resp.text();
    if (text.length > MAX_BODY_BYTES) {
      return { ok: false, status: resp.status, error: "UPSTREAM_PAYLOAD_TOO_LARGE", json: null };
    }
    let parsed = null;
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = null;
    }
    return {
      ok: resp.ok && parsed !== null,
      status: resp.status,
      json: parsed,
      error: resp.ok ? (parsed ? null : "UPSTREAM_INVALID_JSON") : `UPSTREAM_HTTP_${resp.status}`,
    };
  } catch (err) {
    return { ok: false, status: 0, json: null, error: `UPSTREAM_FETCH_ERROR:${String(err)}` };
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function baseRpcCall(method, params, fetchFn, rpcUrls = DEFAULT_BASE_RPCS) {
  const payload = JSON.stringify({ jsonrpc: "2.0", id: 1, method, params });
  let lastError = "BASE_RPC_UNAVAILABLE";
  for (const rpcUrl of rpcUrls) {
    const res = await fetchJsonSafe(rpcUrl, fetchFn, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: payload,
    });
    if (res.ok && res.json && !res.json.error && res.json.result !== undefined) {
      return { ok: true, result: res.json.result, rpc: rpcUrl };
    }
    lastError = res.json?.error?.message || res.error || lastError;
  }
  return { ok: false, result: null, error: lastError };
}

async function fetchBlockscoutContract(address, fetchFn) {
  const [scRes, addrRes] = await Promise.all([
    fetchJsonSafe(`${BLOCKSCOUT_API}/smart-contracts/${address}`, fetchFn),
    fetchJsonSafe(`${BLOCKSCOUT_API}/addresses/${address}`, fetchFn),
  ]);
  return {
    smartContract: scRes.ok ? scRes.json : null,
    smartContractStatus: scRes.status,
    addressInfo: addrRes.ok ? addrRes.json : null,
    addressStatus: addrRes.status,
  };
}

async function fetchSourcifyStatus(address, fetchFn, includeAbi = false) {
  // Primary: Sourcify v2 API (returns compilation, deployment, proxyResolution, and optional full ABI — zero Cloudflare 403)
  const fields = includeAbi ? "abi,compilation,deployment,proxyResolution" : "compilation,deployment,proxyResolution";
  const v2 = await fetchJsonSafe(`${SOURCIFY_API}/v2/contract/${BASE_CHAIN_ID}/${address}?fields=${fields}`, fetchFn);
  if (v2.ok && v2.json) {
    const j = v2.json;
    const match = String(j.match || j.runtimeMatch || j.creationMatch || "none").toLowerCase();
    const verified = match === "exact_match" || match === "full" || match === "perfect" || match === "match" || match === "partial";
    const proxyRes = j.proxyResolution || null;
    const impls = Array.isArray(proxyRes?.implementations) ? proxyRes.implementations : [];
    return {
      ok: true,
      verified,
      match: match === "exact_match" ? "full" : match,
      source: "sourcify_v2",
      name: j.compilation?.name || null,
      compilerVersion: j.compilation?.compilerVersion || null,
      optimizationEnabled: j.compilation?.compilerSettings?.optimizer?.enabled ?? null,
      deployer: j.deployment?.deployer ? String(j.deployment.deployer).toLowerCase() : null,
      creationTxHash: j.deployment?.transactionHash || null,
      proxyType: proxyRes?.isProxy ? proxyRes.proxyType || "sourcify_proxy" : null,
      implementations: impls,
      abi: Array.isArray(j.abi) && j.abi.length > 0 ? j.abi : null,
    };
  }
  if (v2.status === 404) {
    return {
      ok: true,
      verified: false,
      match: "none",
      source: "sourcify_v2",
      name: null,
      compilerVersion: null,
      optimizationEnabled: null,
      deployer: null,
      creationTxHash: null,
      proxyType: null,
      implementations: [],
      abi: null,
    };
  }

  // Fallback: Sourcify v1 check-all-by-addresses
  const v1 = await fetchJsonSafe(
    `${SOURCIFY_API}/check-all-by-addresses?addresses=${encodeURIComponent(address)}&chainIds=${BASE_CHAIN_ID}`,
    fetchFn
  );
  if (v1.ok && Array.isArray(v1.json) && v1.json[0]) {
    const c = (v1.json[0].chainIds || []).find((x) => String(x?.chainId) === BASE_CHAIN_ID);
    const st = String(c?.status || "false").toLowerCase();
    const verified = st === "perfect" || st === "full" || st === "partial";
    return {
      ok: true,
      verified,
      match: verified ? st : "none",
      source: "sourcify_v1",
      name: null,
      compilerVersion: null,
      optimizationEnabled: null,
      deployer: null,
      creationTxHash: null,
      proxyType: null,
      implementations: [],
      abi: null,
    };
  }
  return {
    ok: false,
    verified: false,
    match: "unavailable",
    source: "unavailable",
    name: null,
    compilerVersion: null,
    optimizationEnabled: null,
    deployer: null,
    creationTxHash: null,
    proxyType: null,
    implementations: [],
    abi: null,
  };
}

async function inspectSingleAddressProxyAndCode(address, fetchFn, rpcUrls, includeAbi = false) {
  const [codeRes, implSlotRes, adminSlotRes, beaconSlotRes, zosSlotRes, bsData, sourcify] = await Promise.all([
    baseRpcCall("eth_getCode", [address, "latest"], fetchFn, rpcUrls),
    baseRpcCall("eth_getStorageAt", [address, EIP1967_IMPL_SLOT, "latest"], fetchFn, rpcUrls),
    baseRpcCall("eth_getStorageAt", [address, EIP1967_ADMIN_SLOT, "latest"], fetchFn, rpcUrls),
    baseRpcCall("eth_getStorageAt", [address, EIP1967_BEACON_SLOT, "latest"], fetchFn, rpcUrls),
    baseRpcCall("eth_getStorageAt", [address, ZEPPELINOS_IMPL_SLOT, "latest"], fetchFn, rpcUrls),
    fetchBlockscoutContract(address, fetchFn),
    fetchSourcifyStatus(address, fetchFn, includeAbi),
  ]);

  const bytecode = typeof codeRes.result === "string" ? codeRes.result : null;
  const bytecodeBytes = bytecode && bytecode.startsWith("0x") ? Math.max(0, (bytecode.length - 2) / 2) : 0;
  const isContract = Boolean(bytecodeBytes > 0 || bsData.addressInfo?.is_contract || bsData.smartContract || sourcify.verified);

  const eip1967Impl = extractAddressFromSlot(implSlotRes.result);
  const eip1967Admin = extractAddressFromSlot(adminSlotRes.result);
  const eip1967Beacon = extractAddressFromSlot(beaconSlotRes.result);
  const zosImpl = extractAddressFromSlot(zosSlotRes.result);
  const eip1167Impl = extractEip1167Target(bytecode);

  const bsImpls =
    (Array.isArray(bsData.smartContract?.implementations) && bsData.smartContract.implementations) ||
    (Array.isArray(bsData.addressInfo?.implementations) && bsData.addressInfo.implementations) ||
    [];
  const bsImplAddr = bsImpls.length > 0 && bsImpls[0]?.address ? String(bsImpls[0].address).toLowerCase() : null;
  const sfImplAddr =
    sourcify.implementations.length > 0 && sourcify.implementations[0]?.address
      ? String(sourcify.implementations[0].address).toLowerCase()
      : null;

  let nextImpl = null;
  let detectedVia = null;
  if (eip1967Impl) {
    nextImpl = eip1967Impl;
    detectedVia = "eip1967_implementation_slot";
  } else if (eip1167Impl) {
    nextImpl = eip1167Impl;
    detectedVia = "eip1167_minimal_clone";
  } else if (zosImpl) {
    nextImpl = zosImpl;
    detectedVia = "openzeppelin_legacy_slot";
  } else if (bsImplAddr && bsImplAddr !== address) {
    nextImpl = bsImplAddr;
    detectedVia = `blockscout_${bsData.smartContract?.proxy_type || "proxy"}`;
  } else if (sfImplAddr && sfImplAddr !== address) {
    nextImpl = sfImplAddr;
    detectedVia = `sourcify_${sourcify.proxyType || "proxy"}`;
  }

  return {
    address,
    isContract,
    bytecodeBytes,
    rpcOk: codeRes.ok,
    eip1967Admin,
    eip1967Beacon,
    nextImpl,
    detectedVia,
    blockscout: bsData,
    sourcify,
  };
}

async function resolveProxyChain(startAddress, fetchFn, rpcUrls, includeAbi = false) {
  const visited = new Set([startAddress]);
  const chain = [];
  let current = startAddress;
  let rootInspect = null;
  let activeInspect = null;
  let cycleDetected = false;

  for (let hop = 0; hop <= MAX_PROXY_HOPS; hop++) {
    const info = await inspectSingleAddressProxyAndCode(current, fetchFn, rpcUrls, includeAbi);
    if (hop === 0) rootInspect = info;
    activeInspect = info;

    const sc = info.blockscout.smartContract;
    const addrInfo = info.blockscout.addressInfo;
    const sf = info.sourcify;
    chain.push({
      hop,
      address: current,
      name: sc?.name || addrInfo?.name || sf.name || null,
      is_contract: info.isContract,
      bytecode_bytes: info.bytecodeBytes,
      blockscout_verified: Boolean(sc?.is_verified || addrInfo?.is_verified),
      sourcify_verified: sf.verified,
      sourcify_match: sf.match,
      proxy_type: sc?.proxy_type || sf.proxyType || (info.detectedVia ? info.detectedVia : null),
      eip1967_admin: info.eip1967Admin,
      eip1967_beacon: info.eip1967Beacon,
      points_to: info.nextImpl,
    });

    if (!info.nextImpl || hop === MAX_PROXY_HOPS) break;
    if (visited.has(info.nextImpl)) {
      cycleDetected = true;
      break;
    }
    visited.add(info.nextImpl);
    current = info.nextImpl;
  }

  const isProxy = chain.length > 1 || Boolean(rootInspect?.eip1967Beacon);
  return {
    rootInspect,
    activeInspect,
    isProxy,
    hops: Math.max(0, chain.length - 1),
    cycleDetected,
    activeImplementation: isProxy && chain.length > 1 ? chain[chain.length - 1].address : null,
    chain,
  };
}

async function runVerifiedStatus(rawAddress, fetchFn, rpcUrls) {
  const ac = normalizeBaseAddress(rawAddress);
  if (!ac.ok) throw new Error(`INVALID_ARG:${ac.reason}`);
  const address = ac.address;

  const [codeRes, bsData, sourcify] = await Promise.all([
    baseRpcCall("eth_getCode", [address, "latest"], fetchFn, rpcUrls),
    fetchBlockscoutContract(address, fetchFn),
    fetchSourcifyStatus(address, fetchFn, false),
  ]);

  if (!codeRes.ok && !bsData.smartContract && !bsData.addressInfo && !sourcify.ok) {
    throw new Error("UPSTREAM_BASE_CONTRACT_SOURCES_UNAVAILABLE");
  }

  const bytecode = typeof codeRes.result === "string" ? codeRes.result : null;
  const bytecodeBytes = bytecode && bytecode.startsWith("0x") ? Math.max(0, (bytecode.length - 2) / 2) : 0;
  const isContract = Boolean(bytecodeBytes > 0 || bsData.addressInfo?.is_contract || bsData.smartContract || sourcify.verified);
  const sc = bsData.smartContract;
  const addrInfo = bsData.addressInfo;
  const bsVerified = Boolean(sc?.is_verified || addrInfo?.is_verified);

  return {
    chain: BASE_NETWORK,
    address,
    is_contract: isContract,
    bytecode_bytes: bytecodeBytes,
    contract_name: sc?.name || addrInfo?.name || sourcify.name || null,
    blockscout_verified: bsVerified,
    blockscout_fully_verified: Boolean(sc?.is_fully_verified),
    sourcify_verified: sourcify.verified,
    sourcify_match: sourcify.match,
    proxy_type: sc?.proxy_type || sourcify.proxyType || null,
    compiler_version: sc?.compiler_version || sourcify.compilerVersion || null,
    license_type: sc?.license_type || null,
    creator_address: addrInfo?.creator_address_hash || sourcify.deployer || null,
    source_status: {
      base_rpc: codeRes.ok ? "ok" : "unavailable",
      blockscout: sc || addrInfo ? "ok" : `http_${bsData.smartContractStatus || 0}`,
      sourcify: sourcify.source,
    },
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
}

async function runProxyResolve(rawAddress, fetchFn, rpcUrls) {
  const ac = normalizeBaseAddress(rawAddress);
  if (!ac.ok) throw new Error(`INVALID_ARG:${ac.reason}`);
  const address = ac.address;

  const resolved = await resolveProxyChain(address, fetchFn, rpcUrls, false);
  if (!resolved.rootInspect.rpcOk && !resolved.rootInspect.blockscout.smartContract && !resolved.rootInspect.sourcify.ok) {
    throw new Error("UPSTREAM_PROXY_RESOLVE_UNAVAILABLE");
  }

  const activeStep = resolved.chain[resolved.chain.length - 1];
  const activeSf = resolved.activeInspect.sourcify;

  return {
    chain: BASE_NETWORK,
    address,
    is_contract: resolved.rootInspect.isContract,
    is_proxy: resolved.isProxy,
    hops: resolved.hops,
    max_hops_cap: MAX_PROXY_HOPS,
    cycle_detected: resolved.cycleDetected,
    eip1967_admin: resolved.rootInspect.eip1967Admin,
    eip1967_beacon: resolved.rootInspect.eip1967Beacon,
    active_implementation: resolved.activeImplementation,
    implementation_name: activeStep?.name || null,
    implementation_verified: Boolean(activeStep?.blockscout_verified || activeSf.verified),
    implementation_sourcify_match: activeSf.match,
    resolution_chain: resolved.chain,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
}

async function runAbiSurface(rawAddress, fetchFn, rpcUrls) {
  const ac = normalizeBaseAddress(rawAddress);
  if (!ac.ok) throw new Error(`INVALID_ARG:${ac.reason}`);
  const address = ac.address;

  const resolved = await resolveProxyChain(address, fetchFn, rpcUrls, true);
  if (!resolved.rootInspect.rpcOk && !resolved.rootInspect.blockscout.smartContract && !resolved.rootInspect.sourcify.ok) {
    throw new Error("UPSTREAM_ABI_SURFACE_UNAVAILABLE");
  }

  const activeSc = resolved.activeInspect.blockscout.smartContract;
  const rootSc = resolved.rootInspect.blockscout.smartContract;
  const activeSf = resolved.activeInspect.sourcify;
  const rootSf = resolved.rootInspect.sourcify;

  const activeAbi = (Array.isArray(activeSc?.abi) && activeSc.abi.length > 0 && activeSc.abi) || activeSf.abi || null;
  const rootAbi = (Array.isArray(rootSc?.abi) && rootSc.abi.length > 0 && rootSc.abi) || rootSf.abi || null;
  const chosenAbi = activeAbi || rootAbi || [];
  const abiSourceAddress = activeAbi ? resolved.activeInspect.address : rootAbi ? address : null;
  const abiSourceProvider =
    Array.isArray(activeSc?.abi) && activeSc.abi.length > 0
      ? "blockscout"
      : activeSf.abi
        ? "sourcify_v2"
        : Array.isArray(rootSc?.abi) && rootSc.abi.length > 0
          ? "blockscout"
          : rootSf.abi
            ? "sourcify_v2"
            : null;

  const surface = analyzeAbiSurface(chosenAbi);

  return {
    chain: BASE_NETWORK,
    address,
    is_contract: resolved.rootInspect.isContract,
    is_proxy: resolved.isProxy,
    active_implementation: resolved.activeImplementation,
    abi_source_address: abiSourceAddress,
    abi_source_provider: abiSourceProvider,
    contract_name: activeSc?.name || activeSf.name || rootSc?.name || rootSf.name || null,
    compiler_version: activeSc?.compiler_version || activeSf.compilerVersion || rootSc?.compiler_version || rootSf.compilerVersion || null,
    license_type: activeSc?.license_type || rootSc?.license_type || null,
    ...surface,
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
}

async function runSecurityDossier(rawAddress, fetchFn, rpcUrls) {
  const ac = normalizeBaseAddress(rawAddress);
  if (!ac.ok) throw new Error(`INVALID_ARG:${ac.reason}`);
  const address = ac.address;

  const resolved = await resolveProxyChain(address, fetchFn, rpcUrls, true);
  if (!resolved.rootInspect.rpcOk && !resolved.rootInspect.blockscout.smartContract && !resolved.rootInspect.sourcify.ok) {
    throw new Error("UPSTREAM_SECURITY_DOSSIER_UNAVAILABLE");
  }

  const rootSc = resolved.rootInspect.blockscout.smartContract;
  const rootAddr = resolved.rootInspect.blockscout.addressInfo;
  const rootSf = resolved.rootInspect.sourcify;
  const activeSc = resolved.activeInspect.blockscout.smartContract;
  const activeSf = resolved.activeInspect.sourcify;
  const activeStep = resolved.chain[resolved.chain.length - 1];

  const chosenAbi =
    (Array.isArray(activeSc?.abi) && activeSc.abi.length > 0 && activeSc.abi) ||
    activeSf.abi ||
    (Array.isArray(rootSc?.abi) && rootSc.abi.length > 0 && rootSc.abi) ||
    rootSf.abi ||
    [];
  const abiSurface = analyzeAbiSurface(chosenAbi);

  const rootBsVerified = Boolean(rootSc?.is_verified || rootAddr?.is_verified);
  const implVerified = Boolean(activeStep?.blockscout_verified || activeSf.verified);
  const gradeOut = classifyTransparencyGrade({
    isContract: resolved.rootInspect.isContract,
    blockscoutVerified: rootBsVerified,
    sourcifyMatch: rootSf.match,
    isProxy: resolved.isProxy,
    implementationVerified: implVerified,
    isSelfDestructed: Boolean(rootSc?.is_self_destructed || activeSc?.is_self_destructed),
  });

  return {
    chain: BASE_NETWORK,
    address,
    transparency_grade: gradeOut.transparency_grade,
    risk_flags: Array.from(new Set([...gradeOut.risk_flags, ...abiSurface.permission_flags])),
    is_contract: resolved.rootInspect.isContract,
    bytecode_bytes: resolved.rootInspect.bytecodeBytes,
    contract_name: rootSc?.name || rootAddr?.name || rootSf.name || null,
    active_contract_name: activeSc?.name || activeSf.name || rootSc?.name || rootSf.name || null,
    blockscout_verified: rootBsVerified,
    sourcify_verified: rootSf.verified,
    sourcify_match: rootSf.match,
    creator_address: rootAddr?.creator_address_hash || rootSf.deployer || null,
    creation_tx_hash: rootAddr?.creation_transaction_hash || rootSf.creationTxHash || null,
    compiler_version: activeSc?.compiler_version || activeSf.compilerVersion || rootSc?.compiler_version || rootSf.compilerVersion || null,
    optimization_enabled:
      activeSc?.optimization_enabled ?? activeSf.optimizationEnabled ?? rootSc?.optimization_enabled ?? rootSf.optimizationEnabled ?? null,
    license_type: activeSc?.license_type || rootSc?.license_type || null,
    token_metadata: rootAddr?.token
      ? {
          name: rootAddr.token.name || null,
          symbol: rootAddr.token.symbol || null,
          type: rootAddr.token.type || null,
          holders: rootAddr.token.holders || null,
        }
      : null,
    proxy: {
      is_proxy: resolved.isProxy,
      hops: resolved.hops,
      cycle_detected: resolved.cycleDetected,
      eip1967_admin: resolved.rootInspect.eip1967Admin,
      eip1967_beacon: resolved.rootInspect.eip1967Beacon,
      active_implementation: resolved.activeImplementation,
      implementation_verified: implVerified,
      implementation_sourcify_match: activeSf.match,
      chain: resolved.chain,
    },
    abi_summary: {
      abi_available: abiSurface.abi_available,
      read_functions_count: abiSurface.read_functions_count,
      write_functions_count: abiSurface.write_functions_count,
      payable_functions_count: abiSurface.payable_functions_count,
      events_count: abiSurface.events_count,
      privileged_functions_count: abiSurface.privileged_functions.length,
      privileged_functions: abiSurface.privileged_functions.slice(0, 15),
    },
    source_status: {
      base_rpc: resolved.rootInspect.rpcOk ? "ok" : "unavailable",
      blockscout: rootSc || rootAddr ? "ok" : "unavailable",
      sourcify: rootSf.source,
    },
    timestamp_utc: new Date().toISOString(),
    disclaimer: DISCLAIMER,
  };
}

function buildBazaarExtension(meta) {
  const queryProps = {};
  for (const [k, v] of Object.entries(meta.paramDocs || {})) {
    queryProps[k] = { type: v.type || "string", description: v.description || k };
  }
  return {
    bazaar: {
      info: {
        input: meta.input,
        output: { type: "json", example: meta.outputExample },
        description: meta.description,
      },
      schema: {
        $schema: "https://json-schema.org/draft/2020-12/schema",
        type: "object",
        properties: {
          input: {
            type: "object",
            properties: {
              type: { type: "string", const: "http" },
              method: { type: "string", enum: ["GET"] },
              queryParams: {
                type: "object",
                properties: queryProps,
                required: meta.requiredParams || [],
                additionalProperties: false,
              },
            },
            required: ["type", "method", "queryParams"],
          },
          output: { type: "object", properties: { type: { type: "string", const: "json" } } },
        },
        required: ["input"],
      },
    },
  };
}

function buildPaymentRequiredPayload(resourceUrl, meta) {
  return {
    x402Version: 2,
    error: "Payment required via x402 v2 (Base Mainnet USDC)",
    resource: { url: resourceUrl, description: meta.description, mimeType: "application/json" },
    accepts: [
      {
        scheme: "exact",
        network: BASE_NETWORK,
        amount: meta.priceAtomic,
        asset: BASE_USDC,
        payTo: PAY_TO,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2", assetTransferMethod: "eip3009" },
      },
    ],
    extensions: buildBazaarExtension(meta),
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  return jsonResponse(payload, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(payload),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentRequiredPayload(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

const _ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
let _payAiJwtCache = { keyId: "", token: "", exp: 0 };

function _toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function _decodeEd25519Pkcs8(rawSecret) {
  const s = String(rawSecret || "").trim();
  if (!s) return null;
  let bytes;
  if (s.includes("BEGIN PRIVATE KEY")) {
    const b64 = s.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const bin = atob(b64);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } else if (/^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{64})?$/.test(s)) {
    const h = s.startsWith("0x") ? s.slice(2) : s;
    bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  } else {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (bytes.length === 32 || bytes.length === 64) {
    const out = new Uint8Array(48);
    out.set(_ED25519_PKCS8_PREFIX, 0);
    out.set(bytes.subarray(0, 32), 16);
    return out;
  }
  return bytes;
}

export async function buildPayAiAuthHeader(env, facUrl) {
  if (!env || !env.PAYAI_API_KEY_ID || !env.PAYAI_API_KEY_SECRET) return null;
  let host = "";
  try {
    host = new URL(String(facUrl || "")).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host !== "facilitator.payai.network" && !host.endsWith(".payai.network")) return null;
  const keyId = String(env.PAYAI_API_KEY_ID).trim();
  const now = Math.floor(Date.now() / 1000);
  if (_payAiJwtCache.keyId === keyId && _payAiJwtCache.token && _payAiJwtCache.exp - now > 30) {
    return `Bearer ${_payAiJwtCache.token}`;
  }
  try {
    const pkcs8 = _decodeEd25519Pkcs8(env.PAYAI_API_KEY_SECRET);
    if (!pkcs8 || !globalThis.crypto || !globalThis.crypto.subtle) return null;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const enc = new TextEncoder();
    const exp = now + 120;
    const jti = typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${now}-${Math.random().toString(16).slice(2)}`;
    const hB64 = _toBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: keyId })));
    const pB64 = _toBase64Url(enc.encode(JSON.stringify({ sub: keyId, iss: "payai-merchant", iat: now, exp, jti })));
    const signingInput = `${hB64}.${pB64}`;
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, enc.encode(signingInput));
    const token = `${signingInput}.${_toBase64Url(new Uint8Array(sigBuf))}`;
    _payAiJwtCache = { keyId, token, exp };
    return `Bearer ${token}`;
  } catch {
    return null;
  }
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn, env = null) {
  const headers = { "Content-Type": "application/json" };
  const authHeader = await buildPayAiAuthHeader(env, facUrl);
  if (authHeader) headers["Authorization"] = authHeader;
  let vResp;
  try {
    vResp = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "verify_network", retryable: true, detail: String(err) };
  }
  if (!vResp.ok) {
    const txt = await vResp.text();
    const retryable = vResp.status === 429 || vResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "verify", retryable, detail: txt };
  }
  const vJson = await vResp.json();
  if (!vJson.isValid && !vJson.valid) {
    return { ok: false, stage: "verify_rejected", retryable: JSON.stringify(vJson).includes("free_tier_exhausted"), detail: vJson };
  }

  let sResp;
  try {
    sResp = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body: JSON.stringify(body) });
  } catch (err) {
    return { ok: false, stage: "settle_network", retryable: true, detail: String(err) };
  }
  if (!sResp.ok) {
    const txt = await sResp.text();
    const retryable = sResp.status === 429 || sResp.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, stage: "settle", retryable, detail: txt };
  }
  const sJson = await sResp.json();
  if (sJson.success === false) {
    return { ok: false, stage: "settle_rejected", retryable: JSON.stringify(sJson).includes("free_tier_exhausted"), detail: sJson };
  }
  return { ok: true, facilitator: facUrl, detail: sJson };
}

export async function verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl = FALLBACK_FACILITATOR, env = null) {
  let paymentPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    paymentPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    try {
      paymentPayload = decodeBase64Json(paymentInput);
    } catch {
      try {
        paymentPayload = JSON.parse(paymentInput);
      } catch {
        return { ok: false, stage: "decode", detail: "Malformed base64 PAYMENT-SIGNATURE header" };
      }
    }
  } else {
    return { ok: false, stage: "decode", detail: "Unsupported x402 payment payload" };
  }

  const paymentRequirements = buildPaymentRequiredPayload(resourceUrl, meta).accepts[0];
  const serverExtensions = buildBazaarExtension(meta);
  const body = { x402Version: 2, paymentPayload, paymentRequirements, serverExtensions };

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn, env);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn, env);
}

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
      })),
      responses: {
        200: { description: "Base Mainnet contract transparency JSON response", content: { "application/json": { schema: { type: "object" } } } },
        402: { description: "x402 v2 payment required (Base Mainnet USDC)" },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: { title: "x402 Contract Audit", version: VERSION, description: SERVER_DESCRIPTION },
    servers: [{ url: origin }],
    paths: {
      "/health": { get: { operationId: "healthCheck", summary: "Service health", responses: { 200: { description: "OK" } } } },
      "/v1/contract/verified-status": {
        get: {
          operationId: "checkContractVerified",
          summary: "Free Base contract verification & bytecode status",
          parameters: [{ name: "address", in: "query", required: true, schema: { type: "string" } }],
          responses: { 200: { description: "Verification status" } },
        },
      },
      "/v1/contract/proxy-resolve": makePaidGetOp("resolveBaseProxy", BAZAAR_META.proxyResolve),
      "/v1/contract/abi-surface": makePaidGetOp("extractContractAbiSurface", BAZAAR_META.abiSurface),
      "/v1/contract/security-dossier": makePaidGetOp("getContractSecurityDossier", BAZAAR_META.securityDossier),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    name: "io.github.importecuadorsa-maker/x402-contract-audit",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
    payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
    tools: MCP_TOOLS,
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Contract Audit",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    protocolVersion: "0.3.0",
    provider: { organization: "Xiao Lin (Project 013: NewLife)", url: "https://github.com/importecuadorsa-maker/x402-contract-audit" },
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json", "text/plain"],
    defaultOutputModes: ["application/json"],
    skills: [
      { id: "resolve-base-proxy", name: "Base Proxy Chain Resolver", description: BAZAAR_META.proxyResolve.description, tags: ["base", "eip1967", "proxy", "solidity", "x402"] },
      { id: "extract-abi-surface", name: "Base ABI & Privileged Controls", description: BAZAAR_META.abiSurface.description, tags: ["base", "abi", "blockscout", "security", "x402"] },
      { id: "contract-security-dossier", name: "Base Contract Security Dossier", description: BAZAAR_META.securityDossier.description, tags: ["base", "sourcify", "blockscout", "audit", "x402"] },
    ],
  };
}

function validatePaidRouteArgs(routeKey, args) {
  if (routeKey === "proxyResolve" || routeKey === "abiSurface" || routeKey === "securityDossier") {
    return normalizeBaseAddress(args.address);
  }
  return { ok: false, reason: "Unknown route" };
}

function getRpcList(env) {
  if (env && typeof env.BASE_RPC_URLS === "string" && env.BASE_RPC_URLS.trim()) {
    return env.BASE_RPC_URLS.split(",").map((s) => s.trim()).filter(Boolean);
  }
  return DEFAULT_BASE_RPCS;
}

async function handleMcpPost(request, facilitatorUrl, fallbackUrl, rpcUrls, fetchFn, env = null) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }

  const { id = null, method, params = {} } = msg || {};
  if (method === "notifications/initialized" || method === "notifications/cancelled") {
    return new Response(null, { status: 202, headers: CORS_HEADERS });
  }
  if (method === "initialize") {
    const protocolVersion = request.headers.get("Mcp-Protocol-Version") || params.protocolVersion || "2025-03-26";
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "x402-contract-audit", version: VERSION },
      },
    });
  }
  if (method === "ping") return jsonResponse({ jsonrpc: "2.0", id, result: {} });
  if (method === "tools/list") return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};
    const url = new URL(request.url);

    if (toolName === "check_contract_verified") {
      try {
        const result = await runVerifiedStatus(args.address, fetchFn, rpcUrls);
        return jsonResponse({
          jsonrpc: "2.0",
          id,
          result: { content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result },
        });
      } catch (err) {
        return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: String(err) } }, 400);
      }
    }

    const paidTools = {
      resolve_base_proxy: {
        key: "proxyResolve",
        path: "/v1/contract/proxy-resolve",
        meta: BAZAAR_META.proxyResolve,
        execute: () => runProxyResolve(args.address, fetchFn, rpcUrls),
      },
      extract_contract_abi_surface: {
        key: "abiSurface",
        path: "/v1/contract/abi-surface",
        meta: BAZAAR_META.abiSurface,
        execute: () => runAbiSurface(args.address, fetchFn, rpcUrls),
      },
      get_contract_security_dossier: {
        key: "securityDossier",
        path: "/v1/contract/security-dossier",
        meta: BAZAAR_META.securityDossier,
        execute: () => runSecurityDossier(args.address, fetchFn, rpcUrls),
      },
    };

    const toolCfg = paidTools[toolName];
    if (!toolCfg) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const resourceUrl = `${url.origin}${toolCfg.path}`;
    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT");

    // Check payment gate BEFORE argument validation so unpaid MCP discovery probers reliably receive HTTP 402
    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, toolCfg.meta, params);
    }

    const argCheck = validatePaidRouteArgs(toolCfg.key, args);
    if (!argCheck.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32602, message: argCheck.reason } }, 400);
    }

    const settlement = await verifyAndSettle(paymentInput, resourceUrl, toolCfg.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32001, message: "x402 payment failed", data: settlement.detail } }, 402);
    }

    try {
      const result = await toolCfg.execute();
      const paymentResponse = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id,
          result: {
            content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
            structuredContent: result,
            _meta: { "x402/payment-response": paymentResponse },
          },
        },
        200,
        { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponse) }
      );
    } catch (err) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32000, message: `Upstream error: ${String(err)}` } }, 502);
    }
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

  const url = new URL(request.url);
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
  const rpcUrls = getRpcList(env);

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-contract-audit",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Contract Audit",
      "",
      `> ${SERVER_DESCRIPTION}`,
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free Base Verification Status ($0): ${url.origin}/v1/contract/verified-status?address=${BASE_USDC}`,
      `- Paid Proxy Chain Resolver ($0.012 USDC): ${url.origin}/v1/contract/proxy-resolve?address=${BASE_USDC}`,
      `- Paid ABI Surface & Privileged Controls ($0.020 USDC): ${url.origin}/v1/contract/abi-surface?address=${BASE_USDC}`,
      `- Paid Full Contract Security Dossier ($0.040 USDC): ${url.origin}/v1/contract/security-dossier?address=${BASE_USDC}`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/contract/proxy-resolve`,
        `${url.origin}/v1/contract/abi-surface`,
        `${url.origin}/v1/contract/security-dossier`,
      ],
      instructions:
        "Pay per request via x402 v2 exact scheme (Base Mainnet USDC) or connect via Streamable HTTP MCP at /mcp. Public Base Blockscout, Sourcify, and Base RPC contract metadata only.",
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") return jsonResponse(buildOpenApiSpec(url.origin));
  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }
  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") return jsonResponse(buildAgentCard(url.origin));

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-contract-audit",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-contract-audit",
      version: VERSION,
      x402Version: 2,
      description: SERVER_DESCRIPTION,
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/contract/verified-status", query: { address: BASE_USDC }, price_usdc: "0", description: "Free Base contract verification status." },
        { method: "GET", path: "/v1/contract/proxy-resolve", query: { address: BASE_USDC }, price_usdc: BAZAAR_META.proxyResolve.priceUsd, description: BAZAAR_META.proxyResolve.description },
        { method: "GET", path: "/v1/contract/abi-surface", query: { address: BASE_USDC }, price_usdc: BAZAAR_META.abiSurface.priceUsd, description: BAZAAR_META.abiSurface.description },
        { method: "GET", path: "/v1/contract/security-dossier", query: { address: BASE_USDC }, price_usdc: BAZAAR_META.securityDossier.priceUsd, description: BAZAAR_META.securityDossier.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (x402-gated paid tools/call + free verification check)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") return handleMcpPost(request, facilitatorUrl, fallbackUrl, rpcUrls, fetchFn, env);
    return jsonResponse({ error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] }, 405, { Allow: "POST, OPTIONS" });
  }

  if (url.pathname === "/v1/contract/verified-status" && request.method === "GET") {
    try {
      const out = await runVerifiedStatus(url.searchParams.get("address"), fetchFn, rpcUrls);
      return jsonResponse(out);
    } catch (err) {
      const msgText = String(err);
      return jsonResponse({ error: msgText }, msgText.includes("INVALID_ARG") ? 400 : 502);
    }
  }

  const paidRoutes = {
    "/v1/contract/proxy-resolve": {
      key: "proxyResolve",
      meta: BAZAAR_META.proxyResolve,
      extractArgs: () => ({ address: url.searchParams.get("address") }),
      hasAnyParam: () => Boolean(url.searchParams.get("address")),
      execute: (a) => runProxyResolve(a.address, fetchFn, rpcUrls),
    },
    "/v1/contract/abi-surface": {
      key: "abiSurface",
      meta: BAZAAR_META.abiSurface,
      extractArgs: () => ({ address: url.searchParams.get("address") }),
      hasAnyParam: () => Boolean(url.searchParams.get("address")),
      execute: (a) => runAbiSurface(a.address, fetchFn, rpcUrls),
    },
    "/v1/contract/security-dossier": {
      key: "securityDossier",
      meta: BAZAAR_META.securityDossier,
      extractArgs: () => ({ address: url.searchParams.get("address") }),
      hasAnyParam: () => Boolean(url.searchParams.get("address")),
      execute: (a) => runSecurityDossier(a.address, fetchFn, rpcUrls),
    },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const args = route.extractArgs();
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (route.hasAnyParam()) {
        const argCheck = validatePaidRouteArgs(route.key, args);
        if (!argCheck.ok) return jsonResponse({ error: argCheck.reason }, 400);
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const argCheck = validatePaidRouteArgs(route.key, args);
    if (!argCheck.ok) return jsonResponse({ error: argCheck.reason }, 400);

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute(args);
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream Base contract audit error: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
