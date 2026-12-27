import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import {
  BASE_USDC,
  EIP1967_IMPL_SLOT,
  FALLBACK_FACILITATOR,
  PAY_TO,
  VERSION,
  analyzeAbiSurface,
  classifyTransparencyGrade,
  extractAddressFromSlot,
  extractEip1167Target,
  handleRequest,
  normalizeBaseAddress,
} from "./worker.js";

function b64Json(obj) {
  return Buffer.from(JSON.stringify(obj), "utf8").toString("base64");
}

async function runTests() {
  // 1. Health check
  const rHealth = await handleRequest(new Request("https://contract.example/health"));
  assert.equal(rHealth.status, 200);
  const hJson = await rHealth.json();
  assert.equal(hJson.service, "x402-contract-audit");
  assert.equal(hJson.version, VERSION);
  assert.equal(hJson.payTo, PAY_TO);

  // 2. Address, storage slot & EIP-1167 minimal proxy parsing
  assert.equal(normalizeBaseAddress(BASE_USDC).address, BASE_USDC.toLowerCase());
  assert.equal(normalizeBaseAddress("0x1234").ok, false);
  assert.equal(
    extractAddressFromSlot("0x0000000000000000000000002ce6311ddae708829bc0784c967b7d87d19fd789"),
    "0x2ce6311ddae708829bc0784c967b7d87d19fd789"
  );
  assert.equal(extractAddressFromSlot("0x0000000000000000000000000000000000000000000000000000000000000000"), null);
  assert.equal(
    extractEip1167Target("0x363d3d373d3d3d363d732ce6311ddae708829bc0784c967b7d87d19fd7895af43d82803e903d91602b57fd5bf3"),
    "0x2ce6311ddae708829bc0784c967b7d87d19fd789"
  );

  // 3. ABI surface & transparency grading
  const surf = analyzeAbiSurface([
    { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ type: "address" }] },
    { type: "function", name: "transfer", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }] },
    { type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }] },
    { type: "function", name: "upgradeTo", stateMutability: "nonpayable", inputs: [{ type: "address" }] },
    { type: "function", name: "pause", stateMutability: "nonpayable", inputs: [] },
    { type: "function", name: "deposit", stateMutability: "payable", inputs: [] },
    { type: "event", name: "Transfer" },
  ]);
  assert.equal(surf.read_functions_count, 1);
  assert.equal(surf.write_functions_count, 5);
  assert.equal(surf.payable_functions_count, 1);
  assert.equal(surf.events_count, 1);
  assert.ok(surf.permission_flags.includes("HAS_MINT_CONTROL"));
  assert.ok(surf.permission_flags.includes("HAS_UPGRADE_CONTROL"));
  assert.ok(surf.permission_flags.includes("HAS_PAUSE_OR_FREEZE"));

  assert.equal(
    classifyTransparencyGrade({ isContract: true, blockscoutVerified: true, sourcifyMatch: "full", isProxy: false, implementationVerified: true, isSelfDestructed: false }).transparency_grade,
    "A_VERIFIED_IMMUTABLE"
  );
  assert.equal(
    classifyTransparencyGrade({ isContract: true, blockscoutVerified: true, sourcifyMatch: "partial", isProxy: true, implementationVerified: true, isSelfDestructed: false }).transparency_grade,
    "B_VERIFIED_UPGRADEABLE"
  );
  assert.equal(
    classifyTransparencyGrade({ isContract: true, blockscoutVerified: false, sourcifyMatch: "none", isProxy: false, implementationVerified: false, isSelfDestructed: false }).transparency_grade,
    "F_UNVERIFIED_HIGH_RISK"
  );

  // 4. Bare URL 402 discovery + pre-settlement 400 validation
  for (const [path, amt] of [
    ["/v1/contract/proxy-resolve", "12000"],
    ["/v1/contract/abi-surface", "20000"],
    ["/v1/contract/security-dossier", "40000"],
  ]) {
    const rBare = await handleRequest(new Request(`https://contract.example${path}`));
    assert.equal(rBare.status, 402);
    assert.ok(rBare.headers.get("PAYMENT-REQUIRED"));
    const body = await rBare.json();
    assert.equal(body.x402Version, 2);
    assert.equal(body.accepts[0].amount, amt);
    assert.equal(body.accepts[0].asset, BASE_USDC);
    assert.equal(body.accepts[0].payTo, PAY_TO);
    assert.ok(body.extensions.bazaar.info.description.includes("Use this when"));
  }
  const rBadAddr = await handleRequest(
    new Request("https://contract.example/v1/contract/proxy-resolve?address=bad", {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    })
  );
  assert.equal(rBadAddr.status, 400);

  // 5. MCP tools/list puts PAID tools first & unpaid probe returns 402 even with empty args
  const rList = await handleRequest(
    new Request("https://contract.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    })
  );
  const listJson = await rList.json();
  assert.equal(listJson.result.tools.length, 4);
  assert.equal(listJson.result.tools[0].name, "resolve_base_proxy");

  const rUnpaidMcp = await handleRequest(
    new Request("https://contract.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "resolve_base_proxy", arguments: {} } }),
    })
  );
  assert.equal(rUnpaidMcp.status, 402);

  // 6. Paid security-dossier + PayAI -> Ultravioleta failover + EIP-1967 proxy resolution & cycle guard
  const proxyAddr = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
  const implAddr = "0x2ce6311ddae708829bc0784c967b7d87d19fd789";
  const seen = [];
  const mockFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://facilitator.payai.network/verify")) {
      seen.push("payai");
      return new Response(JSON.stringify({ error: "free_tier_exhausted" }), { status: 429 });
    }
    if (u === `${FALLBACK_FACILITATOR}/verify`) {
      seen.push("uv_verify");
      return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    }
    if (u === `${FALLBACK_FACILITATOR}/settle`) {
      seen.push("uv_settle");
      return new Response(JSON.stringify({ success: true, transaction: "0xcontracttx" }), { status: 200 });
    }
    if (u.includes("publicnode.com")) {
      const rpcReq = JSON.parse(init.body || "{}");
      const [target, slot] = rpcReq.params || [];
      if (rpcReq.method === "eth_getCode") {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080604052" }), { status: 200 });
      }
      if (rpcReq.method === "eth_getStorageAt") {
        if (target === proxyAddr && slot === EIP1967_IMPL_SLOT) {
          return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x000000000000000000000000${implAddr.slice(2)}` }), { status: 200 });
        }
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0000000000000000000000000000000000000000000000000000000000000000" }), { status: 200 });
      }
    }
    if (u.includes(`/smart-contracts/${proxyAddr}`)) {
      return new Response(JSON.stringify({ is_verified: true, name: "FiatTokenProxy", proxy_type: "eip1967", abi: [] }), { status: 200 });
    }
    if (u.includes(`/addresses/${proxyAddr}`)) {
      return new Response(JSON.stringify({ is_contract: true, is_verified: true, name: "FiatTokenProxy", creator_address_hash: "0xcreator" }), { status: 200 });
    }
    if (u.includes(`/smart-contracts/${implAddr}`)) {
      return new Response(
        JSON.stringify({
          is_verified: true,
          name: "FiatTokenV2_2",
          compiler_version: "v0.8.20",
          abi: [{ type: "function", name: "mint", stateMutability: "nonpayable", inputs: [{ type: "address" }, { type: "uint256" }] }],
        }),
        { status: 200 }
      );
    }
    if (u.includes(`/addresses/${implAddr}`)) {
      return new Response(JSON.stringify({ is_contract: true, is_verified: true, name: "FiatTokenV2_2" }), { status: 200 });
    }
    if (u.includes("sourcify.dev/server/v2/contract/")) {
      return new Response(JSON.stringify({ match: "exact_match" }), { status: 200 });
    }
    throw new Error(`Unexpected URL: ${u}`);
  };

  const rDossier = await handleRequest(
    new Request(`https://contract.example/v1/contract/security-dossier?address=${proxyAddr}`, {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    mockFetch
  );
  assert.equal(rDossier.status, 200);
  assert.deepEqual(seen, ["payai", "uv_verify", "uv_settle"]);
  const dJson = await rDossier.json();
  assert.equal(dJson.result.transparency_grade, "B_VERIFIED_UPGRADEABLE");
  assert.equal(dJson.result.proxy.active_implementation, implAddr);
  assert.equal(dJson.result.proxy.hops, 1);
  assert.equal(dJson.result.abi_summary.privileged_functions_count, 1);

  // 7. Self-referential proxy cycle guard terminates safely at hop 0 without infinite loop
  const cycleFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("publicnode.com")) {
      const rpcReq = JSON.parse(init.body || "{}");
      if (rpcReq.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080" }), { status: 200 });
      if (rpcReq.method === "eth_getStorageAt" && rpcReq.params[1] === EIP1967_IMPL_SLOT) {
        return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: `0x000000000000000000000000${proxyAddr.slice(2)}` }), { status: 200 });
      }
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0" }), { status: 200 });
    }
    if (u.startsWith("https://facilitator.payai.network/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (u.startsWith("https://facilitator.payai.network/settle")) return new Response(JSON.stringify({ success: true, transaction: "0xcycle" }), { status: 200 });
    return new Response(JSON.stringify({}), { status: 404 });
  };
  const rCycle = await handleRequest(
    new Request(`https://contract.example/v1/contract/proxy-resolve?address=${proxyAddr}`, {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    cycleFetch
  );
  assert.equal(rCycle.status, 200);
  const cJson = await rCycle.json();
  assert.equal(cJson.result.cycle_detected, true);
  assert.equal(cJson.result.hops, 0);

  // 8. Discovery manifests & server.json limits
  assert.equal((await handleRequest(new Request("https://contract.example/openapi.json"))).status, 200);
  assert.equal((await handleRequest(new Request("https://contract.example/.well-known/x402"))).status, 200);
  assert.equal((await handleRequest(new Request("https://contract.example/.well-known/mcp/server-card.json"))).status, 200);
  assert.equal((await handleRequest(new Request("https://contract.example/.well-known/agent-card.json"))).status, 200);
  assert.equal((await handleRequest(new Request("https://contract.example/mcp", { method: "GET" }))).status, 405);

  const srvJson = JSON.parse(readFileSync(new URL("./server.json", import.meta.url), "utf8"));
  assert.ok(srvJson.description.length <= 100);
  assert.equal(srvJson.version, VERSION);

  // 9. When Blockscout returns 403, Sourcify v2 seamlessly provides ABI, contract_name, compiler & deployer metadata
  const sfOnlyFetch = async (url, init = {}) => {
    const u = String(url);
    if (u.startsWith("https://facilitator.payai.network/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (u.startsWith("https://facilitator.payai.network/settle")) return new Response(JSON.stringify({ success: true, transaction: "0xsfonly" }), { status: 200 });
    if (u.includes("publicnode.com")) {
      const rpcReq = JSON.parse(init.body || "{}");
      if (rpcReq.method === "eth_getCode") return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x6080" }), { status: 200 });
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x0000000000000000000000000000000000000000000000000000000000000000" }), { status: 200 });
    }
    if (u.includes("base.blockscout.com")) return new Response("Forbidden", { status: 403 });
    if (u.includes(`sourcify.dev/server/v2/contract/8453/${proxyAddr}`)) {
      return new Response(
        JSON.stringify({
          match: "exact_match",
          compilation: { name: "FiatTokenProxy", compilerVersion: "0.6.12+commit.27d51765", compilerSettings: { optimizer: { enabled: true } } },
          deployment: { deployer: "0x6aAFF8af0ae8017725312C388bA3745dfE91185B", transactionHash: "0x8aa2" },
          proxyResolution: { isProxy: true, proxyType: "ZeppelinOSProxy", implementations: [{ address: implAddr, name: "FiatTokenV2_2" }] },
        }),
        { status: 200 }
      );
    }
    if (u.includes(`sourcify.dev/server/v2/contract/8453/${implAddr}`)) {
      return new Response(
        JSON.stringify({
          match: "exact_match",
          compilation: { name: "FiatTokenV2_2", compilerVersion: "0.6.12+commit.27d51765" },
          abi: [
            { type: "function", name: "balanceOf", stateMutability: "view", inputs: [{ type: "address" }] },
            { type: "function", name: "blacklist", stateMutability: "nonpayable", inputs: [{ type: "address" }] },
          ],
        }),
        { status: 200 }
      );
    }
    return new Response("{}", { status: 404 });
  };
  const rSfAbi = await handleRequest(
    new Request(`https://contract.example/v1/contract/abi-surface?address=${proxyAddr}`, {
      headers: { "PAYMENT-SIGNATURE": b64Json({ sig: "mock" }) },
    }),
    {},
    sfOnlyFetch
  );
  assert.equal(rSfAbi.status, 200);
  const sfAbiJson = await rSfAbi.json();
  assert.equal(sfAbiJson.result.abi_available, true);
  assert.equal(sfAbiJson.result.abi_source_provider, "sourcify_v2");
  assert.equal(sfAbiJson.result.contract_name, "FiatTokenV2_2");
  assert.equal(sfAbiJson.result.privileged_functions.length, 1);

  console.log("ALL 9 x402-contract-audit TESTS PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
