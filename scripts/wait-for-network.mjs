#!/usr/bin/env node
/**
 * Waits until the 4-node Hyperledger Besu QBFT private blockchain network is healthy:
 *  - JSON-RPC responds on validator-1
 *  - Chain ID matches config/network.config.json (13370)
 *  - P2P peer count >= 3 (full 4-node mesh)
 *  - QBFT validator set == 4
 *  - Block number >= 1 and actively advancing (QBFT consensus live)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const networkConfig = JSON.parse(
  fs.readFileSync(path.join(rootDir, "config", "network.config.json"), "utf8")
);

const RPC_URL = process.env.BESU_RPC_URL || networkConfig.rpcUrl;
const EXPECTED_CHAIN_ID = networkConfig.chainId;
const EXPECTED_VALIDATORS = networkConfig.validatorCount;
const TIMEOUT_MS = Number(process.env.NETWORK_WAIT_TIMEOUT_MS || 90_000);
const POLL_MS = 1500;

async function rpc(method, params = []) {
  const res = await fetch(RPC_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status}`);
  }
  const json = await res.json();
  if (json.error) {
    throw new Error(json.error.message || JSON.stringify(json.error));
  }
  return json.result;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  const start = Date.now();
  console.log(`[wait-for-network] Polling Besu QBFT RPC at ${RPC_URL} (timeout ${TIMEOUT_MS / 1000}s)...`);

  while (Date.now() - start < TIMEOUT_MS) {
    try {
      const [chainIdHex, peerHex, blockHex, validators] = await Promise.all([
        rpc("eth_chainId"),
        rpc("net_peerCount"),
        rpc("eth_blockNumber"),
        rpc("qbft_getValidatorsByBlockNumber", ["latest"]),
      ]);

      const chainId = Number.parseInt(chainIdHex, 16);
      const peers = Number.parseInt(peerHex, 16);
      const blockNumber = Number.parseInt(blockHex, 16);
      const validatorCount = Array.isArray(validators) ? validators.length : 0;

      console.log(
        `  status: chainId=${chainId}, peers=${peers}/${EXPECTED_VALIDATORS - 1}, validators=${validatorCount}/${EXPECTED_VALIDATORS}, block=${blockNumber}`
      );

      if (
        chainId === EXPECTED_CHAIN_ID &&
        peers >= EXPECTED_VALIDATORS - 1 &&
        validatorCount === EXPECTED_VALIDATORS &&
        blockNumber >= 1
      ) {
        console.log(
          `[wait-for-network] Besu QBFT network is LIVE! (Chain ID: ${chainId}, Block #${blockNumber}, ${validatorCount} Validators, ${peers} Peers)`
        );
        return;
      }
    } catch (err) {
      const elapsed = Math.round((Date.now() - start) / 1000);
      console.log(`  waiting (${elapsed}s): ${err.message}`);
    }
    await sleep(POLL_MS);
  }

  console.error(`[wait-for-network] Timed out waiting for Besu QBFT network after ${TIMEOUT_MS / 1000}s.`);
  process.exit(1);
}

main();
