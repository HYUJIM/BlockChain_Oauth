#!/usr/bin/env node
/**
 * Builds the publishable `@hyujim/blockchain-oauth-sdk` npm package:
 *   1. Compiles `sdk/src/{index,oauthClient,authClient,eip712}.ts` -> `sdk/dist/` (JS + .d.ts)
 *      (explicitly excludes `devKeyring.ts` and `cli.ts` so zero dev private keys are bundled!)
 *   2. Extracts clean ABI JSONs for all 12 contracts -> `sdk/abis/`
 *   3. Verifies zero dev private keys exist anywhere inside `sdk/dist/` or `sdk/abis/`
 */
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const sdkDir = path.join(rootDir, "sdk");
const distDir = path.join(sdkDir, "dist");
const abisDir = path.join(sdkDir, "abis");

const CONTRACTS = [
  ["OAuthScopeRegistry.sol", "OAuthScopeRegistry"],
  ["OAuthClientRegistry.sol", "OAuthClientRegistry"],
  ["OAuthTokenManager.sol", "OAuthTokenManager"],
  ["OAuthAuthorizationServer.sol", "OAuthAuthorizationServer"],
  ["auth/WebAuthnP256Verifier.sol", "WebAuthnP256Verifier"],
  ["auth/OnChainIdentityRegistry.sol", "OnChainIdentityRegistry"],
  ["auth/OnChainSessionManager.sol", "OnChainSessionManager"],
  ["governance/OAuthMultisig.sol", "OAuthMultisig"],
  ["governance/OAuthTimelock.sol", "OAuthTimelock"],
  ["governance/OAuthProxy.sol", "OAuthProxy"],
  ["resource/OAuthResourceGuard.sol", "OAuthResourceGuard"],
  ["resource/SampleResourceVault.sol", "SampleResourceVault"],
  ["w3c/BesuDidVcRegistry.sol", "BesuDidVcRegistry"],
];

// Clean previous outputs
fs.rmSync(distDir, { recursive: true, force: true });
fs.rmSync(abisDir, { recursive: true, force: true });
fs.mkdirSync(abisDir, { recursive: true });

// 1. Compile TypeScript SDK -> sdk/dist/
console.log("[build-sdk] Compiling TypeScript SDK (sdk/tsconfig.build.json)...");
execFileSync(
  process.platform === "win32" ? "npx.cmd" : "npx",
  ["tsc", "-p", path.join(sdkDir, "tsconfig.build.json")],
  { cwd: rootDir, stdio: "inherit" }
);

// 2. Extract clean contract ABIs from Hardhat artifacts
const pkgJson = JSON.parse(fs.readFileSync(path.join(sdkDir, "package.json"), "utf8"));
const abiManifest = {
  package: pkgJson.name,
  version: pkgJson.version,
  solidity: "0.8.28",
  contracts: {},
};

for (const [relPath, name] of CONTRACTS) {
  const artifactPath = path.join(rootDir, "artifacts", "contracts", relPath, `${name}.json`);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`Missing Hardhat artifact: ${artifactPath}. Run 'npm run compile' first.`);
  }
  const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
  const deployedBytes = (artifact.deployedBytecode.length - 2) / 2;
  fs.writeFileSync(
    path.join(abisDir, `${name}.abi.json`),
    JSON.stringify(artifact.abi, null, 2) + "\n",
    "utf8"
  );
  abiManifest.contracts[name] = {
    abiFile: `${name}.abi.json`,
    deployedBytecodeBytes: deployedBytes,
  };
}
fs.writeFileSync(
  path.join(abisDir, "manifest.json"),
  JSON.stringify(abiManifest, null, 2) + "\n",
  "utf8"
);

// 3. Zero-secret invariant check across sdk/dist and sdk/abis
const forbidden = [
  /ac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80/i,
  /59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d/i,
  /devKeyring/i,
];
for (const dir of [distDir, abisDir]) {
  for (const file of fs.readdirSync(dir)) {
    const content = fs.readFileSync(path.join(dir, file), "utf8");
    for (const pat of forbidden) {
      if (pat.test(content)) {
        throw new Error(`Security invariant violated: ${file} matched ${pat}`);
      }
    }
  }
}

console.log(
  `[build-sdk] Built ${pkgJson.name}@${pkgJson.version} cleanly (${CONTRACTS.length} ABIs, zero dev keys).`
);
