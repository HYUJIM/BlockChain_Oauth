import fs from "node:fs";
import path from "node:path";
import { ethers } from "hardhat";
import { Log } from "ethers";
import networkConfig from "../config/network.config.json";

const GRANT_AUTH_CODE = 1 << 0;
const GRANT_CLIENT_CREDENTIALS = 1 << 1;
const GRANT_REFRESH_TOKEN = 1 << 2;
const GRANT_DEVICE_CODE = 1 << 3;
const ALL_GRANTS =
  GRANT_AUTH_CODE | GRANT_CLIENT_CREDENTIALS | GRANT_REFRESH_TOKEN | GRANT_DEVICE_CODE;

const CLIENT_TYPE_CONFIDENTIAL = 0;
const CLIENT_TYPE_PUBLIC = 1;

const DEPLOY_MODE = (process.env.DEPLOY_MODE ?? "dev").toLowerCase();
const OPEN_REGISTRATION = process.env.OPEN_REGISTRATION === "true"; // Production default: false!
const OPEN_IDENTITY_REGISTRATION = process.env.OPEN_IDENTITY_REGISTRATION
  ? process.env.OPEN_IDENTITY_REGISTRATION === "true"
  : DEPLOY_MODE === "dev"; // Production default: false (blocks zero-gas handle squatting)!
const REQUIRE_ACCREDITED_ISSUER = process.env.REQUIRE_ACCREDITED_ISSUER
  ? process.env.REQUIRE_ACCREDITED_ISSUER === "true"
  : DEPLOY_MODE === "prod"; // DEEP-SEC-2: Production default true (blocks zero-gas VC/StatusList bloat)!
const TIMELOCK_MIN_DELAY = BigInt(
  process.env.TIMELOCK_MIN_DELAY ?? (DEPLOY_MODE === "prod" ? "86400" : "60")
);
const MIN_RECOVERY_DELAY = BigInt(
  process.env.MIN_RECOVERY_DELAY ?? (DEPLOY_MODE === "prod" ? "86400" : "60")
);
const DEFAULT_SESSION_TTL = BigInt(process.env.DEFAULT_SESSION_TTL ?? "3600");
const MULTISIG_THRESHOLD = BigInt(process.env.MULTISIG_THRESHOLD ?? "2");

// Default local dev governance addresses (overridden via env in production!)
const DEFAULT_DEV_MULTISIG_OWNERS = [
  "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
  "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
  "0x9965507D1a55bcC2695C58ba16FB37d819B0A4dc",
];
const DEFAULT_DEV_GUARDIAN = "0x90F79bf6EB2c4f870365E785982E1f101E93b906";
const DEFAULT_DEV_CONF_CLIENT_KEY = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC";
const DEFAULT_DEV_ALICE_KEY =
  "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d";

const DEFAULT_SCOPES = [
  { name: "openid", description: "Authenticate pseudonymous user subject (OIDC)" },
  { name: "profile:read", description: "Read encrypted profile commitment & URI pointer" },
  { name: "vault:read", description: "Read encrypted vault entries" },
  { name: "vault:write", description: "Append encrypted vault entries" },
  { name: "offline_access", description: "Allow issuing rotatable single-use Refresh Tokens" },
  { name: "service:metrics", description: "Record machine-to-machine (M2M) telemetry metrics" },
];

const DEFAULT_REDIRECT_URI = process.env.DEFAULT_REDIRECT_URI ?? "https://dapp.local/oauth/callback";

function scopeId(name: string): string {
  return ethers.keccak256(ethers.toUtf8Bytes(name));
}

function readArtifactAbi(contractRelativePath: string, contractName: string): unknown[] {
  const artifactPath = path.join(
    __dirname,
    "..",
    "artifacts",
    "contracts",
    contractRelativePath,
    `${contractName}.json`
  );
  return JSON.parse(fs.readFileSync(artifactPath, "utf8")).abi;
}

async function isAlreadyDeployed(manifestPath: string): Promise<boolean> {
  if (process.env.FORCE_DEPLOY === "true") return false;
  if (!fs.existsSync(manifestPath)) return false;

  try {
    const existing = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const addrs = [
      existing?.contracts?.OAuthAuthorizationServer,
      existing?.contracts?.OAuthTokenManager,
      existing?.contracts?.SampleResourceVault,
      existing?.contracts?.OnChainIdentityRegistry,
      existing?.contracts?.OnChainSessionManager,
      existing?.contracts?.BesuDidVcRegistry,
      existing?.governance?.OAuthTimelock,
      existing?.governance?.OAuthMultisig,
    ];
    if (addrs.some((a) => !a)) return false;
    const codes = await Promise.all(addrs.map((a) => ethers.provider.getCode(a)));
    return codes.every((c) => c !== "0x");
  } catch {
    return false;
  }
}

async function deployUupsProxy(
  contractName: string,
  initArgs: unknown[],
  txOpts: { gasPrice: bigint }
): Promise<{ proxyAddress: string; implementationAddress: string }> {
  const Factory = await ethers.getContractFactory(contractName);
  const impl = await Factory.deploy(txOpts);
  await impl.waitForDeployment();
  const implementationAddress = await impl.getAddress();

  const initData = Factory.interface.encodeFunctionData("initialize", initArgs);
  const ProxyFactory = await ethers.getContractFactory("OAuthProxy");
  const proxy = await ProxyFactory.deploy(implementationAddress, initData, txOpts);
  await proxy.waitForDeployment();
  const proxyAddress = await proxy.getAddress();

  return { proxyAddress, implementationAddress };
}

async function main() {
  const rootDir = path.resolve(__dirname, "..");
  const deploymentsDir = path.join(rootDir, "deployments");
  const dashboardDir = path.join(rootDir, "dashboard");
  const manifestPath = path.join(deploymentsDir, "besu-qbft.json");

  fs.mkdirSync(deploymentsDir, { recursive: true });
  fs.mkdirSync(dashboardDir, { recursive: true });

  const net = await ethers.provider.getNetwork();
  console.log(`\n[deploy-oauth] Connected to Chain ID ${net.chainId} (mode=${DEPLOY_MODE})`);

  if (await isAlreadyDeployed(manifestPath)) {
    const existing = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    console.log(
      `[deploy-oauth] Existing production OAuth 2.0 UUPS deployment verified live at ${existing.contracts.OAuthAuthorizationServer} (skipping re-deploy; set FORCE_DEPLOY=true to redeploy).`
    );
    fs.writeFileSync(
      path.join(dashboardDir, "deployment.js"),
      `window.__OAUTH_DEPLOYMENT__ = ${JSON.stringify(existing, null, 2)};\n`,
      "utf8"
    );
    return;
  }

  const multisigOwners = process.env.MULTISIG_OWNERS
    ? process.env.MULTISIG_OWNERS.split(",").map((s) => s.trim()).filter(Boolean)
    : DEPLOY_MODE === "prod"
      ? (() => {
          throw new Error("MULTISIG_OWNERS env var is required when DEPLOY_MODE=prod");
        })()
      : DEFAULT_DEV_MULTISIG_OWNERS;

  const guardianAddress =
    process.env.GUARDIAN_ADDRESS ??
    (DEPLOY_MODE === "prod"
      ? (() => {
          throw new Error("GUARDIAN_ADDRESS env var is required when DEPLOY_MODE=prod");
        })()
      : DEFAULT_DEV_GUARDIAN);

  const [deployer] = await ethers.getSigners();
  const txOpts = { gasPrice: 0n };

  console.log(`[deploy-oauth] Bootstrap deployer: ${deployer.address}`);
  console.log(`  - Governance Multisig: ${MULTISIG_THRESHOLD}-of-${multisigOwners.length} (${multisigOwners.join(", ")})`);
  console.log(`  - Timelock Min Delay:  ${TIMELOCK_MIN_DELAY}s`);
  console.log(`  - Emergency Guardian:  ${guardianAddress}`);
  console.log(`  - Open Registration:   ${OPEN_REGISTRATION}`);

  // 1. Governance Layer: OAuthMultisig + Self-Administered OAuthTimelock
  const MultisigFactory = await ethers.getContractFactory("OAuthMultisig");
  const multisig = await MultisigFactory.deploy(multisigOwners, MULTISIG_THRESHOLD, txOpts);
  await multisig.waitForDeployment();
  const multisigAddr = await multisig.getAddress();
  console.log(`  [Gov 1/2] OAuthMultisig:            ${multisigAddr}`);

  const TimelockFactory = await ethers.getContractFactory("OAuthTimelock");
  const timelock = await TimelockFactory.deploy(
    TIMELOCK_MIN_DELAY,
    [multisigAddr],
    [multisigAddr],
    ethers.ZeroAddress, // Self-administered: ZERO EOA admin backdoor!
    txOpts
  );
  await timelock.waitForDeployment();
  const timelockAddr = await timelock.getAddress();
  console.log(`  [Gov 2/2] OAuthTimelock:            ${timelockAddr}`);

  // 2. UUPS Upgradeable Core OAuth 2.0 Proxies
  const srProxy = await deployUupsProxy("OAuthScopeRegistry", [deployer.address], txOpts);
  const scopeRegistry = await ethers.getContractAt("OAuthScopeRegistry", srProxy.proxyAddress);
  console.log(`  [Core 1/7] OAuthScopeRegistry:      ${srProxy.proxyAddress} (impl ${srProxy.implementationAddress})`);

  const crProxy = await deployUupsProxy(
    "OAuthClientRegistry",
    [deployer.address, guardianAddress, srProxy.proxyAddress, OPEN_REGISTRATION],
    txOpts
  );
  const clientRegistry = await ethers.getContractAt("OAuthClientRegistry", crProxy.proxyAddress);
  console.log(`  [Core 2/7] OAuthClientRegistry:     ${crProxy.proxyAddress} (impl ${crProxy.implementationAddress})`);

  const tmProxy = await deployUupsProxy(
    "OAuthTokenManager",
    [deployer.address, guardianAddress, crProxy.proxyAddress, srProxy.proxyAddress],
    txOpts
  );
  const tokenManager = await ethers.getContractAt("OAuthTokenManager", tmProxy.proxyAddress);
  console.log(`  [Core 3/7] OAuthTokenManager:       ${tmProxy.proxyAddress} (impl ${tmProxy.implementationAddress})`);

  const asProxy = await deployUupsProxy(
    "OAuthAuthorizationServer",
    [
      deployer.address,
      guardianAddress,
      srProxy.proxyAddress,
      crProxy.proxyAddress,
      tmProxy.proxyAddress,
      networkConfig.oauth.authCodeTtlSeconds,
      networkConfig.oauth.accessTokenTtlSeconds,
      networkConfig.oauth.refreshTokenTtlSeconds,
      networkConfig.oauth.deviceCodeTtlSeconds,
      networkConfig.oauth.devicePollIntervalSeconds,
    ],
    txOpts
  );
  const authServer = await ethers.getContractAt("OAuthAuthorizationServer", asProxy.proxyAddress);
  console.log(`  [Core 4/7] OAuthAuthorizationServer:${asProxy.proxyAddress} (impl ${asProxy.implementationAddress})`);

  // Wire AUTHORIZATION_SERVER_ROLE
  const authServerRole = await tokenManager.AUTHORIZATION_SERVER_ROLE();
  await (await tokenManager.grantRole(authServerRole, asProxy.proxyAddress, txOpts)).wait();
  console.log(`  -> Wired AUTHORIZATION_SERVER_ROLE on OAuthTokenManager`);

  // 3. Privacy-Preserving Resource Vault
  const VaultFactory = await ethers.getContractFactory("SampleResourceVault");
  const vault = await VaultFactory.deploy(tmProxy.proxyAddress, txOpts);
  await vault.waitForDeployment();
  const vaultAddr = await vault.getAddress();
  console.log(`  [Core 5/7] SampleResourceVault:     ${vaultAddr}`);

  // 3B. On-Chain Blockchain Login, Passkey/WebAuthn (P-256), Social Recovery & OIDC Layer (UUPS)
  const VerifierFactory = await ethers.getContractFactory("WebAuthnP256Verifier");
  const webAuthnVerifier = await VerifierFactory.deploy(txOpts);
  await webAuthnVerifier.waitForDeployment();
  const webAuthnVerifierAddr = await webAuthnVerifier.getAddress();
  console.log(`  [Auth Verifier] WebAuthnP256Verifier: ${webAuthnVerifierAddr}`);

  const idProxy = await deployUupsProxy(
    "OnChainIdentityRegistry",
    [deployer.address, guardianAddress, webAuthnVerifierAddr, MIN_RECOVERY_DELAY, OPEN_IDENTITY_REGISTRATION],
    txOpts
  );
  const identityRegistry = await ethers.getContractAt("OnChainIdentityRegistry", idProxy.proxyAddress);
  console.log(`  [Core 6/7] OnChainIdentityRegistry: ${idProxy.proxyAddress} (impl ${idProxy.implementationAddress}, openReg=${OPEN_IDENTITY_REGISTRATION})`);

  const smProxy = await deployUupsProxy(
    "OnChainSessionManager",
    [deployer.address, guardianAddress, idProxy.proxyAddress, tmProxy.proxyAddress, DEFAULT_SESSION_TTL],
    txOpts
  );
  const sessionManager = await ethers.getContractAt("OnChainSessionManager", smProxy.proxyAddress);
  console.log(`  [Core 7/7] OnChainSessionManager:   ${smProxy.proxyAddress} (impl ${smProxy.implementationAddress})`);

  // Wire bidirectional session wipe hook + cross-layer OAuth TokenManager & AuthServer identity freeze/deactivation kill-switch
  await (await identityRegistry.setSessionManager(smProxy.proxyAddress, txOpts)).wait();
  await (await tokenManager.setIdentityRegistry(idProxy.proxyAddress, txOpts)).wait();
  await (await authServer.setIdentityRegistry(idProxy.proxyAddress, txOpts)).wait();
  console.log(`  -> Wired OnChainSessionManager + OAuthTokenManager + OAuthAuthorizationServer <-> OnChainIdentityRegistry kill-switch`);

  // 3C. W3C DID Core v1.0, VCDM v2.0 Zero-PII Anchor, Bitstring Status List v1.0 & Trusted Issuer Registry (UUPS)
  const didVcProxy = await deployUupsProxy(
    "BesuDidVcRegistry",
    [deployer.address, guardianAddress, idProxy.proxyAddress],
    txOpts
  );
  const didVcRegistry = await ethers.getContractAt("BesuDidVcRegistry", didVcProxy.proxyAddress);
  if (REQUIRE_ACCREDITED_ISSUER) {
    await (await didVcRegistry.setAnchoringPolicy(true, txOpts)).wait();
  }
  console.log(
    `  [Core 8/8] BesuDidVcRegistry:       ${didVcProxy.proxyAddress} (impl ${didVcProxy.implementationAddress}, requireAccreditedIssuer=${REQUIRE_ACCREDITED_ISSUER})`
  );

  // 4. Seed canonical OAuth 2.0 scopes
  console.log(`[deploy-oauth] Seeding ${DEFAULT_SCOPES.length} canonical OAuth 2.0 scopes...`);
  const seededScopes: Record<string, { name: string; scopeId: string; description: string }> = {};
  for (const s of DEFAULT_SCOPES) {
    await (await scopeRegistry.registerScope(s.name, s.description, txOpts)).wait();
    seededScopes[s.name] = { name: s.name, scopeId: scopeId(s.name), description: s.description };
  }

  // 5. Register initial vetted clients (because openRegistration=false, deployer registers before handoff)
  const clientsSummary: Record<string, unknown> = {};
  if (DEPLOY_MODE === "dev" || process.env.SEED_DEFAULT_CLIENTS === "true") {
    console.log(`[deploy-oauth] Registering vetted OAuth 2.0 Clients (openRegistration=${OPEN_REGISTRATION})...`);
    const allScopeIds = DEFAULT_SCOPES.map((s) => scopeId(s.name));
    const userScopeIds = ["openid", "profile:read", "vault:read", "vault:write", "offline_access"].map(scopeId);
    const confAuthKey = process.env.CONFIDENTIAL_CLIENT_AUTH_KEY ?? DEFAULT_DEV_CONF_CLIENT_KEY;

    const confTx = await clientRegistry.registerClient(
      {
        name: "Confidential Web & M2M App",
        authKey: confAuthKey,
        clientType: CLIENT_TYPE_CONFIDENTIAL,
        allowedGrants: ALL_GRANTS,
        redirectUris: [DEFAULT_REDIRECT_URI],
        allowedScopeIds: allScopeIds,
      },
      txOpts
    );
    const confRc = await confTx.wait();
    const confClientId: string = confRc!.logs
      .map((l: Log) => {
        try {
          return clientRegistry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "ClientRegistered")!.args.clientId;
    console.log(`  -> Confidential Client ID:          ${confClientId}`);

    const pubTx = await clientRegistry.registerClient(
      {
        name: "Public SPA / CLI / IoT Device Client",
        authKey: ethers.ZeroAddress,
        clientType: CLIENT_TYPE_PUBLIC,
        allowedGrants: GRANT_AUTH_CODE | GRANT_REFRESH_TOKEN | GRANT_DEVICE_CODE,
        redirectUris: [DEFAULT_REDIRECT_URI],
        allowedScopeIds: userScopeIds,
      },
      txOpts
    );
    const pubRc = await pubTx.wait();
    const publicClientId: string = pubRc!.logs
      .map((l: Log) => {
        try {
          return clientRegistry.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .find((e) => e?.name === "ClientRegistered")!.args.clientId;
    console.log(`  -> Public/Device Client ID:         ${publicClientId}`);

    clientsSummary.confidential = {
      clientId: confClientId,
      name: "Confidential Web & M2M App",
      clientType: "CONFIDENTIAL",
      authKey: confAuthKey,
      redirectUri: DEFAULT_REDIRECT_URI,
    };
    clientsSummary.publicDevice = {
      clientId: publicClientId,
      name: "Public SPA / CLI / IoT Device Client",
      clientType: "PUBLIC",
      redirectUri: DEFAULT_REDIRECT_URI,
    };
  }

  // 6. Seed encrypted (zero-PII) sample commitment & on-chain identity for Alice in dev mode
  if (DEPLOY_MODE === "dev") {
    console.log(`[deploy-oauth] Seeding Alice's encrypted (zero-PII) vault commitment & on-chain identity...`);
    const aliceWallet = new ethers.Wallet(DEFAULT_DEV_ALICE_KEY, ethers.provider);
    const profileHash = ethers.keccak256(ethers.toUtf8Bytes("alice-encrypted-profile-v1"));
    const profileUri = "ipfs://bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
    await (
      await vault
        .connect(aliceWallet)
        .setProfileCommitment(profileHash, profileUri, txOpts)
    ).wait();
    const entryHash = ethers.keccak256(ethers.toUtf8Bytes("alice-genesis-ciphertext-v1"));
    await (
      await vault
        .connect(aliceWallet)
        .addOwnEncryptedEntry(entryHash, ethers.toUtf8Bytes("aes256gcm:v1:genesis-encrypted-payload"), txOpts)
    ).wait();
    await (
      await identityRegistry
        .connect(aliceWallet)
        .registerIdentity("alice", profileHash, profileUri, txOpts)
    ).wait();
    // Accredit Alice as a dev W3C Trusted Issuer & create default Bitstring Status List (16,384 bits = 2 KB)
    await (
      await didVcRegistry.setTrustedIssuer(
        aliceWallet.address,
        true,
        "Besu Consortium Dev Issuer (Alice)",
        "https://oauth.besu.local/.well-known/openid-configuration",
        txOpts
      )
    ).wait();
    const defaultStatusListId = ethers.keccak256(ethers.toUtf8Bytes("besu-dev-revocation-list-v1"));
    await (
      await didVcRegistry.connect(aliceWallet).createStatusList(defaultStatusListId, 0, 16384, txOpts)
    ).wait();
    await (
      await didVcRegistry
        .connect(aliceWallet)
        .setServiceEndpoint(
          ethers.keccak256(ethers.toUtf8Bytes("didcomm")),
          "DIDCommMessaging",
          "https://oauth.besu.local/didcomm",
          txOpts
        )
    ).wait();
    console.log(`  -> Registered dev on-chain identity 'alice' + W3C Trusted Issuer + Bitstring Status List (${aliceWallet.address})`);
  }

  // 7. CRITICAL SECURITY HANDOFF: Transfer ALL Admin & Upgrader roles to OAuthTimelock & RENOUNCE deployer EOA!
  console.log(`[deploy-oauth] Handing off ALL admin/upgrader roles to OAuthTimelock & renouncing deployer EOA...`);
  const DEFAULT_ADMIN = await scopeRegistry.DEFAULT_ADMIN_ROLE();
  const UPGRADER = await scopeRegistry.UPGRADER_ROLE();

  for (const [label, contract, extraRoles] of [
    ["OAuthScopeRegistry", scopeRegistry, [await scopeRegistry.SCOPE_ADMIN_ROLE()]],
    ["OAuthClientRegistry", clientRegistry, [await clientRegistry.CLIENT_ADMIN_ROLE()]],
    ["OAuthTokenManager", tokenManager, [await tokenManager.REVOKER_ROLE()]],
    ["OAuthAuthorizationServer", authServer, [await authServer.SERVER_ADMIN_ROLE()]],
    ["OnChainIdentityRegistry", identityRegistry, [await identityRegistry.IDENTITY_ADMIN_ROLE()]],
    ["OnChainSessionManager", sessionManager, [await sessionManager.SESSION_ADMIN_ROLE()]],
    ["BesuDidVcRegistry", didVcRegistry, [await didVcRegistry.DID_ADMIN_ROLE()]],
  ] as const) {
    await (await contract.grantRole(DEFAULT_ADMIN, timelockAddr, txOpts)).wait();
    await (await contract.grantRole(UPGRADER, timelockAddr, txOpts)).wait();
    for (const role of extraRoles) {
      await (await contract.grantRole(role, timelockAddr, txOpts)).wait();
      await (await contract.renounceRole(role, deployer.address, txOpts)).wait();
    }
    await (await contract.renounceRole(UPGRADER, deployer.address, txOpts)).wait();
    await (await contract.renounceRole(DEFAULT_ADMIN, deployer.address, txOpts)).wait();
    console.log(`  -> ${label}: Admin/Upgrader transferred to Timelock; deployer EOA renounced.`);
  }

  let validators: unknown[] = [];
  const validatorsPath = path.join(rootDir, "network", "validators.json");
  if (fs.existsSync(validatorsPath)) {
    validators = JSON.parse(fs.readFileSync(validatorsPath, "utf8"));
  }
  let effectiveBlockPeriod = networkConfig.blockPeriodSeconds;
  const genesisPath = path.join(rootDir, "network", "genesis.json");
  if (fs.existsSync(genesisPath)) {
    try {
      const genesisObj = JSON.parse(fs.readFileSync(genesisPath, "utf8"));
      if (typeof genesisObj?.config?.qbft?.blockperiodseconds === "number") {
        effectiveBlockPeriod = genesisObj.config.qbft.blockperiodseconds;
      }
    } catch {
      // fallback to networkConfig.blockPeriodSeconds
    }
  }

  // SECURITY INVARIANT: ZERO private keys are ever emitted to deployments/ or dashboard/!
  const manifest = {
    deployedAt: new Date().toISOString(),
    deployMode: DEPLOY_MODE,
    securityProfile: {
      upgradeablePattern: "ERC-1967 UUPS",
      governance: `${MULTISIG_THRESHOLD}-of-${multisigOwners.length} Multisig + Timelock (${TIMELOCK_MIN_DELAY}s delay)`,
      deployerAdminRenounced: true,
      openRegistration: OPEN_REGISTRATION,
      openIdentityRegistration: OPEN_IDENTITY_REGISTRATION,
      requireAccreditedIssuerForAnchoring: REQUIRE_ACCREDITED_ISSUER,
      p2pNodePermissioning: true,
      rpcAdminApiDisabled: true,
      zeroPiiOnChain: true,
      privateKeysEmbedded: false,
      blockchainAuthLayer: "SIWE/EIP-712 + WebAuthn Passkey (P-256) + Dual-Factor MFA + Social Recovery + OIDC",
    },
    network: {
      name: networkConfig.networkName,
      chainId: Number(net.chainId),
      rpcUrl: networkConfig.rpcUrl,
      wsUrl: networkConfig.wsUrl,
      blockPeriodSeconds: effectiveBlockPeriod,
      consensus: "QBFT",
      zeroGas: true,
    },
    validators,
    governance: {
      OAuthMultisig: multisigAddr,
      OAuthTimelock: timelockAddr,
      multisigOwners,
      multisigThreshold: Number(MULTISIG_THRESHOLD),
      timelockMinDelaySeconds: Number(TIMELOCK_MIN_DELAY),
      guardianAddress,
    },
    contracts: {
      OAuthScopeRegistry: srProxy.proxyAddress,
      OAuthClientRegistry: crProxy.proxyAddress,
      OAuthTokenManager: tmProxy.proxyAddress,
      OAuthAuthorizationServer: asProxy.proxyAddress,
      SampleResourceVault: vaultAddr,
      WebAuthnP256Verifier: webAuthnVerifierAddr,
      OnChainIdentityRegistry: idProxy.proxyAddress,
      OnChainSessionManager: smProxy.proxyAddress,
      BesuDidVcRegistry: didVcProxy.proxyAddress,
    },
    implementations: {
      OAuthScopeRegistry: srProxy.implementationAddress,
      OAuthClientRegistry: crProxy.implementationAddress,
      OAuthTokenManager: tmProxy.implementationAddress,
      OAuthAuthorizationServer: asProxy.implementationAddress,
      OnChainIdentityRegistry: idProxy.implementationAddress,
      OnChainSessionManager: smProxy.implementationAddress,
      BesuDidVcRegistry: didVcProxy.implementationAddress,
    },
    abis: {
      OAuthMultisig: readArtifactAbi("governance/OAuthMultisig.sol", "OAuthMultisig"),
      OAuthTimelock: readArtifactAbi("governance/OAuthTimelock.sol", "OAuthTimelock"),
      OAuthScopeRegistry: readArtifactAbi("OAuthScopeRegistry.sol", "OAuthScopeRegistry"),
      OAuthClientRegistry: readArtifactAbi("OAuthClientRegistry.sol", "OAuthClientRegistry"),
      OAuthTokenManager: readArtifactAbi("OAuthTokenManager.sol", "OAuthTokenManager"),
      OAuthAuthorizationServer: readArtifactAbi("OAuthAuthorizationServer.sol", "OAuthAuthorizationServer"),
      SampleResourceVault: readArtifactAbi("resource/SampleResourceVault.sol", "SampleResourceVault"),
      OnChainIdentityRegistry: readArtifactAbi("auth/OnChainIdentityRegistry.sol", "OnChainIdentityRegistry"),
      OnChainSessionManager: readArtifactAbi("auth/OnChainSessionManager.sol", "OnChainSessionManager"),
      BesuDidVcRegistry: readArtifactAbi("w3c/BesuDidVcRegistry.sol", "BesuDidVcRegistry"),
    },
    scopes: seededScopes,
    clients: clientsSummary,
  };

  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");
  fs.writeFileSync(
    path.join(dashboardDir, "deployment.js"),
    `window.__OAUTH_DEPLOYMENT__ = ${JSON.stringify(manifest, null, 2)};\n`,
    "utf8"
  );

  console.log(`\n[deploy-oauth] Production-hardened deployment complete (ZERO private keys in manifest)!`);
  console.log(`  - Manifest:  ${manifestPath}`);
  console.log(`  - Dashboard: ${path.join(dashboardDir, "deployment.js")}\n`);
}

main().catch((err) => {
  console.error("[deploy-oauth] Deployment failed:", err);
  process.exit(1);
});
