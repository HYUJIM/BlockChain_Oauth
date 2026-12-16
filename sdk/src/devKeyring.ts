/**
 * Local-Development-Only Test Keyring.
 * NEVER embedded into deployments/besu-qbft.json or dashboard/deployment.js!
 * Refuses to return keys when DEPLOY_MODE=prod.
 */
import { JsonRpcProvider, Wallet } from "ethers";

const DEV_KEYS: Record<string, string> = {
  deployer:
    process.env.DEPLOYER_PRIVATE_KEY ??
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80",
  alice:
    process.env.TEST_ALICE_KEY ??
    "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d",
  confidentialClient:
    process.env.TEST_CONF_CLIENT_KEY ??
    "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a",
  guardian:
    process.env.TEST_GUARDIAN_KEY ??
    "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6",
  eve:
    process.env.TEST_EVE_KEY ??
    "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a",
  bob:
    process.env.TEST_BOB_KEY ??
    "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba",
};

export type DevAccountName = "deployer" | "alice" | "confidentialClient" | "guardian" | "eve" | "bob";

export function getDevWallet(name: DevAccountName, provider: JsonRpcProvider): Wallet {
  if ((process.env.DEPLOY_MODE ?? "dev").toLowerCase() === "prod") {
    throw new Error(
      `Dev keyring is strictly disabled in DEPLOY_MODE=prod. Provide signer via KMS/HSM or wallet provider.`
    );
  }
  const key = DEV_KEYS[name];
  if (!key) throw new Error(`Unknown dev account: ${name}`);
  return new Wallet(key, provider);
}
