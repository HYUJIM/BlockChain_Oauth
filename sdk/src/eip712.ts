import { ethers, Signer } from "ethers";

export interface AuthorizeConsentMessage {
  subject: string;
  clientId: string;
  cnfKey: string;
  redirectUri: string;
  codeChallenge: string;
  scopeIds: string[];
  stateHash: string;
  nonce: bigint;
  deadline: bigint;
}

export interface PopAssertionMessage {
  tokenId: string;
  targetResource: string;
  targetSelector: string;
  nonce: bigint;
  deadline: bigint;
}

export interface LoginWithSigMessage {
  identityId: string;
  sessionKey: string;
  domainHash: string;
  deviceLabelHash: string;
  nonce: bigint;
  ttl: bigint;
  deadline: bigint;
}

export interface MfaLoginMessage {
  identityId: string;
  credentialIdHash: string;
  sessionKey: string;
  domainHash: string;
  deviceLabelHash: string;
  nonce: bigint;
  ttl: bigint;
  deadline: bigint;
}

export interface SessionPopAssertionMessage {
  sessionId: string;
  domainHash: string;
  actionHash: string;
  nonce: bigint;
  deadline: bigint;
}

export interface RotateOwnerConsentMessage {
  identityId: string;
  currentOwner: string;
  newOwner: string;
  nonce: bigint;
  deadline: bigint;
}

export const AUTHORIZE_CONSENT_TYPES = {
  AuthorizeConsent: [
    { name: "subject", type: "address" },
    { name: "clientId", type: "bytes32" },
    { name: "cnfKey", type: "address" },
    { name: "redirectUriHash", type: "bytes32" },
    { name: "codeChallenge", type: "bytes32" },
    { name: "scopesHash", type: "bytes32" },
    { name: "stateHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
  ],
};

export const POP_ASSERTION_TYPES = {
  PopAssertion: [
    { name: "tokenId", type: "bytes32" },
    { name: "targetResource", type: "address" },
    { name: "targetSelector", type: "bytes4" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
  ],
};

export const LOGIN_WITH_SIG_TYPES = {
  LoginWithSig: [
    { name: "identityId", type: "bytes32" },
    { name: "sessionKey", type: "address" },
    { name: "domainHash", type: "bytes32" },
    { name: "deviceLabelHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "ttl", type: "uint64" },
    { name: "deadline", type: "uint64" },
  ],
};

export const MFA_LOGIN_TYPES = {
  MfaLogin: [
    { name: "identityId", type: "bytes32" },
    { name: "credentialIdHash", type: "bytes32" },
    { name: "sessionKey", type: "address" },
    { name: "domainHash", type: "bytes32" },
    { name: "deviceLabelHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "ttl", type: "uint64" },
    { name: "deadline", type: "uint64" },
  ],
};

export const SESSION_POP_ASSERTION_TYPES = {
  SessionPopAssertion: [
    { name: "sessionId", type: "bytes32" },
    { name: "domainHash", type: "bytes32" },
    { name: "actionHash", type: "bytes32" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
  ],
};

export const ROTATE_OWNER_CONSENT_TYPES = {
  RotateOwnerConsent: [
    { name: "identityId", type: "bytes32" },
    { name: "currentOwner", type: "address" },
    { name: "newOwner", type: "address" },
    { name: "nonce", type: "uint256" },
    { name: "deadline", type: "uint64" },
  ],
};

export async function signAuthorizeConsent(
  signer: Signer,
  chainId: bigint | number,
  authServerAddress: string,
  msg: AuthorizeConsentMessage
): Promise<string> {
  const domain = {
    name: "OnChainOAuth2",
    version: "1",
    chainId: BigInt(chainId),
    verifyingContract: authServerAddress,
  };
  const value = {
    subject: msg.subject,
    clientId: msg.clientId,
    cnfKey: msg.cnfKey,
    redirectUriHash: ethers.keccak256(ethers.toUtf8Bytes(msg.redirectUri)),
    codeChallenge: msg.codeChallenge,
    scopesHash: ethers.solidityPackedKeccak256(["bytes32[]"], [msg.scopeIds]),
    stateHash: msg.stateHash,
    nonce: msg.nonce,
    deadline: msg.deadline,
  };
  return signer.signTypedData(domain, AUTHORIZE_CONSENT_TYPES, value);
}

export async function signPopAssertion(
  signer: Signer,
  chainId: bigint | number,
  tokenManagerAddress: string,
  pop: PopAssertionMessage
): Promise<string> {
  const domain = {
    name: "OnChainOAuth2TokenManager",
    version: "1",
    chainId: BigInt(chainId),
    verifyingContract: tokenManagerAddress,
  };
  return signer.signTypedData(domain, POP_ASSERTION_TYPES, pop);
}

export async function signLoginWithSig(
  signer: Signer,
  chainId: bigint | number,
  sessionManagerAddress: string,
  msg: LoginWithSigMessage
): Promise<string> {
  const domain = {
    name: "OnChainSessionManager",
    version: "1.0.0",
    chainId: BigInt(chainId),
    verifyingContract: sessionManagerAddress,
  };
  return signer.signTypedData(domain, LOGIN_WITH_SIG_TYPES, msg);
}

export function hashMfaLoginDigest(
  chainId: bigint | number,
  sessionManagerAddress: string,
  msg: MfaLoginMessage
): string {
  const domain = {
    name: "OnChainSessionManager",
    version: "1.0.0",
    chainId: BigInt(chainId),
    verifyingContract: sessionManagerAddress,
  };
  return ethers.TypedDataEncoder.hash(domain, MFA_LOGIN_TYPES, msg);
}

export async function signMfaLoginWalletFactor(
  signer: Signer,
  chainId: bigint | number,
  sessionManagerAddress: string,
  msg: MfaLoginMessage
): Promise<string> {
  const domain = {
    name: "OnChainSessionManager",
    version: "1.0.0",
    chainId: BigInt(chainId),
    verifyingContract: sessionManagerAddress,
  };
  return signer.signTypedData(domain, MFA_LOGIN_TYPES, msg);
}

export async function signSessionPopAssertion(
  signer: Signer,
  chainId: bigint | number,
  sessionManagerAddress: string,
  pop: SessionPopAssertionMessage
): Promise<string> {
  const domain = {
    name: "OnChainSessionManager",
    version: "1.0.0",
    chainId: BigInt(chainId),
    verifyingContract: sessionManagerAddress,
  };
  return signer.signTypedData(domain, SESSION_POP_ASSERTION_TYPES, pop);
}

export async function signRotateOwnerConsent(
  newOwnerSigner: Signer,
  chainId: bigint | number,
  identityRegistryAddress: string,
  msg: RotateOwnerConsentMessage
): Promise<string> {
  const domain = {
    name: "OnChainIdentityRegistry",
    version: "1.0.0",
    chainId: BigInt(chainId),
    verifyingContract: identityRegistryAddress,
  };
  return newOwnerSigner.signTypedData(domain, ROTATE_OWNER_CONSENT_TYPES, msg);
}
