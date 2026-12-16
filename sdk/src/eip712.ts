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
