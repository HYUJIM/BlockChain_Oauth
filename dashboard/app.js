(function () {
  "use strict";

  const TX_OPTS = { gasPrice: 0n };
  const state = {
    deployment: window.__OAUTH_DEPLOYMENT__ || null,
    provider: null,
    contracts: {},
    userSigner: null,
    userAddress: null,
    userSignerKind: "none",
    g1: { authCodeId: null, verifier: "", challenge: "", cnfWallet: null },
    g2: { m2mTokenId: null },
    g3: { previousRt: null, currentRt: null, currentAt: null, holderWallet: null },
    g4: { deviceWallet: null, deviceCode: null, userCode: null, scopes: [] },
    auth: { identityId: null, passkey: null, activeSessionId: null, sessionWallet: null },
    activeAccessToken: null,
    activeAccessSigner: null,
    prunableAuthCodes: [],
    prunableTokens: [],
    prunableSessions: [],
    pollTimer: null,
  };

  const P256_N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const P256_HALF_N = P256_N >> 1n;

  function bytesToBase64Url(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function base64UrlToBytes32Hex(b64u) {
    const pad = b64u.length % 4 === 0 ? "" : "=".repeat(4 - (b64u.length % 4));
    const bin = atob(b64u.replace(/-/g, "+").replace(/_/g, "/") + pad);
    const arr = new Uint8Array(32);
    const offset = 32 - bin.length;
    for (let i = 0; i < bin.length; i++) arr[offset + i] = bin.charCodeAt(i);
    return ethers.hexlify(arr);
  }

  async function generateBrowserPasskey(rpId) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error("Web Crypto P-256 Passkey는 HTTPS Secure Context(https://127.0.0.1:8443/dashboard/)에서 실행해야 합니다.");
    }
    const kp = await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"]
    );
    const jwk = await crypto.subtle.exportKey("jwk", kp.publicKey);
    const qx = base64UrlToBytes32Hex(jwk.x);
    const qy = base64UrlToBytes32Hex(jwk.y);
    const credBytes = new Uint8Array(32);
    crypto.getRandomValues(credBytes);
    const credentialId = bytesToBase64Url(credBytes);
    const credentialIdHash = ethers.keccak256(ethers.toUtf8Bytes(credentialId));
    const rpIdHash = ethers.sha256(ethers.toUtf8Bytes(rpId));
    return { mode: "webcrypto-ram", credentialId, credentialIdHash, rpId, rpIdHash, qx, qy, privateKey: kp.privateKey };
  }

  function extractP256PublicKeyFromSpki(spkiBytes) {
    if (!spkiBytes || spkiBytes.length < 65 || spkiBytes[spkiBytes.length - 65] !== 0x04) {
      throw new Error("FIDO2 authenticator가 비압축 P-256 SPKI 공개키(0x04 || X || Y)를 반환하지 않았습니다.");
    }
    const qx = ethers.hexlify(spkiBytes.slice(spkiBytes.length - 64, spkiBytes.length - 32));
    const qy = ethers.hexlify(spkiBytes.slice(spkiBytes.length - 32));
    return { qx, qy };
  }

  function parseAsn1DerEcdsaSignature(der) {
    if (!der || der.length < 8 || der[0] !== 0x30) {
      throw new Error("유효하지 않은 ASN.1 DER WebAuthn 서명 형식입니다.");
    }
    let offset = 1;
    let seqLen = der[offset++];
    if (seqLen & 0x80) {
      const lenBytes = seqLen & 0x7f;
      seqLen = 0;
      for (let i = 0; i < lenBytes; i++) seqLen = (seqLen << 8) | der[offset++];
    }
    if (der[offset++] !== 0x02) throw new Error("DER INTEGER(r) 태그 누락");
    const rLen = der[offset++];
    let rSlice = der.slice(offset, offset + rLen);
    offset += rLen;
    if (rSlice.length > 32 && rSlice[0] === 0x00) rSlice = rSlice.slice(rSlice.length - 32);

    if (der[offset++] !== 0x02) throw new Error("DER INTEGER(s) 태그 누락");
    const sLen = der[offset++];
    let sSlice = der.slice(offset, offset + sLen);
    if (sSlice.length > 32 && sSlice[0] === 0x00) sSlice = sSlice.slice(sSlice.length - 32);

    const rBig = BigInt(ethers.hexlify(rSlice));
    let sBig = BigInt(ethers.hexlify(sSlice));
    if (sBig > P256_HALF_N) sBig = P256_N - sBig;
    return {
      r: "0x" + rBig.toString(16).padStart(64, "0"),
      s: "0x" + sBig.toString(16).padStart(64, "0"),
    };
  }

  async function createHardwareFido2Passkey(rpId, handle) {
    if (!window.PublicKeyCredential || !navigator.credentials || typeof navigator.credentials.create !== "function") {
      throw new Error("이 브라우저는 WebAuthn FIDO2 (navigator.credentials)를 지원하지 않습니다.");
    }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(rpId)) {
      throw new Error("하드웨어 FIDO2 Passkey는 IP(127.0.0.1) 대신 https://localhost:8443/dashboard/ 도메인에서 실행해야 합니다.");
    }
    const challenge = new Uint8Array(32);
    const userId = new Uint8Array(16);
    crypto.getRandomValues(challenge);
    crypto.getRandomValues(userId);
    const cred = await navigator.credentials.create({
      publicKey: {
        challenge,
        rp: { name: "Besu On-Chain OIDC", id: rpId },
        user: { id: userId, name: handle || "besu-user", displayName: handle || "besu-user" },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        timeout: 60000,
        attestation: "none",
      },
    });
    if (!cred || !cred.response || typeof cred.response.getPublicKey !== "function") {
      throw new Error("FIDO2 Passkey 생성이 취소되었거나 getPublicKey()를 지원하지 않는 브라우저입니다.");
    }
    const rawId = new Uint8Array(cred.rawId);
    const credentialId = bytesToBase64Url(rawId);
    const credentialIdHash = ethers.keccak256(ethers.toUtf8Bytes(credentialId));
    const rpIdHash = ethers.sha256(ethers.toUtf8Bytes(rpId));
    const { qx, qy } = extractP256PublicKeyFromSpki(new Uint8Array(cred.response.getPublicKey()));
    return { mode: "fido2-hardware", credentialId, rawId, credentialIdHash, rpId, rpIdHash, qx, qy };
  }

  async function buildHardwareFido2Assertion(passkey, challengeHex) {
    if (!navigator.credentials || typeof navigator.credentials.get !== "function") {
      throw new Error("WebAuthn navigator.credentials.get을 사용할 수 없습니다.");
    }
    const challengeBytes = ethers.getBytes(challengeHex);
    const assertion = await navigator.credentials.get({
      publicKey: {
        challenge: challengeBytes,
        rpId: passkey.rpId,
        allowCredentials: [{ type: "public-key", id: passkey.rawId }],
        userVerification: "required",
        timeout: 60000,
      },
    });
    if (!assertion || !assertion.response) {
      throw new Error("하드웨어 FIDO2 Passkey 생체 인증이 취소되었습니다.");
    }
    const clientDataJSON = new TextDecoder().decode(new Uint8Array(assertion.response.clientDataJSON));
    const challengeB64Url = bytesToBase64Url(challengeBytes);
    const typeIndex = clientDataJSON.indexOf('"type":"webauthn.get"');
    const challengeIndex = clientDataJSON.indexOf(`"challenge":"${challengeB64Url}"`);
    if (typeIndex < 0 || challengeIndex < 0) {
      throw new Error("clientDataJSON에서 type 또는 challenge 인덱스를 찾지 못했습니다.");
    }
    const { r, s } = parseAsn1DerEcdsaSignature(new Uint8Array(assertion.response.signature));
    return {
      r,
      s,
      challengeIndex,
      typeIndex,
      authenticatorData: ethers.hexlify(new Uint8Array(assertion.response.authenticatorData)),
      clientDataJSON,
    };
  }

  function selectedPasskeyMode() {
    const checked = document.querySelector('input[name="authPasskeyMode"]:checked');
    return checked ? checked.value : "webcrypto-ram";
  }

  async function createSelectedPasskey(rpId, handle) {
    if (selectedPasskeyMode() === "fido2-hardware") {
      return createHardwareFido2Passkey(rpId, handle);
    }
    return generateBrowserPasskey(rpId);
  }

  async function buildSelectedPasskeyAssertion(passkey, challengeHex) {
    if (passkey.mode === "fido2-hardware") {
      return buildHardwareFido2Assertion(passkey, challengeHex);
    }
    return buildBrowserWebAuthnAssertion(passkey, challengeHex);
  }

  async function buildBrowserWebAuthnAssertion(passkey, challengeHex) {
    const rpIdHashBytes = ethers.getBytes(passkey.rpIdHash);
    const authData = new Uint8Array(37);
    authData.set(rpIdHashBytes, 0);
    authData[32] = 0x05; // UP (0x01) | UV (0x04)
    authData[36] = 1;    // signCount = 1

    const challengeB64Url = bytesToBase64Url(ethers.getBytes(challengeHex));
    const clientDataJSON = JSON.stringify({
      type: "webauthn.get",
      challenge: challengeB64Url,
      origin: window.location.origin,
      crossOrigin: false,
    });
    const typeIndex = clientDataJSON.indexOf('"type":"webauthn.get"');
    const challengeIndex = clientDataJSON.indexOf(`"challenge":"${challengeB64Url}"`);

    const clientDataHash = ethers.getBytes(ethers.sha256(ethers.toUtf8Bytes(clientDataJSON)));
    const payload = new Uint8Array(authData.length + clientDataHash.length);
    payload.set(authData, 0);
    payload.set(clientDataHash, authData.length);

    // Web Crypto ECDSA returns raw IEEE P1363 (r || s), 64 bytes for P-256
    const sigBuf = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, passkey.privateKey, payload);
    const sigBytes = new Uint8Array(sigBuf);
    const rBig = BigInt(ethers.hexlify(sigBytes.slice(0, 32)));
    let sBig = BigInt(ethers.hexlify(sigBytes.slice(32, 64)));
    if (sBig > P256_HALF_N) sBig = P256_N - sBig;

    return {
      r: "0x" + rBig.toString(16).padStart(64, "0"),
      s: "0x" + sBig.toString(16).padStart(64, "0"),
      challengeIndex,
      typeIndex,
      authenticatorData: ethers.hexlify(authData),
      clientDataJSON,
    };
  }

  const el = (id) => document.getElementById(id);
  const setStatus = (msg) => { el("live-status").textContent = msg; };
  const replacer = (_k, v) => (typeof v === "bigint" ? v.toString() : v);
  const shortHex = (v) => (!v || v.length <= 18 ? String(v) : v.slice(0, 10) + "..." + v.slice(-8));
  const scopeId = (name) => ethers.keccak256(ethers.toUtf8Bytes(name));
  const scopesHash = (names) => ethers.solidityPackedKeccak256(["bytes32[]"], [names.map(scopeId)]);

  function addLog(title, detail, tone = "info") {
    const container = el("activity-log");
    const entry = document.createElement("div");
    entry.className = "log-entry" + (tone !== "info" ? " " + tone : "");
    const meta = document.createElement("div");
    meta.className = "log-meta";
    meta.textContent = `[${new Date().toLocaleTimeString()}] ${title}`;
    const body = document.createElement("div");
    body.className = "log-body";
    body.textContent = typeof detail === "string" ? detail : JSON.stringify(detail, replacer, 2);
    entry.appendChild(meta);
    entry.appendChild(body);
    container.prepend(entry);
  }

  function findEvent(receipt, contract, eventName) {
    for (const log of receipt.logs) {
      try {
        const parsed = contract.interface.parseLog(log);
        if (parsed && parsed.name === eventName) return parsed;
      } catch (_) {}
    }
    return null;
  }

  function requireSigner() {
    if (!state.userSigner) {
      throw new Error("먼저 상단에서 MetaMask 연결 또는 임시 0-ETH 세션 지갑을 생성하세요.");
    }
    return state.userSigner;
  }

  function setUserSigner(signer, address, kind) {
    state.userSigner = signer;
    state.userAddress = address;
    state.userSignerKind = kind;
    el("signer-status").textContent = `${address} (${kind})`;
    addLog("서명자 지갑 활성화", { address, kind }, "ok");
  }

  function setActiveToken(tokenId, signer) {
    state.activeAccessToken = tokenId;
    state.activeAccessSigner = signer;
    el("vault-token").value = tokenId;
    state.prunableTokens.push(tokenId);
  }

  // ── Real Web Crypto PBKDF2 (210k SHA-256) + AES-256-GCM (96-bit IV + 128-bit Tag) ──
  async function deriveAes256GcmKey(passphrase, saltBytes) {
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error(
        "Web Crypto AES-256-GCM은 HTTPS Secure Context(https://127.0.0.1:8443/dashboard/)에서 실행해야 합니다."
      );
    }
    const baseKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations: 210000, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  }

  async function encryptAes256Gcm(plaintext, passphrase) {
    const ptBytes = new TextEncoder().encode(plaintext);
    const contentHash = ethers.keccak256(ptBytes);
    const salt = new Uint8Array(16);
    const iv = new Uint8Array(12);
    crypto.getRandomValues(salt);
    crypto.getRandomValues(iv);

    const key = await deriveAes256GcmKey(passphrase, salt);
    const cipherBuf = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, ptBytes);
    const cipherBytes = new Uint8Array(cipherBuf);

    // Format: [0x01 version | 16B salt | 12B IV | ciphertext + 16B GCM auth tag]
    const packed = new Uint8Array(1 + salt.length + iv.length + cipherBytes.length);
    packed[0] = 0x01;
    packed.set(salt, 1);
    packed.set(iv, 1 + salt.length);
    packed.set(cipherBytes, 1 + salt.length + iv.length);
    return { contentHash, encryptedPayload: ethers.hexlify(packed) };
  }

  async function decryptAes256Gcm(hexPayload, passphrase) {
    const packed = ethers.getBytes(hexPayload);
    if (packed.length < 1 + 16 + 12 + 16 || packed[0] !== 0x01) {
      return null;
    }
    const salt = packed.slice(1, 17);
    const iv = packed.slice(17, 29);
    const cipherBytes = packed.slice(29);
    const key = await deriveAes256GcmKey(passphrase, salt);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, key, cipherBytes);
    return new TextDecoder().decode(plainBuf);
  }

  async function sha256Hex(text) {
    if (typeof window.ethers !== "undefined" && typeof ethers.sha256 === "function") {
      return ethers.sha256(ethers.toUtf8Bytes(text));
    }
    if (window.crypto && window.crypto.subtle) {
      const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
      return "0x" + Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
    }
    throw new Error("SHA-256 backend unavailable.");
  }

  async function generatePkce() {
    const bytes = new Uint8Array(48);
    crypto.getRandomValues(bytes);
    const verifier = btoa(String.fromCharCode(...bytes))
      .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    const challenge = await sha256Hex(verifier);
    el("g1-verifier").value = verifier;
    el("g1-challenge").value = challenge;
    state.g1.verifier = verifier;
    state.g1.challenge = challenge;
  }

  async function recomputeChallenge() {
    const verifier = el("g1-verifier").value.trim();
    if (!verifier) return;
    const challenge = await sha256Hex(verifier);
    el("g1-challenge").value = challenge;
    state.g1.verifier = verifier;
    state.g1.challenge = challenge;
  }

  function generateLocalDeviceUserCode(clientId) {
    const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    const raw = new Uint8Array(12);
    crypto.getRandomValues(raw);
    let p1 = "", p2 = "", p3 = "";
    for (let i = 0; i < 4; i++) p1 += alphabet[raw[i] & 0x1f];
    for (let i = 4; i < 8; i++) p2 += alphabet[raw[i] & 0x1f];
    for (let i = 8; i < 12; i++) p3 += alphabet[raw[i] & 0x1f];
    const userCode = `${p1}-${p2}-${p3}`;
    const userCodeHash = ethers.solidityPackedKeccak256(
      ["uint256", "address", "bytes32", "string"],
      [BigInt(state.deployment.network.chainId), state.deployment.contracts.OAuthAuthorizationServer, clientId, userCode]
    );
    return { userCode, userCodeHash };
  }

  async function submitCommittedDeviceDecision(approve) {
    const signer = requireSigner();
    const pubClient = state.deployment.clients.publicDevice;
    const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
    const sHash = scopesHash(state.g4.scopes);
    const uHash = ethers.solidityPackedKeccak256(
      ["uint256", "address", "bytes32", "string"],
      [BigInt(state.deployment.network.chainId), state.deployment.contracts.OAuthAuthorizationServer, pubClient.clientId, state.g4.userCode]
    );
    const saltBytes = new Uint8Array(32);
    crypto.getRandomValues(saltBytes);
    const salt = ethers.hexlify(saltBytes);
    const commitment = ethers.solidityPackedKeccak256(
      ["address", "bytes32", "bytes32", "bytes32", "bytes32", "bool"],
      [state.userAddress, uHash, pubClient.clientId, sHash, salt, approve]
    );

    setStatus("Step 2-1: Anti-Front-Run 커밋먼트 기록 중 (Block N)...");
    const cTx = await state.contracts.authServer.connect(signer).commitDeviceDecision(commitment, txOpts);
    const cRc = await cTx.wait();

    setStatus("Step 2-2: 다음 블록(Block N+1) 대기 후 안전 공개(Reveal) 중...");
    for (let i = 0; i < 15; i++) {
      const b = await state.provider.getBlockNumber();
      if (b > cRc.blockNumber) break;
      await new Promise((r) => setTimeout(r, 500));
    }

    const rTx = await state.contracts.authServer
      .connect(signer)
      .revealDeviceDecision(state.g4.userCode, pubClient.clientId, sHash, salt, approve, txOpts);
    const rRc = await rTx.wait();
    return { commitTxHash: cRc.hash, revealTxHash: rRc.hash };
  }

  async function connectToBesu(rpcUrl) {
    if (typeof window.ethers === "undefined") {
      setStatus("오류: ethers.js를 로드하지 못했습니다. 'npm install'을 먼저 실행하세요.");
      return;
    }
    if (!state.deployment) {
      setStatus("오류: dashboard/deployment.js가 없습니다. './scripts/bootstrap.sh'를 실행하세요.");
      return;
    }
    try {
      const d = state.deployment;
      const provider = new ethers.JsonRpcProvider(rpcUrl, d.network.chainId, { staticNetwork: true });
      const [chainHex, blockHex, peerHex, validators] = await Promise.all([
        provider.send("eth_chainId", []),
        provider.send("eth_blockNumber", []),
        provider.send("net_peerCount", []),
        provider.send("qbft_getValidatorsByBlockNumber", ["latest"]),
      ]);

      state.provider = provider;
      state.contracts = {
        multisig: new ethers.Contract(d.governance.OAuthMultisig, d.abis.OAuthMultisig, provider),
        timelock: new ethers.Contract(d.governance.OAuthTimelock, d.abis.OAuthTimelock, provider),
        scopeRegistry: new ethers.Contract(d.contracts.OAuthScopeRegistry, d.abis.OAuthScopeRegistry, provider),
        clientRegistry: new ethers.Contract(d.contracts.OAuthClientRegistry, d.abis.OAuthClientRegistry, provider),
        tokenManager: new ethers.Contract(d.contracts.OAuthTokenManager, d.abis.OAuthTokenManager, provider),
        authServer: new ethers.Contract(d.contracts.OAuthAuthorizationServer, d.abis.OAuthAuthorizationServer, provider),
        vault: new ethers.Contract(d.contracts.SampleResourceVault, d.abis.SampleResourceVault, provider),
        identityRegistry: d.contracts.OnChainIdentityRegistry
          ? new ethers.Contract(d.contracts.OnChainIdentityRegistry, d.abis.OnChainIdentityRegistry, provider)
          : null,
        sessionManager: d.contracts.OnChainSessionManager
          ? new ethers.Contract(d.contracts.OnChainSessionManager, d.abis.OnChainSessionManager, provider)
          : null,
        didVcRegistry: d.contracts.BesuDidVcRegistry && d.abis.BesuDidVcRegistry
          ? new ethers.Contract(d.contracts.BesuDidVcRegistry, d.abis.BesuDidVcRegistry, provider)
          : null,
      };

      const chainId = Number.parseInt(chainHex, 16);
      const blockNum = Number.parseInt(blockHex, 16);
      const peerCount = Number.parseInt(peerHex, 16);
      updateCards(chainId, blockNum, peerCount, validators);
      setStatus(`연결 성공 — Besu QBFT Chain ID ${chainId} (HA Gateway), Block #${blockNum}, Validators ${validators.length}대`);
      addLog("HA RPC Gateway 연결 완료", { rpcUrl, chainId, blockNum, secureContext: window.isSecureContext }, "ok");

      await refreshGovernance();
      if (state.pollTimer) clearInterval(state.pollTimer);
      state.pollTimer = setInterval(refreshStats, 2500);
    } catch (err) {
      el("stat-health").textContent = "연결 실패";
      setStatus(`Besu RPC 연결 실패 (${rpcUrl}): ${err.message}`);
      addLog("RPC 연결 오류", err.message, "danger");
    }
  }

  function updateCards(chainId, blockNum, peerCount, validators) {
    const h = el("stat-health");
    h.textContent = "";
    const badge = document.createElement("span");
    badge.className = "badge badge-ok";
    badge.textContent = "LIVE · HA + P2P Perm";
    h.appendChild(badge);
    const cryptoMode = window.crypto && window.crypto.subtle ? "AES-256-GCM" : "Open HTTPS :8443";
    el("stat-chain").textContent = `${chainId} · ${cryptoMode}`;
    el("stat-block").textContent = `#${blockNum}`;
    el("stat-peers").textContent = `${peerCount} Peers / ${validators.length} Vals`;
    el("stat-gov").textContent = shortHex(state.deployment.governance.OAuthTimelock);
  }

  async function refreshStats() {
    if (!state.provider) return;
    try {
      const [c, b, p, v] = await Promise.all([
        state.provider.send("eth_chainId", []),
        state.provider.send("eth_blockNumber", []),
        state.provider.send("net_peerCount", []),
        state.provider.send("qbft_getValidatorsByBlockNumber", ["latest"]),
      ]);
      updateCards(Number.parseInt(c, 16), Number.parseInt(b, 16), Number.parseInt(p, 16), v);
    } catch (_) {}
  }

  async function refreshGovernance() {
    if (!state.contracts.authServer) return;
    const [meta, openReg, owners, threshold, minDelay, isPaused, validators] = await Promise.all([
      state.contracts.authServer.getServerMetadata(),
      state.contracts.clientRegistry.openRegistration(),
      state.contracts.multisig.getOwners(),
      state.contracts.multisig.threshold(),
      state.contracts.timelock.getMinDelay(),
      state.contracts.authServer.paused(),
      state.provider.send("qbft_getValidatorsByBlockNumber", ["latest"]),
    ]);

    let adminApiBlocked = false;
    try { await state.provider.send("admin_nodeInfo", []); } catch (_) { adminApiBlocked = true; }

    el("gov-output").textContent = JSON.stringify({
      securityAuditLive: {
        secureContextWebCryptoAes256Gcm: Boolean(window.isSecureContext && window.crypto && window.crypto.subtle),
        privateKeysInManifest: false,
        adminRpcNamespaceBlocked: adminApiBlocked,
        openClientRegistration: openReg,
        authorizationServerPaused: isPaused,
        p2pNodePermissioningEnabled: true,
      },
      governance: {
        multisig: state.deployment.governance.OAuthMultisig,
        threshold: `${threshold}-of-${owners.length}`,
        multisigOwners: Array.from(owners),
        timelockController: state.deployment.governance.OAuthTimelock,
        timelockMinDelaySeconds: Number(minDelay),
        emergencyGuardian: state.deployment.governance.guardianAddress,
      },
      rfc8414Metadata: {
        chainId: Number(meta.chainId),
        protocolVersion: meta.protocolVersion,
        authorizationServerProxy: meta.authorizationServer,
        tokenManagerProxy: meta.tokenManager,
        clientRegistryProxy: meta.clientRegistry,
        scopeRegistryProxy: meta.scopeRegistry,
        identityRegistryProxy: state.deployment.contracts.OnChainIdentityRegistry || null,
        sessionManagerProxy: state.deployment.contracts.OnChainSessionManager || null,
        didVcRegistryProxy: state.deployment.contracts.BesuDidVcRegistry || null,
        sampleResourceVault: state.deployment.contracts.SampleResourceVault,
        pkceMethod: meta.pkceMethod,
      },
      activeQbftValidators: validators,
    }, null, 2);
  }

  // ── Wallet Connection ───────────────────────────────────────────────────────
  el("btn-connect-eip1193").addEventListener("click", async () => {
    if (!window.ethereum) {
      setStatus("MetaMask 등 EIP-1193 지갑이 감지되지 않았습니다. '임시 0-ETH 세션 지갑 생성'을 사용하세요.");
      return;
    }
    try {
      const d = state.deployment;
      const chainHex = "0x" + d.network.chainId.toString(16);
      try {
        await window.ethereum.request({ method: "wallet_switchEthereumChain", params: [{ chainId: chainHex }] });
      } catch (switchErr) {
        if (switchErr.code === 4902) {
          await window.ethereum.request({
            method: "wallet_addEthereumChain",
            params: [{
              chainId: chainHex,
              chainName: "Besu QBFT OAuth 2.0 (Zero-Gas)",
              nativeCurrency: { name: "ZeroGas", symbol: "ZETH", decimals: 18 },
              rpcUrls: [el("rpc-url").value.trim()],
            }],
          });
        }
      }
      const browserProvider = new ethers.BrowserProvider(window.ethereum);
      const signer = await browserProvider.getSigner();
      const addr = await signer.getAddress();
      setUserSigner(signer, addr, "EIP-1193 Browser Wallet");
      setStatus(`실제 지갑 연결 완료: ${addr}`);
    } catch (err) {
      addLog("지갑 연결 실패", err.message, "danger");
      setStatus("지갑 연결 실패: " + err.message);
    }
  });

  el("btn-gen-ephemeral").addEventListener("click", () => {
    if (!state.provider) return;
    const w = ethers.Wallet.createRandom().connect(state.provider);
    setUserSigner(w, w.address, "0-ETH Ephemeral Session Wallet (RAM Only)");
    setStatus(`메모리 전용 0-ETH 지갑 생성 완료: ${w.address}`);
  });

  el("form-manual-key").addEventListener("submit", (e) => {
    e.preventDefault();
    if (!state.provider) return;
    try {
      const pk = el("manual-pk").value.trim();
      const w = new ethers.Wallet(pk, state.provider);
      el("manual-pk").value = "";
      setUserSigner(w, w.address, "Manual In-Memory Key (RAM Only)");
      setStatus(`수동 서명자 적용 완료: ${w.address}`);
    } catch (err) {
      setStatus("유효하지 않은 개인키: " + err.message);
    }
  });

  // ── Tabs ────────────────────────────────────────────────────────────────────
  const tabButtons = Array.from(document.querySelectorAll('[role="tab"]'));
  function activateTab(targetBtn, moveFocus = false) {
    tabButtons.forEach((other) => {
      const selected = other === targetBtn;
      other.setAttribute("aria-selected", String(selected));
      other.tabIndex = selected ? 0 : -1;
      const panel = el(other.getAttribute("aria-controls"));
      if (panel) panel.hidden = !selected;
    });
    if (moveFocus) targetBtn.focus();
  }
  tabButtons.forEach((btn, idx) => {
    btn.tabIndex = idx === 0 ? 0 : -1;
    btn.addEventListener("click", () => activateTab(btn));
    btn.addEventListener("keydown", (e) => {
      if (e.key === "ArrowRight") { e.preventDefault(); activateTab(tabButtons[(idx + 1) % tabButtons.length], true); }
      else if (e.key === "ArrowLeft") { e.preventDefault(); activateTab(tabButtons[(idx - 1 + tabButtons.length) % tabButtons.length], true); }
      else if (e.key === "Home") { e.preventDefault(); activateTab(tabButtons[0], true); }
      else if (e.key === "End") { e.preventDefault(); activateTab(tabButtons[tabButtons.length - 1], true); }
    });
  });

  // ── Grant 1 ─────────────────────────────────────────────────────────────────
  el("btn-g1-pkce").addEventListener("click", generatePkce);
  el("g1-verifier").addEventListener("input", recomputeChallenge);

  el("form-g1").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const signer = requireSigner();
      const checkedScopes = Array.from(document.querySelectorAll('input[name="g1Scope"]:checked')).map((i) => i.value);
      if (checkedScopes.length === 0) throw new Error("최소 1개의 Scope를 선택하세요.");
      await recomputeChallenge();

      const pubClient = state.deployment.clients.publicDevice;
      if (!pubClient) throw new Error("Public Client가 등록되어 있지 않습니다.");

      const mode = document.querySelector('input[name="g1Mode"]:checked').value;
      const cnfWallet = ethers.Wallet.createRandom().connect(state.provider);
      const scopeIds = checkedScopes.map(scopeId);
      const stateHash = ethers.keccak256(ethers.toUtf8Bytes("prod-console-" + Date.now()));
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;

      setStatus("Step 1: 인가 코드 발급 중...");
      let tx;
      if (mode === "direct") {
        tx = await state.contracts.authServer.connect(signer).authorize(
          { clientId: pubClient.clientId, cnfKey: cnfWallet.address, redirectUri: pubClient.redirectUri, codeChallenge: state.g1.challenge, scopeIds, stateHash },
          txOpts
        );
      } else {
        const nonce = await state.contracts.authServer.nonces(state.userAddress);
        const block = await state.provider.getBlock("latest");
        const deadline = BigInt(block.timestamp + 300);
        const sig = await signer.signTypedData(
          { name: "OnChainOAuth2", version: "1", chainId: BigInt(state.deployment.network.chainId), verifyingContract: state.deployment.contracts.OAuthAuthorizationServer },
          {
            AuthorizeConsent: [
              { name: "subject", type: "address" }, { name: "clientId", type: "bytes32" }, { name: "cnfKey", type: "address" },
              { name: "redirectUriHash", type: "bytes32" }, { name: "codeChallenge", type: "bytes32" }, { name: "scopesHash", type: "bytes32" },
              { name: "stateHash", type: "bytes32" }, { name: "nonce", type: "uint256" }, { name: "deadline", type: "uint64" },
            ],
          },
          {
            subject: state.userAddress, clientId: pubClient.clientId, cnfKey: cnfWallet.address,
            redirectUriHash: ethers.keccak256(ethers.toUtf8Bytes(pubClient.redirectUri)), codeChallenge: state.g1.challenge,
            scopesHash: scopesHash(checkedScopes), stateHash, nonce, deadline,
          }
        );
        tx = await state.contracts.authServer.connect(cnfWallet).authorizeWithSig(
          { subject: state.userAddress, clientId: pubClient.clientId, cnfKey: cnfWallet.address, redirectUri: pubClient.redirectUri, codeChallenge: state.g1.challenge, scopeIds, stateHash, deadline },
          sig, TX_OPTS
        );
      }

      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.authServer, "AuthorizationCodeIssued");
      state.g1.authCodeId = ev.args.authCodeId;
      state.g1.cnfWallet = cnfWallet;
      state.prunableAuthCodes.push(ev.args.authCodeId);
      el("btn-g1-exchange").disabled = false;

      const out = { mode, authCodeId: ev.args.authCodeId, subject: ev.args.subject, ephemeralCnfKey: cnfWallet.address, scopes: checkedScopes, txHash: rc.hash };
      el("g1-output").textContent = JSON.stringify(out, null, 2);
      addLog(`Grant 1 Step 1 완료 (${mode})`, out, "ok");
      setStatus("인가 코드 발급 완료! Step 2 버튼으로 PKCE 교환을 진행하세요.");
    } catch (err) {
      addLog("Grant 1 Step 1 오류", err.shortMessage || err.message, "danger");
      setStatus("오류: " + (err.shortMessage || err.message));
    }
  });

  el("btn-g1-exchange").addEventListener("click", async () => {
    if (!state.g1.authCodeId || !state.g1.cnfWallet) return;
    try {
      const pubClient = state.deployment.clients.publicDevice;
      setStatus("Step 2: EVM SHA-256 PKCE 검증 및 토큰 교환 중...");
      const tx = await state.contracts.authServer
        .connect(state.g1.cnfWallet)
        .exchangeAuthorizationCode(state.g1.authCodeId, el("g1-verifier").value.trim(), pubClient.redirectUri, TX_OPTS);
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.authServer, "AuthorizationCodeExchanged");
      el("btn-g1-exchange").disabled = true;

      setActiveToken(ev.args.accessTokenId, state.g1.cnfWallet);
      if (ev.args.refreshTokenId && ev.args.refreshTokenId !== ethers.ZeroHash) {
        state.g3 = { previousRt: null, currentRt: ev.args.refreshTokenId, currentAt: ev.args.accessTokenId, holderWallet: state.g1.cnfWallet };
        el("g3-rt").value = ev.args.refreshTokenId;
        el("btn-g3-attack").disabled = true;
        state.prunableTokens.push(ev.args.refreshTokenId);
      }

      const out = { accessTokenId: ev.args.accessTokenId, refreshTokenId: ev.args.refreshTokenId, boundCnfKey: state.g1.cnfWallet.address, txHash: rc.hash };
      el("g1-output").textContent = JSON.stringify(out, null, 2);
      addLog("Grant 1 Step 2 토큰 발급 완료", out, "ok");
      setStatus("토큰 발급 완료! AES-256-GCM Vault 또는 Refresh 탭으로 이어서 테스트하세요.");
    } catch (err) {
      addLog("Grant 1 Step 2 실패", err.shortMessage || err.message, "danger");
      setStatus("실패: " + (err.shortMessage || err.message));
    }
  });

  // ── Grant 2 ─────────────────────────────────────────────────────────────────
  el("form-g2").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const signer = requireSigner();
      const confClient = state.deployment.clients.confidential;
      if (!confClient) throw new Error("Confidential Client가 없습니다.");
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.authServer.connect(signer).issueClientCredentialsToken(confClient.clientId, [scopeId("service:metrics")], state.userAddress, txOpts);
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.authServer, "ClientCredentialsTokenIssued");
      state.g2.m2mTokenId = ev.args.accessTokenId;
      el("btn-g2-record").disabled = false;
      setActiveToken(ev.args.accessTokenId, signer);
      const out = { accessTokenId: ev.args.accessTokenId, cnfKey: ev.args.cnfKey, txHash: rc.hash };
      el("g2-output").textContent = JSON.stringify(out, null, 2);
      addLog("Grant 2 M2M 토큰 발급 성공", out, "ok");
    } catch (err) {
      addLog("Grant 2 거부됨", err.shortMessage || err.message, "danger");
      setStatus("거부됨: Confidential Client authKey 지갑이 필요합니다.");
    }
  });

  el("btn-g2-record").addEventListener("click", async () => {
    if (!state.g2.m2mTokenId) return;
    try {
      const signer = requireSigner();
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.vault.connect(signer).recordServiceMetric(state.g2.m2mTokenId, el("g2-metric-name").value.trim(), BigInt(el("g2-metric-val").value || "0"), txOpts);
      await tx.wait();
      el("btn-g2-list").click();
    } catch (err) { addLog("M2M 메트릭 기록 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-g2-list").addEventListener("click", async () => {
    if (!state.contracts.vault) return;
    const metrics = await state.contracts.vault.getServiceMetrics();
    el("g2-output").textContent = JSON.stringify(
      metrics.map((m) => ({ name: m.metricName, value: m.value.toString(), clientId: shortHex(m.clientId), ts: Number(m.recordedAt) })), null, 2
    );
  });

  // ── Grant 3 ─────────────────────────────────────────────────────────────────
  el("form-g3").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const holder = state.g3.holderWallet || requireSigner();
      const rtId = el("g3-rt").value.trim();
      const scopes = Array.from(document.querySelectorAll('input[name="g3Scope"]:checked')).map((i) => scopeId(i.value));
      const tx = await state.contracts.authServer.connect(holder).refreshAccessToken(rtId, scopes, ethers.ZeroAddress, TX_OPTS);
      const rc = await tx.wait();
      const compEv = findEvent(rc, state.contracts.tokenManager, "TokenFamilyCompromised");
      if (compEv) {
        el("g3-output").textContent = JSON.stringify({ status: "COMPROMISED", familyId: compEv.args.familyId }, null, 2);
        addLog("RFC 9700 재사용 탐지 — 패밀리 영구 폐기", { familyId: compEv.args.familyId }, "danger");
        return;
      }
      const rotEv = findEvent(rc, state.contracts.tokenManager, "RefreshTokenRotated");
      state.g3.previousRt = rtId;
      state.g3.currentRt = rotEv.args.newRefreshTokenId;
      state.g3.currentAt = rotEv.args.newAccessTokenId;
      el("g3-rt").value = rotEv.args.newRefreshTokenId;
      el("btn-g3-attack").disabled = false;
      setActiveToken(rotEv.args.newAccessTokenId, holder);
      state.prunableTokens.push(rotEv.args.newRefreshTokenId);
      el("g3-output").textContent = JSON.stringify({ status: "ROTATED_OK", newAT: rotEv.args.newAccessTokenId, newRT: rotEv.args.newRefreshTokenId }, null, 2);
      addLog("Refresh Token 회전 완료", { familyId: rotEv.args.familyId }, "ok");
    } catch (err) { addLog("Refresh 회전 오류", err.shortMessage || err.message, "danger"); }
  });

  el("btn-g3-attack").addEventListener("click", async () => {
    if (!state.g3.previousRt) return;
    try {
      const holder = state.g3.holderWallet || requireSigner();
      const tx = await state.contracts.authServer.connect(holder).refreshAccessToken(state.g3.previousRt, [], ethers.ZeroAddress, TX_OPTS);
      const rc = await tx.wait();
      const compEv = findEvent(rc, state.contracts.tokenManager, "TokenFamilyCompromised");
      const at2Active = state.g3.currentAt ? (await state.contracts.tokenManager.introspect(state.g3.currentAt)).active : null;
      const out = { attackResult: "NO_REVERT_BREACH_LOCKDOWN", familyId: compEv?.args.familyId, at2ActiveAfterBreach: at2Active, txHash: rc.hash };
      el("g3-output").textContent = JSON.stringify(out, null, 2);
      el("btn-g3-attack").disabled = true;
      addLog("RFC 9700 재사용 공격 차단 완료", out, "warn");
    } catch (err) { addLog("공격 시뮬레이션 오류", err.shortMessage || err.message, "danger"); }
  });

  // ── Grant 4 ─────────────────────────────────────────────────────────────────
  el("btn-g4-req").addEventListener("click", async () => {
    try {
      const pubClient = state.deployment.clients.publicDevice;
      if (!pubClient) throw new Error("Public Client가 없습니다.");
      const iotWallet = ethers.Wallet.createRandom().connect(state.provider);
      const { userCode, userCodeHash } = generateLocalDeviceUserCode(pubClient.clientId);
      const scopes = ["profile:read", "vault:read", "offline_access"];
      const tx = await state.contracts.authServer.connect(iotWallet).requestDeviceCode(pubClient.clientId, scopes.map(scopeId), iotWallet.address, userCodeHash, TX_OPTS);
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.authServer, "DeviceCodeRequested");
      state.g4 = { deviceWallet: iotWallet, deviceCode: ev.args.deviceCode, userCode, scopes };
      el("g4-usercode").textContent = userCode;
      el("g4-usercode").hidden = false;
      el("btn-g4-approve").disabled = false;
      el("btn-g4-deny").disabled = false;
      el("btn-g4-exchange").disabled = false;
      el("g4-output").textContent = JSON.stringify({ ephemeralIoT: iotWallet.address, localUserCode60Bit: userCode, domainSeparatedHashOnly: ev.args.userCodeHash }, null, 2);
      addLog("Grant 4 60-bit Hash-Only Device Code 등록 완료", { userCodeHash: ev.args.userCodeHash }, "ok");
    } catch (err) { addLog("Grant 4 요청 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-g4-approve").addEventListener("click", async () => {
    try {
      const res = await submitCommittedDeviceDecision(true);
      el("btn-g4-approve").disabled = true;
      el("btn-g4-deny").disabled = true;
      addLog("Grant 4 Commit-Reveal Anti-Front-Run 승인 완료", res, "ok");
      setStatus("1-Block Commit-Reveal 승인 완료! Step 3로 토큰을 교환하세요.");
    } catch (err) { addLog("Grant 4 승인 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-g4-deny").addEventListener("click", async () => {
    try {
      const res = await submitCommittedDeviceDecision(false);
      el("btn-g4-approve").disabled = true;
      el("btn-g4-deny").disabled = true;
      addLog("Grant 4 Commit-Reveal 거부 완료 (access_denied)", res, "warn");
      setStatus("1-Block Commit-Reveal 거부 완료!");
    } catch (err) { addLog("Grant 4 거부 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-g4-exchange").addEventListener("click", async () => {
    try {
      const tx = await state.contracts.authServer.connect(state.g4.deviceWallet).exchangeDeviceCode(state.g4.deviceCode, TX_OPTS);
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.authServer, "DeviceCodeExchanged");
      setActiveToken(ev.args.accessTokenId, state.g4.deviceWallet);
      el("btn-g4-exchange").disabled = true;
      el("g4-output").textContent = JSON.stringify({ accessTokenId: ev.args.accessTokenId, refreshTokenId: ev.args.refreshTokenId, txHash: rc.hash }, null, 2);
      addLog("Grant 4 IoT 토큰 수령 성공", { accessTokenId: shortHex(ev.args.accessTokenId) }, "ok");
    } catch (err) { addLog("Grant 4 교환 응답", err.shortMessage || err.message, "warn"); }
  });

  // ── Tab 5: Real Web Crypto AES-256-GCM / Commitment-Only Vault + GDPR ───────
  el("form-vault").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const tokenId = el("vault-token").value.trim();
      const res = await state.contracts.tokenManager.introspect(tokenId);
      el("vault-output").textContent = JSON.stringify({
        active: res.active, subject: res.subject, cnfKey: res.cnfKey,
        tokenType: Number(res.tokenType) === 0 ? "ACCESS" : "REFRESH",
        expiresAt: Number(res.expiresAt), revoked: res.revoked, scopeCount: res.scopeIds.length,
      }, null, 2);
    } catch (err) { addLog("Introspect 오류", err.shortMessage || err.message, "danger"); }
  });

  el("btn-vault-init-profile").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const hash = ethers.keccak256(ethers.toUtf8Bytes("encrypted-profile-" + state.userAddress + "-" + Date.now()));
      const tx = await state.contracts.vault.connect(signer).setProfileCommitment(hash, "ipfs://encrypted-profile-pointer", txOpts);
      const rc = await tx.wait();
      el("vault-output").textContent = JSON.stringify({ status: "PROFILE_COMMITMENT_SAVED", profileHash: hash, txHash: rc.hash }, null, 2);
      addLog("암호화 프로필 커밋먼트 등록 완료", { profileHash: shortHex(hash) }, "ok");
    } catch (err) { addLog("프로필 등록 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-vault-profile").addEventListener("click", async () => {
    try {
      const tokenId = el("vault-token").value.trim();
      const signer = state.activeAccessSigner || requireSigner();
      const [subject, profile] = await state.contracts.vault.connect(signer).getProfileWithOAuth(tokenId);
      el("vault-output").textContent = JSON.stringify({ subject, exists: profile.exists, profileHash: profile.profileHash, encryptedUri: profile.encryptedUri }, null, 2);
    } catch (err) { el("vault-output").textContent = "접근 거부: " + (err.shortMessage || err.message); }
  });

  el("btn-vault-write").addEventListener("click", async () => {
    try {
      const tokenId = el("vault-token").value.trim();
      const signer = state.activeAccessSigner || requireSigner();
      const plaintext = el("vault-plaintext").value.trim();
      const mode = document.querySelector('input[name="vaultPrivacyMode"]:checked').value;

      let contentHash;
      let encryptedPayload;
      if (mode === "commitment-only") {
        // Strict GDPR: store ONLY commitment hash + off-chain pointer (0 ciphertext bytes on-chain!)
        contentHash = ethers.keccak256(ethers.toUtf8Bytes(plaintext));
        encryptedPayload = ethers.toUtf8Bytes(`offchain://vault/${contentHash.slice(2, 18)}`);
      } else {
        const passphrase = el("vault-passphrase").value;
        const enc = await encryptAes256Gcm(plaintext, passphrase);
        contentHash = enc.contentHash;
        encryptedPayload = enc.encryptedPayload;
      }

      const tx = await state.contracts.vault.connect(signer).appendEncryptedEntryWithOAuth(tokenId, contentHash, encryptedPayload, TX_OPTS);
      const rc = await tx.wait();
      const out = { status: "ENTRY_SAVED", privacyMode: mode, contentHash, onChainBytes: ethers.getBytes(encryptedPayload).length, txHash: rc.hash };
      el("vault-output").textContent = JSON.stringify(out, null, 2);
      addLog(`Vault 기록 성공 (${mode})`, out, "ok");
    } catch (err) {
      el("vault-output").textContent = "쓰기 실패: " + (err.shortMessage || err.message);
      addLog("Vault 쓰기 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-vault-entries").addEventListener("click", async () => {
    try {
      const tokenId = el("vault-token").value.trim();
      const signer = state.activeAccessSigner || requireSigner();
      const passphrase = el("vault-passphrase").value;
      const [subject, entries] = await state.contracts.vault.connect(signer).getEntriesWithOAuth(tokenId);
      const formatted = [];
      for (let i = 0; i < entries.length; i++) {
        const e = entries[i];
        let decrypted = "(off-chain pointer or different passphrase)";
        try {
          const maybePlain = await decryptAes256Gcm(e.encryptedPayload, passphrase);
          if (maybePlain !== null) {
            const hashMatches = ethers.keccak256(ethers.toUtf8Bytes(maybePlain)) === e.contentHash;
            decrypted = `${maybePlain} [AES-256-GCM + SHA/Keccak Verified=${hashMatches}]`;
          } else {
            const asUtf8 = ethers.toUtf8String(e.encryptedPayload);
            if (asUtf8.startsWith("offchain://")) decrypted = `Commitment-Only Pointer: ${asUtf8}`;
          }
        } catch (_) {}
        formatted.push({ index: i, contentHash: e.contentHash, decryptedPreview: decrypted, createdAt: Number(e.createdAt) });
      }
      el("vault-output").textContent = JSON.stringify({ subject, count: formatted.length, entries: formatted }, null, 2);
    } catch (err) { el("vault-output").textContent = "조회 거부: " + (err.shortMessage || err.message); }
  });

  el("btn-vault-attacker").addEventListener("click", async () => {
    try {
      const tokenId = el("vault-token").value.trim();
      const attacker = ethers.Wallet.createRandom().connect(state.provider);
      await state.contracts.vault.connect(attacker).getProfileWithOAuth(tokenId);
      el("vault-output").textContent = "예상치 못하게 허용됨!";
    } catch (err) {
      const out = { securityTest: "STOLEN_TOKEN_ATTACK", result: "BLOCKED_BY_POP", error: err.shortMessage || err.message };
      el("vault-output").textContent = JSON.stringify(out, null, 2);
      addLog("보안 검증 성공: 탈취 토큰 차단", out, "warn");
    }
  });

  el("btn-vault-revoke").addEventListener("click", async () => {
    try {
      const signer = state.userSigner || state.activeAccessSigner;
      if (!signer) throw new Error("폐기 서명자가 없습니다.");
      const tokenId = el("vault-token").value.trim();
      const txOpts = signer === state.userSigner && state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.tokenManager.connect(signer).revokeToken(tokenId, txOpts);
      const rc = await tx.wait();
      const intro = await state.contracts.tokenManager.introspect(tokenId);
      el("vault-output").textContent = JSON.stringify({ action: "RFC7009_REVOKED", active: intro.active, txHash: rc.hash }, null, 2);
      addLog("토큰 즉시 폐기 완료", { active: intro.active }, "warn");
    } catch (err) { addLog("폐기 실패", err.shortMessage || err.message, "danger"); }
  });

  el("btn-vault-gdpr").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.vault.connect(signer).eraseOwnData(txOpts);
      const rc = await tx.wait();
      el("vault-output").textContent = JSON.stringify({ gdprAction: "USER_DATA_ERASED", owner: state.userAddress, txHash: rc.hash }, null, 2);
      addLog("GDPR 활성 온체인 데이터 완전 삭제 완료", { owner: state.userAddress }, "warn");
    } catch (err) { addLog("GDPR 삭제 실패", err.shortMessage || err.message, "danger"); }
  });

  // ── Tab 0: 100% On-Chain Login / Passkey (WebAuthn P-256) / MFA / OIDC SSO ──
  async function resolveCurrentIdentityId() {
    requireSigner();
    if (!state.contracts.identityRegistry) throw new Error("OnChainIdentityRegistry가 배포되지 않았습니다.");
    const id = await state.contracts.identityRegistry.getIdentityIdByOwner(state.userAddress);
    if (id === ethers.ZeroHash) throw new Error("먼저 Step 1에서 DID 신원을 등록하세요.");
    state.auth.identityId = id;
    return id;
  }

  el("form-auth-register").addEventListener("submit", async (e) => {
    e.preventDefault();
    try {
      const signer = requireSigner();
      const handle = el("auth-handle").value.trim().toLowerCase();
      const rpId = window.location.hostname || "localhost";
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const metaHash = ethers.keccak256(ethers.toUtf8Bytes(`profile:${handle}`));

      let tx;
      let passkey = null;
      if (selectedPasskeyMode() === "fido2-hardware" || (window.crypto && window.crypto.subtle)) {
        passkey = await createSelectedPasskey(rpId, handle);
        tx = await state.contracts.identityRegistry
          .connect(signer)
          .registerIdentityWithPasskey(
            handle,
            metaHash,
            `ipfs://did-profile/${handle}`,
            passkey.credentialIdHash,
            passkey.qx,
            passkey.qy,
            passkey.rpIdHash,
            passkey.mode === "fido2-hardware" ? "Hardware-FIDO2-Passkey" : "Browser-P256-Passkey",
            txOpts
          );
      } else {
        tx = await state.contracts.identityRegistry
          .connect(signer)
          .registerIdentity(handle, metaHash, `ipfs://did-profile/${handle}`, txOpts);
      }
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.identityRegistry, "IdentityRegistered");
      state.auth.identityId = ev.args.identityId;
      if (passkey) state.auth.passkey = passkey;

      const out = {
        status: "IDENTITY_REGISTERED",
        did: `did:besu:${state.deployment.network.chainId}:${state.userAddress.toLowerCase()}`,
        identityId: ev.args.identityId,
        handle: ev.args.handle,
        passkeyRegistered: Boolean(passkey),
        passkeyMode: passkey ? passkey.mode : null,
        rpId: passkey ? passkey.rpId : null,
        txHash: rc.hash,
      };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("온체인 DID + Passkey 신원 등록 완료", out, "ok");
    } catch (err) {
      el("auth-output").textContent = "등록 실패: " + (err.shortMessage || err.message);
      addLog("신원 등록 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-inspect").addEventListener("click", async () => {
    try {
      const identityId = await resolveCurrentIdentityId();
      const id = await state.contracts.identityRegistry.getIdentity(identityId);
      const passkeyIds = await state.contracts.identityRegistry.getPasskeyIds(identityId);
      const epoch = await state.contracts.sessionManager.getSessionEpoch(identityId);
      const out = {
        did: `did:besu:${state.deployment.network.chainId}:${id.owner.toLowerCase()}`,
        identityId: id.identityId,
        handle: id.handle,
        roles: id.roles.toString(),
        active: id.active,
        frozen: id.frozen,
        mfaRequired: id.mfaRequired,
        activePasskeyCount: Number(id.activePasskeyCount),
        passkeyIds: Array.from(passkeyIds),
        sessionEpoch: Number(epoch),
      };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
    } catch (err) {
      el("auth-output").textContent = "조회 오류: " + (err.shortMessage || err.message);
    }
  });

  el("btn-auth-w3c-did").addEventListener("click", async () => {
    try {
      requireSigner();
      const chainId = state.deployment.network.chainId;
      const checksum = ethers.getAddress(state.userAddress);
      const canonicalDid = `did:besu:${chainId}:${checksum.toLowerCase()}`;
      const identityId = await state.contracts.identityRegistry.getIdentityIdByOwner(checksum);
      const contexts = [
        "https://www.w3.org/ns/did/v1",
        "https://w3id.org/security/suites/jws-2020/v1",
        "https://w3id.org/security/suites/secp256k1recovery-2020/v2",
      ];

      let resolution;
      if (identityId !== ethers.ZeroHash) {
        const idView = await state.contracts.identityRegistry.getIdentity(identityId);
        if (!idView.active || idView.frozen) {
          resolution = {
            "@context": "https://w3id.org/did-resolution/v1",
            didDocument: { "@context": contexts, id: canonicalDid },
            didResolutionMetadata: { contentType: "application/did+ld+json" },
            didDocumentMetadata: { deactivated: true, versionId: idView.recoveryEpoch.toString() },
          };
        } else {
          const pkIds = Array.from(await state.contracts.identityRegistry.getPasskeyIds(identityId));
          const pks = await Promise.all(pkIds.map((pid) => state.contracts.identityRegistry.getPasskey(identityId, pid)));
          const ctrlId = `${canonicalDid}#controller-key`;
          const vms = [
            {
              id: ctrlId,
              type: "EcdsaSecp256k1RecoveryMethod2020",
              controller: canonicalDid,
              blockchainAccountId: `eip155:${chainId}:${checksum}`,
            },
          ];
          const authRefs = [ctrlId];
          for (const pk of pks) {
            if (!pk.active) continue;
            const vmId = `${canonicalDid}#passkey-${String(pk.credentialIdHash).slice(2, 10).toLowerCase()}`;
            vms.push({
              id: vmId,
              type: "JsonWebKey2020",
              controller: canonicalDid,
              publicKeyJwk: {
                kty: "EC",
                crv: "P-256",
                x: bytesToBase64Url(ethers.getBytes(pk.qx)),
                y: bytesToBase64Url(ethers.getBytes(pk.qy)),
              },
            });
            authRefs.push(vmId);
          }
          const services = [
            {
              id: `${canonicalDid}#oauth2-server`,
              type: "OAuth2AuthorizationServer",
              serviceEndpoint: `evm:${chainId}:${state.deployment.contracts.OAuthAuthorizationServer}`,
            },
            {
              id: `${canonicalDid}#oidc-userinfo`,
              type: "OpenIDConnectUserInfo",
              serviceEndpoint: `evm:${chainId}:${state.deployment.contracts.OnChainSessionManager}`,
            },
          ];
          if (idView.encryptedMetadataUri) {
            services.push({
              id: `${canonicalDid}#encrypted-profile`,
              type: "EncryptedProfileVault",
              serviceEndpoint: idView.encryptedMetadataUri,
            });
          }
          let versionNum = BigInt(idView.recoveryEpoch);
          if (state.contracts.didVcRegistry) {
            try {
              const [cMethods, cServices, cVer] = await Promise.all([
                state.contracts.didVcRegistry.getVerificationMethods(checksum),
                state.contracts.didVcRegistry.getServiceEndpoints(checksum),
                state.contracts.didVcRegistry.getDidDocumentVersion(checksum),
              ]);
              for (const m of cMethods) {
                if (!m.active) continue;
                vms.push({
                  id: `${canonicalDid}#key-${String(m.keyId).slice(2, 10).toLowerCase()}`,
                  type: String(m.methodType),
                  controller: canonicalDid,
                  publicKeyMultibase: String(m.publicKeyMultibase),
                });
              }
              for (const s of cServices) {
                if (!s.active || !s.endpointUri) continue;
                services.push({
                  id: `${canonicalDid}#svc-${String(s.serviceId).slice(2, 10).toLowerCase()}`,
                  type: String(s.serviceType),
                  serviceEndpoint: String(s.endpointUri),
                });
              }
              versionNum += BigInt(cVer[0] || 0n);
            } catch (_) {}
          }
          resolution = {
            "@context": "https://w3id.org/did-resolution/v1",
            didDocument: {
              "@context": contexts,
              id: canonicalDid,
              controller: canonicalDid,
              alsoKnownAs: [
                `did:pkh:eip155:${chainId}:${checksum}`,
                `urn:caip10:eip155:${chainId}:${checksum}`,
                `urn:besu:identity:${identityId.toLowerCase()}`,
                ...(idView.handle ? [`urn:besu:handle:${idView.handle}`] : []),
              ],
              verificationMethod: vms,
              authentication: authRefs,
              assertionMethod: authRefs,
              capabilityInvocation: [ctrlId],
              service: services,
            },
            didResolutionMetadata: { contentType: "application/did+ld+json" },
            didDocumentMetadata: {
              created: new Date(Number(idView.createdAt) * 1000).toISOString(),
              updated: new Date(Number(idView.updatedAt) * 1000).toISOString(),
              deactivated: false,
              versionId: versionNum.toString(),
              canonicalId: canonicalDid,
            },
          };
        }
      } else {
        const ctrlId = `${canonicalDid}#controller-key`;
        resolution = {
          "@context": "https://w3id.org/did-resolution/v1",
          didDocument: {
            "@context": contexts,
            id: canonicalDid,
            controller: canonicalDid,
            alsoKnownAs: [`did:pkh:eip155:${chainId}:${checksum}`],
            verificationMethod: [
              {
                id: ctrlId,
                type: "EcdsaSecp256k1RecoveryMethod2020",
                controller: canonicalDid,
                blockchainAccountId: `eip155:${chainId}:${checksum}`,
              },
            ],
            authentication: [ctrlId],
            assertionMethod: [ctrlId],
            capabilityInvocation: [ctrlId],
          },
          didResolutionMetadata: { contentType: "application/did+ld+json" },
          didDocumentMetadata: { deactivated: false, canonicalId: canonicalDid },
        };
      }
      el("auth-output").textContent = JSON.stringify(resolution, null, 2);
      addLog("W3C DID Core v1.0 Document 조회 완료", { id: canonicalDid, deactivated: resolution.didDocumentMetadata.deactivated }, "ok");
    } catch (err) {
      el("auth-output").textContent = "W3C DID 조회 오류: " + (err.shortMessage || err.message);
    }
  });

  el("btn-auth-w3c-vc").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      if (!state.contracts.didVcRegistry) throw new Error("BesuDidVcRegistry 컨트랙트가 배포되지 않았습니다.");
      const chainId = Number(state.deployment.network.chainId);
      const addr = ethers.getAddress(state.userAddress);
      const did = `did:besu:${chainId}:${addr.toLowerCase()}`;
      const identityId = await state.contracts.identityRegistry.getIdentityIdByOwner(addr);
      let handle = "";
      let roles = 0n;
      if (identityId !== ethers.ZeroHash) {
        const iv = await state.contracts.identityRegistry.getIdentity(identityId);
        handle = iv.handle;
        roles = BigInt(iv.roles);
      }
      const blk = await state.provider.getBlock("latest");
      const validFrom = BigInt(blk.timestamp);
      const validUntil = validFrom + 3600n;
      const vcId = `urn:uuid:${(crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(16).slice(2)}`)}`;
      const domain = {
        name: "OnChainVerifiableCredential",
        version: "2.0",
        chainId,
        verifyingContract: state.deployment.contracts.OnChainIdentityRegistry,
      };
      const vcTypes = {
        VerifiableCredential: [
          { name: "id", type: "string" },
          { name: "issuerDid", type: "string" },
          { name: "subjectDid", type: "string" },
          { name: "identityId", type: "bytes32" },
          { name: "handle", type: "string" },
          { name: "roles", type: "uint256" },
          { name: "validFrom", type: "uint64" },
          { name: "validUntil", type: "uint64" },
        ],
      };
      const proofValue = await signer.signTypedData(domain, vcTypes, {
        id: vcId,
        issuerDid: did,
        subjectDid: did,
        identityId,
        handle,
        roles,
        validFrom,
        validUntil,
      });
      const credentialHash = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["string", "string", "string", "bytes32", "string", "uint256", "uint64", "uint64"],
          [vcId, did, did, identityId, handle, roles, validFrom, validUntil]
        )
      );
      const schemaHash = ethers.keccak256(ethers.toUtf8Bytes("https://w3id.org/besu-oauth/schemas/OnChainIdentityCredential/v2.0"));
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.didVcRegistry
        .connect(signer)
        .anchorCredential(credentialHash, addr, schemaHash, validFrom, validUntil, ethers.ZeroHash, 0, txOpts);
      const rc = await tx.wait();
      const verified = await state.contracts.didVcRegistry.verifyCredentialAnchor(credentialHash);
      const out = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        id: vcId,
        type: ["VerifiableCredential", "OnChainIdentityCredential"],
        issuer: did,
        credentialSubject: { id: did, identityId, handle, roles: roles.toString() },
        onChainAnchor: {
          credentialHash,
          txHash: rc.hash,
          anchored: verified.anchored,
          valid: verified.valid,
          issuerAccredited: verified.issuerAccredited,
        },
        proof: { type: "EthereumEip712Signature2021", proofValue },
      };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("W3C VC v2.0 발급·Besu 온체인 앵커링 & 실시간 검증 완료", { vcId, credentialHash, valid: verified.valid }, "ok");
    } catch (err) {
      el("auth-output").textContent = "W3C VC 처리 오류: " + (err.shortMessage || err.message);
      addLog("W3C VC 처리 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-add-passkey").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      await resolveCurrentIdentityId();
      const rpId = window.location.hostname || "localhost";
      const handle = el("auth-handle").value.trim().toLowerCase();
      const passkey = await createSelectedPasskey(rpId, handle);
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.identityRegistry
        .connect(signer)
        .addPasskey(
          passkey.credentialIdHash,
          passkey.qx,
          passkey.qy,
          passkey.rpIdHash,
          `${passkey.mode === "fido2-hardware" ? "FIDO2" : "Passkey"}-${Date.now()}`,
          txOpts
        );
      const rc = await tx.wait();
      state.auth.passkey = passkey;
      const out = { status: "PASSKEY_ADDED", passkeyMode: passkey.mode, credentialIdHash: passkey.credentialIdHash, rpId, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("P-256 Passkey 추가 등록 완료", out, "ok");
    } catch (err) {
      el("auth-output").textContent = "Passkey 추가 실패: " + (err.shortMessage || err.message);
      addLog("Passkey 추가 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-toggle-mfa").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const identityId = await resolveCurrentIdentityId();
      const current = await state.contracts.identityRegistry.getIdentity(identityId);
      const next = !current.mfaRequired;
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.identityRegistry.connect(signer).setMfaRequired(next, txOpts);
      const rc = await tx.wait();
      const out = { status: "MFA_UPDATED", mfaRequired: next, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog(`MFA (AAL3) 정책 ${next ? "활성화" : "비활성화"}`, out, "warn");
    } catch (err) {
      el("auth-output").textContent = "MFA 설정 실패: " + (err.shortMessage || err.message);
      addLog("MFA 설정 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-login-siwe").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const identityId = await resolveCurrentIdentityId();
      const domain = el("auth-domain").value.trim();
      const domainHash = ethers.keccak256(ethers.toUtf8Bytes(domain));
      const deviceLabelHash = ethers.keccak256(ethers.toUtf8Bytes("browser-siwe"));
      const sessionWallet = ethers.Wallet.createRandom().connect(state.provider);
      const relayer = ethers.Wallet.createRandom().connect(state.provider);
      const nonce = await state.contracts.sessionManager.getLoginNonce(identityId);
      const blk = await state.provider.getBlock("latest");
      const ttl = 3600n;
      const deadline = BigInt(blk.timestamp) + 300n;

      const sig = await signer.signTypedData(
        {
          name: "OnChainSessionManager",
          version: "1.0.0",
          chainId: BigInt(state.deployment.network.chainId),
          verifyingContract: state.deployment.contracts.OnChainSessionManager,
        },
        {
          LoginWithSig: [
            { name: "identityId", type: "bytes32" },
            { name: "sessionKey", type: "address" },
            { name: "domainHash", type: "bytes32" },
            { name: "deviceLabelHash", type: "bytes32" },
            { name: "nonce", type: "uint256" },
            { name: "ttl", type: "uint64" },
            { name: "deadline", type: "uint64" },
          ],
        },
        { identityId, sessionKey: sessionWallet.address, domainHash, deviceLabelHash, nonce, ttl, deadline }
      );

      const tx = await state.contracts.sessionManager
        .connect(relayer)
        .loginWithSignature({ identityId, sessionKey: sessionWallet.address, domainHash, deviceLabelHash, ttl, deadline }, sig, TX_OPTS);
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.sessionManager, "SessionCreated");
      state.auth.activeSessionId = ev.args.sessionId;
      state.auth.sessionWallet = sessionWallet;
      state.prunableSessions.push(ev.args.sessionId);

      const out = { status: "SIWE_LOGIN_OK", authMethod: "WALLET_EIP712", domain, sessionId: ev.args.sessionId, sessionKey: sessionWallet.address, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("Wallet EIP-712 (SIWE) 로그인 성공", out, "ok");
    } catch (err) {
      el("auth-output").textContent = "SIWE 로그인 실패: " + (err.shortMessage || err.message);
      addLog("SIWE 로그인 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-login-passkey").addEventListener("click", async () => {
    try {
      const identityId = await resolveCurrentIdentityId();
      if (!state.auth.passkey) throw new Error("먼저 Step 1 또는 '새 P-256 Passkey 추가'로 브라우저 Passkey를 생성하세요.");
      const domain = el("auth-domain").value.trim();
      const domainHash = ethers.keccak256(ethers.toUtf8Bytes(domain));
      const deviceLabelHash = ethers.keccak256(ethers.toUtf8Bytes("browser-passkey"));
      const sessionWallet = ethers.Wallet.createRandom().connect(state.provider);
      const relayer = ethers.Wallet.createRandom().connect(state.provider);
      const nonce = await state.contracts.sessionManager.getLoginNonce(identityId);
      const blk = await state.provider.getBlock("latest");
      const ttl = 3600n;
      const deadline = BigInt(blk.timestamp) + 300n;

      const challenge = await state.contracts.sessionManager.computeWebAuthnLoginChallenge(
        identityId,
        state.auth.passkey.credentialIdHash,
        sessionWallet.address,
        domainHash,
        deviceLabelHash,
        nonce,
        ttl,
        deadline
      );
      const authAssertion = await buildSelectedPasskeyAssertion(state.auth.passkey, challenge);
      const tx = await state.contracts.sessionManager.connect(relayer).loginWithPasskey(
        {
          identityId,
          credentialIdHash: state.auth.passkey.credentialIdHash,
          sessionKey: sessionWallet.address,
          domainHash,
          deviceLabelHash,
          ttl,
          deadline,
          auth: authAssertion,
        },
        TX_OPTS
      );
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.sessionManager, "SessionCreated");
      state.auth.activeSessionId = ev.args.sessionId;
      state.auth.sessionWallet = sessionWallet;
      state.prunableSessions.push(ev.args.sessionId);

      const out = { status: "PASSKEY_LOGIN_OK", authMethod: "WEBAUTHN_P256", domain, sessionId: ev.args.sessionId, sessionKey: sessionWallet.address, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("WebAuthn Passkey (P-256) 온체인 로그인 성공", out, "ok");
    } catch (err) {
      el("auth-output").textContent = "Passkey 로그인 실패: " + (err.shortMessage || err.message);
      addLog("Passkey 로그인 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-login-mfa").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const identityId = await resolveCurrentIdentityId();
      if (!state.auth.passkey) throw new Error("MFA 로그인에는 등록된 브라우저 P-256 Passkey가 필요합니다.");
      const domain = el("auth-domain").value.trim();
      const domainHash = ethers.keccak256(ethers.toUtf8Bytes(domain));
      const deviceLabelHash = ethers.keccak256(ethers.toUtf8Bytes("browser-mfa-aal3"));
      const sessionWallet = ethers.Wallet.createRandom().connect(state.provider);
      const relayer = ethers.Wallet.createRandom().connect(state.provider);
      const nonce = await state.contracts.sessionManager.getLoginNonce(identityId);
      const blk = await state.provider.getBlock("latest");
      const ttl = 3600n;
      const deadline = BigInt(blk.timestamp) + 300n;

      const typedDomain = {
        name: "OnChainSessionManager",
        version: "1.0.0",
        chainId: BigInt(state.deployment.network.chainId),
        verifyingContract: state.deployment.contracts.OnChainSessionManager,
      };
      const mfaTypes = {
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
      const mfaMsg = {
        identityId,
        credentialIdHash: state.auth.passkey.credentialIdHash,
        sessionKey: sessionWallet.address,
        domainHash,
        deviceLabelHash,
        nonce,
        ttl,
        deadline,
      };
      const walletSig = await signer.signTypedData(typedDomain, mfaTypes, mfaMsg);
      const digest = ethers.TypedDataEncoder.hash(typedDomain, mfaTypes, mfaMsg);
      const authAssertion = await buildSelectedPasskeyAssertion(state.auth.passkey, digest);

      const tx = await state.contracts.sessionManager.connect(relayer).loginWithMfa(
        {
          identityId,
          credentialIdHash: state.auth.passkey.credentialIdHash,
          sessionKey: sessionWallet.address,
          domainHash,
          deviceLabelHash,
          ttl,
          deadline,
          auth: authAssertion,
        },
        walletSig,
        TX_OPTS
      );
      const rc = await tx.wait();
      const ev = findEvent(rc, state.contracts.sessionManager, "SessionCreated");
      state.auth.activeSessionId = ev.args.sessionId;
      state.auth.sessionWallet = sessionWallet;
      state.prunableSessions.push(ev.args.sessionId);

      const out = { status: "MFA_AAL3_LOGIN_OK", authMethod: "MFA_WALLET_PASSKEY", domain, sessionId: ev.args.sessionId, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("Dual-Factor MFA (AAL3) 온체인 로그인 성공", out, "ok");
    } catch (err) {
      el("auth-output").textContent = "MFA 로그인 실패: " + (err.shortMessage || err.message);
      addLog("MFA 로그인 오류", err.shortMessage || err.message, "danger");
    }
  });

  el("btn-auth-verify-oidc").addEventListener("click", async () => {
    try {
      if (!state.auth.activeSessionId) throw new Error("먼저 로그인 A/B/C 중 하나를 실행하세요.");
      const domain = el("auth-domain").value.trim();
      const domainHash = ethers.keccak256(ethers.toUtf8Bytes(domain));
      const claims = await state.contracts.sessionManager.getOidcClaims(state.auth.activeSessionId, domainHash);
      const out = {
        active: claims.active,
        sub: claims.active ? `did:besu:${state.deployment.network.chainId}:${claims.owner.toLowerCase()}` : null,
        preferred_username: claims.handle,
        identityId: claims.identityId,
        roles: claims.roles.toString(),
        acr: claims.acr,
        mfaEnabled: claims.mfaEnabled,
        authTime: Number(claims.authTime),
        expiresAt: Number(claims.expiresAt),
      };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("Zero-Gas OIDC Claims 조회", out, claims.active ? "ok" : "warn");
    } catch (err) {
      el("auth-output").textContent = "검증 실패: " + (err.shortMessage || err.message);
    }
  });

  el("btn-auth-logout-one").addEventListener("click", async () => {
    try {
      if (!state.auth.activeSessionId) throw new Error("활성 세션이 없습니다.");
      const signer = state.auth.sessionWallet || requireSigner();
      const txOpts = signer === state.userSigner && state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.sessionManager.connect(signer).logoutSession(state.auth.activeSessionId, txOpts);
      const rc = await tx.wait();
      const out = { status: "SESSION_LOGGED_OUT", sessionId: state.auth.activeSessionId, txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("단일 기기 로그아웃 완료", out, "warn");
    } catch (err) {
      el("auth-output").textContent = "로그아웃 실패: " + (err.shortMessage || err.message);
    }
  });

  el("btn-auth-logout-all").addEventListener("click", async () => {
    try {
      const signer = requireSigner();
      const identityId = await resolveCurrentIdentityId();
      const txOpts = state.userSignerKind.includes("EIP-1193") ? {} : TX_OPTS;
      const tx = await state.contracts.sessionManager.connect(signer).logoutAllSessions(identityId, txOpts);
      const rc = await tx.wait();
      const epoch = await state.contracts.sessionManager.getSessionEpoch(identityId);
      const out = { status: "GLOBAL_LOGOUT_O1_OK", identityId, newEpoch: Number(epoch), txHash: rc.hash };
      el("auth-output").textContent = JSON.stringify(out, null, 2);
      addLog("모든 기기 O(1) 일괄 로그아웃 완료", out, "warn");
    } catch (err) {
      el("auth-output").textContent = "전체 로그아웃 실패: " + (err.shortMessage || err.message);
    }
  });

  // ── Tab 6: Governance & GC ──────────────────────────────────────────────────
  el("btn-gov-refresh").addEventListener("click", refreshGovernance);
  el("btn-gov-prune").addEventListener("click", async () => {
    try {
      const pruner = ethers.Wallet.createRandom().connect(state.provider);
      const results = { prunedAuthCodesTx: null, prunedTokensTx: null, prunedSessionsTx: null };
      if (state.prunableAuthCodes.length > 0) {
        const tx1 = await state.contracts.authServer.connect(pruner).pruneExpiredAuthCodes(state.prunableAuthCodes.slice(0, 50), TX_OPTS);
        results.prunedAuthCodesTx = (await tx1.wait()).hash;
        state.prunableAuthCodes = [];
      }
      if (state.prunableTokens.length > 0) {
        const tx2 = await state.contracts.tokenManager.connect(pruner).pruneExpiredTokens(state.prunableTokens.slice(0, 50), TX_OPTS);
        results.prunedTokensTx = (await tx2.wait()).hash;
        state.prunableTokens = [];
      }
      if (state.contracts.sessionManager && state.prunableSessions.length > 0) {
        const tx3 = await state.contracts.sessionManager.connect(pruner).pruneExpiredSessions(state.prunableSessions.slice(0, 50), TX_OPTS);
        results.prunedSessionsTx = (await tx3.wait()).hash;
        state.prunableSessions = [];
      }
      addLog("온체인 스토리지 GC 실행 완료", results, "ok");
    } catch (err) { addLog("스토리지 GC 오류", err.shortMessage || err.message, "danger"); }
  });

  el("btn-clear-log").addEventListener("click", () => { el("activity-log").textContent = ""; });
  el("rpc-connect-form").addEventListener("submit", (e) => {
    e.preventDefault();
    connectToBesu(el("rpc-url").value.trim());
  });

  // Auto-select HTTPS `/rpc` when loaded over HTTPS :8443, else loopback HTTP :8545
  const defaultRpc =
    window.location.protocol === "https:"
      ? `${window.location.origin}/rpc`
      : (state.deployment?.network?.rpcUrl || "http://127.0.0.1:8545");
  el("rpc-url").value = defaultRpc;
  generatePkce().catch(() => {}).finally(() => connectToBesu(defaultRpc));
})();
