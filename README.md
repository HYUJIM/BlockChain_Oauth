# Production-Hardened 100% On-Chain OIDC Login & OAuth 2.0 on Hyperledger Besu QBFT

중앙 인증/OAuth 서버와 데이터베이스 없이 **Hyperledger Besu QBFT 4-Validator 블록체인 네트워크와 스마트 컨트랙트만으로 실제 운영 수준(Production-Grade)의 블록체인 로그인(DID · SIWE/EIP-712 · WebAuthn Passkey P-256 · MFA AAL3 · Social Recovery · OIDC)과 OAuth 2.0 전체 표준을 통합 구현**하고, 단일 명령으로 자동 구축·배포·검증하는 시스템입니다.

---

## 프로덕션 보안 및 운영 아키텍처

| 영역 | 구현된 프로덕션 하드닝 |
|---|---|
| **거버넌스 & 업그레이드** | 전 코어 컨트랙트 **ERC-1967 UUPS 업그레이드 가능 프록시** 배포. 모든 Admin·Upgrader 권한을 **M-of-N Multisig(`OAuthMultisig`) + Timelock(`OAuthTimelock`)**으로 이관하고 배포자 EOA 권한을 즉시 **영구 포기(Renounce)**. 비상 대응 전용 `GUARDIAN_ROLE`은 Timelock 대기 없이 즉시 `pause()`·토큰/클라이언트 폐기만 가능(해제/업그레이드 불가). |
| **네트워크 & RPC 방어** | Besu `26.12.0` 고정 이미지 + 네이티브 **P2P 노드 화이트리스트(`permissions_config.toml`)** 활성화 + **G1GC(`MaxGCPauseMillis=50`) 및 `max-active-connections=256` 튜닝**. 모든 노드에서 `ADMIN`/`TXPOOL`/`DEBUG` RPC 전면 비활성화 및 내부 서브넷 격리. 앞단 **Nginx `1.27-alpine` HA RPC Gateway(`gateway/nginx.conf`)**가 Per-IP 레이트 리미팅, 64KB 요청 크기 제한, **TLS 1.3 + AEAD 전용 TLS 1.2 암호군 + `ssl_session_tickets off`(PFS, `DEEP-SEC-5`)**, **Slowloris 소켓 타임아웃 방어 & Gzip + `open_file_cache` + 업스트림 `keepalive_requests 10000`**, **`Origin: null` 샌드박스 우회 차단**, **WS/WSS(`:8546`/`:8444`) CSWSH Origin 검증 및 4노드 WS/HTTP 자동 장애조치** 제공. 전 컨테이너에 `no-new-privileges:true` 및 `cap_drop: [ALL]` 최소 권한 적용. |
| **Kubernetes / Helm & ArgoCD GitOps** | 프로덕션 **Helm 차트(`charts/blockchain-oauth/`)** 및 **ArgoCD GitOps(`gitops/argocd/`)** 완비 (`AppProject` 최소 권한, `Application`/`ApplicationSet` 다중 환경 `dev`/`staging`/`prod`, Sync Wave 순서 보장). **CVE-2025-1974(IngressNightmare) 대응을 위해 `configuration-snippet` 완전 제거(`DEEP-SEC-3`)** 및 네이티브 Ingress HSTS + 애플리케이션 네이티브 보안 헤더 적용. **CIS Kubernetes Benchmark & Pod Security Standards(`restricted`)** 전면 준수(`runAsNonRoot`, `readOnlyRootFilesystem`, `drop: [ALL]`, `RuntimeDefault`, `automountServiceAccountToken: false`), **Zero-Trust Default-Deny `NetworkPolicy`(Cloud IMDS `169.254.169.254/32` 차단)**, Besu QBFT 정족수 보호 `PodDisruptionBudget(minAvailable: 3)`, `HPA`, `ExternalSecrets` 지원. |
| **Prometheus & Grafana 보안 모니터링** | 고정 이미지(`prom/prometheus:v3.2.1`, `grafana/grafana:11.5.2`) + `read_only` 루트 FS + 하드코딩 기본 비밀번호(`admin`) 및 배포키 제거(`OPS-SEC-1/2`). 4대 경보 그룹 13종 PromQL 룰([`ops/prometheus/alerts.yml`](ops/prometheus/alerts.yml) · `promtool` 검증 완료), Kubernetes `ServiceMonitor`/`PrometheusRule`, **12패널 Grafana 대시보드**(Besu QBFT · OAuth/OIDC 보안 · W3C DID/VC/VP · Rust Zero-Copy 캐시) 자동 프로비저닝. |
| **키 관리 & 암호화 백업** | `deployments/besu-qbft.json` 및 `dashboard/deployment.js`에 **개인키 0건 포함**. Validator 키 파일 `chmod 600` 제한. `--mode prod` 실행 시 테스트 제네시스 계정 전면 제거. `BACKUP_PASSPHRASE` 설정 시 `backup-validators.sh`가 **OpenSSL AES-256-CBC (PBKDF2 210,000 iter)** 암호화 백업(`.tar.gz.enc`) 및 `decrypt` 복호화 지원. |
| **Zero-Gas 스팸 방어 & 증분 스토리지 GC** | `OAuthClientRegistry`가 `openRegistration = false` 기본값 및 **RFC 6749 §3.1.2 `redirectUri` HTTPS/루프백 강제 · `#` 프래그먼트/제어문자 차단(`AUDIT-SEC-3`)** 수행. `BesuDidVcRegistry`는 미등록 익명 EOA 쓰기 차단 + 운영 모드 공인 발급자 전용 앵커링 정책(`requireAccreditedIssuerForAnchoring`, `DEEP-SEC-2`) + 만료 VC 무허가 GC(`pruneExpiredCredentials`, 폐기 툼스톤 영구 보존)를 제공. `SampleResourceVault` 메트릭은 1,000건 고정 링버퍼(`AUDIT-SEC-4`)로 무한 증가 차단. 만료·소비된 인가 코드, 기기 코드, 토큰, 세션, W3C VC 앵커를 정리하는 **증분 블록 커서(`lastScannedBlock`) + 64-Way 병렬 배치 무허가 스토리지 GC**를 Node.js(`ops/storage-gc-worker.ts`) 및 순수 Rust 바이너리(`rust-storage-gc`)로 제공. |
| **프라이버시 & GDPR 준수** | Device Flow(`RFC 8628`)는 로컬 생성 `userCode`의 **해시(`userCodeHash`)만 온체인 등록/방출**(평문 로그 제로) + 승인 시 `clientId`·`scopesHash` 명시 검증으로 피싱 차단. `SampleResourceVault`는 평문 PII 대신 **암호화 커밋먼트·암호문 바이트**만 저장하고 **GDPR 삭제권(`eraseOwnData`)** 지원. |
| **W3C 블록체인 표준 & Besu 온체인 DID/VC/VP** | `OnChainIdentityRegistry` + `WebAuthnP256Verifier` + `OnChainSessionManager` + **`BesuDidVcRegistry`(UUPS)** 및 SDK([`sdk/src/w3c.ts`](sdk/src/w3c.ts))가 **W3C DID Core v1.0 & DID Resolution v1(`GET /did/...`, 온체인 커스텀 VerificationMethod/ServiceEndpoint + 1-tx 일괄 비상 폐기 `revokeAllVerificationMethods`, CAIP-10 `blockchainAccountId`, RFC 7517 P-256 Passkey `JsonWebKey2020`, `deactivated:true`)**, **W3C VCDM v2.0 Zero-PII 온체인 앵커링 & 공인 발급자(Trusted Issuer) 레지스트리(`POST /w3c/credentials/verify`, 미래 시점 `validFrom` 동결 우회 차단 `DEEP-SEC-1`)**, **W3C Bitstring Status List v1.0(`GET /w3c/status-list/<listId>`, GZIP+Base64URL 실시간 비트맵, 비가역 폐기)**, **W3C Verifiable Presentation v2.0(`POST /w3c/presentations/verify`, `challenge`/`domain` 재전송 방어 & Holder 바인딩)**, **W3C WebAuthn Level 3 §7.2(EIP-7951 `0x100` 가속)** 제공. |
| **기존 HTTP 시스템 연동 & Zero-Copy Rust 엣지** | 선택형 **100% 무상태 HTTP 표준 어댑터**(`adapter/server.ts` 및 고성능 **Rust `rust-services/`** — `axum` + `alloy` + **Zero-Copy `AxumBytes` 캐시(Discovery/Introspect/DID/Bitstring Status List 전종 지원, `DEEP-PERF-1`)** + **Singleflight 스탬피드 병합** + **0-RPC WS `newHeads` 블록 타임스탬프(`DEEP-PERF-2`)** + **`SizeAbove(512)` 조건부 Gzip & 튜닝형 마이크로배칭(`DEEP-PERF-3`)** + **멀티 Validator RPC 페일오버 풀** + **동시성 백프레셔(`ConcurrencyLimitLayer`) & K8s `SIGTERM` 정상 종료(`DEEP-SEC-5`)** + **PoP 무캐시 직접 검증**)가 DB·개인키 없이 W3C DID/VC 및 OIDC/OAuth 표준 엔드포인트를 온체인 컨트랙트로 중계. Rust 보안 모니터는 **HTTP 3xx 리다이렉트 차단(`Policy::none()`) + RFC1918/CGNAT/IPv6 ULA/IMDS SSRF 방어(`DEEP-SEC-4`)**가 적용된 `ALERT_WEBHOOK_URL` 실시간 알림 지원. |

---

## 빠른 시작

### 1. 개발/검증 원클릭 자동 구축 (`dev` 모드)
```bash
./scripts/bootstrap.sh --reset
```
4노드 Besu QBFT + P2P Permissioning + Nginx HA RPC Gateway + UUPS/Multisig/Timelock 배포 + 라이브 보안·HA/BFT 장애조치 E2E 테스트까지 한 번에 완료됩니다.

### 2. 운영 모드 배포 (`prod` 모드 — 테스트 계정/키 전면 배제)
```bash
cp .env.example .env
# .env에 실제 MULTISIG_OWNERS, GUARDIAN_ADDRESS, TIMELOCK_MIN_DELAY, DEPLOYER_PRIVATE_KEY(KMS/HSM) 입력
./scripts/bootstrap.sh --mode prod --reset
```

---

## 주요 명령어

| 명령어 | 설명 |
|---|---|
| `npm run bootstrap` | 원클릭 멱등 구축 (망 + TLS + HA 게이트웨이 + UUPS/거버넌스 배포 + 라이브 E2E) |
| `npm run bootstrap:prod` | `.env` 기반 운영 모드 구축 (테스트 계정 0건) |
| `npm run audit:security` | 정적 보안 분석기(Solidity/인프라/CSP) + 단위·레드팀·퍼징(Fuzzing) 전수 검증 |
| `npm run dashboard:open` | HTTPS Strict-CSP + Web Crypto AES-256-GCM 대시보드 열기 (`https://127.0.0.1:8443/dashboard/`) |
| `npm run ops:monitor` | 실시간 탈취/거버넌스 알림 워커 + Prometheus `/metrics` 익스포터 (`:9100`) |
| `npm run ops:gc` | 무허가 만료 코드/토큰 자동 스토리지 GC 워커 (`--once` 크론잡 지원) |
| `npm run ops:monitoring:up` | Prometheus(`:9090`) + 사전 구성된 Grafana 대시보드(`:3000`) 기동 |
| `npm run ops:backup` | Validator/배포 설정 스냅샷 백업 (Validator 개인키 자동 제외) |
| `npm run adapter:start` | 선택형 100% 무상태 HTTP OAuth 2.0/OIDC 어댑터 기동 (`http://127.0.0.1:8080`, 기본 PoP 필수) |
| `npm run rust:build` | 고성능 Rust OIDC/OAuth 게이트웨이 · 보안 모니터 · 스토리지 GC 3종 릴리즈 빌드 (`rust-services/`) |
| `npm run rust:adapter` | Rust (`axum` + `alloy`) WS `newHeads` 블록-동기 캐시 & 멀티-RPC 페일오버 OIDC/OAuth 게이트웨이 기동 (`:8081`) |
| `npm run rust:monitor` | Rust 초경량 24/7 보안 이벤트 모니터, 웹훅 알림(`ALERT_WEBHOOK_URL`) & Prometheus `/metrics` (`:9101`) |
| `npm run rust:gc` | 순수 Rust 무허가 0-ETH 스토리지 GC 워커 (`--once` 크론잡 지원) |
| `npm run sdk:build` | 배포용 `@hyujim/blockchain-oauth-sdk` TypeScript SDK 및 12종 ABI 빌드 (테스트 키 0건) |
| `npm run bench:adapter` | Node.js vs Rust(무캐시 / 블록-동기 캐시) 라이브 Besu QBFT HTTP 검증 벤치마크 |
| `npm run demo:cli -- --all` | 4대 Grant + 암호화 Vault + 스토리지 GC 전체 CLI 시연 |
| `npm run test:e2e` | 라이브 4노드 보안 감사 + HTTP 어댑터 + **Primary `validator-1` 중단 HA/BFT 장애조치** E2E |
| `npm run network:reset` | 컨테이너·네트워크 키·배포 매니페스트 완전 초기화 |

---

## 컨트랙트 구성

- **거버넌스 & 프록시**: [`OAuthMultisig.sol`](contracts/governance/OAuthMultisig.sol), [`OAuthTimelock.sol`](contracts/governance/OAuthTimelock.sol), [`OAuthProxy.sol`](contracts/governance/OAuthProxy.sol)
- **온체인 로그인 & W3C DID/VC 레이어 (UUPS Upgradeable)**: [`OnChainIdentityRegistry.sol`](contracts/auth/OnChainIdentityRegistry.sol), [`WebAuthnP256Verifier.sol`](contracts/auth/WebAuthnP256Verifier.sol), [`OnChainSessionManager.sol`](contracts/auth/OnChainSessionManager.sol), [`BesuDidVcRegistry.sol`](contracts/w3c/BesuDidVcRegistry.sol)
- **OAuth 2.0 코어 (UUPS Upgradeable)**: [`OAuthScopeRegistry.sol`](contracts/OAuthScopeRegistry.sol), [`OAuthClientRegistry.sol`](contracts/OAuthClientRegistry.sol), [`OAuthTokenManager.sol`](contracts/OAuthTokenManager.sol), [`OAuthAuthorizationServer.sol`](contracts/OAuthAuthorizationServer.sol)
- **리소스 서버 (Zero-PII & GDPR)**: [`OAuthResourceGuard.sol`](contracts/resource/OAuthResourceGuard.sol), [`SampleResourceVault.sol`](contracts/resource/SampleResourceVault.sol)

---

## 멀티 리눅스 배포판 CI 검증 (GitHub Actions)

[`.github/workflows/ci.yml`](.github/workflows/ci.yml)에서 `main` 대상 PR 및 푸시마다 아래 2계층 자동 검증을 수행합니다.

1. **멀티 리눅스 배포판 매트릭스 (`linux-distro-matrix`)**: **Ubuntu 22.04 LTS**, **Ubuntu 24.04 LTS**, **Debian 12 (Bookworm)**, **Kali Linux (Rolling)**, **Rocky Linux 9 (RHEL 9)** 공식 컨테이너에서 셸 스크립트 구문·네이티브 OpenSSL ECDSA P-256 TLS 인증서 생성·평문/AES-256-CBC PBKDF2 암호화 제로키 백업 및 복호화·Solidity `0.8.28` 컴파일·TypeScript 타입체크·213항목 정적 보안 감사·29개 단위/거버넌스/레드팀/W3C 표준/75회 퍼징 전수 실행
2. **라이브 4노드 Besu QBFT + HA/BFT E2E (`live-besu-e2e-linux`)**: Ubuntu 22.04 / 24.04 호스트에서 원클릭 부트스트랩(Osaka EIP-7951 네이티브 P-256 프리컴파일 + 최소 권한 컨테이너), 비루트 Linux 권한 호환성, 9/9 라이브 E2E(WS CSWSH 403, `Origin: null` 403, EIP-7951 가스 검증, Primary `validator-1` 중단 HA/BFT 장애조치 포함), Rocky 9/Kali 라이브 TLS 1.3·RPC 연동, CLI 데모, 실시간 보안 모니터·GC·백업, Rust 3종 바이너리(`rust-oauth-adapter`, `rust-security-monitor`, `rust-storage-gc`) 라이브 검증, `DEPLOY_MODE=prod` 제로 테스트 계정 제네시스 검증
3. **공급망 & 취약점 자동 보안 게이트 (`security-supply-chain-scan`)**: PR마다 `npm audit --omit=dev --audit-level=high`, `cargo test --locked`(SSRF·DNS Rebinding 단위 테스트), `Trivy`(CVE·시크릿·Helm/Docker IaC `HIGH/CRITICAL` 0건 강제) 전수 검증

---

## GitHub Packages (npm SDK & GHCR Docker 이미지)

[`.github/workflows/packages.yml`](.github/workflows/packages.yml)에서 릴리즈 발행 및 수동 실행 시 아래 패키지를 자동 빌드·게시합니다.

- **npm SDK (`@hyujim/blockchain-oauth-sdk`)** — GitHub Packages npm Registry
  ```bash
  # .npmrc: @hyujim:registry=https://npm.pkg.github.com
  npm install @hyujim/blockchain-oauth-sdk ethers
  ```
- **Rust 엣지 서비스 이미지 (`linux/amd64`, `linux/arm64` 멀티아키텍처, non-root)**
  ```bash
  docker pull ghcr.io/hyujim/blockchain-oauth-rust-services:latest
  # 기본 엔트리포인트: rust-oauth-adapter (또는 --entrypoint /usr/local/bin/rust-security-monitor | rust-storage-gc)
  ```
- **UUPS 스마트 컨트랙트 배포 이미지 (`linux/amd64`, `linux/arm64` 멀티아키텍처, non-root)**
  ```bash
  docker pull ghcr.io/hyujim/blockchain-oauth-deployer:latest
  ```

---

## 실서비스 투입 전 최종 운영 권고

- 본 저장소는 로컬/단일 호스트 자동 실행을 위해 Docker Compose를 사용합니다. 실제 프로덕션에서는 4대 이상의 Validator를 **서로 다른 물리 서버 / 가용영역(AZ) / 참여 기관**으로 분산 배치하고, Validator 키는 KMS/HSM(HashiCorp Vault, AWS KMS 등)에 보관하며, Nginx 앞단에 공인 TLS(HTTPS/WSS) 인증서를 적용하십시오.
- 실제 대규모 자산이나 중요 인증 시스템에 투입하기 전에는 제3자 스마트 컨트랙트 보안 감사(External Audit) 및 불변성 퍼징(Fuzzing)을 수행하는 것을 권장합니다.
