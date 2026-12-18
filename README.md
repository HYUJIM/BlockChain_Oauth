# Production-Hardened 100% On-Chain OIDC Login & OAuth 2.0 on Hyperledger Besu QBFT

중앙 인증/OAuth 서버와 데이터베이스 없이 **Hyperledger Besu QBFT 4-Validator 블록체인 네트워크와 스마트 컨트랙트만으로 실제 운영 수준(Production-Grade)의 블록체인 로그인(DID · SIWE/EIP-712 · WebAuthn Passkey P-256 · MFA AAL3 · Social Recovery · OIDC)과 OAuth 2.0 전체 표준을 통합 구현**하고, 단일 명령으로 자동 구축·배포·검증하는 시스템입니다.

---

## 프로덕션 보안 및 운영 아키텍처

| 영역 | 구현된 프로덕션 하드닝 |
|---|---|
| **거버넌스 & 업그레이드** | 전 코어 컨트랙트 **ERC-1967 UUPS 업그레이드 가능 프록시** 배포. 모든 Admin·Upgrader 권한을 **M-of-N Multisig(`OAuthMultisig`) + Timelock(`OAuthTimelock`)**으로 이관하고 배포자 EOA 권한을 즉시 **영구 포기(Renounce)**. 비상 대응 전용 `GUARDIAN_ROLE`은 Timelock 대기 없이 즉시 `pause()`·토큰/클라이언트 폐기만 가능(해제/업그레이드 불가). |
| **네트워크 & RPC 방어** | Besu 네이티브 **P2P 노드 화이트리스트(`permissions_config.toml`)** 활성화. 모든 노드에서 `ADMIN`/`TXPOOL`/`DEBUG` RPC 전면 비활성화 및 내부 서브넷 격리. 앞단 **Nginx HA RPC Gateway(`gateway/nginx.conf`)**가 Per-IP 레이트 리미팅, 64KB 요청 크기 제한, 엄격한 CORS, **4노드 자동 장애조치(Primary `validator-1` 중단 시 자동 백업 라우팅)** 제공. |
| **키 관리 & 제로 시크릿** | `deployments/besu-qbft.json` 및 `dashboard/deployment.js`에 **개인키 0건 포함**. Validator 키 파일 `chmod 600` 제한. `--mode prod` 실행 시 테스트 제네시스 계정 전면 제거. |
| **Zero-Gas 스팸 방어 & 스토리지 GC** | `OAuthClientRegistry.openRegistration = false` 기본값(검증된 클라이언트만 등록). 만료·소비된 인가 코드, 기기 코드, 토큰을 누구나 정리할 수 있는 **무허가 스토리지 가비지 컬렉션(`pruneExpiredAuthCodes`, `pruneExpiredDeviceCodes`, `pruneExpiredTokens`)** 제공(RFC 9700 재사용 탐지 무결성 보존). |
| **프라이버시 & GDPR 준수** | Device Flow(`RFC 8628`)는 로컬 생성 `userCode`의 **해시(`userCodeHash`)만 온체인 등록/방출**(평문 로그 제로) + 승인 시 `clientId`·`scopesHash` 명시 검증으로 피싱 차단. `SampleResourceVault`는 평문 PII 대신 **암호화 커밋먼트·암호문 바이트**만 저장하고 **GDPR 삭제권(`eraseOwnData`)** 지원. |
| **블록체인 로그인 & OIDC** | `OnChainIdentityRegistry` + `WebAuthnP256Verifier` + `OnChainSessionManager`(UUPS)가 중앙 비밀번호 DB 없이 **W3C DID(`did:besu:13370:...`)**, **실제 온체인 WebAuthn/Passkey(OpenZeppelin `WebAuthn.sol` + `P256.sol` secp256r1 + `rpIdHash` 피싱 차단 + `UV=1`)**, **SIWE/EIP-712**, **Dual-Factor MFA(AAL3)**, **다중 기기 세션 & O(1) 일괄 로그아웃**, **M-of-N Social Recovery + Timelock(복구 시 기존 Passkey 전면 폐기)**, **실시간 계정 동결(OAuth 토큰 연쇄 차단)**, **운영 닫힌 등록(`openIdentityRegistration=false`) & 예약 핸들 보호**, **OIDC Claims 브리지** 제공. |
| **기존 HTTP 시스템 연동 & Rust 엣지** | 선택형 **100% 무상태 HTTP 표준 어댑터**(`adapter/server.ts` 및 고성능 **Rust `rust-services/`** — `axum` + `alloy` + 제로-스테일 블록 동기화 캐시)가 DB·개인키 없이 `GET /.well-known/openid-configuration`, `GET /.well-known/oauth-authorization-server`, `GET\|POST /oauth/userinfo`(기본 PoP 서명 필수), `POST /auth/verify-session`(기본 PoP 필수), `POST /oauth/introspect`, `POST /oauth/verify-pop`을 온체인 컨트랙트로 직접 중계. |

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
| `npm run rust:build` | 고성능 Rust OIDC/OAuth HTTP 게이트웨이 & 보안 모니터 릴리즈 빌드 (`rust-services/`) |
| `npm run rust:adapter` | Rust (`axum` + `alloy`) 블록-동기 제로-스테일 캐시 HTTP OIDC/OAuth 게이트웨이 기동 (`:8081`) |
| `npm run rust:monitor` | Rust 초경량 24/7 보안 이벤트 모니터 & Prometheus `/metrics` 익스포터 (`:9101`) |
| `npm run bench:adapter` | Node.js vs Rust(무캐시 / 블록-동기 캐시) 라이브 Besu QBFT HTTP 검증 벤치마크 |
| `npm run demo:cli -- --all` | 4대 Grant + 암호화 Vault + 스토리지 GC 전체 CLI 시연 |
| `npm run test:e2e` | 라이브 4노드 보안 감사 + HTTP 어댑터 + **Primary `validator-1` 중단 HA/BFT 장애조치** E2E |
| `npm run network:reset` | 컨테이너·네트워크 키·배포 매니페스트 완전 초기화 |

---

## 컨트랙트 구성

- **거버넌스 & 프록시**: [`OAuthMultisig.sol`](contracts/governance/OAuthMultisig.sol), [`OAuthTimelock.sol`](contracts/governance/OAuthTimelock.sol), [`OAuthProxy.sol`](contracts/governance/OAuthProxy.sol)
- **온체인 로그인 & OIDC 레이어 (UUPS Upgradeable)**: [`OnChainIdentityRegistry.sol`](contracts/auth/OnChainIdentityRegistry.sol), [`WebAuthnP256Verifier.sol`](contracts/auth/WebAuthnP256Verifier.sol), [`OnChainSessionManager.sol`](contracts/auth/OnChainSessionManager.sol)
- **OAuth 2.0 코어 (UUPS Upgradeable)**: [`OAuthScopeRegistry.sol`](contracts/OAuthScopeRegistry.sol), [`OAuthClientRegistry.sol`](contracts/OAuthClientRegistry.sol), [`OAuthTokenManager.sol`](contracts/OAuthTokenManager.sol), [`OAuthAuthorizationServer.sol`](contracts/OAuthAuthorizationServer.sol)
- **리소스 서버 (Zero-PII & GDPR)**: [`OAuthResourceGuard.sol`](contracts/resource/OAuthResourceGuard.sol), [`SampleResourceVault.sol`](contracts/resource/SampleResourceVault.sol)

---

## 멀티 리눅스 배포판 CI 검증 (GitHub Actions)

[`.github/workflows/ci.yml`](.github/workflows/ci.yml)에서 `main` 대상 PR 및 푸시마다 아래 2계층 자동 검증을 수행합니다.

1. **멀티 리눅스 배포판 매트릭스 (`linux-distro-matrix`)**: **Ubuntu 22.04 LTS**, **Ubuntu 24.04 LTS**, **Debian 12 (Bookworm)**, **Kali Linux (Rolling)**, **Rocky Linux 9 (RHEL 9)** 공식 컨테이너에서 셸 스크립트 구문·네이티브 OpenSSL ECDSA P-256 TLS 인증서 생성·GNU `tar` 제로키 백업·Solidity `0.8.28` 컴파일·TypeScript 타입체크·113항목 정적 보안 감사·단위/거버넌스/레드팀/75회 퍼징 전수 실행
2. **라이브 4노드 Besu QBFT + HA/BFT E2E (`live-besu-e2e-linux`)**: Ubuntu 22.04 / 24.04 호스트에서 원클릭 부트스트랩, 비루트 Linux 권한 호환성, 8/8 라이브 E2E(Primary `validator-1` 중단 HA/BFT 장애조치 포함), Rocky 9/Kali 라이브 TLS 1.3·RPC 연동, CLI 데모, 실시간 보안 모니터·GC·백업, `DEPLOY_MODE=prod` 제로 테스트 계정 제네시스 검증

---

## 실서비스 투입 전 최종 운영 권고

- 본 저장소는 로컬/단일 호스트 자동 실행을 위해 Docker Compose를 사용합니다. 실제 프로덕션에서는 4대 이상의 Validator를 **서로 다른 물리 서버 / 가용영역(AZ) / 참여 기관**으로 분산 배치하고, Validator 키는 KMS/HSM(HashiCorp Vault, AWS KMS 등)에 보관하며, Nginx 앞단에 공인 TLS(HTTPS/WSS) 인증서를 적용하십시오.
- 실제 대규모 자산이나 중요 인증 시스템에 투입하기 전에는 제3자 스마트 컨트랙트 보안 감사(External Audit) 및 불변성 퍼징(Fuzzing)을 수행하는 것을 권장합니다.
