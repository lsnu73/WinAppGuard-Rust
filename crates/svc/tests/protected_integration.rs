//! P9 受保护模式控制面集成测试：所有者签名、认证拒绝、重放与未保护行为。

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use contracts::commands::{AUTH_CHALLENGE, PING};
use contracts::{
    AuthChallengeResponse, AuthEnvelope, ErrorCode, PipeClient, RequestSigner, ServiceRequest,
    PROTOCOL_VERSION,
};
use corelib::{AppPaths, FileLog};
use protected::{current_user_sid, ProtectedStore};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use svc::control_plane::ControlPlaneServer;
use svc::router::CommandRouter;
use svc::ServiceShared;

struct TempBase(PathBuf);

impl TempBase {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "wag-protected-it-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }
}

impl Drop for TempBase {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn unique_pipe(tag: &str) -> String {
    static SEQ: AtomicU32 = AtomicU32::new(0);
    format!(
        r"\\.\pipe\WinAppGuard.ProtectedTest.{tag}.{}.{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    )
}

fn wait_status(client: &PipeClient) -> Result<contracts::StatusPayload, String> {
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match client.status(Duration::from_millis(300)) {
            Ok(status) => return Ok(status),
            Err(err) if Instant::now() < deadline => {
                let _ = err;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(err) => return Err(err.to_string()),
        }
    }
}

struct ProtectedFixture {
    server: ControlPlaneServer,
    shared: Arc<ServiceShared>,
    base: TempBase,
    pipe_name: String,
    store: ProtectedStore,
}

impl Drop for ProtectedFixture {
    fn drop(&mut self) {
        self.server.stop();
        let _ = &self.base;
    }
}

fn start_protected(tag: &str) -> ProtectedFixture {
    let base = TempBase::new(tag);
    let paths = AppPaths::with_roots(base.0.join("service"), base.0.join("local"));
    paths.ensure_service_dirs().unwrap();
    let log = FileLog::new("test", paths.service_logs_dir(), 1);
    let store = ProtectedStore::from_data_dir(paths.service_data_dir());
    let sid = current_user_sid().expect("current user sid");
    let config = match store.load_config().expect("load config") {
        Some(config) => config,
        None => store.init(&sid).expect("init protected store"),
    };
    let shared = ServiceShared::new(paths, log.clone());
    assert!(shared.protected.is_some(), "受保护模式配置应加载");
    let router = Arc::new(CommandRouter::new(shared.clone()).expect("router"));
    let pipe_name = unique_pipe(tag);
    let server = ControlPlaneServer::start_protected(
        pipe_name.clone(),
        router,
        log,
        shared.clone(),
        Some(config),
    )
    .expect("protected server");
    ProtectedFixture {
        server,
        shared,
        base,
        pipe_name,
        store,
    }
}

fn challenge(client: &PipeClient) -> AuthChallengeResponse {
    let request = ServiceRequest::new(AUTH_CHALLENGE, Value::Null);
    let response = client
        .request(&request, Duration::from_secs(2))
        .expect("challenge request");
    assert!(response.ok, "{response:?}");
    serde_json::from_value(response.data).expect("challenge payload")
}

fn signed_request(
    client: &PipeClient,
    signer: &dyn RequestSigner,
    command: &str,
    params: Value,
) -> (ServiceRequest, AuthChallengeResponse) {
    let challenge = challenge(client);
    let nonce_bytes = BASE64.decode(challenge.nonce.as_bytes()).unwrap();
    let request = ServiceRequest::new(command, params);
    let data = contracts::request_signing_bytes(&nonce_bytes, &request).unwrap();
    let signature = signer.sign(&data).expect("sign");
    let mut signed = request;
    signed.auth = Some(AuthEnvelope {
        nonce: challenge.nonce.clone(),
        signature: BASE64.encode(signature),
    });
    (signed, challenge)
}

#[test]
fn protected_owner_signed_requests_succeed_unsigned_replay_wrong_signature_fail() {
    let fixture = start_protected("owner");
    let raw_client = PipeClient::with_pipe_name(fixture.pipe_name.clone());
    // 等待管道接受连接：未签名 status 应被拒绝（Unauthorized），而不是超时。
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        match raw_client.status(Duration::from_millis(300)) {
            Err(err) => {
                let text = err.to_string();
                if text.contains("unauthorized") {
                    break;
                }
                assert!(Instant::now() < deadline, "unsigned status: {text}");
                std::thread::sleep(Duration::from_millis(20));
            }
            Ok(_) => panic!("受保护模式未签名请求不应成功"),
        }
    }

    let signer = fixture.store.signer().expect("owner signer");
    let signed_client = PipeClient::with_signer(fixture.pipe_name.clone(), Arc::new(signer));
    let status = wait_status(&signed_client).expect("signed status");
    assert_eq!(status.protocol_version, PROTOCOL_VERSION);
    assert!(status.protected_mode);
    assert!(status.owner_sid.is_some());
    assert!(status.key_fingerprint.is_some());

    let ping = ServiceRequest::new(PING, Value::Null);
    let response = signed_client
        .request(&ping, Duration::from_secs(2))
        .expect("signed ping");
    assert!(response.ok, "{response:?}");
    assert_eq!(response.data["pong"], true);

    // 无签名客户端（auth.check 也需要签名）被拒绝
    let auth_check = ServiceRequest::new(contracts::commands::AUTH_CHECK, Value::Null);
    let response = raw_client
        .request(&auth_check, Duration::from_secs(2))
        .expect("unsigned auth.check");
    assert!(!response.ok);
    assert_eq!(
        response.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );

    // 正确签名 → 成功；同一请求重放同一 nonce → 失败
    let signer_impl = fixture.store.signer().expect("signer");
    let (signed, _challenge) = signed_request(&raw_client, &signer_impl, PING, Value::Null);
    let first = raw_client
        .request(&signed, Duration::from_secs(2))
        .expect("first signed");
    assert!(first.ok, "{first:?}");
    let replay = raw_client
        .request(&signed, Duration::from_secs(2))
        .expect("replay response");
    assert!(!replay.ok);
    assert_eq!(
        replay.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );

    // 错误签名（签名内容与请求不一致）→ 失败
    let challenge = challenge(&raw_client);
    let nonce_bytes = BASE64.decode(challenge.nonce.as_bytes()).unwrap();
    let mut bad = ServiceRequest::new(PING, Value::Null);
    let sig = signer_impl.sign(b"wrong data").expect("sign wrong");
    let _ = nonce_bytes;
    bad.auth = Some(AuthEnvelope {
        nonce: challenge.nonce.clone(),
        signature: BASE64.encode(sig),
    });
    let response = raw_client
        .request(&bad, Duration::from_secs(2))
        .expect("bad signature response");
    assert!(!response.ok);
    assert_eq!(
        response.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );

    // 篡改已签名请求参数 → 签名失效
    let (mut tampered, _) = signed_request(&raw_client, &signer_impl, PING, Value::Null);
    tampered.params = serde_json::json!({"tampered": true});
    let response = raw_client
        .request(&tampered, Duration::from_secs(2))
        .expect("tampered response");
    assert!(!response.ok);
    assert_eq!(
        response.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );

    // 拒绝计数增加
    let rejection_count = fixture
        .shared
        .protected
        .as_ref()
        .expect("protected runtime")
        .rejection_count();
    assert!(rejection_count >= 4, "rejections={rejection_count}");
    drop(fixture);
}

#[test]
fn unprotected_pipe_behaves_as_before() {
    let base = TempBase::new("unprotected");
    let paths = AppPaths::with_roots(base.0.join("service"), base.0.join("local"));
    paths.ensure_service_dirs().unwrap();
    let log = FileLog::new("test", paths.service_logs_dir(), 1);
    let shared = ServiceShared::new(paths, log.clone());
    assert!(shared.protected.is_none());
    let router = Arc::new(CommandRouter::new(shared.clone()).expect("router"));
    let pipe_name = unique_pipe("unprotected");
    let server = ControlPlaneServer::start(pipe_name.clone(), router, log).expect("server");
    let client = PipeClient::with_pipe_name(pipe_name);
    let status = wait_status(&client).expect("status");
    assert!(!status.protected_mode);
    assert_eq!(status.protocol_version, PROTOCOL_VERSION);

    let challenge_req = ServiceRequest::new(AUTH_CHALLENGE, Value::Null);
    let response = client
        .request(&challenge_req, Duration::from_secs(2))
        .expect("challenge");
    assert!(!response.ok);
    assert_eq!(
        response.error_code.as_deref(),
        Some(ErrorCode::Unauthorized.as_str())
    );
    // 未保护模式忽略 auth 字段
    let ping = ServiceRequest::new(PING, Value::Null);
    let response = client.request(&ping, Duration::from_secs(2)).expect("ping");
    assert!(response.ok);
    server.stop();
    drop(shared);
}
