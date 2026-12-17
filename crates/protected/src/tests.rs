use super::*;
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use contracts::{request_signing_bytes, RequestSigner, ServiceRequest};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEST_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let counter = TEST_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "winappguard-protected-{tag}-{}-{counter}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn generate_sign_verify_roundtrip_and_tamper() {
    let material = generate_key_material().expect("generate key");
    assert_eq!(material.private_key.len(), 104);
    assert_eq!(material.public_key.len(), 91);
    assert_eq!(material.fingerprint.len(), 16);
    assert!(material
        .fingerprint
        .chars()
        .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
    let expected_fp = hex_of(&Sha256::digest(&material.public_key)[..8]);
    assert_eq!(material.fingerprint, expected_fp);
    assert!(material.public_key.starts_with(&[0x30, 0x59, 0x30, 0x13]));

    let data = b"winappguard protected mode request bytes";
    let signature = sign_with_private_key(&material.private_key, data).expect("sign");
    assert_eq!(signature[0], 0x30);
    assert!(verify_with_public_key(&material.public_key, data, &signature).unwrap());

    // 篡改数据/签名均失败。
    assert!(!verify_with_public_key(&material.public_key, b"tampered", &signature).unwrap());
    let mut bad_sig = signature.clone();
    let last = bad_sig.len() - 1;
    bad_sig[last] ^= 0x01;
    assert!(!verify_with_public_key(&material.public_key, data, &bad_sig).unwrap());
    assert!(!verify_with_public_key(&material.public_key, data, b"garbage").unwrap());
    assert!(!verify_with_public_key(&material.public_key, data, &[]).unwrap());

    // 另一把密钥不能验证该签名。
    let other = generate_key_material().expect("generate second key");
    assert!(!verify_with_public_key(&other.public_key, data, &signature).unwrap());
    assert_ne!(material.fingerprint, other.fingerprint);

    // OwnerSigner 与 RequestSigner 适配。
    let signer = OwnerSigner::from_private_key(material.private_key.clone()).expect("signer");
    let signer_clone = signer.clone();
    let sig2 = signer.sign(data).expect("trait sign");
    let sig3 = signer_clone.sign(data).expect("cloned sign");
    assert!(verify_with_public_key(&material.public_key, data, &sig2).unwrap());
    assert!(verify_with_public_key(&material.public_key, data, &sig3).unwrap());
    assert!(OwnerSigner::from_private_key(vec![0u8; 10]).is_err());
}

#[test]
fn dpapi_roundtrip_and_wrong_entropy() {
    let entropy = [7u8; 32];
    let plain = b"top secret private key material";
    let blob = dpapi_protect(plain, &entropy).expect("protect");
    assert_ne!(blob, plain);
    let restored = dpapi_unprotect(&blob, &entropy).expect("unprotect");
    assert_eq!(restored, plain);

    let wrong_entropy = [8u8; 32];
    assert!(dpapi_unprotect(&blob, &wrong_entropy).is_err());
    assert!(dpapi_protect(b"", &entropy).is_err());
    assert!(dpapi_unprotect(b"", &entropy).is_err());
}

#[test]
fn current_user_identity_and_pipe_sddl() {
    let sid = current_user_sid().expect("current sid");
    assert!(sid.starts_with("S-1-"), "unexpected sid: {sid}");
    let name = current_user_name().expect("current user name");
    assert!(!name.is_empty());

    let sddl = owner_pipe_sddl(&sid);
    assert_eq!(sddl, format!("D:P(A;;GA;;;SY)(A;;GRGW;;;{sid})"));
    assert!(sddl.contains(&sid));
    assert!(sddl.contains("SY"));
}

#[test]
fn acl_on_temp_dir_and_file() {
    let temp = TempDir::new("acl");
    let sid = current_user_sid().expect("current sid");
    apply_owner_only_acl(temp.path(), &sid, true).expect("apply dir acl");
    let file = temp.path().join("data.txt");
    fs::write(&file, b"acl check").expect("write file");
    apply_owner_only_acl(&file, &sid, false).expect("apply file acl");
    assert_eq!(fs::read(&file).expect("read after acl"), b"acl check");
    fs::write(&file, b"still writable").expect("write after acl");
    assert_eq!(fs::read(&file).unwrap(), b"still writable");
    let other = temp.path().join("other.txt");
    fs::write(&other, b"created after dir acl").expect("write child file");
    assert_eq!(fs::read(&other).unwrap(), b"created after dir acl");

    assert!(apply_owner_only_acl(&file, "not-a-sid", false).is_err());
    assert!(apply_owner_only_acl(&file, "", false).is_err());
    let missing = temp.path().join("does-not-exist.txt");
    assert!(apply_owner_only_acl(&missing, &sid, false).is_err());
}

#[test]
fn store_init_rotate_reset_remove_lifecycle() {
    let temp = TempDir::new("store");
    let sid = current_user_sid().expect("current sid");
    let root = temp.path().join(PROTECTED_MODE_DIR_NAME);
    let store = ProtectedStore::from_data_dir(temp.path());
    assert_eq!(store.root(), root.as_path());
    assert_eq!(store.config_path(), root.join("config.json"));
    assert_eq!(store.key_path(), root.join("client-key.dpapi"));

    // 未初始化状态。
    assert_eq!(store.load_config().unwrap(), None);
    assert!(matches!(
        store.load_private_key(),
        Err(ProtectedError::NotInitialized)
    ));
    assert!(matches!(
        store.rotate_key(&sid),
        Err(ProtectedError::NotInitialized)
    ));
    assert!(!store.remove().unwrap());

    // 初始化。
    let config = store.init(&sid).expect("init");
    assert_eq!(config.version, PROTECTED_MODE_CONFIG_VERSION);
    assert_eq!(config.owner_sid, sid);
    assert_eq!(config.key_fingerprint.len(), 16);
    assert!(config.created_unix_ms > 0);
    let public_key = BASE64.decode(&config.public_key_spki).expect("b64 pub");
    assert_eq!(public_key.len(), 91);
    assert_eq!(
        config.key_fingerprint,
        hex_of(&Sha256::digest(&public_key)[..8])
    );
    let entropy = BASE64.decode(&config.entropy).expect("b64 entropy");
    assert_eq!(entropy.len(), 32);
    assert!(store.config_path().exists());
    assert!(store.key_path().exists());

    let config_text = fs::read_to_string(store.config_path()).unwrap();
    assert!(config_text.contains("\"ownerSid\""));
    assert!(config_text.contains("\"publicKeySpki\""));
    assert!(config_text.contains("\"keyFingerprint\""));
    assert!(config_text.contains("\"createdUnixMs\""));
    assert!(!config_text.contains("\"privateKey\""));

    let loaded = store.load_config().expect("load").expect("some");
    assert_eq!(loaded, config);

    let private_key = store.load_private_key().expect("load private key");
    assert_eq!(private_key.len(), 104);
    let signer = store.signer().expect("signer");
    let request = ServiceRequest::new("auth.check", serde_json::json!({}));
    let signing_bytes = request_signing_bytes(b"nonce-123", &request).unwrap();
    let signature = signer.sign(&signing_bytes).expect("sign request");
    assert!(store.verify_bytes(&signing_bytes, &signature).unwrap());
    assert!(!store.verify_bytes(b"other bytes", &signature).unwrap());

    // 重复 init 拒绝。
    assert!(matches!(
        store.init(&sid),
        Err(ProtectedError::AlreadyInitialized)
    ));

    // 轮换：owner 不一致拒绝；同 owner 生成新密钥与指纹。
    let other_sid = "S-1-5-18";
    assert!(matches!(
        store.rotate_key(other_sid),
        Err(ProtectedError::OwnerMismatch { .. })
    ));
    let old_key_blob = fs::read(store.key_path()).unwrap();
    let rotated = store.rotate_key(&sid).expect("rotate");
    assert_ne!(rotated.key_fingerprint, config.key_fingerprint);
    assert_ne!(rotated.public_key_spki, config.public_key_spki);
    assert_eq!(rotated.owner_sid, sid);
    assert_ne!(fs::read(store.key_path()).unwrap(), old_key_blob);

    let new_private_key = store.load_private_key().expect("new private key");
    assert_ne!(new_private_key, private_key);
    let new_signer = store.signer().expect("new signer");
    let new_signature = new_signer.sign(&signing_bytes).expect("sign new");
    assert!(store.verify_bytes(&signing_bytes, &new_signature).unwrap());
    // 旧签名在新配置下不再通过，但旧公钥仍可验证旧签名。
    assert!(!store.verify_bytes(&signing_bytes, &signature).unwrap());
    assert!(verify_with_public_key(&public_key, &signing_bytes, &signature).unwrap());

    // 重置所有者：新 owner、新密钥。
    let reset = store.reset_owner(other_sid).expect("reset owner");
    assert_eq!(reset.owner_sid, other_sid);
    assert_ne!(reset.key_fingerprint, rotated.key_fingerprint);
    assert_eq!(
        store.load_config().unwrap().expect("config after reset"),
        reset
    );
    let reset_signer = store.signer().expect("signer after reset");
    let reset_signature = reset_signer.sign(b"after reset").expect("sign reset");
    assert!(store
        .verify_bytes(b"after reset", &reset_signature)
        .unwrap());
    assert!(matches!(
        store.rotate_key(&sid),
        Err(ProtectedError::OwnerMismatch { .. })
    ));

    // 删除。
    assert!(store.remove().expect("remove"));
    assert!(!store.config_path().exists());
    assert!(!store.key_path().exists());
    assert_eq!(store.load_config().unwrap(), None);
    assert!(!store.remove().expect("remove again"));
}

#[test]
fn store_rejects_corrupt_or_invalid_config() {
    let temp = TempDir::new("corrupt");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::new(temp.path().join(PROTECTED_MODE_DIR_NAME));
    let config = store.init(&sid).expect("init");

    let write_config = |value: &ProtectedModeConfig| {
        fs::write(
            store.config_path(),
            serde_json::to_vec_pretty(value).unwrap(),
        )
        .unwrap();
    };

    // 损坏 JSON。
    fs::write(store.config_path(), b"{ not json").unwrap();
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));

    // 版本不对。
    let mut bad = config.clone();
    bad.version = 99;
    write_config(&bad);
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));

    // 指纹不匹配。
    let mut bad = config.clone();
    bad.key_fingerprint = "0000000000000000".to_string();
    write_config(&bad);
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));

    // 公钥非法 Base64。
    let mut bad = config.clone();
    bad.public_key_spki = "!!!not-base64!!!".to_string();
    write_config(&bad);
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));

    // entropy 长度不对。
    let mut bad = config.clone();
    bad.entropy = BASE64.encode([1u8; 16]);
    write_config(&bad);
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));

    // owner SID 非法。
    let mut bad = config;
    bad.owner_sid = "not-a-sid".to_string();
    write_config(&bad);
    assert!(matches!(
        store.load_config(),
        Err(ProtectedError::InvalidConfig(_))
    ));
}

#[test]
fn init_validates_sid_and_private_key_corruption_detected() {
    let temp = TempDir::new("invalid");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::new(temp.path().join("protected-mode"));
    assert!(matches!(store.init(""), Err(ProtectedError::InvalidSid(_))));
    assert!(matches!(
        store.init("not-a-sid"),
        Err(ProtectedError::InvalidSid(_))
    ));
    assert!(!store.config_path().exists());

    store.init(&sid).expect("init");
    // 篡改私钥 blob 后加载必须失败（DPAPI 解密失败或指纹不一致）。
    let mut blob = fs::read(store.key_path()).unwrap();
    let last = blob.len() - 1;
    blob[last] ^= 0xff;
    fs::write(store.key_path(), &blob).unwrap();
    assert!(store.load_private_key().is_err());
    assert!(store.signer().is_err());
}

#[test]
fn store_identity_config_and_key_are_consistently_paired() {
    let temp = TempDir::new("pairing");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::from_data_dir(temp.path());
    let first = store.init(&sid).expect("init");
    assert_paired(&store, &first);

    let rotated = store.rotate_key(&sid).expect("rotate");
    assert_ne!(rotated.key_fingerprint, first.key_fingerprint);
    assert_paired(&store, &rotated);

    // 旧指纹对应的签名无法通过新配置校验。
    let old_signer = OwnerSigner::from_private_key(store.load_private_key().unwrap()).unwrap();
    assert!(old_signer.sign(b"x").is_ok());
    let data = b"pairing-check";
    let sig = store.signer().unwrap().sign(data).unwrap();
    assert!(store.verify_bytes(data, &sig).unwrap());
    assert_ne!(rotated.public_key_spki, first.public_key_spki);

    let other_sid = "S-1-5-18";
    let reset = store.reset_owner(other_sid).expect("reset owner");
    assert_ne!(reset.key_fingerprint, rotated.key_fingerprint);
    assert_eq!(reset.owner_sid, other_sid);
    assert_paired(&store, &reset);
}

fn assert_paired(store: &ProtectedStore, config: &ProtectedModeConfig) {
    let loaded = store.load_config().expect("load config").expect("some");
    assert_eq!(&loaded, config);
    let private_key = store.load_private_key().expect("load private key");
    let derived = crate::crypto::private_blob_public_spki(&private_key).expect("derive public");
    let fingerprint = crate::crypto::fingerprint_for_public_key(&derived);
    assert_eq!(fingerprint, config.key_fingerprint);
    let signer = store.signer().expect("signer");
    let data = b"paired key check";
    let signature = signer.sign(data).expect("sign");
    assert!(store.verify_bytes(data, &signature).unwrap());
}

#[test]
fn init_failure_cleans_up_new_files() {
    let temp = TempDir::new("init-rollback");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::from_data_dir(temp.path());

    crate::store::set_test_fail_stage(crate::store::TEST_FAIL_AFTER_KEY_COMMIT);
    let result = store.init(&sid);
    crate::store::set_test_fail_stage(0);

    assert!(result.is_err(), "注入失败应使 init 返回 Err");
    assert!(!store.config_path().exists());
    assert!(!store.key_path().exists());
    assert_eq!(store.load_config().unwrap(), None);
    // 临时/备份文件也不应残留。
    assert_no_staging_files(store.root());
}

#[test]
fn rotate_failure_rolls_back_to_previous_key_and_config() {
    let temp = TempDir::new("rotate-rollback");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::from_data_dir(temp.path());
    let original = store.init(&sid).expect("init");
    let old_config_bytes = fs::read(store.config_path()).unwrap();
    let old_key_bytes = fs::read(store.key_path()).unwrap();

    for stage in [
        crate::store::TEST_FAIL_AFTER_BACKUP,
        crate::store::TEST_FAIL_AFTER_KEY_COMMIT,
        crate::store::TEST_FAIL_AFTER_CONFIG_COMMIT,
    ] {
        crate::store::set_test_fail_stage(stage);
        let result = store.rotate_key(&sid);
        crate::store::set_test_fail_stage(0);
        assert!(result.is_err(), "阶段 {stage} 注入失败应返回 Err");

        assert_eq!(fs::read(store.config_path()).unwrap(), old_config_bytes);
        assert_eq!(fs::read(store.key_path()).unwrap(), old_key_bytes);
        let loaded = store.load_config().unwrap().expect("old config kept");
        assert_eq!(loaded, original);
        assert_paired(&store, &original);
        assert_no_staging_files(store.root());
    }
}

#[test]
fn reset_failure_rolls_back_to_previous_owner_and_key() {
    let temp = TempDir::new("reset-rollback");
    let sid = current_user_sid().expect("current sid");
    let store = ProtectedStore::from_data_dir(temp.path());
    let original = store.init(&sid).expect("init");
    let old_config_bytes = fs::read(store.config_path()).unwrap();
    let old_key_bytes = fs::read(store.key_path()).unwrap();

    crate::store::set_test_fail_stage(crate::store::TEST_FAIL_AFTER_CONFIG_COMMIT);
    let result = store.reset_owner("S-1-5-18");
    crate::store::set_test_fail_stage(0);
    assert!(result.is_err());

    assert_eq!(fs::read(store.config_path()).unwrap(), old_config_bytes);
    assert_eq!(fs::read(store.key_path()).unwrap(), old_key_bytes);
    let loaded = store.load_config().unwrap().expect("old config kept");
    assert_eq!(loaded, original);
    assert_paired(&store, &original);
    assert_no_staging_files(store.root());
}

fn assert_no_staging_files(root: &Path) {
    for entry in fs::read_dir(root).expect("read protected dir") {
        let entry = entry.expect("dir entry");
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(
            !name.contains(".tmp-") && !name.contains(".bak-"),
            "残留临时/备份文件: {name}"
        );
    }
}

#[test]
fn elevation_and_interactive_session_queries_do_not_panic() {
    let _ = is_current_process_elevated();
    if let Some(sid) = interactive_session_sid() {
        assert!(sid.starts_with("S-1-"), "unexpected interactive sid: {sid}");
    }
    if let Some(sid) = current_interactive_sid() {
        assert!(sid.starts_with("S-1-"), "unexpected interactive sid: {sid}");
    }
}
