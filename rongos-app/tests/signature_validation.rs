use rongos_app::bundle::{Bundle, BundleSignaturePolicy};
use rongos_app::error::AppError;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static NEXT_ID: AtomicU64 = AtomicU64::new(0);

// 不透明测试标识：RFC 8032 测试向量的固定种子（仅测试用，不是生产密钥）。
const SEED_A: [u8; 32] = [
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60, 0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19, 0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
];
const SEED_B: [u8; 32] = [
    0x4c, 0xcd, 0x08, 0x9b, 0x28, 0xff, 0x96, 0xda, 0x9d, 0xb6, 0xc3, 0x46, 0xec, 0x11, 0x4e, 0x0f,
    0x5b, 0x8a, 0x31, 0x9f, 0x35, 0xab, 0xa6, 0x24, 0xda, 0x8c, 0xf6, 0xed, 0x4f, 0xb8, 0xa6, 0xfb,
];

fn keypair(seed: &[u8; 32]) -> (String, Ed25519KeyPair) {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    (to_hex(pair.public_key().as_ref()), pair)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn fresh_root() -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "rongos-signature-{nonce}-{}.app",
        NEXT_ID.fetch_add(1, Ordering::Relaxed)
    ))
}

fn write_bundle(root: &PathBuf, signature_entry: Option<&str>, executable: &[u8]) {
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root.join("Contents/MacOS")).unwrap();
    let executable_path = root.join("Contents/MacOS/app");
    fs::write(&executable_path, executable).unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&executable_path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let signature_xml = signature_entry.unwrap_or("");
    fs::write(
        root.join("Contents/Info.plist"),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.signature</string>
<key>CFBundleName</key><string>Signature</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>RongOSMainExecutable</key><string>Contents/MacOS/app</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key><array></array>
{signature_xml}</dict></plist>"#
        ),
    )
    .unwrap();
}

fn signature_entry(algorithm: &str, signer: &str, signature_hex: &str) -> String {
    format!(
        r#"<key>RongOSSignature</key><dict>
<key>algorithm</key><string>{algorithm}</string>
<key>signer</key><string>{signer}</string>
<key>signature</key><string>{signature_hex}</string>
</dict>"#
    )
}

/// 构造已签名 bundle：先写不含签名的 `Info.plist`，取 `payload_digest()`（不含
/// `Info.plist`），用给定密钥签摘要串，再回填签名声明。
fn signed_bundle(algorithm: &str, signer: &str, pair: Option<&Ed25519KeyPair>) -> PathBuf {
    let root = fresh_root();
    write_bundle(&root, None, b"app");
    let payload = Bundle::open(&root).unwrap().payload_digest().unwrap();
    let signature_hex = match pair {
        Some(pair) => to_hex(pair.sign(payload.as_bytes()).as_ref()),
        None => "00".repeat(64),
    };
    write_bundle(&root, Some(&signature_entry(algorithm, signer, &signature_hex)), b"app");
    root
}

fn policy(public_key: &str, algorithm: &str) -> BundleSignaturePolicy {
    let mut trust_roots = BTreeMap::new();
    trust_roots.insert("root-a".to_string(), public_key.to_string());
    let mut required_signers = BTreeSet::new();
    required_signers.insert("release-signer".to_string());
    BundleSignaturePolicy {
        policy_id: "sigpol.bundle".to_string(),
        version: "1.0".to_string(),
        algorithm: algorithm.to_string(),
        trust_roots,
        required_signers,
        controlled: true,
    }
}

#[test]
fn arbitrary_signature_is_rejected_instead_of_recorded_as_signed() {
    let root = fresh_root();
    write_bundle(&root, Some("<key>RongOSSignature</key><string>arbitrary</string>"), b"app");
    let error = Bundle::open(&root).unwrap_err();
    assert!(matches!(error, AppError::InvalidSignature));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn signed_bundle_is_rejected_without_a_controlled_policy() {
    let (_, pair_a) = keypair(&SEED_A);
    let root = signed_bundle("ed25519", "release-signer", Some(&pair_a));

    // 无策略：未经验证的签名保持拒绝。
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle.verify("aarch64").unwrap_err(),
        AppError::InvalidSignature
    ));

    // 未受控策略不生效。
    let (public_key_a, _) = keypair(&SEED_A);
    let mut draft = policy(&public_key_a, "ed25519");
    draft.controlled = false;
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&draft))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn controlled_policy_with_known_trust_root_accepts_the_signed_bundle() {
    let (public_key_a, pair_a) = keypair(&SEED_A);
    let root = signed_bundle("ed25519", "release-signer", Some(&pair_a));
    let bundle = Bundle::open(&root).unwrap();
    let verified = bundle
        .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
        .unwrap();
    let signature = verified.manifest.signature.as_ref().unwrap();
    assert_eq!(signature.algorithm, "ed25519");
    assert_eq!(signature.signer, "release-signer");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn bad_signature_wrong_root_and_unlisted_signer_are_rejected() {
    let (public_key_a, pair_a) = keypair(&SEED_A);
    let (_, pair_b) = keypair(&SEED_B);

    // 坏签名：签名串是 64 个零字节。
    let root = signed_bundle("ed25519", "release-signer", None);
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);

    // 信任根未受控：签名由策略信任根之外的密钥作出。
    let root = signed_bundle("ed25519", "release-signer", Some(&pair_b));
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);

    // 签发者不在策略必需集合内：即使签名数学上有效也拒绝。
    let root = signed_bundle("ed25519", "other-signer", Some(&pair_a));
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unknown_or_mismatched_algorithm_is_rejected() {
    let (public_key_a, pair_a) = keypair(&SEED_A);

    // 未知算法。
    let root = signed_bundle("rsa-sha256", "release-signer", Some(&pair_a));
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);

    // 签名算法与策略声明不一致（策略不是 Ed25519）。
    let root = signed_bundle("ed25519", "release-signer", Some(&pair_a));
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed448")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unsigned_bundle_is_accepted_without_policy_and_rejected_by_required_signature_policy() {
    let root = fresh_root();
    write_bundle(&root, None, b"app");
    let bundle = Bundle::open(&root).unwrap();
    // 既有形态：无策略、无签名 → 接受。
    assert!(bundle.verify("aarch64").is_ok());
    // 受控策略要求签名：无签名拒绝。
    let (public_key_a, _) = keypair(&SEED_A);
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn tampering_after_signing_is_rejected() {
    let (public_key_a, pair_a) = keypair(&SEED_A);
    let root = signed_bundle("ed25519", "release-signer", Some(&pair_a));
    fs::write(root.join("Contents/MacOS/app"), b"tampered").unwrap();
    let bundle = Bundle::open(&root).unwrap();
    assert!(matches!(
        bundle
            .verify_with_signature_policy("aarch64", Some(&policy(&public_key_a, "ed25519")))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

#[test]
fn malformed_signature_dictionary_is_rejected() {
    let root = fresh_root();
    write_bundle(
        &root,
        Some("<key>RongOSSignature</key><dict><key>algorithm</key><string>ed25519</string></dict>"),
        b"app",
    );
    assert!(matches!(
        Bundle::open(&root).unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}
