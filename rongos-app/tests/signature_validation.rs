use rongos_app::bundle::{Bundle, BundleSignaturePolicy};
use rongos_app::error::AppError;
use ring::signature::{Ed25519KeyPair, KeyPair as _};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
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

const DEFAULT_CAPABILITIES: &str = "<array></array>";
/// 追加的能力授予（权限提升面）：`fs.write`，自动授权。
const GRANTED_CAPABILITIES: &str = r#"<array><dict><key>name</key><string>fs.write</string><key>authorization</key><string>automatic</string></dict></array>"#;

fn keypair(seed: &[u8; 32]) -> (String, Ed25519KeyPair) {
    let pair = Ed25519KeyPair::from_seed_unchecked(seed).unwrap();
    (to_hex(pair.public_key().as_ref()), pair)
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn placeholder_signature() -> String {
    "00".repeat(64)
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

/// 清单模板：能力授予 / 主可执行文件 / 额外清单键 / 签名条目均可替换。
fn plist_xml(capabilities: &str, main_executable: &str, extra_keys: &str, signature_xml: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>org.example.signature</string>
<key>CFBundleName</key><string>Signature</string>
<key>CFBundleVersion</key><string>1.0.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>RongOSMainExecutable</key><string>{main_executable}</string>
<key>RongOSArchitectures</key><array><string>x86_64</string><string>aarch64</string></array>
<key>RongOSCapabilities</key>{capabilities}
{extra_keys}{signature_xml}</dict></plist>"#
    )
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

fn write_plist(root: &Path, plist: &str) {
    let path = root.join("Contents/Info.plist");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, plist).unwrap();
}

fn write_tree(root: &Path, plist: &str, files: &[(&str, &[u8])]) {
    let _ = fs::remove_dir_all(root);
    for (relative, bytes) in files {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
    }
    write_plist(root, plist);
}

fn default_files() -> Vec<(&'static str, &'static [u8])> {
    vec![("Contents/MacOS/app", b"app"), ("Contents/MacOS/other", b"other")]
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

/// 写带占位签名的清单 → 取 `payload_digest()` → 签名 → 回填真实签名。载荷只豁免
/// 签名字节本身，故占位与真实签名的载荷摘要相同。返回签名串。
fn sign_bundle(root: &Path, algorithm: &str, signer: &str, pair: Option<&Ed25519KeyPair>) -> String {
    write_plist(
        root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            &signature_entry(algorithm, signer, &placeholder_signature()),
        ),
    );
    let payload = Bundle::open(root).unwrap().payload_digest().unwrap();
    let signature_hex = match pair {
        Some(pair) => to_hex(pair.sign(payload.as_bytes()).as_ref()),
        None => placeholder_signature(),
    };
    write_plist(
        root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            &signature_entry(algorithm, signer, &signature_hex),
        ),
    );
    signature_hex
}

fn signed_bundle(algorithm: &str, signer: &str, pair: Option<&Ed25519KeyPair>) -> PathBuf {
    let root = fresh_root();
    write_tree(
        &root,
        &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", ""),
        &default_files(),
    );
    sign_bundle(&root, algorithm, signer, pair);
    root
}

#[test]
fn arbitrary_signature_is_rejected_instead_of_recorded_as_signed() {
    let root = fresh_root();
    write_tree(
        &root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            "<key>RongOSSignature</key><string>arbitrary</string>",
        ),
        &default_files(),
    );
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
    write_tree(
        &root,
        &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", ""),
        &default_files(),
    );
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
    write_tree(
        &root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            "<key>RongOSSignature</key><dict><key>algorithm</key><string>ed25519</string></dict>",
        ),
        &default_files(),
    );
    assert!(matches!(
        Bundle::open(&root).unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}

/// I-1 回归（载荷覆盖清单）：载荷摘要只豁免**签名字节本身**——换签名值摘要不变，
/// 而签发者/算法声明、能力授予、主可执行文件、追加清单键任一变化都改变摘要。
#[test]
fn payload_digest_covers_the_manifest_and_excludes_only_the_signature_bytes() {
    let (_public_key, pair_a) = keypair(&SEED_A);
    let root = fresh_root();
    write_tree(
        &root,
        &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", ""),
        &default_files(),
    );
    write_plist(
        &root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            &signature_entry("ed25519", "release-signer", &placeholder_signature()),
        ),
    );
    let placeholder_digest = Bundle::open(&root).unwrap().payload_digest().unwrap();

    // 只换签名字节：载荷摘要不变（自指只约束签名值本身）。
    let signature = to_hex(pair_a.sign(placeholder_digest.as_bytes()).as_ref());
    write_plist(
        &root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "",
            &signature_entry("ed25519", "release-signer", &signature),
        ),
    );
    assert_eq!(
        Bundle::open(&root).unwrap().payload_digest().unwrap(),
        placeholder_digest,
        "签名字节本身不入载荷"
    );

    // 换签发者声明 / 算法声明：载荷摘要改变。
    for entry in [
        signature_entry("ed25519", "other-signer", &signature),
        signature_entry("ed448", "release-signer", &signature),
    ] {
        write_plist(
            &root,
            &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", &entry),
        );
        assert_ne!(
            Bundle::open(&root).unwrap().payload_digest().unwrap(),
            placeholder_digest,
            "签名声明里的签发者/算法也在载荷保护范围内"
        );
    }

    // 能力授予 / 主可执行文件 / 追加清单键：载荷摘要都改变。
    for (capabilities, main_executable, extra) in [
        (GRANTED_CAPABILITIES, "Contents/MacOS/app", ""),
        (DEFAULT_CAPABILITIES, "Contents/MacOS/other", ""),
        (
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "<key>RongOSQuota</key><dict><key>cpu_ms</key><integer>9000</integer></dict>",
        ),
    ] {
        write_plist(
            &root,
            &plist_xml(
                capabilities,
                main_executable,
                extra,
                &signature_entry("ed25519", "release-signer", &signature),
            ),
        );
        assert_ne!(
            Bundle::open(&root).unwrap().payload_digest().unwrap(),
            placeholder_digest,
            "清单字段 {capabilities} / {main_executable} / {extra} 变化必须改变载荷摘要"
        );
    }
    let _ = fs::remove_dir_all(root);
}

/// I-1 回归（清单篡改拒签）：合法签名通过后，改写能力授予 / 主可执行文件 / 追加
/// 清单键（签名条目原样保留）必须验签失败——清单承载能力授予与主可执行文件选择。
#[test]
fn tampering_manifest_capabilities_or_main_executable_is_rejected() {
    let (public_key_a, pair_a) = keypair(&SEED_A);
    let policy = policy(&public_key_a, "ed25519");
    let root = fresh_root();
    write_tree(
        &root,
        &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", ""),
        &default_files(),
    );
    let signature = sign_bundle(&root, "ed25519", "release-signer", Some(&pair_a));
    assert!(
        Bundle::open(&root)
            .unwrap()
            .verify_with_signature_policy("aarch64", Some(&policy))
            .is_ok(),
        "基线：合法签名经受控策略接受"
    );
    let entry = signature_entry("ed25519", "release-signer", &signature);

    // 能力授予篡改（提权）：签名条目原样保留。
    write_plist(&root, &plist_xml(GRANTED_CAPABILITIES, "Contents/MacOS/app", "", &entry));
    let bundle = Bundle::open(&root).expect("篡改后的清单仍可解析");
    assert!(
        matches!(
            bundle
                .verify_with_signature_policy("aarch64", Some(&policy))
                .unwrap_err(),
            AppError::InvalidSignature
        ),
        "能力授予被改写必须拒签"
    );

    // 主可执行文件改指向另一个被签名覆盖的二进制（换执行体）。
    write_plist(&root, &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/other", "", &entry));
    let bundle = Bundle::open(&root).expect("篡改后的清单仍可解析");
    assert!(
        matches!(
            bundle
                .verify_with_signature_policy("aarch64", Some(&policy))
                .unwrap_err(),
            AppError::InvalidSignature
        ),
        "主可执行文件被改写必须拒签"
    );

    // 追加清单键（配额放大）。
    write_plist(
        &root,
        &plist_xml(
            DEFAULT_CAPABILITIES,
            "Contents/MacOS/app",
            "<key>RongOSQuota</key><dict><key>cpu_ms</key><integer>9000</integer></dict>",
            &entry,
        ),
    );
    let bundle = Bundle::open(&root).expect("篡改后的清单仍可解析");
    assert!(
        matches!(
            bundle
                .verify_with_signature_policy("aarch64", Some(&policy))
                .unwrap_err(),
            AppError::InvalidSignature
        ),
        "追加清单键必须拒签"
    );
    let _ = fs::remove_dir_all(root);
}

/// I-2 回归（载荷摘要无歧义）：长度前缀帧下，「删除 data 文件并把其路径与内容并入
/// 可执行文件」的合并树摘要必须与原树不同，合并树用原签名验签必须失败。
#[test]
fn length_prefixed_framing_rejects_the_append_delete_ambiguity() {
    let (public_key_a, pair_a) = keypair(&SEED_A);
    let policy = policy(&public_key_a, "ed25519");
    let root = fresh_root();
    let tree = [
        ("Contents/MacOS/app", &b"ORIGINAL-EXEC"[..]),
        ("Contents/Resources/data", &b"RESOURCE"[..]),
    ];
    write_tree(
        &root,
        &plist_xml(DEFAULT_CAPABILITIES, "Contents/MacOS/app", "", ""),
        &tree,
    );
    sign_bundle(&root, "ed25519", "release-signer", Some(&pair_a));
    let payload = Bundle::open(&root).unwrap().payload_digest().unwrap();
    assert!(
        Bundle::open(&root)
            .unwrap()
            .verify_with_signature_policy("aarch64", Some(&policy))
            .is_ok(),
        "基线：原树合法签名经策略接受"
    );

    // 合并树：删掉 Resources/data，把「\0路径\0内容」并入可执行文件末尾。
    fs::remove_file(root.join("Contents/Resources/data")).unwrap();
    fs::write(
        root.join("Contents/MacOS/app"),
        b"ORIGINAL-EXEC\0Contents/Resources/data\0RESOURCE",
    )
    .unwrap();
    let merged = Bundle::open(&root).unwrap().payload_digest().unwrap();
    assert_ne!(merged, payload, "无长度前缀时两棵树哈希输入逐字节相同；新帧必须区分");
    assert!(matches!(
        Bundle::open(&root)
            .unwrap()
            .verify_with_signature_policy("aarch64", Some(&policy))
            .unwrap_err(),
        AppError::InvalidSignature
    ));
    let _ = fs::remove_dir_all(root);
}
