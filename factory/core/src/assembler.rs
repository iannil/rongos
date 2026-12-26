//! 特色分厂 (B) 构件组装与云边端部署打包（C4）：
//! - 只产出文件，不执行任何命令（健康检查由受管 Agent 在沙箱内完成）
//! - 复制构件不跟随符号链接，复制前后文件数与字节数一致
//! - 先在临时目录组装，全部成功后原子替换旧产物

use crate::assets::{AssetCatalog, AssetRecord};
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::lines::{AssemblyError, AssemblyPlan, ComponentSummary, DeploymentManifest};
use crate::market::MarketStore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyResult {
    pub output_dir: String,
    pub manifest: DeploymentManifest,
}

/// 已通过校验的构件源目录
struct Source<'a> {
    id: String,
    version: String,
    dir: PathBuf,
    binding: Option<(&'a str, Option<&'a str>)>,
}

/// 目录摘要 v2：按文件名字节排序、深度优先，类型和大端长度分隔路径及文件内容。
/// 包括空目录和每个文件的执行位掩码，不含时间戳、属主和宿主绝对路径。
pub fn component_digest(dir: &Path) -> Result<String, String> {
    fn visit(root: &Path, dir: &Path, hash: &mut Sha256) -> std::io::Result<()> {
        let mut entries = std::fs::read_dir(dir)?.collect::<Result<Vec<_>, _>>()?;
        entries.sort_by_key(|entry| entry.file_name());
        for entry in entries {
            let path = entry.path();
            let md = std::fs::symlink_metadata(&path)?;
            let name = path.strip_prefix(root).expect("目录项位于遍历根下").as_os_str().as_bytes();
            hash.update(if md.is_dir() { b"D" } else { b"F" });
            hash.update((name.len() as u64).to_be_bytes());
            hash.update(name);
            if md.is_dir() {
                visit(root, &path, hash)?;
            } else if md.is_file() && md.nlink() == 1 && md.mode() & 0o7000 == 0 {
                hash.update([(md.mode() & 0o111) as u8]);
                hash.update(md.len().to_be_bytes());
                let mut file = std::fs::File::open(&path)?;
                if std::io::copy(&mut file, hash)? != md.len() {
                    return Err(std::io::Error::other("读取期间文件长度变化"));
                }
            } else {
                return Err(std::io::Error::other("构件含链接、特殊文件或特殊权限"));
            }
        }
        Ok(())
    }
    if !std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?.is_dir() {
        return Err("构件摘要根不是真实目录".into());
    }
    let mut hash = Sha256::new();
    hash.update(b"rongos-component-v2\0");
    visit(dir, dir, &mut hash).map_err(|e| format!("构件目录摘要计算失败: {e}"))?;
    Ok(format!("sha256:{:x}", hash.finalize()))
}

fn source_dir(shared_root: &Path, rec: &AssetRecord) -> Result<PathBuf, String> {
    if !is_safe_id(&rec.id, 64) || !is_safe_version(&rec.version, 32) || !is_safe_rel_path(&rec.rel_path, 8) {
        return Err(format!("资产记录含非法字段，拒绝组装: {}", rec.id));
    }
    let root = shared_root.canonicalize().map_err(|e| format!("共享资源库不可访问: {e}"))?;
    let mut path = root.clone();
    for part in rec.rel_path.split('/') {
        path.push(part);
        let md = std::fs::symlink_metadata(&path).map_err(|e| format!("构件物理目录不存在: {e}"))?;
        if !md.is_dir() {
            return Err(format!("构件物理目录不存在或是符号链接: {}", path.display()));
        }
    }
    let canon = path.canonicalize().map_err(|e| format!("构件物理目录不可访问: {e}"))?;
    if canon != path || canon == root || !canon.starts_with(&root) {
        return Err(format!("构件目录越出共享资源库或映射不一致: {}", path.display()));
    }
    Ok(canon)
}

fn check_digest(dir: &Path, expected: &str) -> Result<(), String> {
    let actual = component_digest(dir)?;
    if actual != expected && actual.strip_prefix("sha256:") != Some(expected) {
        return Err("构件目录内容与制品摘要不一致".into());
    }
    Ok(())
}

/// 历史不透明编号仅保留查询，不能作为新的原件证明。迁移需以新版本重新
/// 登记目录、提交实算摘要及对应质量证据，不能原位篡改已批准的版本。
fn verify_component_original(
    shared: &Path,
    rec: &AssetRecord,
    digest: &str,
    market_entry: Option<&str>,
) -> Result<(), String> {
    if rec.kind != crate::assets::AssetKind::Component {
        return Err("可执行原件不是构件".into());
    }
    let hex = digest.strip_prefix("sha256:").unwrap_or(digest);
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) {
        return Err("不透明摘要不能绑定原件，须以新版本登记目录 SHA-256 并重新晋升".into());
    }
    let dir = source_dir(shared, rec)?;
    check_digest(&dir, digest)?;
    if scan_dir(&dir)?.0 == 0 {
        return Err("构件目录为空".into());
    }
    component_entry(&dir, &rec.id, &rec.version, market_entry)?;
    Ok(())
}

fn binding<'a>(market: &'a MarketStore, rec: &AssetRecord) -> Result<(&'a str, Option<&'a str>), String> {
    if let Some(v) = market.version(&rec.id, &rec.version) {
        let entry = v.entrypoint.as_deref().ok_or("市场版本缺少行为入口")?;
        return Ok((&v.artifact_digest, Some(entry)));
    }
    let legacy = market.legacy_supplements.get(&rec.id).ok_or("旧资产缺少补录摘要")?;
    Ok((&legacy.artifact_digest, None))
}

/// 调用方已通过市场闸门，在物化、消费和发布写入前复核相同原件。
pub fn verify_original(
    selector: &str, catalog: &AssetCatalog, market: &MarketStore, shared: &Path,
) -> Result<(), String> {
    let rec = catalog.selected(selector).ok_or_else(|| format!("构件资产不存在: {selector}"))?;
    crate::market::check_original_directory(catalog, rec)?;
    let (digest, entry) = binding(market, rec)?;
    verify_component_original(shared, rec, digest, entry)
}

pub fn verify_plan_originals(plan: &AssemblyPlan, catalog: &AssetCatalog, market: &MarketStore, shared: &Path) -> Result<(), String> {
    for selector in &plan.component_asset_ids {
        verify_original(selector, catalog, market, shared)?;
    }
    Ok(())
}

fn component_entry(dir: &Path, id: &str, version: &str, market_entry: Option<&str>) -> Result<Option<String>, String> {
    let dsl = dir.join("component-dsl.toml").is_file()
        .then(|| read_dsl(dir, id, version)).transpose()?.map(|d| d.behaviors.entrypoint);
    let entry = if let Some(entry) = market_entry {
        if !is_safe_rel_path(entry, 4) || dsl.as_deref().is_some_and(|other| other != entry) {
            return Err(format!("构件 {id} 市场入口不安全或与 DSL 入口不一致"));
        }
        Some(entry.to_owned())
    } else {
        dsl.or_else(|| dir.join("hook.sh").is_file().then(|| "hook.sh".to_owned()))
    };
    if let Some(path) = &entry {
        if !dir.join(path).is_file() {
            return Err(format!("构件 {id} 行为入口不存在: {path}"));
        }
    }
    Ok(entry)
}

fn read_dsl(dir: &Path, id: &str, version: &str) -> Result<crate::dsl::ComponentDsl, String> {
    let raw = std::fs::read_to_string(dir.join("component-dsl.toml"))
        .map_err(|e| format!("读取 component-dsl.toml 失败 ({id}): {e}"))?;
    let dsl = crate::dsl::ComponentDsl::parse_toml(&raw).map_err(|e| format!("构件 {id} DSL 校验失败: {e}"))?;
    if dsl.metadata.id != id || dsl.metadata.version != version {
        return Err(format!("构件 {id}@{version} 的 component-dsl.toml metadata.id 或版本不一致"));
    }
    Ok(dsl)
}

/// 统计目录里的常规文件数与总字节数；遇到符号链接或特殊文件即报错
fn scan_dir(root: &Path) -> Result<(u64, u64), String> {
    let mut files = 0u64;
    let mut bytes = 0u64;
    let rd = std::fs::read_dir(root)
        .map_err(|e| format!("读取目录失败 ({}): {e}", root.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("读取目录项失败 ({}): {e}", root.display()))?;
        let p = entry.path();
        let ft = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
            .file_type();
        if ft.is_dir() {
            let (f, b) = scan_dir(&p)?;
            files += f;
            bytes += b;
        } else if ft.is_file() {
            files += 1;
            bytes += entry
                .metadata()
                .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
                .len();
        } else {
            return Err(format!("构件含符号链接或特殊文件，拒绝组装: {}", p.display()));
        }
    }
    Ok((files, bytes))
}

/// 递归复制目录；只复制目录与常规文件，符号链接与特殊文件一律报错
pub(crate) fn copy_dir_strict(src: &Path, dst: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("创建目标目录失败 ({}): {e}", dst.display()))?;
    let rd = std::fs::read_dir(src)
        .map_err(|e| format!("读取构件源目录失败 ({}): {e}", src.display()))?;
    for entry in rd {
        let entry = entry.map_err(|e| format!("读取目录项失败 ({}): {e}", src.display()))?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        let ft = std::fs::symlink_metadata(&p)
            .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
            .file_type();
        if ft.is_dir() {
            copy_dir_strict(&p, &target)?;
        } else if ft.is_file() {
            if entry.metadata().map_err(|e| e.to_string())?.nlink() != 1 {
                return Err("构件含硬链接，拒绝组装".into());
            }
            std::fs::copy(&p, &target)
                .map_err(|e| format!("拷贝构件文件失败 ({}): {e}", p.display()))?;
            // 产物属主是 factoryd（部署形态下是 root）：源文件上的 setuid/setgid/sticky 位一律拒绝，
            // 其余权限归一为「源权限 & 0o755」，去掉属组/其他人的写位与全部特殊位
            let mode = std::fs::symlink_metadata(&p)
                .map_err(|e| format!("读取文件属性失败 ({}): {e}", p.display()))?
                .permissions()
                .mode();
            if mode & 0o7000 != 0 {
                return Err(format!("构件文件含 setuid/setgid 位，拒绝组装: {}", p.display()));
            }
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(mode & 0o755))
                .map_err(|e| format!("设置构件文件权限失败 ({}): {e}", target.display()))?;
        } else {
            return Err(format!("构件含符号链接或特殊文件，拒绝组装: {}", p.display()));
        }
    }
    Ok(())
}

/// 物理组装构件、生成入口脚本与云边端部署描述符。只产出文件，不执行任何命令。
pub fn assemble(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError> {
    let manifest = plan.build_deployment(catalog, true)?;
    assemble_with_manifest(plan, catalog, None, manifest, shared_root, dist_root)
}

/// 10.1 构件市场感知的组装（加性扩展）：在 `build_deployment_in_market` 校验后产出文件
/// —— 拒绝非可执行类别（数据集 / 解决方案）、已撤回版本、跨空间无有效授权或授权过期的构件。
pub fn assemble_in_market(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    market: &crate::market::MarketStore,
    now_ms: u64,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError> {
    let manifest = plan.build_deployment_in_market(catalog, market, true, now_ms)?;
    assemble_with_manifest(plan, catalog, Some(market), manifest, shared_root, dist_root)
}

fn assemble_with_manifest(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    market: Option<&MarketStore>,
    mut manifest: DeploymentManifest,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError> {
    // 输出目录一侧同样严格：dist_root 本身是符号链接就拒绝，否则组装输出会被重定向到空间之外
    let dist_md = std::fs::symlink_metadata(dist_root).map_err(|e| {
        AssemblyError::Invalid(format!("组装输出目录不存在 ({}): {e}", dist_root.display()))
    })?;
    if !dist_md.file_type().is_dir() {
        return Err(AssemblyError::Invalid(format!(
            "组装输出目录不是真实目录或是符号链接: {}",
            dist_root.display()
        )));
    }
    let dist_canon = dist_root.canonicalize().map_err(|e| {
        AssemblyError::Invalid(format!("组装输出目录不可访问 ({}): {e}", dist_root.display()))
    })?;
    if !dist_canon.is_dir() {
        return Err(AssemblyError::Invalid(format!(
            "组装输出目录不是目录: {}",
            dist_canon.display()
        )));
    }

    // 构件源目录：记录字段过白名单，物理目录是真实目录且仍在共享根内
    let mut sources = Vec::with_capacity(plan.component_asset_ids.len());
    for id in &plan.component_asset_ids {
        let rec = catalog.selected(id)
            .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
        let dir = source_dir(shared_root, rec).map_err(AssemblyError::Invalid)?;
        let binding = market.map(|m| binding(m, rec)).transpose().map_err(AssemblyError::Invalid)?;
        sources.push(Source { id: rec.id.clone(), version: rec.version.clone(), dir, binding });
    }

    let app_dir = dist_canon.join(&plan.app_id);
    let tmp = dist_canon.join(format!(".{}.tmp", plan.app_id));
    let old = dist_canon.join(format!(".{}.old", plan.app_id));

    // 上次运行在两次 rename 之间崩溃：把旧产物放回去
    if std::fs::symlink_metadata(&old).is_ok() {
        if std::fs::symlink_metadata(&app_dir).is_err() {
            std::fs::rename(&old, &app_dir).map_err(|e| {
                AssemblyError::Invalid(format!("恢复旧产物失败 ({}): {e}", old.display()))
            })?;
        } else {
            std::fs::remove_dir_all(&old).map_err(|e| {
                AssemblyError::Invalid(format!("清理残留旧产物失败 ({}): {e}", old.display()))
            })?;
        }
    }
    if std::fs::symlink_metadata(&tmp).is_ok() {
        std::fs::remove_dir_all(&tmp).map_err(|e| {
            AssemblyError::Invalid(format!("清理残留临时目录失败 ({}): {e}", tmp.display()))
        })?;
    }

    // 在临时目录里组装
    let built = (|| -> Result<Vec<ComponentSummary>, AssemblyError> {
        let comp_root = tmp.join("components");
        std::fs::create_dir_all(&comp_root).map_err(|e| {
            AssemblyError::Invalid(format!("创建组装目录失败 ({}): {e}", comp_root.display()))
        })?;
        let mut summaries = Vec::with_capacity(sources.len());
        let mut run_script = String::from(
            "#!/bin/sh\nset -e\nMODE=\"${1:-run}\"\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n",
        );
        for src in &sources {
            let (files, bytes) = scan_dir(&src.dir).map_err(AssemblyError::Invalid)?;
            if files == 0 {
                return Err(AssemblyError::Invalid(format!(
                    "构件目录为空，禁止组装空构件: {}",
                    src.id
                )));
            }
            let dst = comp_root.join(&src.id);
            copy_dir_strict(&src.dir, &dst).map_err(AssemblyError::Invalid)?;
            let (copied_files, copied_bytes) = scan_dir(&dst).map_err(AssemblyError::Invalid)?;
            if (copied_files, copied_bytes) != (files, bytes) {
                return Err(AssemblyError::Invalid(format!(
                    "构件复制前后不一致 ({}): 源 {files} 个文件 {bytes} 字节，目标 {copied_files} 个文件 {copied_bytes} 字节",
                    src.id
                )));
            }
            if let Some((expected, _)) = src.binding {
                // 核验即将原子就位的副本，防止预检后同长度原件被调换。
                check_digest(&dst, expected).map_err(AssemblyError::Invalid)?;
            }
            let entry_rel = component_entry(&dst, &src.id, &src.version, src.binding.and_then(|(_, entry)| entry))
                .map_err(AssemblyError::Invalid)?;
            if let Some(rel) = entry_rel {
                // 入口由 sh 读取；执行位已计入构件摘要，核验后不能再改写。
                // 10.3：逐节点开始标记（故障定位用）。既有行一个字符都不改，标记只加在它之前。
                run_script.push_str(&format!(
                    "echo \"node_start={} version={}\"\n",
                    src.id, src.version
                ));
                run_script.push_str(&format!(
                    "sh \"$DIR/components/{}/{rel}\" \"$MODE\"\n",
                    src.id
                ));
            } else {
                run_script.push_str(&format!(
                    "echo \"node_start={} version={}\"\n",
                    src.id, src.version
                ));
                run_script.push_str(&format!(
                    "echo \"component_loaded={} version={}\"\n",
                    src.id, src.version
                ));
            }
            summaries.push(ComponentSummary {
                id: src.id.clone(),
                version: src.version.clone(),
                files,
                bytes,
            });
        }
        run_script.push_str(&format!(
            "echo \"app_healthy={} target={:?} ab_rollback={}\"\n",
            plan.app_id, plan.target, manifest.ab_rollback
        ));
        let entry = tmp.join("run.sh");
        std::fs::write(&entry, &run_script).map_err(|e| {
            AssemblyError::Invalid(format!("写入 run.sh 失败 ({}): {e}", entry.display()))
        })?;
        std::fs::set_permissions(&entry, std::fs::Permissions::from_mode(0o755)).map_err(|e| {
            AssemblyError::Invalid(format!("设置 run.sh 可执行权限失败 ({}): {e}", entry.display()))
        })?;
        Ok(summaries)
    })();
    let summaries = match built {
        Ok(s) => s,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&tmp);
            return Err(e);
        }
    };
    manifest.components = summaries;

    let wrote = (|| -> Result<(), AssemblyError> {
        let json = serde_json::to_string_pretty(&manifest)
            .map_err(|e| AssemblyError::Invalid(format!("序列化部署描述符失败: {e}")))?;
        std::fs::write(tmp.join("deployment.manifest.json"), json)
            .map_err(|e| AssemblyError::Invalid(format!("写入 deployment.manifest.json 失败: {e}")))
    })();
    if let Err(e) = wrote {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    // 原子替换：旧产物先挪开，新产物就位后再删旧产物
    let swapped = (|| -> Result<(), AssemblyError> {
        match std::fs::symlink_metadata(&app_dir) {
            Ok(md) => {
                if !md.file_type().is_dir() {
                    return Err(AssemblyError::Invalid(format!(
                        "旧产物不是目录，拒绝替换: {}",
                        app_dir.display()
                    )));
                }
                std::fs::rename(&app_dir, &old).map_err(|e| {
                    AssemblyError::Invalid(format!("移开旧产物失败 ({}): {e}", app_dir.display()))
                })?;
                if let Err(e) = std::fs::rename(&tmp, &app_dir) {
                    // 只有回滚真的成功才写「已恢复」
                    return Err(AssemblyError::Invalid(match std::fs::rename(&old, &app_dir) {
                        Ok(()) => format!("替换旧产物失败，已恢复 ({}): {e}", app_dir.display()),
                        Err(rb) => format!(
                            "替换旧产物失败 ({}): {e}；回滚也失败: {rb}；旧产物留在 {}，下次组装时会恢复",
                            app_dir.display(),
                            old.display()
                        ),
                    }));
                }
                let _ = std::fs::remove_dir_all(&old);
            }
            Err(_) => {
                std::fs::rename(&tmp, &app_dir).map_err(|e| {
                    AssemblyError::Invalid(format!("就位组装产物失败 ({}): {e}", app_dir.display()))
                })?;
            }
        }
        Ok(())
    })();
    if let Err(e) = swapped {
        let _ = std::fs::remove_dir_all(&tmp);
        return Err(e);
    }

    Ok(AssemblyResult {
        output_dir: app_dir.to_string_lossy().into_owned(),
        manifest,
    })
}
