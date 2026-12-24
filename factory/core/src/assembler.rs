//! 特色分厂 (B) 构件组装与云边端部署打包（C4）：
//! - 只产出文件，不执行任何命令（健康检查由受管 Agent 在沙箱内完成）
//! - 复制构件不跟随符号链接，复制前后文件数与字节数一致
//! - 先在临时目录组装，全部成功后原子替换旧产物

use crate::assets::AssetCatalog;
use crate::ids::{is_safe_id, is_safe_rel_path, is_safe_version};
use crate::lines::{AssemblyError, AssemblyPlan, ComponentSummary, DeploymentManifest};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyResult {
    pub output_dir: String,
    pub manifest: DeploymentManifest,
}

/// 已通过校验的构件源目录
struct Source {
    id: String,
    version: String,
    dir: PathBuf,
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
fn copy_dir_strict(src: &Path, dst: &Path) -> Result<(), String> {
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
    assemble_with_manifest(plan, catalog, manifest, shared_root, dist_root)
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
    assemble_with_manifest(plan, catalog, manifest, shared_root, dist_root)
}

fn assemble_with_manifest(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    mut manifest: DeploymentManifest,
    shared_root: &Path,
    dist_root: &Path,
) -> Result<AssemblyResult, AssemblyError> {
    let shared_canon = shared_root.canonicalize().map_err(|e| {
        AssemblyError::Invalid(format!("共享资源库不可访问 ({}): {e}", shared_root.display()))
    })?;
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
        let rec = catalog
            .assets
            .get(id)
            .ok_or_else(|| AssemblyError::NotFound(format!("构件资产不存在: {id}")))?;
        if rec.id != *id
            || !is_safe_id(&rec.id, 64)
            || !is_safe_version(&rec.version, 32)
            || !is_safe_rel_path(&rec.rel_path, 8)
        {
            return Err(AssemblyError::Invalid(format!("资产记录含非法字段，拒绝组装: {id}")));
        }
        let src = shared_canon.join(&rec.rel_path);
        let ft = std::fs::symlink_metadata(&src)
            .map_err(|e| {
                AssemblyError::Invalid(format!("构件物理目录不存在 ({}): {e}", src.display()))
            })?
            .file_type();
        if !ft.is_dir() {
            return Err(AssemblyError::Invalid(format!(
                "构件物理目录不存在或是符号链接: {}",
                src.display()
            )));
        }
        let canon = src.canonicalize().map_err(|e| {
            AssemblyError::Invalid(format!("构件物理目录不可访问 ({}): {e}", src.display()))
        })?;
        if canon == shared_canon || !canon.starts_with(&shared_canon) {
            return Err(AssemblyError::Invalid(format!(
                "构件目录越出共享资源库: {}",
                src.display()
            )));
        }
        sources.push(Source { id: rec.id.clone(), version: rec.version.clone(), dir: canon });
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
            // 若构件携带 component-dsl.toml,强制做 DSL 契约校验并以声明的 entrypoint 为入口(兼容无 DSL 的旧构件)
            let entry_rel = {
                let dsl_path = dst.join("component-dsl.toml");
                if dsl_path.is_file() {
                    let raw = std::fs::read_to_string(&dsl_path).map_err(|e| {
                        AssemblyError::Invalid(format!("读取 component-dsl.toml 失败 ({}): {e}", src.id))
                    })?;
                    let dsl = crate::dsl::ComponentDsl::parse_toml(&raw).map_err(|e| {
                        AssemblyError::Invalid(format!("构件 {} DSL 校验失败: {e}", src.id))
                    })?;
                    if dsl.metadata.id != src.id {
                        return Err(AssemblyError::Invalid(format!(
                            "构件 {} 的 component-dsl.toml metadata.id={} 与资产 ID 不一致",
                            src.id, dsl.metadata.id
                        )));
                    }
                    let ep = dst.join(&dsl.behaviors.entrypoint);
                    if !ep.is_file() {
                        return Err(AssemblyError::Invalid(format!(
                            "构件 {} 的 DSL entrypoint 不存在: {}",
                            src.id, dsl.behaviors.entrypoint
                        )));
                    }
                    Some(dsl.behaviors.entrypoint)
                } else if dst.join("hook.sh").is_file() {
                    Some("hook.sh".to_string())
                } else {
                    None
                }
            };
            if let Some(rel) = entry_rel {
                let hook = dst.join(&rel);
                std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755)).map_err(
                    |e| {
                        AssemblyError::Invalid(format!(
                            "设置 {rel} 可执行权限失败 ({}): {e}",
                            hook.display()
                        ))
                    },
                )?;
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
