//! 特色分厂 (B) 真实构件组装与云边端部署打包执行器（P5）：
//! - 校验构件库物理文件存在性与内容摘要
//! - 真实组装产出可运行应用包（run.sh + components/ + deployment.manifest.json）
//! - 真实拉起组装产物执行 --healthcheck 验证退出码为 0

use crate::assets::AssetCatalog;
use crate::lines::{AssemblyPlan, DeploymentManifest};
use serde::{Deserialize, Serialize};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AssemblyResult {
    pub output_dir: String,
    pub manifest: DeploymentManifest,
    pub healthcheck_passed: bool,
    pub healthcheck_output: String,
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<usize, String> {
    std::fs::create_dir_all(dst)
        .map_err(|e| format!("创建目标目录失败 ({}): {e}", dst.display()))?;
    let mut count = 0usize;
    let rd = std::fs::read_dir(src)
        .map_err(|e| format!("读取构件源目录失败 ({}): {e}", src.display()))?;
    for entry in rd.flatten() {
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            count += copy_dir_recursive(&p, &target)?;
        } else if p.is_file() {
            std::fs::copy(&p, &target)
                .map_err(|e| format!("拷贝构件文件失败 ({}): {e}", p.display()))?;
            count += 1;
        }
    }
    Ok(count)
}

/// 真实执行构件组装、生成可执行入口与云边端部署描述符，并运行健康检查验收
pub fn assemble_and_verify(
    plan: &AssemblyPlan,
    catalog: &AssetCatalog,
    shared_root: &Path,
    dist_root: &Path,
    require_verified: bool,
) -> Result<AssemblyResult, String> {
    let manifest = plan.build_deployment(catalog, require_verified).map_err(|e| e.to_string())?;
    let app_dir = dist_root.join(&plan.app_id);
    if app_dir.exists() {
        let _ = std::fs::remove_dir_all(&app_dir);
    }
    let comp_root = app_dir.join("components");
    std::fs::create_dir_all(&comp_root)
        .map_err(|e| format!("创建组装目录失败: {e}"))?;

    let mut run_script = String::from("#!/bin/sh\nset -e\nMODE=\"${1:-run}\"\nDIR=\"$(cd \"$(dirname \"$0\")\" && pwd)\"\n");
    for id in &plan.component_asset_ids {
        let rec = catalog
            .assets
            .get(id)
            .ok_or_else(|| format!("构件资产缺失: {id}"))?;
        let src_dir = shared_root.join(&rec.rel_path);
        if !src_dir.is_dir() {
            return Err(format!(
                "构件物理目录不存在 ({}): {}",
                rec.id,
                src_dir.display()
            ));
        }
        let dst_dir = comp_root.join(&rec.id);
        let copied = copy_dir_recursive(&src_dir, &dst_dir)?;
        if copied == 0 {
            return Err(format!("构件目录为空，禁止组装空构件: {}", rec.id));
        }
        let hook = dst_dir.join("hook.sh");
        if hook.is_file() {
            let _ = std::fs::set_permissions(&hook, std::fs::Permissions::from_mode(0o755));
            run_script.push_str(&format!("sh \"$DIR/components/{}/hook.sh\" \"$MODE\"\n", rec.id));
        } else {
            run_script.push_str(&format!("echo \"component_loaded={} version={}\"\n", rec.id, rec.version));
        }
    }
    run_script.push_str(&format!(
        "echo \"app_healthy={} target={:?} ab_rollback={}\"\n",
        plan.app_id, plan.target, manifest.ab_rollback
    ));

    let entry_path: PathBuf = app_dir.join("run.sh");
    std::fs::write(&entry_path, &run_script)
        .map_err(|e| format!("写入 run.sh 失败: {e}"))?;
    std::fs::set_permissions(&entry_path, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置 run.sh 可执行权限失败: {e}"))?;

    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;
    std::fs::write(app_dir.join("deployment.manifest.json"), manifest_json)
        .map_err(|e| format!("写入 deployment.manifest.json 失败: {e}"))?;

    // 真实拉起组装产物执行 --healthcheck 验收
    let out = Command::new("/bin/sh")
        .arg(&entry_path)
        .arg("--healthcheck")
        .output()
        .map_err(|e| format!("执行组装产物健康检查失败: {e}"))?;
    let passed = out.status.success();
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    let combined = if stderr.is_empty() {
        stdout
    } else {
        format!("{stdout}\n{stderr}")
    };
    if !passed {
        return Err(format!("组装产物健康检查失败: {combined}"));
    }

    Ok(AssemblyResult {
        output_dir: app_dir.to_string_lossy().into_owned(),
        manifest,
        healthcheck_passed: true,
        healthcheck_output: combined,
    })
}
