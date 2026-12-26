//! Preview-only launch plan. Ordinary build and production output remain untouched.
use crate::{
    blueprint::MaterializationRecord,
    ids::{is_safe_id, is_safe_rel_path, is_safe_version},
    market::MarketStore,
};
use std::{fs, path::Path};

pub fn generate(
    app: &Path,
    record: &MaterializationRecord,
    market: &MarketStore,
) -> Result<String, String> {
    if record.nodes.is_empty() || !is_safe_id(&record.plan.app_id, 64) {
        return Err("invalid preview plan".into());
    }
    let mut script = String::from(
        "#!/bin/sh\nset -eu\n[ \"$#\" = 1 ] && [ \"$1\" = --healthcheck ] || exit 126\n",
    );
    for node in &record.nodes {
        let id = &node.component_id;
        let version = &node.version;
        let registered = market
            .version(id, version)
            .ok_or("missing preview version")?;
        let entry = registered
            .entrypoint
            .as_deref()
            .ok_or("missing preview entry")?;
        if !registered.category.executable()
            || registered.artifact_digest != node.artifact_digest
            || !is_safe_id(id, 64)
            || !is_safe_version(version, 64)
            || !is_safe_rel_path(entry, 4)
        {
            return Err(format!("invalid preview entry {id}@{version}"));
        }
        let dir = app.join("components").join(id);
        let path = dir.join(entry);
        if !path.symlink_metadata().is_ok_and(|m| m.is_file())
            || path.canonicalize().ok().as_ref() != Some(&path)
        {
            return Err(format!(
                "missing or aliased preview entry {id}@{version}: {entry}"
            ));
        }
        let dsl = dir.join("component-dsl.toml");
        if dsl.try_exists().map_err(|e| e.to_string())? {
            let parsed = crate::dsl::ComponentDsl::parse_toml(
                &fs::read_to_string(dsl).map_err(|e| e.to_string())?,
            )
            .map_err(|e| e.to_string())?;
            if &parsed.metadata.id != id || parsed.behaviors.entrypoint != entry {
                return Err(format!("preview DSL entry conflict: {id}"));
            }
        }
        // A trusted child reports start only once it has actually entered the
        // invocation and opened the declared script. Before exec, both business
        // streams move to the bounded data pipe. No receipt fd is passed on.
        script.push_str(&format!("/bin/sh -c 'exec 3<\"$1\"; echo \"node_start={id} version={version}\"; exec /bin/sh \"$1\" --healthcheck >&2 3<&-' preview \"$PWD/components/{id}/{entry}\"\n"));
    }
    script.push_str(&format!(
        "echo \"app_healthy={} target={:?} ab_rollback={}\"\n",
        record.plan.app_id, record.plan.target, record.manifest.ab_rollback
    ));
    Ok(script)
}
