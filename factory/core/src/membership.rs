//! 组织与成员关系（05.1）：独立成员关系与多组织隔离。
//! - 记录键：组织、空间、主体、岗位、任期（生效/失效时间）与策略版本；
//!   同一主体可在同一空间持多个岗位，跨策略版本的记录并存，任期失效即退出可见性。
//! - 每个空间树归属唯一组织：部门根在成员关系表里挂组织，子空间沿树继承，
//!   跨组织的成员关系引用被拒绝。
//! - 查询沿 部门 → 项目 → 版本 逐层收窄：成员关系锚定的空间及其子孙可见，
//!   父空间缺失的孤儿空间不属于任何可见域（与部门预算归属口径一致）。
//! - 自定义空间是受控视图（`space::SpaceKind::Custom`），预算归属沿树回溯到部门根，
//!   不得借自定义空间绕开三级预算上限。
//!
//! 主体是人员身份（控制面 `ActorDirectory` 里的 actor 名）；服务身份（01 册 scoped 服务）
//! 不是成员关系主体。文件化存储沿用控制面身份目录的约定：TOML、BTreeMap/BTreeSet、
//! 显式错误字符串带路径、拒绝 group/other 可写。

use crate::ids::is_safe_id;
use crate::revocation::RevocationWatermark;
use crate::space::{SpaceKind, SpaceStore};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

/// 任期：生效/失效时间（epoch 秒）。生效含 `not_before` 当刻；`not_after` 不含当刻，
/// 到达即失效。`not_after` 为 `None` 表示未设失效时间。
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Term {
    pub not_before: u64,
    pub not_after: Option<u64>,
}

impl Term {
    /// `now` 时刻任期是否有效
    pub fn active(&self, now: u64) -> bool {
        now >= self.not_before && self.not_after.is_none_or(|until| now < until)
    }
}

/// 一条成员关系：某主体在某组织某空间上的岗位、任期与策略版本。
/// 记录按六个键字段整体去重；任期或策略版本变化追加新记录，旧记录任期失效后退出可见性。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct MembershipRecord {
    pub organization: String,
    pub space: String,
    /// 人员身份（控制面 actor 名）；服务身份不是成员关系主体
    pub principal: String,
    /// 岗位（如 "qa"、"pm"）；岗位到职责的细则以评审后的专项规格为准
    pub post: String,
    pub term: Term,
    pub policy_version: u64,
}

/// 质量决策只接受同组织、同空间的有效 QA 岗位。服务以实时成员目录为源，
/// 核心新操作以持久化的同一批成员记录核对；两端使用同一决策时刻（秒）。
pub fn active_qa<'a>(
    records: impl IntoIterator<Item = &'a MembershipRecord>,
    revoked: &RevocationWatermark,
    organization: &str,
    space: &str,
    now: u64,
) -> Vec<(String, String)> {
    records.into_iter().filter(|m| {
        m.organization == organization && m.space == space && m.post == "qa"
            && m.term.active(now) && !revoked.is_revoked(m)
    }).map(|m| (m.principal.clone(), m.space.clone())).collect()
}

/// 组织与成员关系表。组织 → 部门空间根的绑定决定每棵树的归属，成员关系记录按全键存放。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MembershipStore {
    /// 组织 ID → 绑定的部门空间根（一个部门根只能挂一个组织）
    organizations: BTreeMap<String, BTreeSet<String>>,
    /// 成员关系记录，按（组织、空间、主体、岗位、任期、策略版本）全键排序去重
    memberships: BTreeSet<MembershipRecord>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipsFile {
    #[serde(default)]
    organization: Vec<OrganizationEntry>,
    membership: Option<Vec<MembershipEntry>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrganizationEntry {
    id: String,
    #[serde(default)]
    departments: Vec<String>,
}

/// 文件条目把任期摊平成两个时间字段，避免 TOML 数组表里的嵌套表
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MembershipEntry {
    organization: String,
    space: String,
    principal: String,
    post: String,
    not_before: u64,
    not_after: Option<u64>,
    policy_version: u64,
}

impl MembershipEntry {
    fn into_record(self) -> MembershipRecord {
        let MembershipEntry {
            organization,
            space,
            principal,
            post,
            not_before,
            not_after,
            policy_version,
        } = self;
        MembershipRecord {
            organization,
            space,
            principal,
            post,
            term: Term { not_before, not_after },
            policy_version,
        }
    }
}

fn validate_record_fields(record: &MembershipRecord) -> Result<(), String> {
    if !is_safe_id(&record.organization, 48) {
        return Err(format!("非法组织 ID: {:?}", record.organization));
    }
    if !is_safe_id(&record.post, 48) {
        return Err(format!("非法岗位: {:?}", record.post));
    }
    if record.principal.trim().is_empty() || record.principal.len() > 64 {
        return Err(format!("主体名非法: {:?}", record.principal));
    }
    if record.policy_version == 0 {
        return Err("策略版本必须不小于 1".into());
    }
    if record.term.not_after.is_some_and(|until| until <= record.term.not_before) {
        return Err(format!("任期失效时间必须晚于生效时间: {:?}", record.term));
    }
    Ok(())
}

impl MembershipStore {
    pub fn empty() -> Self {
        Self::default()
    }

    /// 把部门空间根挂到组织上。一个部门根只能挂一个组织；重复挂同一组织幂等成功，
    /// 一个组织可以挂多棵部门树。
    pub fn bind_department(
        &mut self,
        spaces: &SpaceStore,
        organization: &str,
        department: &str,
    ) -> Result<(), String> {
        if !is_safe_id(organization, 48) {
            return Err(format!("非法组织 ID: {organization:?}"));
        }
        match spaces.get(department) {
            None => return Err(format!("部门空间不存在: {department}")),
            Some(sp) if sp.kind != SpaceKind::Department => {
                return Err(format!("组织只能挂在部门空间根上，{department} 是 {:?}", sp.kind));
            }
            Some(_) => {}
        }
        if let Some(owner) = self.organization_of_department(department) {
            if owner != organization {
                return Err(format!(
                    "部门空间 {department} 已挂组织 {owner}，不能改挂 {organization}"
                ));
            }
            return Ok(());
        }
        self.organizations
            .entry(organization.to_string())
            .or_default()
            .insert(department.to_string());
        Ok(())
    }

    /// 部门根当前挂的组织
    fn organization_of_department(&self, department: &str) -> Option<&str> {
        self.organizations
            .iter()
            .find(|(_, roots)| roots.contains(department))
            .map(|(organization, _)| organization.as_str())
    }

    /// 空间所属组织：沿树回溯到部门根，再查根上的组织绑定。
    /// 没挂组织的树返回 `None`；空间不存在或父空间缺失按 `department_of` 的口径返回 `Err`。
    pub fn organization_of(&self, spaces: &SpaceStore, space_id: &str) -> Result<Option<String>, String> {
        let department = spaces.department_of(space_id)?;
        Ok(self.organization_of_department(&department).map(str::to_string))
    }

    /// 登记一条成员关系。组织必须已绑定该空间所在的树（跨组织引用被拒绝）。
    /// 完全同键（组织、空间、主体、岗位、任期、策略版本）的记录重复登记被拒绝；
    /// 任期或策略版本变化请追加新记录，旧记录到期后自然退出可见性。
    pub fn add_membership(&mut self, spaces: &SpaceStore, record: MembershipRecord) -> Result<(), String> {
        validate_record_fields(&record)?;
        if !self.organizations.contains_key(&record.organization) {
            return Err(format!("组织未登记: {}", record.organization));
        }
        self.check_record_tree(spaces, &record)?;
        if !self.memberships.insert(record.clone()) {
            return Err(format!(
                "成员关系已存在: {} 在 {} 的 {} 岗位（策略版本 {}）",
                record.principal, record.space, record.post, record.policy_version
            ));
        }
        Ok(())
    }

    /// 某主体在某组织内可见的空间集合：成员关系锚定的空间及其全部子孙
    /// （沿 部门 → 项目 → 版本 逐层收窄，自定义空间视图随树可见）。
    /// 任期失效的记录不参与任何可见性。成员关系引用的空间必须仍存在，
    /// 且其树的归属必须与记录组织一致（数据漂移显式失败，不悄悄缩圈）。
    pub fn visible_spaces(
        &self,
        spaces: &SpaceStore,
        principal: &str,
        organization: &str,
        now: u64,
    ) -> Result<BTreeSet<String>, String> {
        let mut anchors: BTreeSet<String> = BTreeSet::new();
        for record in &self.memberships {
            if record.principal != principal
                || record.organization != organization
                || !record.term.active(now)
            {
                continue;
            }
            self.check_record_tree(spaces, record)?;
            anchors.insert(record.space.clone());
        }
        let mut out = BTreeSet::new();
        for id in spaces.spaces.keys() {
            // 孤儿空间（父空间缺失）不属于任何可见域，与部门预算归属口径一致
            if spaces
                .lineage(id)
                .map_or(false, |chain| chain.iter().any(|sp| anchors.contains(&sp.id)))
            {
                out.insert(id.clone());
            }
        }
        Ok(out)
    }

    /// 某空间的成员集合：直接锚定在该空间且任期有效的主体，按名升序。
    /// 锚定在祖先空间的成员不在其中（祖先成员的可见域见 `visible_spaces`）。
    pub fn space_members(&self, space: &str, now: u64) -> BTreeSet<String> {
        self.memberships
            .iter()
            .filter(|record| record.space == space && record.term.active(now))
            .map(|record| record.principal.clone())
            .collect()
    }

    /// 某空间当前有效的成员关系记录（含岗位、任期与策略版本），按记录键升序
    pub fn active_memberships(&self, space: &str, now: u64) -> Vec<&MembershipRecord> {
        self.memberships
            .iter()
            .filter(|record| record.space == space && record.term.active(now))
            .collect()
    }

    /// 已登记的组织，按 ID 升序
    pub fn organizations(&self) -> Vec<String> {
        self.organizations.keys().cloned().collect()
    }

    /// 全部成员关系记录（含任期与策略版本），按记录键升序
    pub fn records(&self) -> Vec<MembershipRecord> {
        self.memberships.iter().cloned().collect()
    }

    /// 重启后仅用旧岗位键、版本和任期比对撤销。旧记录不带组织映射，不发布为授权目录。
    pub fn revoked_since(&self, baseline: &[MembershipRecord], now: u64) -> Vec<MembershipRecord> {
        if self.memberships.iter().eq(baseline) {
            return Vec::new();
        }
        let old = Self { memberships: baseline.iter().cloned().collect(), ..Self::empty() };
        crate::revocation::revoked_between(&old, self, now)
    }

    /// 新表里是否原样保留这条记录（完整键相同：含任期与策略版本）。
    /// 原样保留的记录即使任期自然到期也不算撤销。
    pub(crate) fn contains_exact(&self, record: &MembershipRecord) -> bool {
        self.memberships.contains(record)
    }

    /// 新表里是否仍持有该记录对应的岗位：同一（组织、空间、主体、岗位）存在在岗
    /// （`now` 时刻任期有效）且策略版本不更低的记录（续期与重新授予）。
    pub(crate) fn holds_post_at_least(&self, record: &MembershipRecord, now: u64) -> bool {
        self.memberships.iter().any(|r| {
            r.organization == record.organization
                && r.space == record.space
                && r.principal == record.principal
                && r.post == record.post
                && r.policy_version >= record.policy_version
                && r.term.active(now)
        })
    }

    /// 按撤销水位过滤（05.3）：策略版本不高于水位的记录不生效（撤销优先于备份恢复），
    /// 返回被剔除的记录供调用方留 `revoked` 审计。
    pub fn retain_effective(&mut self, watermark: &RevocationWatermark) -> Vec<MembershipRecord> {
        let mut dropped = Vec::new();
        self.memberships.retain(|record| {
            if watermark.is_revoked(record) {
                dropped.push(record.clone());
                false
            } else {
                true
            }
        });
        dropped
    }

    /// 组织名下绑定的部门空间根，按 ID 升序（组织预算池视图的入口；未登记的组织为空）
    pub fn organization_departments(&self, organization: &str) -> Vec<String> {
        self.organizations
            .get(organization)
            .map(|roots| roots.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// 组织的空间目录：名下全部部门根的整棵树（含自定义空间视图），按组织互不可见。
    /// 未登记的组织与绑定引用了已不存在的部门空间都显式失败。
    pub fn organization_spaces(&self, spaces: &SpaceStore, organization: &str) -> Result<BTreeSet<String>, String> {
        let roots = self
            .organizations
            .get(organization)
            .ok_or_else(|| format!("组织未登记: {organization}"))?;
        let mut out = BTreeSet::new();
        for department in roots {
            if spaces.get(department).is_none() {
                return Err(format!("组织 {organization} 绑定的部门空间不存在: {department}"));
            }
            for id in spaces.spaces.keys() {
                if spaces.department_of(id).as_deref() == Ok(department.as_str()) {
                    out.insert(id.clone());
                }
            }
        }
        Ok(out)
    }

    /// 校验记录锚定的空间仍存在，且树的归属与记录一致（跨组织引用被拒绝）
    fn check_record_tree(&self, spaces: &SpaceStore, record: &MembershipRecord) -> Result<(), String> {
        if spaces.get(&record.space).is_none() {
            return Err(format!("成员关系引用的空间不存在: {}", record.space));
        }
        match self.organization_of(spaces, &record.space)? {
            Some(bound) if bound == record.organization => Ok(()),
            Some(bound) => Err(format!(
                "跨组织成员关系被拒绝: 空间 {} 属于组织 {}，不能登记到 {}",
                record.space, bound, record.organization
            )),
            None => Err(format!("空间 {} 所在的树未挂组织，不能登记成员关系", record.space)),
        }
    }

    /// 读取成员关系表。文件不存在视为空表；解析失败或可被组/其他用户写入都返回 `Err`。
    /// 只校验文件内部自洽；与空间目录之间的漂移在查询时显式失败。
    pub fn load(path: &Path) -> Result<Self, String> {
        Ok(Self::load_optional(path)?.unwrap_or_else(Self::empty))
    }

    /// 只有打开时 NotFound 才返回 None。权限检查和读取使用同一文件描述符，
    /// 以免原子替换时检查到另一份清单；有效空表仍是 Some。
    pub fn load_optional(path: &Path) -> Result<Option<Self>, String> {
        use std::io::Read;
        let mut file = match std::fs::File::open(path) {
            Ok(file) => file,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("读取成员关系表 {} 失败: {e}", path.display())),
        };
        check_not_group_or_other_writable(&file, path)?;
        let mut text = String::new();
        file.read_to_string(&mut text).map_err(|e| format!("读取成员关系表 {} 失败: {e}", path.display()))?;
        let parsed: MembershipsFile =
            toml::from_str(&text).map_err(|e| format!("解析成员关系表 {} 失败: {e}", path.display()))?;
        Self::from_file(parsed, path).map(Some)
    }

    fn from_file(file: MembershipsFile, path: &Path) -> Result<Self, String> {
        // 旧格式允许只声明组织与部门映射。没有完整映射时必须显式声明清单，
        // 防止空文件、仅注释或截断的组织条目被解读为全员撤岗。
        if file.membership.is_none()
            && (file.organization.is_empty() || file.organization.iter().any(|o| o.departments.is_empty()))
        {
            return Err(format!("成员关系表 {} 缺少成员清单或完整组织映射", path.display()));
        }
        let mut store = Self::empty();
        for org in file.organization {
            if !is_safe_id(&org.id, 48) {
                return Err(format!("成员关系表 {} 里非法组织 ID: {:?}", path.display(), org.id));
            }
            for department in &org.departments {
                if let Some(owner) = store.organization_of_department(department) {
                    if owner != org.id {
                        return Err(format!(
                            "成员关系表 {} 里部门空间 {department} 已挂组织 {owner}，不能重复挂 {}",
                            path.display(),
                            org.id
                        ));
                    }
                }
            }
            let roots = store.organizations.entry(org.id.clone()).or_default();
            roots.extend(org.departments.iter().cloned());
        }
        for entry in file.membership.unwrap_or_default() {
            let record = entry.into_record();
            validate_record_fields(&record).map_err(|e| format!("成员关系表 {}: {e}", path.display()))?;
            if !store.organizations.contains_key(&record.organization) {
                return Err(format!(
                    "成员关系表 {} 里成员关系的组织未登记: {}",
                    path.display(),
                    record.organization
                ));
            }
            if !store.memberships.insert(record) {
                return Err(format!("成员关系表 {} 里存在重复成员关系", path.display()));
            }
        }
        Ok(store)
    }

    /// 原子落盘（tmp + sync_all + rename），沿用 `SpaceStore::save` 的纪律
    pub fn save(&self, path: &Path) -> Result<(), String> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("创建目录 {} 失败: {e}", dir.display()))?;
        }
        let file = MembershipsFile {
            organization: self
                .organizations
                .iter()
                .map(|(id, roots)| OrganizationEntry {
                    id: id.clone(),
                    departments: roots.iter().cloned().collect(),
                })
                .collect(),
            membership: Some(self
                .memberships
                .iter()
                .map(|record| MembershipEntry {
                    organization: record.organization.clone(),
                    space: record.space.clone(),
                    principal: record.principal.clone(),
                    post: record.post.clone(),
                    not_before: record.term.not_before,
                    not_after: record.term.not_after,
                    policy_version: record.policy_version,
                })
                .collect()),
        };
        let text =
            toml::to_string_pretty(&file).map_err(|e| format!("序列化成员关系表 {} 失败: {e}", path.display()))?;
        let tmp = path.with_extension(format!("toml.{}.tmp", std::process::id()));
        {
            let mut f =
                std::fs::File::create(&tmp).map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
            f.write_all(text.as_bytes())
                .map_err(|e| format!("写入 {} 失败: {e}", tmp.display()))?;
            f.sync_all().map_err(|e| format!("刷盘 {} 失败: {e}", tmp.display()))?;
        }
        std::fs::rename(&tmp, path).map_err(|e| format!("替换 {} 失败: {e}", path.display()))
    }
}

fn check_not_group_or_other_writable(file: &std::fs::File, path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = file.metadata().map_err(|e| format!("读取 {} 的权限失败: {e}", path.display()))?;
    if meta.permissions().mode() & 0o022 != 0 {
        return Err(format!("{} 可被组或其他用户写入，拒绝加载", path.display()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::{self, BudgetStore, BudgetView};
    use crate::space::{Space, SpaceKind};
    use abi::Quota;
    use std::os::unix::fs::PermissionsExt;

    /// 断言口径里的「当前时刻」
    const NOW: u64 = 1_000;

    fn space(id: &str, parent: Option<&str>, kind: SpaceKind, tokens: u64) -> Space {
        Space {
            id: id.into(),
            name: id.into(),
            parent_id: parent.map(Into::into),
            kind,
            quota: Quota { tokens, ..Quota::unspecified() },
            shared_assets: vec![],
            allowed_slots: vec![],
        }
    }

    fn record(
        organization: &str,
        space_id: &str,
        principal: &str,
        post: &str,
        not_before: u64,
        not_after: Option<u64>,
    ) -> MembershipRecord {
        MembershipRecord {
            organization: organization.into(),
            space: space_id.into(),
            principal: principal.into(),
            post: post.into(),
            term: Term { not_before, not_after },
            policy_version: 1,
        }
    }

    /// 场景 1.02 的双组织实例：alpha = dept-a → proj-a → rel-a；beta = dept-b → proj-b。
    /// alice 是 alpha 的 QA（锚定 proj-a），bob 是 beta 的开发（锚定 dept-b）。
    fn two_orgs() -> (SpaceStore, MembershipStore, BudgetStore) {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept-a", None, SpaceKind::Department, 100_000)).unwrap();
        spaces.create(space("proj-a", Some("dept-a"), SpaceKind::Project, 50_000)).unwrap();
        spaces.create(space("rel-a", Some("proj-a"), SpaceKind::Release, 30_000)).unwrap();
        spaces.create(space("dept-b", None, SpaceKind::Department, 9_000)).unwrap();
        spaces.create(space("proj-b", Some("dept-b"), SpaceKind::Project, 5_000)).unwrap();

        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "alpha", "dept-a").unwrap();
        memberships.bind_department(&spaces, "beta", "dept-b").unwrap();
        memberships.add_membership(&spaces, record("alpha", "proj-a", "alice", "qa", 0, None)).unwrap();
        memberships.add_membership(&spaces, record("beta", "dept-b", "bob", "dev", 0, None)).unwrap();

        let mut budgets = BudgetStore::default();
        budgets.set("dept-a", 8_000);
        budgets.set("dept-b", 4_000);
        (spaces, memberships, budgets)
    }

    #[test]
    fn scenario_1_02_two_organizations_are_isolated() {
        let (spaces, mut memberships, budgets) = two_orgs();

        // 目录互不可见
        assert_eq!(
            memberships.organization_spaces(&spaces, "alpha").unwrap(),
            BTreeSet::from(["dept-a".to_string(), "proj-a".to_string(), "rel-a".to_string()])
        );
        assert_eq!(
            memberships.organization_spaces(&spaces, "beta").unwrap(),
            BTreeSet::from(["dept-b".to_string(), "proj-b".to_string()])
        );

        // 成员可见域互不可见：alice 锚定 proj-a 只见其子树，bob 锚定 dept-b 见整棵树
        assert_eq!(
            memberships.visible_spaces(&spaces, "alice", "alpha", NOW).unwrap(),
            BTreeSet::from(["proj-a".to_string(), "rel-a".to_string()])
        );
        assert_eq!(
            memberships.visible_spaces(&spaces, "bob", "beta", NOW).unwrap(),
            BTreeSet::from(["dept-b".to_string(), "proj-b".to_string()])
        );
        assert!(memberships.visible_spaces(&spaces, "alice", "beta", NOW).unwrap().is_empty());
        assert!(memberships.visible_spaces(&spaces, "bob", "alpha", NOW).unwrap().is_empty());

        // 成员集合按空间回答，跨组织互不可见
        assert_eq!(memberships.space_members("proj-a", NOW), BTreeSet::from(["alice".to_string()]));
        assert_eq!(memberships.space_members("dept-b", NOW), BTreeSet::from(["bob".to_string()]));
        assert!(!memberships.space_members("dept-a", NOW).contains("bob"));
        assert!(!memberships.space_members("proj-b", NOW).contains("alice"));

        // 预算池视图按组织收窄：alpha 只看得到自己的部门池
        assert_eq!(memberships.organizations(), vec!["alpha".to_string(), "beta".to_string()]);
        assert_eq!(memberships.organization_departments("alpha"), vec!["dept-a".to_string()]);
        assert_eq!(memberships.organization_departments("beta"), vec!["dept-b".to_string()]);
        let alpha_pools: Vec<budget::BudgetStatus> = memberships
            .organization_departments("alpha")
            .into_iter()
            .map(|dept| budget::status(&budgets, &spaces, &BudgetView::default(), &[], &dept))
            .collect();
        assert_eq!(alpha_pools.len(), 1);
        assert_eq!(alpha_pools[0].department, "dept-a");
        assert_eq!(alpha_pools[0].pool, Some(8_000));

        // 跨组织成员关系被拒绝
        let err = memberships
            .add_membership(&spaces, record("alpha", "proj-b", "alice", "qa", 0, None))
            .unwrap_err();
        assert!(err.contains("跨组织"), "{err}");
    }

    #[test]
    fn expired_or_not_yet_effective_terms_leave_no_visibility() {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept", None, SpaceKind::Department, 100)).unwrap();
        spaces.create(space("proj", Some("dept"), SpaceKind::Project, 100)).unwrap();
        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "org", "dept").unwrap();
        memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 100, Some(200))).unwrap();
        memberships.add_membership(&spaces, record("org", "proj", "carol", "dev", 0, None)).unwrap();

        // 生效含起点、失效不含终点
        assert_eq!(
            memberships.visible_spaces(&spaces, "alice", "org", 100).unwrap(),
            BTreeSet::from(["proj".to_string()])
        );
        assert_eq!(
            memberships.visible_spaces(&spaces, "alice", "org", 199).unwrap(),
            BTreeSet::from(["proj".to_string()])
        );
        assert!(memberships.visible_spaces(&spaces, "alice", "org", 200).unwrap().is_empty());
        assert!(memberships.visible_spaces(&spaces, "alice", "org", 99).unwrap().is_empty());

        // 任期失效的成员不出现在任何成员集合里
        assert_eq!(memberships.space_members("proj", 200), BTreeSet::from(["carol".to_string()]));
        assert_eq!(memberships.space_members("proj", 99), BTreeSet::from(["carol".to_string()]));
        assert!(memberships.active_memberships("proj", 200).iter().all(|r| r.principal != "alice"));
        assert_eq!(memberships.active_memberships("proj", 100).len(), 2);
    }

    #[test]
    fn custom_space_views_stay_inside_the_department_budget() {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept", None, SpaceKind::Department, 100_000)).unwrap();
        spaces.create(space("proj", Some("dept"), SpaceKind::Project, 50_000)).unwrap();
        spaces.create(space("rel", Some("proj"), SpaceKind::Release, 30_000)).unwrap();
        // 自定义空间抬高预算：被三级上限压回
        spaces.create(space("view-hot", Some("rel"), SpaceKind::Custom, 999_999)).unwrap();
        spaces.create(space("view-all", Some("dept"), SpaceKind::Custom, 999_999)).unwrap();
        assert_eq!(spaces.effective_quota("view-hot").unwrap().tokens, 30_000);
        assert_eq!(spaces.effective_quota("view-all").unwrap().tokens, 100_000);
        assert_eq!(spaces.department_of("view-hot").unwrap(), "dept");
        assert!(budget::department_members(&spaces, &BudgetStore::default(), "dept").contains("view-hot"));

        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "org", "dept").unwrap();
        memberships.add_membership(&spaces, record("org", "view-hot", "alice", "qa", 0, None)).unwrap();
        // 目录包含自定义空间；锚定在视图上只见该视图本身
        assert!(memberships.organization_spaces(&spaces, "org").unwrap().contains("view-hot"));
        assert_eq!(
            memberships.visible_spaces(&spaces, "alice", "org", NOW).unwrap(),
            BTreeSet::from(["view-hot".to_string()])
        );
    }

    #[test]
    fn full_key_records_coexist_across_posts_and_versions() {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept", None, SpaceKind::Department, 100)).unwrap();
        spaces.create(space("proj", Some("dept"), SpaceKind::Project, 100)).unwrap();
        let mut memberships = MembershipStore::empty();
        memberships.bind_department(&spaces, "org", "dept").unwrap();
        memberships.add_membership(&spaces, record("org", "proj", "alice", "dev", 0, None)).unwrap();
        memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 0, None)).unwrap();
        let mut v2 = record("org", "proj", "alice", "qa", 0, None);
        v2.policy_version = 2;
        memberships.add_membership(&spaces, v2).unwrap();

        // 同键去重按主体回答；岗位与策略版本并存
        assert_eq!(memberships.space_members("proj", NOW), BTreeSet::from(["alice".to_string()]));
        assert_eq!(memberships.active_memberships("proj", NOW).len(), 3);
        assert!(memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 0, None)).is_err());
    }

    #[test]
    fn insert_and_bind_validate_explicitly() {
        let mut spaces = SpaceStore::default();
        spaces.create(space("dept", None, SpaceKind::Department, 100)).unwrap();
        spaces.create(space("proj", Some("dept"), SpaceKind::Project, 100)).unwrap();
        let mut memberships = MembershipStore::empty();

        // 非法字段：组织 ID、岗位、主体名、策略版本、任期倒置
        assert!(memberships.add_membership(&spaces, record("Alpha", "proj", "alice", "qa", 0, None)).is_err());
        assert!(memberships.add_membership(&spaces, record("org", "proj", "alice", "a b", 0, None)).is_err());
        assert!(memberships.add_membership(&spaces, record("org", "proj", "  ", "qa", 0, None)).is_err());
        let mut zero = record("org", "proj", "alice", "qa", 0, None);
        zero.policy_version = 0;
        assert!(memberships.add_membership(&spaces, zero).is_err());
        assert!(memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 200, Some(100))).is_err());

        // 组织未登记 / 空间不存在 / 只有部门根能挂组织
        assert!(memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 0, None)).is_err());
        assert!(memberships.bind_department(&spaces, "org", "missing").is_err());
        assert!(memberships.bind_department(&spaces, "org", "proj").is_err());

        memberships.bind_department(&spaces, "org", "dept").unwrap();
        memberships.bind_department(&spaces, "org", "dept").unwrap(); // 同组织幂等
        assert!(memberships.bind_department(&spaces, "other", "dept").is_err()); // 不能改挂
        memberships.add_membership(&spaces, record("org", "proj", "alice", "qa", 0, None)).unwrap();
        assert!(memberships.add_membership(&spaces, record("org", "nope", "alice", "qa", 0, None)).is_err());
        assert_eq!(memberships.organization_of(&spaces, "proj").unwrap().as_deref(), Some("org"));
        assert!(memberships.organization_of(&spaces, "nope").is_err());
    }

    #[test]
    fn store_roundtrip_and_permission_gates() {
        let dir = std::env::temp_dir().join(format!("rongos-fcore-membership-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memberships.toml");

        // 文件不存在视为空表
        assert!(MembershipStore::load(&path).unwrap().organizations().is_empty());

        let (_, memberships, _) = two_orgs();
        memberships.save(&path).unwrap();
        assert_eq!(MembershipStore::load(&path).unwrap(), memberships);
        // 换一棵空间目录后同一条成员关系跨组织引用被拒绝（load 只查文件内部自洽）
        let mut other = SpaceStore::default();
        other.create(space("dept-a", None, SpaceKind::Department, 1)).unwrap();
        other.create(space("proj-a", Some("dept-a"), SpaceKind::Project, 1)).unwrap();
        let mut loaded = MembershipStore::load(&path).unwrap();
        assert!(loaded.add_membership(&other, record("beta", "proj-a", "carol", "dev", 0, None)).is_err());

        // 可被组写入必须拒绝
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(MembershipStore::load(&path).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        // 解析失败、部门重复挂组织、重复成员关系都必须拒绝
        std::fs::write(&path, "[[membership]\n").unwrap();
        assert!(MembershipStore::load(&path).is_err());
        std::fs::write(
            &path,
            "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
             [[organization]]\nid = \"beta\"\ndepartments = [\"dept-a\"]\n",
        )
        .unwrap();
        assert!(MembershipStore::load(&path).is_err());
        std::fs::write(
            &path,
            "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
             [[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"alice\"\n\
             post = \"qa\"\nnot_before = 0\npolicy_version = 1\n\
             [[membership]]\norganization = \"alpha\"\nspace = \"proj-a\"\nprincipal = \"alice\"\n\
             post = \"qa\"\nnot_before = 0\npolicy_version = 1\n",
        )
        .unwrap();
        assert!(MembershipStore::load(&path).is_err());
        // 组织未登记的成员关系必须拒绝
        std::fs::write(
            &path,
            "[[membership]]\norganization = \"ghost\"\nspace = \"proj-a\"\nprincipal = \"alice\"\n\
             post = \"qa\"\nnot_before = 0\npolicy_version = 1\n",
        )
        .unwrap();
        assert!(MembershipStore::load(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn drift_between_membership_file_and_spaces_fails_explicitly() {
        // 手写的自洽文件：记录组织 alpha，但 proj-b 所在的树挂在 beta
        let dir = std::env::temp_dir().join(format!("rongos-fcore-membership-drift-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("memberships.toml");
        std::fs::write(
            &path,
            "[[organization]]\nid = \"alpha\"\ndepartments = [\"dept-a\"]\n\
             [[organization]]\nid = \"beta\"\ndepartments = [\"dept-b\"]\n\
             [[membership]]\norganization = \"alpha\"\nspace = \"proj-b\"\nprincipal = \"alice\"\n\
             post = \"qa\"\nnot_before = 0\npolicy_version = 1\n",
        )
        .unwrap();
        let memberships = MembershipStore::load(&path).unwrap();

        let (spaces, _, _) = two_orgs();
        // 查询时显式失败，不悄悄缩圈
        let err = memberships.visible_spaces(&spaces, "alice", "alpha", NOW).unwrap_err();
        assert!(err.contains("跨组织"), "{err}");
        // 目录按组织回答，不包含漂移记录
        assert!(memberships.organization_spaces(&spaces, "alpha").unwrap().contains("proj-a"));
        assert!(!memberships.organization_spaces(&spaces, "alpha").unwrap().contains("proj-b"));
        // 引用不存在的空间同样显式失败
        let mut ghosts = memberships.clone();
        ghosts
            .add_membership(&spaces, record("alpha", "ghost-space", "alice", "qa", 0, None))
            .unwrap_err();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
