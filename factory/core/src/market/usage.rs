//! 16.3 仅首次落账可取证。无法证明项目归属不改变 10.1 消费结果，但不能用于新增收益。
use super::{ConsumptionInput, MarketStore, UsageRecord};
use crate::space::SpaceStore;
use serde::{Deserialize, Serialize};

// 只有 MarketAssemblyConsume 的受信写路径把应用 ID 放进旧项目字段。
// 旧索引缺来源标签时保留原直接消费的严格相等要求。
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsageOrigin {
    #[default]
    Direct,
    Assembly,
    Preview,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsageProjects {
    #[serde(default)]
    pub origin: UsageOrigin,
    pub source_space: String,
    pub source_project: String,
    pub consumer_project: String,
}

impl MarketStore {
    fn resolve_projects(
        &self,
        spaces: &SpaceStore,
        usage: &UsageRecord,
        origin: UsageOrigin,
    ) -> Option<UsageProjects> {
        let version = self.version(&usage.component_id, &usage.version)?;
        if version.organization != usage.organization || version.artifact_digest != usage.artifact_digest {
            return None;
        }
        Some(UsageProjects {
            origin,
            source_space: version.space_id.clone(),
            source_project: spaces.project_of(&version.space_id)?.into(),
            consumer_project: spaces.project_of(&usage.consumer_space_id)?.into(),
        })
    }

    pub fn consume_in_spaces(
        &mut self,
        spaces: &SpaceStore,
        input: ConsumptionInput,
    ) -> Result<UsageRecord, String> {
        let usage = self.consume(input)?;
        if let Some(projects) = self.resolve_projects(spaces, &usage, UsageOrigin::Direct) {
            self.usage_projects.insert(usage.usage_id.clone(), projects);
        }
        Ok(usage)
    }

    pub fn append_usages_in_spaces(
        &mut self,
        spaces: &SpaceStore,
        usages: Vec<UsageRecord>,
    ) -> Result<(), String> {
        self.append_usages_with_projects(Some(spaces), usages)
    }

    pub(super) fn append_usages_with_projects(
        &mut self,
        spaces: Option<&SpaceStore>,
        usages: Vec<UsageRecord>,
    ) -> Result<(), String> {
        // 共用原来的首次写入判定。重放、同批重复、旧库缺证都不得补写项目归属。
        for usage in usages {
            usage.validate()?;
            if self.usages.contains_key(&usage.usage_id) {
                continue;
            }
            let origin =
                if usage.blueprint_id.is_empty() { UsageOrigin::Assembly } else { UsageOrigin::Preview };
            if let Some(projects) = spaces.and_then(|tree| self.resolve_projects(tree, &usage, origin)) {
                self.usage_projects.insert(usage.usage_id.clone(), projects);
            }
            self.usages.insert(usage.usage_id.clone(), usage);
        }
        Ok(())
    }

    pub fn verified_projects(&self, spaces: &SpaceStore, usage: &UsageRecord) -> Option<&UsageProjects> {
        let original = self.usage_projects.get(&usage.usage_id)?;
        if original.origin == UsageOrigin::Direct && usage.consumer_project_id != original.consumer_project {
            return None;
        }
        (self.resolve_projects(spaces, usage, original.origin)? == *original).then_some(original)
    }
}
