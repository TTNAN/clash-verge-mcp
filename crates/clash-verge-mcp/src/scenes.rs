//! Named scene presets: capture the current mode + per-group node selections,
//! re-apply them later with one call. Stored as JSON next to the MCP config,
//! independent of Clash Verge's own files.

use std::collections::BTreeMap;
use std::path::PathBuf;

use anyhow::{Context as _, Result};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scene {
    pub name: String,
    #[serde(default)]
    pub description: String,
    pub created: u64,
    #[serde(default)]
    pub mode: Option<String>,
    /// Selector group -> selected node.
    #[serde(default)]
    pub selections: BTreeMap<String, String>,
}

pub struct SceneStore {
    path: PathBuf,
}

impl SceneStore {
    pub const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn load(&self) -> Result<BTreeMap<String, Scene>> {
        if !self.path.exists() {
            return Ok(BTreeMap::new());
        }
        let text =
            std::fs::read_to_string(&self.path).with_context(|| format!("read scenes file {}", self.path.display()))?;
        if text.trim().is_empty() {
            return Ok(BTreeMap::new());
        }
        let data = serde_json::from_str(&text).with_context(|| format!("parse scenes file {}", self.path.display()))?;
        Ok(data)
    }

    pub fn save(&self, scenes: &BTreeMap<String, Scene>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            std::fs::create_dir_all(parent).with_context(|| format!("create scenes dir {}", parent.display()))?;
        }
        let text = serde_json::to_string_pretty(scenes)?;
        std::fs::write(&self.path, text).with_context(|| format!("write scenes file {}", self.path.display()))
    }
}
