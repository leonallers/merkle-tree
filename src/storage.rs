use crate::Node;
use anyhow::Context;
use std::fs;
use std::path::Path;

/// Saves a tree as JSON to a given path.
pub fn save_tree(node: &Node, path: &Path) -> anyhow::Result<()> {
    let idk = serde_json::to_string_pretty(node)?;
    fs::write(path, idk)
        .with_context(|| format!("while storing tree to path: {}", path.display()))?;
    Ok(())
}

/// Loads a tree from a given path.
pub fn load_tree(path: &Path) -> anyhow::Result<Node> {
    let content = fs::read_to_string(path)
        .with_context(|| format!("while loading tree from path: {}", path.display()))?;
    let idk = serde_json::from_str(content.as_str())?;
    Ok(idk)
}
