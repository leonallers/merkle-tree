use merkle_tree::create_node;
use merkle_tree::storage::{load_tree, save_tree};
use std::path::Path;

fn main() -> anyhow::Result<()> {
    let load_path: &Path = Path::new("test/load_tree.json");
    let tree_storage: &Path = Path::new("test/save_tree.json");
    let tree_path: &Path = Path::new("tree_example");

    let node = create_node(tree_path)?;

    save_tree(&node, tree_storage)?;

    let loaded_node = load_tree(tree_storage)?;

    println!("{:?}", loaded_node);

    Ok(())
}
