use std::path::PathBuf;
use merkle_tree::create_node;

fn main() -> anyhow::Result<()> {
    let file_path = PathBuf::from("local");
    let node = create_node(&file_path)?;
    println!("{node:?}");
    Ok(())
}
