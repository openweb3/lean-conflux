use vergen_git2::{Emitter, Git2, Rustc};
fn main() -> anyhow::Result<()> {
    let git2 = Git2::all().sha(true).build();
    Emitter::default()
        .add_instructions(&git2)?
        .add_instructions(&Rustc::all_rustc())?
        .emit()
}
