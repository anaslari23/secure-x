//! `cargo run -p securex-core --example inventory`: print inventory summary + MED+ items, no files written.
use securex_core::{inventory::collect, Sev};
use std::collections::BTreeMap;

fn main() {
    let t = std::time::Instant::now();
    let items = collect();
    let mut by: BTreeMap<&str, usize> = BTreeMap::new();
    for i in &items {
        *by.entry(&i.kind).or_default() += 1;
    }
    println!("{} items in {:.1}s: {by:?}", items.len(), t.elapsed().as_secs_f32());
    for i in items.iter().filter(|i| i.worst() >= Some(Sev::Med)) {
        for n in &i.notes {
            println!("[{:4}] {} {} {} — {}", n.sev.label(), i.kind, i.name, i.version, n.msg);
        }
    }
}
