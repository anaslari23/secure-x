use securex_core::inventory::{new_alerts, render_html, Item, Note};
use securex_core::Sev;

fn item(kind: &str, name: &str, notes: Vec<(Sev, &str)>) -> Item {
    Item { kind: kind.into(), name: name.into(), version: "1".into(), notes: notes.into_iter().map(|(sev, m)| Note { sev, msg: m.into() }).collect() }
}

#[test]
fn alerts_only_on_new_items_with_med_or_worse() {
    let prev = vec![item("app", "Old", vec![(Sev::High, "unsigned app")])];
    let now = vec![
        item("app", "Old", vec![(Sev::High, "unsigned app")]),            // existed: no alert
        item("app", "Shady", vec![(Sev::High, "unsigned app")]),          // new + bad: alert
        item("brew", "jq", vec![]),                                       // new + clean: no alert
        item("npm", "meh", vec![(Sev::Low, "asks for: Camera")]),         // new + low: no alert
    ];
    let a = new_alerts(&prev, &now);
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(a[0].url.contains("Shady") && a[0].action == "watch-install" && a[0].verdict.contains("unsigned"));
}

#[test]
fn html_escapes_and_sorts_worst_first() {
    let h = render_html(&[item("brew", "a", vec![]), item("app", "<b>x</b>", vec![(Sev::High, "unsigned app")])]);
    assert!(h.contains("&lt;b&gt;x") && !h.contains("<b>x</b>"));
    assert!(h.find("&lt;b&gt;").unwrap() < h.find("<td>a<").unwrap(), "worst item should come first");
}
