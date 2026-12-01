//! The feedback report's fields are its documented allowlist: the field
//! table of `docs/FEEDBACK.md` lists exactly nn-admin's
//! `feedback_report::FIELDS` (whose own test holds the report's JSON to
//! it). Adding a field to the report fails until the page lists it, and a
//! field the page lists that the report does not have fails too.

mod support;

use std::collections::BTreeSet;

use support::repo_root;

/// `FIELDS` as the source writes it: the string literals of the array.
fn fields_in_source(src: &str) -> BTreeSet<String> {
    let start = src
        .find("pub const FIELDS: &[&str] = &[")
        .expect("FIELDS in feedback_report.rs");
    let body = &src[start..];
    let body = &body[..body.find("];").expect("the end of FIELDS")];
    body.lines()
        .filter_map(|l| l.trim().strip_prefix('"'))
        .filter_map(|l| l.split('"').next())
        .map(str::to_string)
        .collect()
}

/// The fields the page's table lists, between its markers.
fn fields_in_doc(doc: &str) -> BTreeSet<String> {
    let section = doc
        .split("<!-- fields -->")
        .nth(1)
        .and_then(|s| s.split("<!-- /fields -->").next())
        .expect("the fields table between its markers");
    section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .map(str::to_string)
        .collect()
}

#[test]
fn the_feedback_page_lists_exactly_the_report_s_fields() {
    let root = repo_root();
    let src = std::fs::read_to_string(root.join("crates/nn-admin/src/feedback_report.rs"))
        .expect("feedback_report.rs");
    let doc = std::fs::read_to_string(root.join("docs/FEEDBACK.md")).expect("docs/FEEDBACK.md");
    let code = fields_in_source(&src);
    assert!(code.len() > 30, "FIELDS not read: {}", code.len());
    let page = fields_in_doc(&doc);
    let missing: Vec<_> = code.difference(&page).collect();
    let extra: Vec<_> = page.difference(&code).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "docs/FEEDBACK.md and FIELDS differ: not on the page {missing:?}, not in the report {extra:?}"
    );
}

#[test]
fn a_field_missing_from_the_page_is_caught() {
    let src = "pub const FIELDS: &[&str] = &[\n    \"schema\",\n    \"days\",\n];\n";
    let doc = "<!-- fields -->\n| Field | What |\n|---|---|\n| `schema` | x |\n<!-- /fields -->\n";
    assert_ne!(fields_in_source(src), fields_in_doc(doc));
    let doc2 = doc.replace("<!-- /fields -->", "| `days` | y |\n<!-- /fields -->");
    assert_eq!(fields_in_source(src), fields_in_doc(&doc2));
}

/// The string literal assigned to `const <name>: &str =` in `src`.
fn const_str(src: &str, name: &str) -> String {
    let at = src
        .find(&format!("const {name}: &str = \""))
        .unwrap_or_else(|| panic!("{name} in the source"));
    let rest = &src[at..];
    let start = rest.find('"').expect("a literal") + 1;
    let end = start + rest[start..].find('"').expect("its end");
    rest[start..end].to_string()
}

/// The review of #672 (F2, F3): the page tells the reader the command that
/// switches the invitation off as they must run it (under `sudo`, where
/// `nn-admin status` runs), and the host-wide file the code reads — which
/// is outside `/etc/northnarrow`, where the agent's self-protection refuses
/// an administrator's new file. The upgrade notes say the same.
#[test]
fn the_feedback_page_names_the_switches_the_code_reads() {
    let root = repo_root();
    let invite =
        std::fs::read_to_string(root.join("crates/nn-admin/src/feedback_report/invite.rs"))
            .expect("invite.rs");
    let host_file = const_str(&invite, "SYSTEM_CONFIG");
    assert!(
        host_file.starts_with('/') && !host_file.starts_with("/etc/northnarrow/"),
        "{host_file}"
    );
    for page in ["docs/FEEDBACK.md", "docs/operator/UPGRADE_NOTES_0.2.md"] {
        let doc = std::fs::read_to_string(root.join(page)).expect(page);
        assert!(doc.contains(&host_file), "{page} lacks {host_file}");
        assert!(
            !doc.contains("/etc/northnarrow/nn-admin.conf"),
            "{page} names a file self-protection refuses"
        );
        assert!(
            doc.contains("sudo nn-admin feedback-report --stop-asking"),
            "{page}: the switch as the reader of `sudo nn-admin status` runs it"
        );
    }
}

/// The review of #672 (F7): the page's example shows the notice as the
/// report prints it, line by line.
#[test]
fn the_feedback_page_shows_the_notice_the_report_prints() {
    let root = repo_root();
    let src = std::fs::read_to_string(root.join("crates/nn-admin/src/feedback_report.rs"))
        .expect("feedback_report.rs");
    let doc = std::fs::read_to_string(root.join("docs/FEEDBACK.md")).expect("docs/FEEDBACK.md");
    let start = src
        .find("pub const NOTICE: &[&str] = &[")
        .expect("NOTICE in feedback_report.rs");
    let body = &src[start..];
    let body = &body[..body.find("];").expect("the end of NOTICE")];
    let lines: Vec<String> = body
        .lines()
        .filter_map(|l| l.trim().strip_prefix('"'))
        .filter_map(|l| l.rsplit_once('"').map(|(t, _)| t))
        .filter(|l| !l.is_empty())
        .map(|l| l.replace("\\u{26a0}", "\u{26a0}"))
        .collect();
    assert!(lines.len() > 5, "NOTICE not read: {}", lines.len());
    for l in &lines {
        assert!(
            doc.contains(&format!("  {l}\n")),
            "the page's example lacks: {l}"
        );
    }
}
