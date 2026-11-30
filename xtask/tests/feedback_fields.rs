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
