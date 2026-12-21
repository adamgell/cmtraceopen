use super::*;

#[test]
fn generated_block_stays_inside_inline_parent() {
  let input = "<manifest><application></application></manifest>";
  let output = insert_into_xml(input, "test", "application", "<meta-data/>").unwrap();
  assert!(output.find("<application>").unwrap() < output.find("<meta-data/>").unwrap());
  assert!(output.find("<meta-data/>").unwrap() < output.find("</application>").unwrap());
  assert_eq!(
    insert_into_xml(&output, "test", "application", "<meta-data/>").unwrap(),
    output
  );
}

fn assert_manifest_update(before: &str, existing: &str, after: &str) {
  let marker = xml_block_comment("test");
  let input = format!("{before}{existing}{after}");
  let output = insert_into_xml(&input, "test", "application", "<meta-data/>").unwrap();
  assert_eq!(
    output,
    format!("{before}\n    {marker}\n    <meta-data/>\n    {marker}\n{after}")
  );
  assert_eq!(
    insert_into_xml(&output, "test", "application", "<meta-data/>").unwrap(),
    output
  );
}

#[test]
fn preserves_leading_utf8_bom_and_element_boundaries() {
  assert_manifest_update(
    "\u{feff}<manifest><application>",
    "",
    "</application></manifest>",
  );
}

#[test]
fn ignores_closing_tags_in_inline_comments() {
  assert_manifest_update(
    "<manifest><application><!-- </application> --><activity/>",
    "",
    "</application><!-- </application> --></manifest>",
  );
}

#[test]
fn ignores_closing_tag_in_multiline_comment() {
  assert_manifest_update(
    "<manifest><application><!--\n  </application>\n--><activity/>",
    "",
    "</application></manifest>",
  );
}

#[test]
fn replaces_same_line_marker_pair_without_losing_surrounding_xml() {
  let marker = xml_block_comment("test");
  assert_manifest_update(
    "<manifest><application><activity/>",
    &format!("{marker}<service/>{marker}"),
    "</application></manifest>",
  );
}

#[test]
fn marker_pair_must_share_the_same_parent() {
  let marker = xml_block_comment("test");
  for (parent, input) in [
    (
      "application",
      format!("<manifest>{marker}<application><activity/></application>{marker}</manifest>"),
    ),
    (
      "application",
      format!("<manifest>{marker}<meta-data/>{marker}<application></application></manifest>"),
    ),
    (
      "activity",
      format!(
        "<application><activity></activity>{marker}<meta-data/>{marker}<activity></activity></application>"
      ),
    ),
    (
      "application",
      format!("<manifest>{marker}<application>{marker}</application></manifest>"),
    ),
    (
      "manifest",
      format!("<manifest><application>{marker}</application>{marker}</manifest>"),
    ),
    (
      "application",
      format!("<manifest><application><activity>{marker}</activity><activity>{marker}</activity></application></manifest>"),
    ),
  ] {
    assert!(insert_into_xml(&input, "test", parent, "<meta-data/>").is_err(), "{input}");
  }
}

#[test]
fn marker_pair_can_enclose_balanced_children() {
  let marker = xml_block_comment("test");
  assert_manifest_update(
    "<manifest><application>",
    &format!("{marker}<service><intent-filter/></service>{marker}"),
    "</application></manifest>",
  );
}

#[test]
fn unmatched_marker_is_an_error() {
  let input = format!(
    "<application>\n{}\n<meta-data/>\n</application>",
    xml_block_comment("test")
  );
  assert!(insert_into_xml(&input, "test", "application", "").is_err());
}
