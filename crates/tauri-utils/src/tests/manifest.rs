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
fn unmatched_marker_is_an_error() {
  let input = format!(
    "<application>\n{}\n<meta-data/>\n</application>",
    xml_block_comment("test")
  );
  assert!(insert_into_xml(&input, "test", "application", "").is_err());
}
