use super::*;

#[cfg(windows)]
#[test]
fn source_normalization_preserves_windows_prefixes() {
  for raw in [r"D:\assets\logo.png", r"\\server\share\logo.png"] {
    let path = Path::new(raw);
    assert_eq!(normalize(path), path);
    assert!(resource_relpath(path).is_relative());
  }
}

#[cfg(unix)]
#[test]
fn literal_star_file_does_not_hide_other_matches() {
  let dir = tempfile::tempdir().unwrap();
  let star = dir.path().join("*.png");
  let logo = dir.path().join("logo.png");
  std::fs::write(&star, "").unwrap();
  std::fs::write(&logo, "").unwrap();
  let patterns = [star.to_string_lossy().into_owned()];
  let files = ResourcePaths::new(&patterns, true)
    .collect::<crate::Result<Vec<_>>>()
    .unwrap();
  assert_eq!(files.len(), 2);
  assert!(files.contains(&star));
  assert!(files.contains(&logo));
}

#[test]
fn question_and_bracket_globs_match_files() {
  let dir = tempfile::tempdir().unwrap();
  let file = dir.path().join("icon1.png");
  std::fs::write(&file, "").unwrap();
  for glob in ["icon?.png", "icon[12].png"] {
    let patterns = [dir.path().join(glob).to_string_lossy().into_owned()];
    let paths = ResourcePaths::new(&patterns, true)
      .collect::<crate::Result<Vec<_>>>()
      .unwrap();
    assert_eq!(paths, vec![file.clone()]);
  }
}

#[test]
fn skips_many_empty_directory_patterns() {
  let dir = tempfile::tempdir().unwrap();
  let patterns = vec![dir.path().to_string_lossy().into_owned(); 10_000];
  assert!(ResourcePaths::new(&patterns, true).next().is_none());
}

#[test]
fn rerun_if_changed_tracks_fixed_prefixes_and_literal_brackets() {
  let dir = tempfile::tempdir().unwrap();
  let root = dir.path();
  let file = root.join("icon1/logo.png");
  let literal = root.join("icon[1].png");
  std::fs::create_dir(root.join("icon1")).unwrap();
  std::fs::write(&file, "").unwrap();
  std::fs::write(&literal, "").unwrap();
  std::fs::write(root.join("icon1.png"), "").unwrap();
  let patterns = [root.join("icon?/*.png"), root.join("icon[12]/*.png"), literal.clone()]
    .map(|path| path.to_string_lossy().into_owned());
  let mut resources = ResourcePaths::new(&patterns, true).iter();
  let paths = resources.by_ref().map(|r| r.unwrap().path().to_owned()).collect::<Vec<_>>();
  assert_eq!(paths, [file.clone(), file, literal.clone()]);
  assert_eq!(resources.rerun_if_changed(), &[root.to_owned(), root.to_owned(), literal]);
}
