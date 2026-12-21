use super::*;

#[cfg(not(feature = "config-json5"))]
#[test]
fn disabled_format_is_reported_before_decoding() {
  let dir = tempfile::tempdir().unwrap();
  std::fs::write(dir.path().join("tauri.conf.json5"), [0xff]).unwrap();
  assert!(matches!(
    read_from(Target::Windows, dir.path()),
    Err(ConfigError::DisabledFormat { feature, .. }) if feature == "config-json5"
  ));
}

#[test]
fn unsupported_extension_is_reported_before_decoding() {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("custom.ini");
  std::fs::write(&path, [0xff]).unwrap();
  assert!(matches!(
    parse_value(Target::Windows, &path),
    Err(ConfigError::UnsupportedFormat(extension)) if extension == "ini"
  ));
}

#[test]
fn explicit_custom_toml_path_is_parsed_as_toml() {
  let dir = tempfile::tempdir().unwrap();
  let path = dir.path().join("custom.toml");
  std::fs::write(&path, "productName = \"Example\"").unwrap();
  let (value, used) = parse_value(Target::Windows, &path).unwrap();
  assert_eq!(value["productName"], "Example");
  assert_eq!(used, path);
}

#[cfg(not(feature = "config-json5"))]
#[test]
fn disabled_json5_does_not_hide_toml() {
  let dir = tempfile::tempdir().unwrap();
  std::fs::write(dir.path().join("tauri.conf.json5"), "{}").unwrap();
  std::fs::write(dir.path().join("Tauri.toml"), "productName = \"Example\"").unwrap();
  let (value, paths) = read_from(Target::Windows, dir.path()).unwrap();
  assert_eq!(value["productName"], "Example");
  assert_eq!(paths, vec![dir.path().join("Tauri.toml")]);
}
