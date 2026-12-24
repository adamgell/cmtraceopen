// Copyright 2019-2024 Tauri Programme within The Commons Conservancy
// SPDX-License-Identifier: Apache-2.0
// SPDX-License-Identifier: MIT

//! Build script utilities.

/// Link a Swift library.
#[cfg(target_os = "macos")]
pub fn link_apple_library(name: &str, source: impl AsRef<std::path::Path>) {
  if source.as_ref().join("Package.swift").exists() {
    link_swift_library(name, source);
  } else {
    link_xcode_library(name, source);
  }
}

/// Link a Swift library.
#[cfg(target_os = "macos")]
fn link_swift_library(name: &str, source: impl AsRef<std::path::Path>) {
  let source = source.as_ref();

  let sdk_root = std::env::var_os("SDKROOT");
  // FIXME: This can be accessed from multiple threads
  unsafe { std::env::remove_var("SDKROOT") };

  swift_rs::SwiftLinker::new(
    &std::env::var("MACOSX_DEPLOYMENT_TARGET").unwrap_or_else(|_| "10.13".into()),
  )
  .with_ios(&std::env::var("IPHONEOS_DEPLOYMENT_TARGET").unwrap_or_else(|_| "13.0".into()))
  .with_package(name, source)
  .link();

  if let Some(root) = sdk_root {
    // FIXME: This can be accessed from multiple threads
    unsafe { std::env::set_var("SDKROOT", root) };
  }
}

/// Link a Xcode library.
#[cfg(target_os = "macos")]
fn link_xcode_library(name: &str, source: impl AsRef<std::path::Path>) {
  use std::{path::PathBuf, process::Command};

  let source = source.as_ref();
  let configuration = if std::env::var("DEBUG")
    .map(|v| v == "true")
    .unwrap_or_default()
  {
    "Debug"
  } else {
    "Release"
  };

  let (sdk, arch) = match std::env::var("TARGET").unwrap().as_str() {
    "aarch64-apple-ios" => ("iphoneos", "arm64"),
    "aarch64-apple-ios-sim" => ("iphonesimulator", "arm64"),
    "x86_64-apple-ios" => ("iphonesimulator", "x86_64"),
    _ => return,
  };

  let out_dir = std::env::var_os("OUT_DIR").map(PathBuf::from).unwrap();
  let derived_data_path = out_dir.join(format!("derivedData-{name}"));

  let status = Command::new("xcodebuild")
    .arg("build")
    .arg("-scheme")
    .arg(name)
    .arg("-configuration")
    .arg(configuration)
    .arg("-sdk")
    .arg(sdk)
    .arg("-arch")
    .arg(arch)
    .arg("-derivedDataPath")
    .arg(&derived_data_path)
    .arg("BUILD_LIBRARY_FOR_DISTRIBUTION=YES")
    .arg("OTHER_SWIFT_FLAGS=-no-verify-emitted-module-interface")
    .current_dir(source)
    .env_clear()
    .env("PATH", std::env::var_os("PATH").unwrap_or_default())
    .status()
    .unwrap();

  assert!(status.success());

  let lib_out_dir = derived_data_path
    .join("Build")
    .join("Products")
    .join(format!("{configuration}-{sdk}"));

  println!(
    "cargo::rustc-link-search=framework={}",
    lib_out_dir.display()
  );
  println!("cargo:rerun-if-changed={}", source.display());
  println!("cargo:rustc-link-search=native={}", lib_out_dir.display());
  println!("cargo:rustc-link-lib=static={name}");
}

/// Updates the Android manifest by inserting XML content into a specified parent tag.
///
/// The content is wrapped in auto-generated comments and will replace any existing
/// content with the same block identifier.
///
/// # Arguments
///
/// * `block_identifier` - A unique identifier for the block (used in comments)
/// * `parent` - The parent XML tag name (e.g., "activity", "application")
/// * `insert` - The XML content to insert
pub fn update_android_manifest(
  block_identifier: &str,
  parent: &str,
  insert: String,
) -> anyhow::Result<()> {
  use std::{
    env::var_os,
    fs::{read_to_string, write},
    path::PathBuf,
  };

  println!("cargo:rerun-if-env-changed=TAURI_ANDROID_PROJECT_PATH");
  if let Some(project_path) = var_os("TAURI_ANDROID_PROJECT_PATH").map(PathBuf::from) {
    let manifest_path = project_path.join("app/src/main/AndroidManifest.xml");
    if !manifest_path.exists() {
      return Ok(());
    }
    let manifest = read_to_string(&manifest_path)?;
    let rewritten = insert_into_xml(&manifest, block_identifier, parent, &insert)?;
    if rewritten != manifest {
      write(&manifest_path, rewritten)?;
    }
  }
  Ok(())
}

fn xml_block_comment(id: &str) -> String {
  format!("<!-- {id}. AUTO-GENERATED. DO NOT REMOVE. -->")
}

fn insert_into_xml(
  xml: &str,
  block_identifier: &str,
  parent_tag: &str,
  contents: &str,
) -> anyhow::Result<String> {
  use quick_xml::{events::Event, Reader};
  use std::iter::once;

  let block_comment = xml_block_comment(block_identifier);
  let newline = if xml.contains("\r\n") { "\r\n" } else { "\n" };
  let mut rewritten = String::with_capacity(xml.len());
  // Reader positions exclude a leading UTF-8 BOM.
  let xml = if let Some(body) = xml.strip_prefix('\u{feff}') {
    rewritten.push('\u{feff}');
    body
  } else {
    xml
  };
  let mut reader = Reader::from_str(xml);
  let mut copied = 0;
  let mut in_block = false;
  let mut target_stack = Vec::new();

  loop {
    let start = reader.buffer_position() as usize;
    let event = reader.read_event()?;
    let end = reader.buffer_position() as usize;
    match event {
      Event::Comment(_) if xml[start..end] == block_comment => {
        anyhow::ensure!(
          target_stack.last() == Some(&true),
          "Generated Android manifest marker outside <{parent_tag}>: {block_identifier}"
        );
        if in_block {
          copied = end;
          // Remove generated lines without consuming adjacent inline XML.
          let line_start = rewritten.rfind('\n').map_or(0, |i| i + 1);
          if rewritten[line_start..].trim().is_empty() && xml[end..].starts_with(newline) {
            rewritten.truncate(line_start);
            copied += newline.len();
          }
        } else {
          rewritten.push_str(&xml[copied..start]);
        }
        in_block = !in_block;
      }
      Event::Start(tag) | Event::Empty(tag) if in_block && tag.name().as_ref() == parent_tag => {
        anyhow::bail!("Generated Android manifest block encloses <{parent_tag}>: {block_identifier}");
      }
      Event::Start(tag) => target_stack.push(tag.name().as_ref() == parent_tag),
      Event::End(_) => {
        let Some(is_target) = target_stack.pop() else {
          anyhow::bail!("Unmatched Android manifest closing tag");
        };
        if !is_target {
          continue;
        }
        anyhow::ensure!(
          !in_block,
          "Unmatched generated Android manifest marker: {block_identifier}"
        );
        rewritten.push_str(&xml[copied..start]);
        copied = start;
        let line = rewritten.rsplit('\n').next().unwrap();
        let indent = &line[..line.len() - line.trim_start().len()];
        let next_line = format!("{newline}{indent}");
        if !line.trim().is_empty() {
          rewritten.push_str(&next_line);
        }
        for part in once(block_comment.as_str())
          .chain(contents.split('\n'))
          .chain(once(block_comment.as_str()))
        {
          rewritten.push_str("    ");
          rewritten.push_str(part.trim_end_matches('\r'));
          rewritten.push_str(&next_line);
        }
      }
      Event::Eof => break,
      _ => {}
    }
  }

  anyhow::ensure!(target_stack.is_empty(), "Unclosed Android manifest element");
  rewritten.push_str(&xml[copied..]);
  Ok(rewritten)
}

#[cfg(test)]
#[path = "tests/manifest.rs"]
mod manifest_tests;
