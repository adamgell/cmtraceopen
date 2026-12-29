use std::path::Path;

/// Reveal a file in the OS file manager (Explorer, Finder, etc.)
#[tauri::command]
pub async fn reveal_in_file_manager(path: String) -> Result<(), String> {
    let path = Path::new(&path);
    let dir = if path.is_file() {
        path.parent().unwrap_or(path)
    } else {
        path
    };

    #[cfg(target_os = "windows")]
    {
        // On Windows, use explorer /select to highlight the file.
        // Deliberately non-waiting: `spawn` returns a child handle without
        // waiting for Explorer to exit. The handle is discarded so the file
        // manager can remain open independently of this call.
        if path.is_file() {
            let path_str = path.to_string_lossy();
            std::process::Command::new("explorer")
                .arg(format!("/select,{}", path_str))
                .spawn()
                .map_err(|e| format!("Failed to open Explorer: {}", e))?;
        } else {
            std::process::Command::new("explorer")
                .arg(dir)
                .spawn()
                .map_err(|e| format!("Failed to open Explorer: {}", e))?;
        }
    }

    #[cfg(target_os = "macos")]
    {
        // Deliberately non-waiting: `spawn` returns a child handle without
        // waiting for the launcher to exit, and the handle is discarded.
        // `open` omits `-W` so Finder can remain open independently.
        if path.is_file() {
            std::process::Command::new("open")
                .arg("-R")
                .arg(path)
                .spawn()
                .map_err(|e| format!("Failed to open Finder: {}", e))?;
        } else {
            std::process::Command::new("open")
                .arg(dir)
                .spawn()
                .map_err(|e| format!("Failed to open Finder: {}", e))?;
        }
    }

    #[cfg(target_os = "linux")]
    {
        // Deliberately non-waiting: `spawn` returns a child handle without
        // waiting for xdg-open to exit. The handle is discarded so this call
        // does not wait for the interactive file manager.
        std::process::Command::new("xdg-open")
            .arg(dir)
            .spawn()
            .map_err(|e| format!("Failed to open file manager: {}", e))?;
    }

    Ok(())
}

const SPONSOR_URL: &str = "https://github.com/sponsors/adamgell";

fn sponsor_destination(label: &str) -> Result<&'static str, String> {
    match label {
        "main" => Ok(SPONSOR_URL),
        _ => Err("Only the main window can open the Sponsor page.".into()),
    }
}

#[tauri::command]
pub async fn open_sponsor_page(window: tauri::WebviewWindow) -> Result<(), String> {
    let destination = sponsor_destination(window.label())?;
    match tauri::async_runtime::spawn_blocking(move || open::that_detached(destination)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err("Could not open the Sponsor page.".into()),
    }
}

#[cfg(test)]
#[path = "tests/reveal_sponsor.rs"]
mod tests;
