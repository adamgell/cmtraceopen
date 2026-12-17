//! Identity of an open file, so a replacement can be told from an append.
//!
//! A reader that tracks only a byte offset cannot see a rotation in which the
//! replacement file is already larger than the offset held for the previous one.
//! The size test (`file_size < byte_offset`) is false in that case, so the reader
//! seeks to the old offset inside a *different* file: the head of the new
//! generation is never read and the first entry can be a partial line. Comparing
//! the file's identity detects the replacement regardless of size.
//!
//! Identity is `None` when the platform cannot supply it. Callers must treat that
//! as "unknown" rather than as a change, so a platform without identity support
//! falls back to whatever other signal it has instead of resetting every read.

use std::fs::{File, Metadata};

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileIdentity {
    volume: u64,
    index: [u8; 16],
}

impl FileIdentity {
    pub(crate) fn wire_token(self) -> String {
        format!(
            "{:016x}:{:032x}",
            self.volume,
            u128::from_le_bytes(self.index)
        )
    }
}

#[cfg(unix)]
pub fn file_identity(_file: &File, metadata: &Metadata) -> Option<FileIdentity> {
    use std::os::unix::fs::MetadataExt;
    Some(FileIdentity {
        volume: metadata.dev(),
        index: u128::from(metadata.ino()).to_le_bytes(),
    })
}

#[cfg(any(windows, test))]
fn uses_64_bit_file_index(filesystem: &str) -> bool {
    ["NTFS", "FAT", "FAT32", "exFAT"]
        .iter()
        .any(|name| filesystem.eq_ignore_ascii_case(name))
}

#[cfg(target_os = "windows")]
pub fn file_identity(file: &File, _metadata: &Metadata) -> Option<FileIdentity> {
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::{
        ERROR_INVALID_FUNCTION, ERROR_INVALID_PARAMETER, ERROR_NOT_SUPPORTED, HANDLE,
    };
    use windows::Win32::Storage::FileSystem::{
        FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetVolumeInformationByHandleW, BY_HANDLE_FILE_INFORMATION, FILE_ID_INFO,
    };

    let handle = HANDLE(file.as_raw_handle());
    // FileIdInfo can succeed on shares that cannot report their filesystem name.
    let mut information = FILE_ID_INFO::default();
    // SAFETY: the live file owns the handle and the buffer matches the requested class.
    let result = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileIdInfo,
            std::ptr::from_mut(&mut information).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        )
    };
    match result {
        Ok(()) => {
            return Some(FileIdentity {
                volume: information.VolumeSerialNumber,
                index: information.FileId.Identifier,
            });
        }
        Err(error) => {
            // A transient read error must not switch identity representations.
            let unsupported = [
                ERROR_INVALID_FUNCTION,
                ERROR_INVALID_PARAMETER,
                ERROR_NOT_SUPPORTED,
            ];
            if !unsupported
                .iter()
                .any(|code| error.code() == code.to_hresult())
            {
                return None;
            }
        }
    }

    // When the class is unsupported, only a known 64-bit filesystem can
    // establish identity from the basic index. Never narrow an unknown or ReFS ID.
    let mut name = [0u16; 261];
    // SAFETY: the live file owns the handle and the name buffer is writable.
    unsafe {
        GetVolumeInformationByHandleW(handle, None, None, None, None, Some(&mut name)).ok()?;
    }
    let end = name.iter().position(|&unit| unit == 0)?;
    let filesystem = String::from_utf16(&name[..end]).ok()?;
    if !uses_64_bit_file_index(&filesystem) {
        return None;
    }
    let mut basic = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is live and the output structure is writable.
    unsafe { GetFileInformationByHandle(handle, &mut basic).ok()? };
    let index = (u64::from(basic.nFileIndexHigh) << 32) | u64::from(basic.nFileIndexLow);
    Some(FileIdentity {
        volume: u64::from(basic.dwVolumeSerialNumber),
        index: u128::from(index).to_le_bytes(),
    })
}

#[cfg(not(any(unix, target_os = "windows")))]
pub fn file_identity(_file: &File, _metadata: &Metadata) -> Option<FileIdentity> {
    None
}

#[cfg(target_os = "windows")]
pub(crate) fn windows_final_path(file: &File) -> std::io::Result<std::path::PathBuf> {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_NAME_NORMALIZED, GETFINALPATHNAMEBYHANDLE_FLAGS,
        VOLUME_NAME_DOS,
    };

    let mut buffer = vec![0u16; 512];
    loop {
        // SAFETY: the handle is borrowed from the live `File`, and `buffer`
        // remains valid and writable for the duration of the call.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                HANDLE(file.as_raw_handle()),
                &mut buffer,
                GETFINALPATHNAMEBYHANDLE_FLAGS(FILE_NAME_NORMALIZED.0 | VOLUME_NAME_DOS.0),
            )
        };
        if length == 0 {
            return Err(std::io::Error::last_os_error());
        }
        let length = length as usize;
        if length < buffer.len() {
            return Ok(std::path::PathBuf::from(OsString::from_wide(
                &buffer[..length],
            )));
        }
        buffer.resize(length.saturating_add(1), 0);
    }
}

/// True only when both identities are known and differ. An unknown identity on
/// either side is not evidence of a replacement.
pub fn identities_differ(previous: Option<FileIdentity>, current: Option<FileIdentity>) -> bool {
    matches!((previous, current), (Some(left), Some(right)) if left != right)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIRST: FileIdentity = FileIdentity {
        volume: 1,
        index: 2u128.to_le_bytes(),
    };
    const SECOND: FileIdentity = FileIdentity {
        volume: 1,
        index: 3u128.to_le_bytes(),
    };

    #[test]
    fn filesystem_selects_the_file_index_width() {
        for name in ["NTFS", "FAT", "FAT32", "exFAT", "ntfs"] {
            assert!(uses_64_bit_file_index(name), "{name}");
        }
        for name in ["ReFS", "unknown", ""] {
            assert!(!uses_64_bit_file_index(name), "{name}");
        }
    }

    #[test]
    fn a_different_identity_at_the_same_path_is_a_replacement() {
        assert!(identities_differ(Some(FIRST), Some(SECOND)));
        assert!(!identities_differ(Some(FIRST), Some(FIRST)));
    }

    #[test]
    fn an_unknown_identity_is_not_a_replacement() {
        // A platform that cannot supply identity must fall back to its other
        // signal. Treating unknown as a change would reset on every read.
        assert!(!identities_differ(None, None));
        assert!(!identities_differ(None, Some(FIRST)));
        assert!(!identities_differ(Some(FIRST), None));
    }

    #[test]
    fn a_rename_over_the_same_path_reports_a_new_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.log");
        std::fs::write(&path, b"first\n").unwrap();
        let before = {
            let file = std::fs::File::open(&path).unwrap();
            file_identity(&file, &file.metadata().unwrap())
        };

        let staging = dir.path().join("staging.log");
        std::fs::write(&staging, b"second generation\n").unwrap();
        std::fs::rename(&staging, &path).unwrap();

        let after = {
            let file = std::fs::File::open(&path).unwrap();
            file_identity(&file, &file.metadata().unwrap())
        };

        assert_ne!(before, after, "a rotated-in file is a different file");
        assert!(identities_differ(before, after));
    }
}
