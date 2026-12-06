//! Server-side per-session Xauthority file (EternalTerminal #935).
//!
//! Mirrors upstream `X11Authority` in `src/terminal/TerminalServer.cpp`:
//! writes one `FamilyWild` `MIT-MAGIC-COOKIE-1` entry to `<tempdir>/et_x11_<rand>/authority`,
//! sets file mode `0400` owned by `(uid, gid)` and directory mode `0711` owned
//! by the server daemon (so the session user can read the authority file but
//! cannot replace it), and removes both on drop.

use std::fs::{self, DirBuilder, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{chown, DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;

use et_net::x11_forward::encode_xauthority_entry;

pub(crate) struct X11Authority {
    directory: PathBuf,
}

impl X11Authority {
    pub(crate) fn path(&self) -> PathBuf {
        self.directory.join("authority")
    }

    pub(crate) fn create(
        session_id: &str,
        display: &str,
        cookie: &[u8],
        uid: u32,
        gid: u32,
    ) -> Result<Self, &'static str> {
        let directory = create_authority_dir(session_id)?;
        let authority = Self { directory };
        let path = authority.path();
        let entry = encode_xauthority_entry(display, cookie);
        let prepared = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut file| {
                file.write_all(&entry)?;
                file.flush()
            })
            .and_then(|()| fs::set_permissions(&path, Permissions::from_mode(0o400)))
            .and_then(|()| chown(&path, Some(uid), Some(gid)))
            .and_then(|()| {
                fs::set_permissions(&authority.directory, Permissions::from_mode(0o711))
            });
        if let Err(error) = prepared {
            crate::diag::info(format!(
                "id={session_id}: could not prepare X11 authority file {}: {error}",
                path.display()
            ));
            return Err("Could not prepare the X11 authority file");
        }
        Ok(authority)
    }
}

impl Drop for X11Authority {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.path());
        let _ = fs::remove_dir(&self.directory);
    }
}

fn create_authority_dir(session_id: &str) -> Result<PathBuf, &'static str> {
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let (suffix, _) = et_core::keys::gen_id_passkey();
        let candidate = base.join(format!("et_x11_{}", &suffix[..6]));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => return Ok(candidate),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                crate::diag::info(format!(
                    "id={session_id}: could not create X11 authority directory {}: {error}",
                    candidate.display()
                ));
                break;
            }
        }
    }
    Err("Could not create the X11 authority directory")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    #[test]
    fn creates_authority_file_with_expected_permissions_contents_and_cleanup() {
        let uid = rustix::process::getuid().as_raw();
        let gid = rustix::process::getgid().as_raw();
        let cookie = b"PROXYCOOKIE67890";
        let path: PathBuf;
        let dir: PathBuf;
        {
            let auth = X11Authority::create("test-session", "15", cookie, uid, gid).unwrap();
            path = auth.path();
            dir = path.parent().unwrap().to_path_buf();

            let file_meta = fs::symlink_metadata(&path).unwrap();
            assert_eq!(file_meta.mode() & 0o777, 0o400);
            assert_eq!(file_meta.uid(), uid);
            assert_eq!(file_meta.gid(), gid);

            let dir_meta = fs::symlink_metadata(&dir).unwrap();
            assert_eq!(dir_meta.mode() & 0o777, 0o711);

            let contents = fs::read(&path).unwrap();
            assert_eq!(contents, encode_xauthority_entry("15", cookie));
        }
        assert!(!path.exists());
        assert!(!dir.exists());
    }
}
