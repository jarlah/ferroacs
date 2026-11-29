//! Stored logins: one per server URL, in a file only its owner can read.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Login {
    pub username: String,
    pub token: String,
    pub expires_at: String,
}

type Logins = BTreeMap<String, Login>;

/// `$XDG_CONFIG_HOME/ferroacs/credentials.json`, by default under `~/.config`.
pub fn default_path(var: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    let absolute = |name: &str| var(name).map(PathBuf::from).filter(|p| p.is_absolute());
    absolute("XDG_CONFIG_HOME")
        .or_else(|| absolute("HOME").map(|home| home.join(".config")))
        .map(|config| config.join("ferroacs").join("credentials.json"))
}

/// The key a server is stored under: a trailing slash makes no difference.
fn key(url: &str) -> &str {
    url.trim_end_matches('/')
}

fn load(path: &Path) -> anyhow::Result<Logins> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text)
            .with_context(|| format!("{} is not a credentials file", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Logins::new()),
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

pub fn get(path: &Path, url: &str) -> anyhow::Result<Option<Login>> {
    Ok(load(path)?.remove(key(url)))
}

/// Stores the login for `url`, or with `None` forgets it.
pub fn set(path: &Path, url: &str, login: Option<Login>) -> anyhow::Result<()> {
    let mut logins = load(path)?;
    match login {
        Some(login) => logins.insert(key(url).to_owned(), login),
        None => logins.remove(key(url)),
    };
    save(path, &logins).with_context(|| format!("writing {}", path.display()))
}

/// Replaces the file in one step. The new one is private from the moment it exists.
fn save(path: &Path, logins: &Logins) -> anyhow::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let temporary = PathBuf::from(temporary);
    // Left over from an interrupted write; its permissions are not to be trusted.
    let _ = std::fs::remove_file(&temporary);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temporary)?;
    file.write_all(&serde_json::to_vec_pretty(logins)?)?;
    file.sync_all()?;
    std::fs::rename(&temporary, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_path_follows_xdg() {
        let path = |vars: &[(&str, &str)]| {
            default_path(|name| {
                vars.iter()
                    .find(|(n, _)| *n == name)
                    .map(|(_, v)| (*v).to_owned())
            })
        };
        let file = |p: &str| Some(PathBuf::from(p).join("ferroacs/credentials.json"));
        let both = [("XDG_CONFIG_HOME", "/x"), ("HOME", "/h")];
        assert_eq!(path(&both), file("/x"));
        assert_eq!(path(&[("HOME", "/h")]), file("/h/.config"));
        // A relative XDG_CONFIG_HOME is ignored, as the specification asks.
        let relative = [("XDG_CONFIG_HOME", "x"), ("HOME", "/h")];
        assert_eq!(path(&relative), file("/h/.config"));
        assert_eq!(path(&[]), None);
    }

    #[test]
    fn logins_are_kept_per_server_in_a_private_file() {
        let dir = std::env::temp_dir().join(format!(
            "ferroacs-credentials-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().expect("clock").as_nanos()
        ));
        let path = dir.join("nested/credentials.json");
        let login = |user: &str| Login {
            username: user.into(),
            token: format!("fa_{user}"),
            expires_at: "2030-01-01T00:00:00Z".into(),
        };
        assert_eq!(get(&path, "https://a").expect("no file"), None);
        set(&path, "https://a/", Some(login("ann"))).expect("a");
        set(&path, "https://b", Some(login("bob"))).expect("b");
        assert_eq!(get(&path, "https://a").expect("a"), Some(login("ann")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(path.parent().expect("dir")), 0o700);
            // A file opened up by someone is private again after the next write.
            let open = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&path, open).expect("chmod");
            set(&path, "https://a", None).expect("forget");
            assert_eq!(mode(&path), 0o600);
        }
        set(&path, "https://a", None).expect("forget");
        assert_eq!(get(&path, "https://a").expect("a"), None);
        assert_eq!(get(&path, "https://b/").expect("b"), Some(login("bob")));
        std::fs::write(&path, "garbage").expect("write");
        let error = get(&path, "https://b").expect_err("garbage");
        assert!(format!("{error:#}").contains("not a credentials file"));
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
