//! Stored logins: one per server URL, in a file only its owner can read.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Login {
    Password(PasswordLogin),
    Oidc(OidcLogin),
}

/// The expiring token a password was traded for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordLogin {
    pub username: String,
    pub token: String,
    pub expires_at: String,
}

/// The tokens of a sign-in at an identity provider.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcLogin {
    pub provider_id: String,
    pub username: String,
    pub client_id: String,
    /// Where the refresh token goes, as discovered when signing in. The server is not asked
    /// again, so it cannot send the token elsewhere later.
    pub token_endpoint: String,
    pub revocation_endpoint: Option<String>,
    pub access_token: String,
    pub refresh_token: Option<String>,
    /// When the access token expires.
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

/// The right to change the file, held by one command at a time until dropped. Without it two
/// commands could spend the same refresh token, which providers that rotate them answer by
/// ending the whole login.
#[derive(Debug)]
pub struct Lock {
    path: PathBuf,
    _file: File,
}

/// Waits for the lock of the credentials file at `path`.
pub async fn lock(path: &Path) -> anyhow::Result<Lock> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let file = open_lock_file(&path)
            .and_then(|file| file.lock().map(|()| file))
            .with_context(|| format!("locking {}", path.display()))?;
        Ok(Lock { path, _file: file })
    })
    .await?
}

fn open_lock_file(path: &Path) -> std::io::Result<File> {
    create_parent(path)?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(false);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(sibling(path, "lock"))
}

impl Lock {
    pub fn get(&self, url: &str) -> anyhow::Result<Option<Login>> {
        get(&self.path, url)
    }

    /// Stores the login for `url`, or with `None` forgets it.
    pub fn set(&self, url: &str, login: Option<Login>) -> anyhow::Result<()> {
        let mut logins = load(&self.path)?;
        match login {
            Some(login) => logins.insert(key(url).to_owned(), login),
            None => logins.remove(key(url)),
        };
        save(&self.path, &logins).with_context(|| format!("writing {}", self.path.display()))
    }
}

/// `path` with `.suffix` added.
fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(suffix);
    PathBuf::from(name)
}

fn create_parent(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder.create(dir)?;
    }
    Ok(())
}

/// Replaces the file in one step. The new one is private from the moment it exists.
fn save(path: &Path, logins: &Logins) -> anyhow::Result<()> {
    create_parent(path)?;
    let temporary = sibling(path, &format!("{}.tmp", std::process::id()));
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

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "ferroacs-credentials-{}-{}",
            std::process::id(),
            std::time::UNIX_EPOCH.elapsed().expect("clock").as_nanos()
        ))
    }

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

    fn password(user: &str) -> Login {
        Login::Password(PasswordLogin {
            username: user.into(),
            token: format!("fa_{user}"),
            expires_at: "2030-01-01T00:00:00Z".into(),
        })
    }

    #[tokio::test]
    async fn logins_are_kept_per_server_in_a_private_file() {
        let dir = temp_dir();
        let path = dir.join("nested/credentials.json");
        // `==` without `Debug`, which would put tokens in test output.
        let stored = |url: &str| get(&path, url).expect("read");
        assert!(stored("https://a").is_none());
        let locked = lock(&path).await.expect("lock");
        locked
            .set("https://a/", Some(password("ann")))
            .expect("set a");
        locked
            .set("https://b", Some(password("bob")))
            .expect("set b");
        assert!(stored("https://a") == Some(password("ann")));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&sibling(&path, "lock")), 0o600);
            assert_eq!(mode(path.parent().expect("dir")), 0o700);
            // A file opened up by someone is private again after the next write.
            let open = std::fs::Permissions::from_mode(0o644);
            std::fs::set_permissions(&path, open).expect("chmod");
            locked.set("https://a", None).expect("forget");
            assert_eq!(mode(&path), 0o600);
        }
        locked.set("https://a", None).expect("forget");
        assert!(stored("https://a").is_none());
        assert!(stored("https://b/") == Some(password("bob")));
        std::fs::write(&path, "garbage").expect("write");
        let error = get(&path, "https://b").map(drop).expect_err("garbage");
        assert!(format!("{error:#}").contains("not a credentials file"));
        std::fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn both_kinds_of_login_are_read_back() {
        // As the previous release wrote it.
        let old = r#"{"username":"a","token":"fa_1","expires_at":"2030-01-01T00:00:00Z"}"#;
        let login: Login = serde_json::from_str(old).expect("password");
        assert!(matches!(login, Login::Password(_)));
        let oidc = Login::Oidc(OidcLogin {
            provider_id: "staff".into(),
            username: "alice".into(),
            client_id: "cli".into(),
            token_endpoint: "https://idp.example.com/token".into(),
            revocation_endpoint: None,
            access_token: "a.b.c".into(),
            refresh_token: Some("r".into()),
            expires_at: "2030-01-01T00:00:00Z".into(),
        });
        let text = serde_json::to_string(&oidc).expect("write");
        assert!(serde_json::from_str::<Login>(&text).expect("read") == oidc);
    }

    #[tokio::test]
    async fn the_lock_is_held_by_one_at_a_time() {
        let dir = temp_dir();
        let path = dir.join("credentials.json");
        let first = lock(&path).await.expect("first");
        let waiting = {
            let path = path.clone();
            tokio::spawn(async move { lock(&path).await.map(drop) })
        };
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!waiting.is_finished());
        drop(first);
        waiting.await.expect("task").expect("second");
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
}
