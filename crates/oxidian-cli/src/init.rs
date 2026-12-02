//! Write the starter configuration. The file uses documentation ranges only.

use std::path::PathBuf;

pub const STARTER: &str = r#"# Starter allowlist. example.com is reserved (RFC 2606) and
# 192.0.2.0/24 is TEST-NET-1 (RFC 5737). Replace both before use.

[project]
name = "lab"

[allowlist]
domains = ["example.com"]
cidrs = ["192.0.2.0/24"]

[discovery]
max_names = 200

[scan]
ports = "22,80,443,8080,8443"
timeout_secs = 300

[intel]
cache_dir = ".oxidian/cache"
epss_limit = 100

[api]
bind = "127.0.0.1:8080"
"#;

#[derive(clap::Args, Debug)]
pub struct InitArgs {
    /// Destination path. Refuses to overwrite an existing file.
    #[arg(long, default_value = "oxidian.toml")]
    pub path: PathBuf,
}

pub fn run(args: &InitArgs) -> anyhow::Result<()> {
    write_starter(&args.path)
}

pub fn write_starter(path: &std::path::Path) -> anyhow::Result<()> {
    if path.exists() {
        anyhow::bail!("refusing to overwrite {}", path.display());
    }
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(path, STARTER)?;
    println!("wrote {}", path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use oxidian_core::{Config, ScopePolicy};

    #[test]
    fn starter_parses_and_uses_documentation_ranges() {
        let config = Config::parse(STARTER).unwrap();
        let policy = ScopePolicy::new(config.allowlist().unwrap());
        assert!(policy.admits_domain("www.example.com"));
        assert!(policy.admits_ip("192.0.2.10".parse().unwrap()));
        assert!(!policy.check("10.1.2.3").admitted);
        assert!(!policy.check("169.254.169.254").admitted);
        assert!(!policy.check("notexample.com").admitted);
    }

    #[test]
    fn write_starter_refuses_to_clobber() {
        let dir = std::env::temp_dir().join(format!(
            "oxidian-init-{}-{}",
            std::process::id(),
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("oxidian.toml");
        write_starter(&path).unwrap();
        let loaded = Config::from_path(&path).unwrap();
        assert_eq!(loaded.project.name, "lab");
        let err = write_starter(&path).unwrap_err();
        assert!(err.to_string().contains("refusing to overwrite"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
