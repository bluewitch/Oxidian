//! Validate one domain or address against the configured allowlist.

use std::path::PathBuf;

use oxidian_core::ScopePolicy;

use crate::gate;

#[derive(clap::Args, Debug)]
pub struct ScopeCheckArgs {
    /// Path to the TOML configuration file.
    #[arg(long)]
    pub config: PathBuf,
    /// Domain, IP address, or CIDR to validate.
    pub target: String,
}

pub fn run(args: &ScopeCheckArgs) -> anyhow::Result<()> {
    let (_config, allow) = gate::load(&args.config)?;
    let decision = ScopePolicy::new(allow).check(&args.target);
    if decision.admitted {
        println!("{decision}");
        Ok(())
    } else {
        anyhow::bail!("{decision}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lab() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/lab.toml")
    }

    #[test]
    fn admits_a_documentation_name_and_rejects_special_use() {
        let admitted = ScopeCheckArgs {
            config: lab(),
            target: "www.example.com".to_owned(),
        };
        run(&admitted).unwrap();

        let rejected = ScopeCheckArgs {
            config: lab(),
            target: "10.1.2.3".to_owned(),
        };
        let err = run(&rejected).unwrap_err();
        assert!(err.to_string().contains("out of scope"));
        assert!(err.to_string().contains("RFC1918"));

        let metadata = ScopeCheckArgs {
            config: lab(),
            target: "169.254.169.254".to_owned(),
        };
        let err = run(&metadata).unwrap_err();
        assert!(err.to_string().contains("cloud metadata"));
    }
}
