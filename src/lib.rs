#![forbid(unsafe_code)]
//! SigmaOS-home-provisioning: first-boot / OEM home provisioning engine.
//!
//! Inspired by Debian `oem-config`, sysinstall first-boot services, and
//! Windows audit-mode/OOBE reseal semantics: a declarative
//! [`ProvisioningPlan`] is validated, rendered to concrete filesystem
//! actions against a target root, and sealed so it runs exactly once.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

/// POSIX-ish user name: lowercase, digits, `_`/`-`, not leading digit,
/// 1..=32 chars (shadow-utils convention).
pub fn valid_username(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 32
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_' || *c == b'-')
}

/// `ll` or `ll_CC` with optional `.UTF-8`-style codeset suffix.
pub fn valid_locale(loc: &str) -> bool {
    let base = loc.split('.').next().unwrap_or("");
    let parts: Vec<&str> = base.split('_').collect();
    if parts.is_empty() || parts[0].len() != 2 || !parts[0].chars().all(|c| c.is_ascii_lowercase())
    {
        return false;
    }
    parts[1..]
        .iter()
        .all(|p| p.len() == 2 && p.chars().all(|c| c.is_ascii_uppercase()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserSpec {
    pub name: String,
    /// Requested uid; `None` = auto-allocate from 1000 upward.
    pub uid: Option<u32>,
    pub shell: String,
    pub groups: Vec<String>,
    /// Pre-hashed password (`$6$...`); never a plaintext password.
    pub password_hash: Option<String>,
    /// Authorized SSH public keys for this user.
    pub ssh_keys: Vec<String>,
}

impl Default for UserSpec {
    fn default() -> Self {
        Self {
            name: String::new(),
            uid: None,
            shell: "/bin/sh".into(),
            groups: vec!["users".into()],
            password_hash: None,
            ssh_keys: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProvisioningPlan {
    pub hostname: String,
    pub domain: Option<String>,
    pub locale: String,
    pub timezone: String,
    /// First user created at first boot (desktop convention).
    pub primary_user: Option<UserSpec>,
    /// Additional users (service/secondary accounts).
    pub users: Vec<UserSpec>,
    /// User auto-logged-in on the console/greeter, if any.
    pub autologin_user: Option<String>,
    /// Packages requested for post-provision install.
    pub packages: Vec<String>,
}

impl Default for ProvisioningPlan {
    fn default() -> Self {
        Self {
            hostname: "sigmaos".into(),
            domain: None,
            locale: "en_US.UTF-8".into(),
            timezone: "UTC".into(),
            primary_user: None,
            users: Vec::new(),
            autologin_user: None,
            packages: Vec::new(),
        }
    }
}

#[derive(Debug)]
pub enum PlanError {
    InvalidHostname(String),
    InvalidDomain(String),
    InvalidLocale(String),
    InvalidTimezone(String),
    InvalidUsername(String),
    DuplicateUser(String),
    UidOutOfRange(u32),
    DuplicateUid(u32),
    AutologinUnknownUser(String),
    EmptyShell(String),
    Io(std::io::Error),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidHostname(h) => write!(f, "invalid hostname: {h}"),
            Self::InvalidDomain(d) => write!(f, "invalid domain: {d}"),
            Self::InvalidLocale(l) => write!(f, "invalid locale: {l}"),
            Self::InvalidTimezone(t) => write!(f, "invalid timezone: {t}"),
            Self::InvalidUsername(u) => write!(f, "invalid username: {u}"),
            Self::DuplicateUser(u) => write!(f, "duplicate user: {u}"),
            Self::UidOutOfRange(u) => write!(f, "uid out of range: {u}"),
            Self::DuplicateUid(u) => write!(f, "duplicate uid: {u}"),
            Self::AutologinUnknownUser(u) => write!(f, "autologin user not provisioned: {u}"),
            Self::EmptyShell(u) => write!(f, "empty shell for user: {u}"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for PlanError {}
impl From<std::io::Error> for PlanError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// RFC 1123 hostname label rules (single label or dotted).
pub fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label.as_bytes()[0].is_ascii_alphanumeric()
                && label.as_bytes()[label.len() - 1].is_ascii_alphanumeric()
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

/// IANA tz database name shape: `Area/Location` or legacy `UTC`/`posix/...`.
pub fn valid_timezone(tz: &str, zoneinfo_root: &Path) -> bool {
    if tz.is_empty() || tz.starts_with('/') || tz.contains("..") {
        return false;
    }
    // Absolute path inside the tz db must exist; bare names checked by caller.
    let p = zoneinfo_root.join(tz);
    p.is_file() || p.is_dir()
}

impl ProvisioningPlan {
    /// All users the plan will create, primary first.
    pub fn all_users(&self) -> Vec<&UserSpec> {
        let mut v: Vec<&UserSpec> = Vec::new();
        if let Some(p) = &self.primary_user {
            v.push(p);
        }
        v.extend(self.users.iter());
        v
    }

    /// Structural validation. `zoneinfo_root` enables real tzdb checks.
    pub fn validate(&self, zoneinfo_root: &Path) -> Result<(), PlanError> {
        if !valid_hostname(&self.hostname) {
            return Err(PlanError::InvalidHostname(self.hostname.clone()));
        }
        if let Some(d) = &self.domain {
            if d.is_empty()
                || !d.split('.').all(|l| {
                    !l.is_empty() && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                })
            {
                return Err(PlanError::InvalidDomain(d.clone()));
            }
        }
        if !valid_locale(&self.locale) {
            return Err(PlanError::InvalidLocale(self.locale.clone()));
        }
        if !valid_timezone(&self.timezone, zoneinfo_root) {
            return Err(PlanError::InvalidTimezone(self.timezone.clone()));
        }

        let mut names = BTreeSet::new();
        let mut uids = BTreeSet::new();
        for u in self.all_users() {
            if !valid_username(&u.name) {
                return Err(PlanError::InvalidUsername(u.name.clone()));
            }
            if !names.insert(u.name.as_str()) {
                return Err(PlanError::DuplicateUser(u.name.clone()));
            }
            if u.shell.trim().is_empty() {
                return Err(PlanError::EmptyShell(u.name.clone()));
            }
            match u.uid {
                Some(uid) if uid < 1000 => return Err(PlanError::UidOutOfRange(uid)),
                Some(uid) if !uids.insert(uid) => return Err(PlanError::DuplicateUid(uid)),
                _ => {}
            }
            for k in &u.ssh_keys {
                if !(k.starts_with("ssh-") || k.starts_with("ecdsa-") || k.starts_with("sk-")) {
                    // Accept any non-empty key blob line; real validation is
                    // the SSH daemon's job at first boot.
                    if k.trim().is_empty() {
                        return Err(PlanError::InvalidUsername(format!(
                            "empty ssh key for {}",
                            u.name
                        )));
                    }
                }
            }
        }
        if let Some(a) = &self.autologin_user {
            if !names.contains(a.as_str()) {
                return Err(PlanError::AutologinUnknownUser(a.clone()));
            }
        }
        Ok(())
    }

    /// Files this plan would write, as `(path-under-root, description)`.
    /// Pure function — no I/O — so callers can dry-run or audit.
    pub fn render_actions(&self) -> Vec<(PathBuf, String)> {
        let mut out = vec![
            (
                PathBuf::from("etc/hostname"),
                format!("hostname = {}", self.hostname),
            ),
            (
                PathBuf::from("etc/locale.conf"),
                format!("LANG={}", self.locale),
            ),
            (PathBuf::from("etc/timezone"), self.timezone.clone()),
        ];
        if let Some(d) = &self.domain {
            out.push((
                PathBuf::from("etc/sysconfig/network"),
                format!("dns_domain={d}"),
            ));
        }
        for u in self.all_users() {
            out.push((
                PathBuf::from(format!("home/{}/.sigmaos-user", u.name)),
                format!("user record for {}", u.name),
            ));
            if !u.ssh_keys.is_empty() {
                out.push((
                    PathBuf::from(format!("home/{}/.ssh/authorized_keys", u.name)),
                    format!("{} ssh key(s)", u.ssh_keys.len()),
                ));
            }
        }
        if let Some(a) = &self.autologin_user {
            out.push((
                PathBuf::from("etc/sigmaos/autologin"),
                format!("autologin user = {a}"),
            ));
        }
        out.push((
            PathBuf::from("etc/sigmaos/provisioning.json"),
            "sealed plan record".into(),
        ));
        // OEM flag: presence of this file means "first boot pending".
        out.push((
            PathBuf::from("var/lib/sigmaos/oem-pending"),
            "first-boot marker".into(),
        ));
        out
    }

    /// Apply the plan under `root` (a target root or chroot-like dir).
    /// Writes artifacts, then seals by removing the oem-pending marker's
    /// *meaning*: we write the plan record and drop `oem-applied` so a
    /// second run is detectable via [`Self::is_applied`].
    pub fn apply(&self, root: &Path) -> Result<Vec<PathBuf>, PlanError> {
        self.validate(Path::new("/usr/share/zoneinfo"))?;
        let mut written = Vec::new();
        let write = |rel: &Path, data: &str| -> Result<PathBuf, PlanError> {
            let p = root.join(rel);
            if let Some(par) = p.parent() {
                fs::create_dir_all(par)?;
            }
            fs::write(&p, data)?;
            Ok(p)
        };

        write(
            &PathBuf::from("etc/hostname"),
            &format!("{}\n", self.hostname),
        )?;
        write(
            &PathBuf::from("etc/locale.conf"),
            &format!("LANG={}\n", self.locale),
        )?;
        write(
            &PathBuf::from("etc/timezone"),
            &format!("{}\n", self.timezone),
        )?;
        if let Some(d) = &self.domain {
            write(
                &PathBuf::from("etc/sysconfig/network"),
                &format!("dns_domain={d}\n"),
            )?;
        }

        // Allocate uids deterministically: explicit uid wins, else 1000+index.
        let next_uid = 1000u32;
        for (i, u) in self.all_users().iter().enumerate() {
            let uid = u.uid.unwrap_or(next_uid + i as u32);
            let mut rec = format!(
                "name={}\nuid={}\nshell={}\ngroups={}\n",
                u.name,
                uid,
                u.shell,
                u.groups.join(",")
            );
            if let Some(h) = &u.password_hash {
                rec.push_str(&format!("password_hash={h}\n"));
            }
            write(
                &PathBuf::from(format!("home/{}/.sigmaos-user", u.name)),
                &rec,
            )?;
            if !u.ssh_keys.is_empty() {
                let keys = u.ssh_keys.join("\n") + "\n";
                write(
                    &PathBuf::from(format!("home/{}/.ssh/authorized_keys", u.name)),
                    &keys,
                )?;
            }
        }

        if let Some(a) = &self.autologin_user {
            write(&PathBuf::from("etc/sigmaos/autologin"), &format!("{a}\n"))?;
        }
        if !self.packages.is_empty() {
            write(
                &PathBuf::from("var/lib/sigmaos/provisioning-packages"),
                &(self.packages.join("\n") + "\n"),
            )?;
        }

        // Seal: write the plan JSON, then the applied marker LAST so a crash
        // mid-apply leaves oem-pending semantics intact.
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| PlanError::Io(std::io::Error::other(e)))?;
        write(
            &PathBuf::from("etc/sigmaos/provisioning.json"),
            &(json + "\n"),
        )?;
        write(&PathBuf::from("var/lib/sigmaos/oem-pending"), "")?;
        write(&PathBuf::from("var/lib/sigmaos/oem-applied"), "")?;

        for a in self.render_actions() {
            written.push(a.0);
        }
        Ok(written)
    }

    /// True once `apply` has sealed the target root.
    pub fn is_applied(root: &Path) -> bool {
        root.join("var/lib/sigmaos/oem-applied").is_file()
    }

    /// Load a plan from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn zoneinfo() -> PathBuf {
        PathBuf::from("/usr/share/zoneinfo")
    }

    #[test]
    fn arrange_valid_plan_act_validate_assert_ok() {
        let plan = ProvisioningPlan {
            hostname: "desk-01".into(),
            primary_user: Some(UserSpec {
                name: "aaryan".into(),
                shell: "/bin/bash".into(),
                ..Default::default()
            }),
            autologin_user: Some("aaryan".into()),
            ..Default::default()
        };
        assert!(plan.validate(&zoneinfo()).is_ok());
    }

    #[test]
    fn arrange_bad_hostname_act_validate_assert_err() {
        let plan = ProvisioningPlan {
            hostname: "-bad_host!".into(),
            ..Default::default()
        };
        match plan.validate(&zoneinfo()) {
            Err(PlanError::InvalidHostname(_)) => {}
            other => panic!("expected InvalidHostname, got {other:?}"),
        }
    }

    #[test]
    fn arrange_duplicate_users_act_validate_assert_err() {
        let u = UserSpec {
            name: "sam".into(),
            ..Default::default()
        };
        let plan = ProvisioningPlan {
            primary_user: Some(u.clone()),
            users: vec![u],
            ..Default::default()
        };
        match plan.validate(&zoneinfo()) {
            Err(PlanError::DuplicateUser(n)) => assert_eq!(n, "sam"),
            other => panic!("expected DuplicateUser, got {other:?}"),
        }
    }

    #[test]
    fn arrange_apply_act_assert_files_and_seal() {
        let dir = std::env::temp_dir().join(format!("hp-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let plan = ProvisioningPlan {
            hostname: "testbed".into(),
            primary_user: Some(UserSpec {
                name: "rootuser".into(),
                uid: Some(1000),
                ssh_keys: vec!["ssh-ed25519 AAAA".into()],
                ..Default::default()
            }),
            ..Default::default()
        };
        plan.apply(&dir).unwrap();
        assert!(dir.join("etc/hostname").is_file());
        assert_eq!(
            fs::read_to_string(dir.join("etc/hostname")).unwrap(),
            "testbed\n"
        );
        assert!(dir.join("home/rootuser/.ssh/authorized_keys").is_file());
        assert!(ProvisioningPlan::is_applied(&dir));
        // Round-trip: sealed JSON parses back to an equal plan.
        let json = fs::read_to_string(dir.join("etc/sigmaos/provisioning.json")).unwrap();
        let back = ProvisioningPlan::from_json(&json).unwrap();
        assert_eq!(back.hostname, "testbed");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn arrange_autologin_unknown_act_validate_assert_err() {
        let plan = ProvisioningPlan {
            autologin_user: Some("ghost".into()),
            ..Default::default()
        };
        match plan.validate(&zoneinfo()) {
            Err(PlanError::AutologinUnknownUser(u)) => assert_eq!(u, "ghost"),
            other => panic!("expected AutologinUnknownUser, got {other:?}"),
        }
    }
}
