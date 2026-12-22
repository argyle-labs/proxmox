//! Typed `/nodes/{node}/{lxc,qemu}/{vmid}/config`, keyed by the GET schemas in
//! `specs/proxmox.openapi.json`.
//!
//! Every value is validated on the way in. Property strings (`net0`, `mp0`,
//! `scsi0`, `features`, …) are parsed with a strict `key=value` grammar against
//! a per-type key allowlist, and anything written back to PVE is rendered from
//! the typed form. One bad key never fails the whole config: unknown keys land
//! in [`Extra`], known keys whose value fails validation land in `rejected`.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::GuestKind;

/// Why a value was refused. Static so a hostile value never reaches a log line.
pub type Invalid = &'static str;

pub trait PveValue: Sized {
    fn from_json(v: &Value) -> Result<Self, Invalid>;
    fn to_json(&self) -> Value;
}

/// Values carried as strings: top-level string keys and property-string fields.
pub trait PveStr: Sized {
    fn parse_str(s: &str) -> Result<Self, Invalid>;
    fn render(&self) -> String;
}

/// The typed model serializes these as their PVE string form.
macro_rules! string_model {
    ($($t:ty),+ $(,)?) => {$(
        impl Serialize for $t {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_str(&PveStr::render(self))
            }
        }

        impl<'de> Deserialize<'de> for $t {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                let s = String::deserialize(d)?;
                <$t as PveStr>::parse_str(&s).map_err(serde::de::Error::custom)
            }
        }

        impl schemars::JsonSchema for $t {
            fn schema_name() -> std::borrow::Cow<'static, str> {
                stringify!($t).into()
            }
            fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
                String::json_schema(generator)
            }
        }
    )+};
}

macro_rules! json_via_str {
    ($($t:ty),+ $(,)?) => {$(
        impl PveValue for $t {
            fn from_json(v: &Value) -> Result<Self, Invalid> {
                match v {
                    Value::String(s) => Self::parse_str(s),
                    Value::Number(n) => Self::parse_str(&n.to_string()),
                    _ => Err("expected a string"),
                }
            }
            fn to_json(&self) -> Value {
                Value::String(self.render())
            }
        }
    )+};
}

impl PveValue for bool {
    fn from_json(v: &Value) -> Result<Self, Invalid> {
        match v {
            Value::Bool(b) => Ok(*b),
            Value::Number(n) => match n.as_u64() {
                Some(0) => Ok(false),
                Some(1) => Ok(true),
                _ => Err("boolean must be 0 or 1"),
            },
            Value::String(s) => prop_bool(s),
            _ => Err("expected a boolean"),
        }
    }
    fn to_json(&self) -> Value {
        Value::from(u8::from(*self))
    }
}

impl PveValue for u64 {
    fn from_json(v: &Value) -> Result<Self, Invalid> {
        match v {
            Value::Number(n) => n.as_u64().ok_or("expected a non-negative integer"),
            Value::String(s) => parse_digits(s),
            _ => Err("expected an integer"),
        }
    }
    fn to_json(&self) -> Value {
        Value::from(*self)
    }
}

impl PveValue for f64 {
    fn from_json(v: &Value) -> Result<Self, Invalid> {
        let f = match v {
            Value::Number(n) => n.as_f64().ok_or("expected a number")?,
            Value::String(s) if is_decimal(s) => s.parse().map_err(|_| "expected a number")?,
            _ => return Err("expected a number"),
        };
        f.is_finite().then_some(f).ok_or("expected a finite number")
    }
    fn to_json(&self) -> Value {
        if self.fract() == 0.0 && self.abs() < 1e15 {
            Value::from(*self as i64)
        } else {
            serde_json::Number::from_f64(*self).map_or(Value::Null, Value::Number)
        }
    }
}

fn parse_digits<T: std::str::FromStr>(s: &str) -> Result<T, Invalid> {
    if s.is_empty() || s.len() > 20 || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err("expected an integer");
    }
    s.parse().map_err(|_| "integer out of range")
}

fn is_decimal(s: &str) -> bool {
    let (int, frac) = s.split_once('.').unwrap_or((s, "0"));
    !int.is_empty()
        && !frac.is_empty()
        && s.len() <= 32
        && int.bytes().chain(frac.bytes()).all(|b| b.is_ascii_digit())
}

fn prop_bool(s: &str) -> Result<bool, Invalid> {
    match s {
        "1" | "on" | "yes" | "true" => Ok(true),
        "0" | "off" | "no" | "false" => Ok(false),
        _ => Err("boolean must be 0 or 1"),
    }
}

fn render_bool(b: bool) -> String {
    if b { "1" } else { "0" }.to_string()
}

// ── Validated strings ──────────────────────────────────────────────────────

macro_rules! validated_str {
    ($(#[$m:meta])* $name:ident, $check:expr) => {
        $(#[$m])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl PveStr for $name {
            fn parse_str(s: &str) -> Result<Self, Invalid> {
                let check: fn(&str) -> Result<(), Invalid> = $check;
                check(s)?;
                Ok(Self(s.to_string()))
            }
            fn render(&self) -> String {
                self.0.clone()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        string_model!($name);
    };
}

fn all_bytes(s: &str, ok: impl Fn(u8) -> bool) -> bool {
    s.bytes().all(ok)
}

/// Unicode general categories Cf (format: bidi overrides, zero-width joiners,
/// soft hyphen, tag characters, …), Zl and Zp: invisible characters that make
/// a value read differently from what it is.
fn is_invisible(c: char) -> bool {
    matches!(
        c as u32,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x2028..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    )
}

validated_str!(
    /// Free text: printable, no control or invisible characters, and no
    /// leading or trailing whitespace.
    Text,
    |s| {
        if s.len() > 8192 || s.chars().any(|c| c.is_control() || is_invisible(c)) {
            return Err("text must be printable and at most 8 KiB");
        }
        if s.trim() != s {
            return Err("text has leading or trailing whitespace");
        }
        Ok(())
    }
);

impl AbsPath {
    /// Whether the path is `/dev` or under it, as written or as it resolves
    /// on this host.
    pub fn is_device(&self) -> bool {
        let under_dev = |p: &str| p == "/dev" || p.starts_with("/dev/");
        under_dev(self.as_str())
            || std::fs::canonicalize(self.as_str())
                .ok()
                .and_then(|r| r.to_str().map(under_dev))
                .unwrap_or(false)
    }
}

validated_str!(
    /// The guest notes field; the only value allowed to span lines.
    Description,
    |s| {
        let bad = |c: char| (c.is_control() && c != '\n') || is_invisible(c);
        if s.len() > 65536 || s.chars().any(bad) {
            return Err("description must be printable lines");
        }
        Ok(())
    }
);

validated_str!(
    /// `host` or an IANA zone name: `/`-separated `[A-Za-z0-9_+-]` parts.
    Timezone,
    |s| {
        let ok = (1..=64).contains(&s.len())
            && s.split('/').all(|p| {
                !p.is_empty()
                    && all_bytes(p, |b| {
                        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-')
                    })
            });
        if !ok {
            return Err("timezone must be `host` or an IANA zone name");
        }
        Ok(())
    }
);

/// A credential-bearing config value. Validated like [`Text`]; `Debug` never
/// prints it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(Text);

impl Secret {
    pub fn expose(&self) -> &str {
        self.0.as_str()
    }
}

impl Serialize for Secret {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str("<redacted>")
    }
}

impl<'de> Deserialize<'de> for Secret {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        Self::parse_str(&s).map_err(serde::de::Error::custom)
    }
}

impl schemars::JsonSchema for Secret {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Secret".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(<redacted>)")
    }
}

impl PveStr for Secret {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        Text::parse_str(s).map(Self)
    }
    fn render(&self) -> String {
        self.0.render()
    }
}

validated_str!(
    /// SHA-1 or SHA-256 hex digest of the config.
    Digest,
    |s| {
        if !matches!(s.len(), 40 | 64) || !all_bytes(s, |b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err("digest must be 40 or 64 lowercase hex characters");
        }
        Ok(())
    }
);

validated_str!(
    /// `^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$`
    Mac,
    |s| {
        let b = s.as_bytes();
        let ok = b.len() == 17
            && b.iter().enumerate().all(|(i, c)| {
                if i % 3 == 2 {
                    *c == b':'
                } else {
                    c.is_ascii_hexdigit()
                }
            });
        if !ok {
            return Err("MAC must be six colon-separated hex octets");
        }
        Ok(())
    }
);

validated_str!(
    /// `^[A-Za-z][A-Za-z0-9._-]{0,63}$`
    StorageId,
    |s| {
        let ok = (1..=64).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphabetic()
            && all_bytes(s, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
            });
        if !ok {
            return Err("storage id must match [A-Za-z][A-Za-z0-9._-]{0,63}");
        }
        Ok(())
    }
);

validated_str!(
    /// Linux interface name: `^[A-Za-z][A-Za-z0-9._-]{0,14}$`
    Iface,
    |s| {
        let ok = (1..=15).contains(&s.len())
            && s.as_bytes()[0].is_ascii_alphabetic()
            && all_bytes(s, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
            });
        if !ok {
            return Err("interface name must match [A-Za-z][A-Za-z0-9._-]{0,14}");
        }
        Ok(())
    }
);

validated_str!(
    /// Absolute path: `/` then components of `[A-Za-z0-9._+@:-]`, no `.`/`..`.
    AbsPath,
    |s| {
        let ok = s.starts_with('/')
            && s.len() <= 4096
            && all_bytes(s, |b| {
                b.is_ascii_alphanumeric()
                    || matches!(b, b'/' | b'.' | b'_' | b'+' | b'@' | b':' | b'-')
            })
            && (s == "/"
                || s[1..]
                    .split('/')
                    .all(|c| !c.is_empty() && c != "." && c != ".."));
        if !ok {
            return Err("path must be absolute, without '.', '..', or special characters");
        }
        Ok(())
    }
);

validated_str!(
    /// A mount point inside a guest: an [`AbsPath`] whose components may also
    /// hold inner spaces (`/var/lib/app/Application Support`). It is handed to
    /// PVE as a property value and never reaches a host shell.
    GuestPath,
    |s| {
        let ok = s.trim() == s
            && s.split('/').all(|c| c.trim() == c)
            && AbsPath::parse_str(&s.replace(' ', "_")).is_ok();
        if !ok {
            return Err("guest path must be absolute, without '.', '..', or special characters");
        }
        Ok(())
    }
);

validated_str!(
    /// RFC 1123 host or domain name.
    DnsName,
    |s| {
        let ok = (1..=253).contains(&s.len())
            && s.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && all_bytes(l, |b| b.is_ascii_alphanumeric() || b == b'-')
            });
        if !ok {
            return Err("not a DNS name");
        }
        Ok(())
    }
);

validated_str!(
    /// A single property-string value: `^[A-Za-z0-9_.:/+%~@-]{0,256}$`.
    Token,
    |s| {
        if s.len() > 256 || !all_bytes(s, is_token_byte) {
            return Err("value has characters outside [A-Za-z0-9_.:/+%~@-]");
        }
        Ok(())
    }
);

validated_str!(
    /// Disk size: `^\d+(\.\d+)?[KMGT]?$`
    Size,
    |s| {
        let digits = s.strip_suffix(['K', 'M', 'G', 'T']).unwrap_or(s);
        if !(is_decimal(digits)
            || (!digits.is_empty()
                && digits.len() <= 20
                && all_bytes(digits, |b| b.is_ascii_digit())))
        {
            return Err("size must be a number with an optional K/M/G/T suffix");
        }
        Ok(())
    }
);

validated_str!(
    /// Decimal rate (`rate=12.5`).
    Decimal,
    |s| {
        if !(is_decimal(s) || parse_digits::<u64>(s).is_ok()) {
            return Err("expected a decimal number");
        }
        Ok(())
    }
);

json_via_str!(
    Text,
    Description,
    Timezone,
    Secret,
    Digest,
    Mac,
    StorageId,
    DnsName
);

fn is_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'_' | b'.' | b':' | b'/' | b'+' | b'%' | b'~' | b'@' | b'-'
        )
}

fn is_prop_key(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_lowercase()
        && all_bytes(s, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
        })
}

/// `storage:volname`; volname is `[A-Za-z0-9._+-]` components joined by `/`,
/// none of them empty, `.` or `..`.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
pub struct VolumeId {
    storage: StorageId,
    volname: String,
}

impl VolumeId {
    pub fn storage(&self) -> &str {
        self.storage.as_str()
    }
}

impl PveStr for VolumeId {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let (storage, volname) = s
            .split_once(':')
            .ok_or("volume id must be storage:volume")?;
        let ok = (1..=256).contains(&volname.len())
            && volname.as_bytes()[0].is_ascii_alphanumeric()
            && all_bytes(volname, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'+' | b'-')
            })
            && volname
                .split('/')
                .all(|c| !c.is_empty() && c != "." && c != "..");
        if !ok {
            return Err(
                "volume name has characters outside [A-Za-z0-9._+/-] or a '.'/'..' component",
            );
        }
        Ok(Self {
            storage: StorageId::parse_str(storage)?,
            volname: volname.to_string(),
        })
    }
    fn render(&self) -> String {
        format!("{}:{}", self.storage, self.volname)
    }
}

impl fmt::Display for VolumeId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.render())
    }
}

json_via_str!(VolumeId);

// ── Enums ──────────────────────────────────────────────────────────────────

macro_rules! pve_enum {
    ($(#[$m:meta])* $name:ident { $($variant:ident = $s:literal),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl PveStr for $name {
            fn parse_str(s: &str) -> Result<Self, Invalid> {
                match s {
                    $($s => Ok(Self::$variant),)+
                    _ => Err("not an allowed value"),
                }
            }
            fn render(&self) -> String {
                match self { $(Self::$variant => $s,)+ }.to_string()
            }
        }

        json_via_str!($name);
        string_model!($name);
    };
}

pve_enum!(LxcArch { Amd64 = "amd64", I386 = "i386", Arm64 = "arm64", Armhf = "armhf", Riscv32 = "riscv32", Riscv64 = "riscv64" });
pve_enum!(Cmode { Shell = "shell", Console = "console", Tty = "tty" });
pve_enum!(LxcLock {
    Backup = "backup", Create = "create", Destroyed = "destroyed", Disk = "disk", Fstrim = "fstrim",
    Migrate = "migrate", Mounted = "mounted", Rollback = "rollback", Snapshot = "snapshot",
    SnapshotDelete = "snapshot-delete",
});
pve_enum!(LxcOsType {
    Debian = "debian", Devuan = "devuan", Ubuntu = "ubuntu", Centos = "centos", Fedora = "fedora",
    Opensuse = "opensuse", Archlinux = "archlinux", Alpine = "alpine", Gentoo = "gentoo",
    Nixos = "nixos", Unmanaged = "unmanaged",
});
pve_enum!(QemuArch { X86_64 = "x86_64", Aarch64 = "aarch64" });
pve_enum!(Bios { Seabios = "seabios", Ovmf = "ovmf" });
pve_enum!(CiType { Configdrive2 = "configdrive2", Nocloud = "nocloud", Opennebula = "opennebula" });
pve_enum!(Hugepages { Any = "any", Two = "2", Gib = "1024" });
pve_enum!(Keyboard {
    De = "de", DeCh = "de-ch", Da = "da", EnGb = "en-gb", EnUs = "en-us", Es = "es", Fi = "fi",
    Fr = "fr", FrBe = "fr-be", FrCa = "fr-ca", FrCh = "fr-ch", Hu = "hu", Is = "is", It = "it",
    Ja = "ja", Lt = "lt", Mk = "mk", Nl = "nl", No = "no", Pl = "pl", Pt = "pt", PtBr = "pt-br",
    Sv = "sv", Sl = "sl", Tr = "tr",
});
pve_enum!(QemuLock {
    Backup = "backup", Clone = "clone", Create = "create", Migrate = "migrate", Rollback = "rollback",
    Snapshot = "snapshot", SnapshotDelete = "snapshot-delete", Suspending = "suspending",
    Suspended = "suspended",
});
pve_enum!(QemuOsType {
    Other = "other", Wxp = "wxp", W2k = "w2k", W2k3 = "w2k3", W2k8 = "w2k8", Wvista = "wvista",
    Win7 = "win7", Win8 = "win8", Win10 = "win10", Win11 = "win11", L24 = "l24", L26 = "l26",
    Solaris = "solaris",
});
pve_enum!(ScsiHw {
    Lsi = "lsi", Lsi53c810 = "lsi53c810", VirtioScsiPci = "virtio-scsi-pci",
    VirtioScsiSingle = "virtio-scsi-single", Megasas = "megasas", Pvscsi = "pvscsi",
});
pve_enum!(Media { Disk = "disk", Cdrom = "cdrom" });
pve_enum!(Discard { On = "on", Ignore = "ignore" });
pve_enum!(LxcNetType { Veth = "veth" });
pve_enum!(AgentType { Virtio = "virtio", Isa = "isa" });
pve_enum!(MountOption {
    Noatime = "noatime", Lazytime = "lazytime", Nodev = "nodev", Noexec = "noexec",
    Nosuid = "nosuid", Discard = "discard",
});
pve_enum!(NicModel {
    E1000 = "e1000", E1000_82540em = "e1000-82540em", E1000_82544gc = "e1000-82544gc",
    E1000_82545em = "e1000-82545em", E1000e = "e1000e", I82551 = "i82551", I82557b = "i82557b",
    I82559er = "i82559er", Ne2kIsa = "ne2k_isa", Ne2kPci = "ne2k_pci", Pcnet = "pcnet",
    Rtl8139 = "rtl8139", Virtio = "virtio", Vmxnet3 = "vmxnet3",
});

// ── Property-string grammar ────────────────────────────────────────────────

/// Split `s` into `(key, value)` pairs. A bare first part is `default_key`'s
/// value; every key must be in `allowed` and appear once; values never carry
/// `=` and (by construction) never `,`.
fn split_props<'a>(
    s: &'a str,
    default_key: Option<&'static str>,
    allowed: &[&'static str],
) -> Result<Vec<(&'static str, &'a str)>, Invalid> {
    if s.len() > 4096 || s.chars().any(char::is_control) {
        return Err("property string has control characters or is too long");
    }
    let mut out: Vec<(&'static str, &'a str)> = Vec::new();
    for (i, part) in s.split(',').enumerate() {
        let (key, value) = match part.split_once('=') {
            Some((k, v)) => (
                *allowed
                    .iter()
                    .find(|a| **a == k)
                    .ok_or("property key not allowed")?,
                v,
            ),
            None if i == 0 => (default_key.ok_or("property value without a key")?, part),
            None => return Err("property value without a key"),
        };
        if value.contains('=') {
            return Err("'=' inside a property value");
        }
        if out.iter().any(|(k, _)| *k == key) {
            return Err("duplicate property key");
        }
        out.push((key, value));
    }
    Ok(out)
}

/// `leading` stays in order (a bare default value first); the rest sort by key,
/// matching how PVE prints property strings.
fn render_props(leading: Vec<String>, mut rest: Vec<(&'static str, String)>) -> String {
    rest.sort_by_key(|(k, _)| *k);
    leading
        .into_iter()
        .chain(rest.into_iter().map(|(k, v)| format!("{k}={v}")))
        .collect::<Vec<_>>()
        .join(",")
}

fn push<T: PveStr>(out: &mut Vec<(&'static str, String)>, key: &'static str, v: &Option<T>) {
    if let Some(v) = v {
        out.push((key, v.render()));
    }
}

fn push_bool(out: &mut Vec<(&'static str, String)>, key: &'static str, v: Option<bool>) {
    if let Some(v) = v {
        out.push((key, render_bool(v)));
    }
}

macro_rules! json_via_prop {
    ($($t:ty),+) => {$(
        impl PveValue for $t {
            fn from_json(v: &Value) -> Result<Self, Invalid> {
                v.as_str().ok_or("expected a property string").and_then(Self::parse_str)
            }
            fn to_json(&self) -> Value {
                Value::String(self.render())
            }
        }
    )+};
}

impl PveStr for u16 {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        parse_digits(s)
    }
    fn render(&self) -> String {
        self.to_string()
    }
}

/// A property string this plugin never decomposes, writes back, or passes to
/// a command. Grammar-checked only: bare tokens or `key=value`, values limited
/// to [`Token`] characters plus `;`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropText(String);

string_model!(PropText, IpConfig);

impl PveStr for PropText {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        if s.len() > 4096 || s.chars().any(char::is_control) {
            return Err("property string has control characters or is too long");
        }
        let value_ok = |v: &str| all_bytes(v, |b| is_token_byte(b) || b == b';');
        for part in s.split(',') {
            let ok = match part.split_once('=') {
                Some((k, v)) => is_prop_key(k) && value_ok(v),
                None => value_ok(part),
            };
            if !ok {
                return Err("property string has a malformed part");
            }
        }
        Ok(Self(s.to_string()))
    }
    fn render(&self) -> String {
        self.0.clone()
    }
}

json_via_prop!(PropText);

/// `ip=` on an LXC NIC.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpConfig {
    Dhcp,
    Manual,
    Auto,
    Static(IpAddr, u8),
}

impl PveStr for IpConfig {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        match s {
            "dhcp" => Ok(Self::Dhcp),
            "manual" => Ok(Self::Manual),
            "auto" => Ok(Self::Auto),
            _ => {
                let (addr, prefix) = s.split_once('/').ok_or("static ip must be CIDR")?;
                let addr: IpAddr = addr.parse().map_err(|_| "not an IP address")?;
                let prefix: u8 = parse_digits(prefix)?;
                let max = if addr.is_ipv4() { 32 } else { 128 };
                (prefix <= max)
                    .then_some(Self::Static(addr, prefix))
                    .ok_or("prefix length out of range")
            }
        }
    }
    fn render(&self) -> String {
        match self {
            Self::Dhcp => "dhcp".into(),
            Self::Manual => "manual".into(),
            Self::Auto => "auto".into(),
            Self::Static(a, p) => format!("{a}/{p}"),
        }
    }
}

impl PveStr for IpAddr {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        s.parse().map_err(|_| "not an IP address")
    }
    fn render(&self) -> String {
        self.to_string()
    }
}

/// `;`-separated VLAN ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Trunks(pub Vec<u16>);

impl PveStr for Trunks {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        s.split(';')
            .map(parse_digits)
            .collect::<Result<_, _>>()
            .map(Self)
    }
    fn render(&self) -> String {
        self.0
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(";")
    }
}

/// `;`-separated mount options; may be empty (`mountoptions=`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountOptions(pub Vec<MountOption>);

impl PveStr for MountOptions {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        s.split(';')
            .filter(|o| !o.is_empty())
            .map(MountOption::parse_str)
            .collect::<Result<_, _>>()
            .map(Self)
    }
    fn render(&self) -> String {
        self.0
            .iter()
            .map(PveStr::render)
            .collect::<Vec<_>>()
            .join(";")
    }
}

/// `;`-separated filesystem types in `features: mount=`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct FsTypes(pub Vec<String>);

impl PveStr for FsTypes {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        s.split(';')
            .map(|t| {
                let ok = (1..=32).contains(&t.len())
                    && all_bytes(t, |b| b.is_ascii_lowercase() || b.is_ascii_digit());
                ok.then(|| t.to_string())
                    .ok_or("filesystem type must be [a-z0-9]+")
            })
            .collect::<Result<_, _>>()
            .map(Self)
    }
    fn render(&self) -> String {
        self.0.join(";")
    }
}

/// Where an LXC mount point's data lives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum MountSource {
    Volume(VolumeId),
    /// Bind mount or device.
    Path(AbsPath),
}

impl PveStr for MountSource {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        if s.starts_with('/') {
            AbsPath::parse_str(s).map(Self::Path)
        } else {
            VolumeId::parse_str(s).map(Self::Volume)
        }
    }
    fn render(&self) -> String {
        match self {
            Self::Volume(v) => v.render(),
            Self::Path(p) => p.render(),
        }
    }
}

/// LXC `rootfs` and `mp[n]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct MountPoint {
    pub volume: MountSource,
    pub mp: Option<GuestPath>,
    pub size: Option<Size>,
    pub mountoptions: Option<MountOptions>,
    pub acl: Option<bool>,
    pub backup: Option<bool>,
    pub quota: Option<bool>,
    pub replicate: Option<bool>,
    pub ro: Option<bool>,
    pub shared: Option<bool>,
}

const MOUNT_KEYS: &[&str] = &[
    "volume",
    "mp",
    "size",
    "mountoptions",
    "acl",
    "backup",
    "quota",
    "replicate",
    "ro",
    "shared",
];

impl MountPoint {
    pub fn new(volume: MountSource) -> Self {
        Self {
            volume,
            mp: None,
            size: None,
            mountoptions: None,
            acl: None,
            backup: None,
            quota: None,
            replicate: None,
            ro: None,
            shared: None,
        }
    }
}

impl PveStr for MountPoint {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let mut volume = None;
        let mut m = Self::new(MountSource::Path(AbsPath("/".into())));
        for (k, v) in split_props(s, Some("volume"), MOUNT_KEYS)? {
            match k {
                "volume" => volume = Some(MountSource::parse_str(v)?),
                "mp" => m.mp = Some(GuestPath::parse_str(v)?),
                "size" => m.size = Some(Size::parse_str(v)?),
                "mountoptions" => m.mountoptions = Some(MountOptions::parse_str(v)?),
                "acl" => m.acl = Some(prop_bool(v)?),
                "backup" => m.backup = Some(prop_bool(v)?),
                "quota" => m.quota = Some(prop_bool(v)?),
                "replicate" => m.replicate = Some(prop_bool(v)?),
                "ro" => m.ro = Some(prop_bool(v)?),
                _ => m.shared = Some(prop_bool(v)?),
            }
        }
        m.volume = volume.ok_or("mount point has no volume")?;
        Ok(m)
    }
    fn render(&self) -> String {
        let mut leading = vec![self.volume.render()];
        if let Some(mp) = &self.mp {
            leading.push(format!("mp={mp}"));
        }
        let mut rest = Vec::new();
        push(&mut rest, "size", &self.size);
        push(&mut rest, "mountoptions", &self.mountoptions);
        push_bool(&mut rest, "acl", self.acl);
        push_bool(&mut rest, "backup", self.backup);
        push_bool(&mut rest, "quota", self.quota);
        push_bool(&mut rest, "replicate", self.replicate);
        push_bool(&mut rest, "ro", self.ro);
        push_bool(&mut rest, "shared", self.shared);
        render_props(leading, rest)
    }
}

/// LXC `net[n]`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LxcNet {
    pub name: Option<Iface>,
    pub bridge: Option<Iface>,
    pub hwaddr: Option<Mac>,
    pub ip: Option<IpConfig>,
    pub ip6: Option<IpConfig>,
    pub gw: Option<IpAddr>,
    pub gw6: Option<IpAddr>,
    pub firewall: Option<bool>,
    pub link_down: Option<bool>,
    pub host_managed: Option<bool>,
    pub mtu: Option<u16>,
    pub rate: Option<Decimal>,
    pub tag: Option<u16>,
    pub trunks: Option<Trunks>,
    pub kind: Option<LxcNetType>,
}

const LXC_NET_KEYS: &[&str] = &[
    "name",
    "bridge",
    "hwaddr",
    "ip",
    "ip6",
    "gw",
    "gw6",
    "firewall",
    "link_down",
    "host-managed",
    "mtu",
    "rate",
    "tag",
    "trunks",
    "type",
];

impl PveStr for LxcNet {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let mut n = Self::default();
        for (k, v) in split_props(s, None, LXC_NET_KEYS)? {
            match k {
                "name" => n.name = Some(Iface::parse_str(v)?),
                "bridge" => n.bridge = Some(Iface::parse_str(v)?),
                "hwaddr" => n.hwaddr = Some(Mac::parse_str(v)?),
                "ip" => n.ip = Some(IpConfig::parse_str(v)?),
                "ip6" => n.ip6 = Some(IpConfig::parse_str(v)?),
                "gw" => n.gw = Some(IpAddr::parse_str(v)?),
                "gw6" => n.gw6 = Some(IpAddr::parse_str(v)?),
                "firewall" => n.firewall = Some(prop_bool(v)?),
                "link_down" => n.link_down = Some(prop_bool(v)?),
                "host-managed" => n.host_managed = Some(prop_bool(v)?),
                "mtu" => n.mtu = Some(parse_digits(v)?),
                "rate" => n.rate = Some(Decimal::parse_str(v)?),
                "tag" => n.tag = Some(parse_digits(v)?),
                "trunks" => n.trunks = Some(Trunks::parse_str(v)?),
                _ => n.kind = Some(LxcNetType::parse_str(v)?),
            }
        }
        Ok(n)
    }
    fn render(&self) -> String {
        let leading = self.name.iter().map(|n| format!("name={n}")).collect();
        let mut rest = Vec::new();
        push(&mut rest, "bridge", &self.bridge);
        push(&mut rest, "hwaddr", &self.hwaddr);
        push(&mut rest, "ip", &self.ip);
        push(&mut rest, "ip6", &self.ip6);
        push(&mut rest, "gw", &self.gw);
        push(&mut rest, "gw6", &self.gw6);
        push_bool(&mut rest, "firewall", self.firewall);
        push_bool(&mut rest, "link_down", self.link_down);
        push_bool(&mut rest, "host-managed", self.host_managed);
        push(&mut rest, "mtu", &self.mtu);
        push(&mut rest, "rate", &self.rate);
        push(&mut rest, "tag", &self.tag);
        push(&mut rest, "trunks", &self.trunks);
        push(&mut rest, "type", &self.kind);
        render_props(leading, rest)
    }
}

/// LXC `features`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Features {
    pub fuse: Option<bool>,
    pub keyctl: Option<bool>,
    pub mknod: Option<bool>,
    pub mount: Option<FsTypes>,
    pub nesting: Option<bool>,
    pub force_rw_sys: Option<bool>,
}

impl PveStr for Features {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let mut f = Self::default();
        let keys = &[
            "fuse",
            "keyctl",
            "mknod",
            "mount",
            "nesting",
            "force_rw_sys",
        ];
        for (k, v) in split_props(s, None, keys)? {
            match k {
                "fuse" => f.fuse = Some(prop_bool(v)?),
                "keyctl" => f.keyctl = Some(prop_bool(v)?),
                "mknod" => f.mknod = Some(prop_bool(v)?),
                "mount" => f.mount = Some(FsTypes::parse_str(v)?),
                "nesting" => f.nesting = Some(prop_bool(v)?),
                _ => f.force_rw_sys = Some(prop_bool(v)?),
            }
        }
        Ok(f)
    }
    fn render(&self) -> String {
        let mut rest = Vec::new();
        push_bool(&mut rest, "fuse", self.fuse);
        push_bool(&mut rest, "keyctl", self.keyctl);
        push_bool(&mut rest, "mknod", self.mknod);
        push(&mut rest, "mount", &self.mount);
        push_bool(&mut rest, "nesting", self.nesting);
        push_bool(&mut rest, "force_rw_sys", self.force_rw_sys);
        render_props(Vec::new(), rest)
    }
}

/// What backs a QEMU drive.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum DriveSource {
    /// `none`: an empty CD-ROM drive.
    Empty,
    /// `cdrom`: the host's physical drive.
    HostCdrom,
    Volume(VolumeId),
    /// Host block device passthrough.
    Path(AbsPath),
}

impl PveStr for DriveSource {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        match s {
            "none" => Ok(Self::Empty),
            "cdrom" => Ok(Self::HostCdrom),
            _ if s.starts_with('/') => AbsPath::parse_str(s).map(Self::Path),
            _ => VolumeId::parse_str(s).map(Self::Volume),
        }
    }
    fn render(&self) -> String {
        match self {
            Self::Empty => "none".into(),
            Self::HostCdrom => "cdrom".into(),
            Self::Volume(v) => v.render(),
            Self::Path(p) => p.render(),
        }
    }
}

/// QEMU `scsi[n]` / `virtio[n]` / `sata[n]` / `ide[n]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Drive {
    pub file: DriveSource,
    pub media: Option<Media>,
    pub size: Option<Size>,
    pub discard: Option<Discard>,
    pub backup: Option<bool>,
    pub iothread: Option<bool>,
    pub replicate: Option<bool>,
    pub ro: Option<bool>,
    pub ssd: Option<bool>,
    /// Remaining allowlisted drive options, each a [`Token`].
    pub other: BTreeMap<String, Token>,
}

const DRIVE_KEYS: &[&str] = &[
    "file",
    "media",
    "size",
    "discard",
    "backup",
    "iothread",
    "replicate",
    "ro",
    "ssd",
    "aio",
    "bps",
    "bps_max_length",
    "bps_rd",
    "bps_rd_max_length",
    "bps_wr",
    "bps_wr_max_length",
    "cache",
    "cyls",
    "detect_zeroes",
    "format",
    "heads",
    "import-from",
    "iops",
    "iops_max",
    "iops_max_length",
    "iops_rd",
    "iops_rd_max",
    "iops_rd_max_length",
    "iops_wr",
    "iops_wr_max",
    "iops_wr_max_length",
    "mbps",
    "mbps_max",
    "mbps_rd",
    "mbps_rd_max",
    "mbps_wr",
    "mbps_wr_max",
    "model",
    "product",
    "queues",
    "rerror",
    "scsiblock",
    "secs",
    "serial",
    "shared",
    "snapshot",
    "trans",
    "vendor",
    "werror",
    "wwn",
];

impl PveStr for Drive {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let mut file = None;
        let mut d = Self {
            file: DriveSource::Empty,
            media: None,
            size: None,
            discard: None,
            backup: None,
            iothread: None,
            replicate: None,
            ro: None,
            ssd: None,
            other: BTreeMap::new(),
        };
        for (k, v) in split_props(s, Some("file"), DRIVE_KEYS)? {
            match k {
                "file" => file = Some(DriveSource::parse_str(v)?),
                "media" => d.media = Some(Media::parse_str(v)?),
                "size" => d.size = Some(Size::parse_str(v)?),
                "discard" => d.discard = Some(Discard::parse_str(v)?),
                "backup" => d.backup = Some(prop_bool(v)?),
                "iothread" => d.iothread = Some(prop_bool(v)?),
                "replicate" => d.replicate = Some(prop_bool(v)?),
                "ro" => d.ro = Some(prop_bool(v)?),
                "ssd" => d.ssd = Some(prop_bool(v)?),
                _ => {
                    d.other.insert(k.to_string(), Token::parse_str(v)?);
                }
            }
        }
        d.file = file.ok_or("drive has no file")?;
        Ok(d)
    }
    fn render(&self) -> String {
        let mut rest: Vec<_> = self
            .other
            .iter()
            .filter_map(|(k, v)| Some((*DRIVE_KEYS.iter().find(|d| *d == k)?, v.render())))
            .collect();
        push(&mut rest, "media", &self.media);
        push(&mut rest, "size", &self.size);
        push(&mut rest, "discard", &self.discard);
        push_bool(&mut rest, "backup", self.backup);
        push_bool(&mut rest, "iothread", self.iothread);
        push_bool(&mut rest, "replicate", self.replicate);
        push_bool(&mut rest, "ro", self.ro);
        push_bool(&mut rest, "ssd", self.ssd);
        render_props(vec![self.file.render()], rest)
    }
}

/// QEMU `net[n]`: `<model>=<mac>` or `model=<model>`, plus options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QemuNet {
    pub model: NicModel,
    pub macaddr: Option<Mac>,
    pub bridge: Option<Iface>,
    pub firewall: Option<bool>,
    pub link_down: Option<bool>,
    pub mtu: Option<u16>,
    pub queues: Option<u16>,
    pub rate: Option<Decimal>,
    pub tag: Option<u16>,
    pub trunks: Option<Trunks>,
}

const QEMU_NET_KEYS: &[&str] = &[
    "model",
    "macaddr",
    "bridge",
    "firewall",
    "link_down",
    "mtu",
    "queues",
    "rate",
    "tag",
    "trunks",
    "e1000",
    "e1000-82540em",
    "e1000-82544gc",
    "e1000-82545em",
    "e1000e",
    "i82551",
    "i82557b",
    "i82559er",
    "ne2k_isa",
    "ne2k_pci",
    "pcnet",
    "rtl8139",
    "virtio",
    "vmxnet3",
];

impl PveStr for QemuNet {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let mut model = None;
        let mut n = Self {
            model: NicModel::Virtio,
            macaddr: None,
            bridge: None,
            firewall: None,
            link_down: None,
            mtu: None,
            queues: None,
            rate: None,
            tag: None,
            trunks: None,
        };
        for (k, v) in split_props(s, None, QEMU_NET_KEYS)? {
            let set_model = |model: &mut Option<NicModel>, m| {
                model
                    .replace(m)
                    .is_none()
                    .then_some(())
                    .ok_or("NIC model given twice")
            };
            match k {
                "model" => set_model(&mut model, NicModel::parse_str(v)?)?,
                "macaddr" => n.macaddr = Some(Mac::parse_str(v)?),
                "bridge" => n.bridge = Some(Iface::parse_str(v)?),
                "firewall" => n.firewall = Some(prop_bool(v)?),
                "link_down" => n.link_down = Some(prop_bool(v)?),
                "mtu" => n.mtu = Some(parse_digits(v)?),
                "queues" => n.queues = Some(parse_digits(v)?),
                "rate" => n.rate = Some(Decimal::parse_str(v)?),
                "tag" => n.tag = Some(parse_digits(v)?),
                "trunks" => n.trunks = Some(Trunks::parse_str(v)?),
                _ => {
                    set_model(&mut model, NicModel::parse_str(k)?)?;
                    if n.macaddr.replace(Mac::parse_str(v)?).is_some() {
                        return Err("NIC MAC given twice");
                    }
                }
            }
        }
        n.model = model.ok_or("NIC has no model")?;
        Ok(n)
    }
    fn render(&self) -> String {
        let model = self.model.render();
        let leading = vec![match &self.macaddr {
            Some(mac) => format!("{model}={mac}"),
            None => format!("model={model}"),
        }];
        let mut rest = Vec::new();
        push(&mut rest, "bridge", &self.bridge);
        push_bool(&mut rest, "firewall", self.firewall);
        push_bool(&mut rest, "link_down", self.link_down);
        push(&mut rest, "mtu", &self.mtu);
        push(&mut rest, "queues", &self.queues);
        push(&mut rest, "rate", &self.rate);
        push(&mut rest, "tag", &self.tag);
        push(&mut rest, "trunks", &self.trunks);
        render_props(leading, rest)
    }
}

/// QEMU `agent`: `[enabled=]<bool>` plus options; PVE may send a bare int.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Agent {
    pub enabled: bool,
    pub freeze_fs: Option<bool>,
    pub freeze_fs_on_backup: Option<bool>,
    pub fstrim_cloned_disks: Option<bool>,
    pub kind: Option<AgentType>,
}

impl PveStr for Agent {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let keys = &[
            "enabled",
            "freeze-fs",
            "freeze-fs-on-backup",
            "fstrim_cloned_disks",
            "type",
        ];
        let mut enabled = None;
        let mut a = Self {
            enabled: false,
            freeze_fs: None,
            freeze_fs_on_backup: None,
            fstrim_cloned_disks: None,
            kind: None,
        };
        for (k, v) in split_props(s, Some("enabled"), keys)? {
            match k {
                "enabled" => enabled = Some(prop_bool(v)?),
                "freeze-fs" => a.freeze_fs = Some(prop_bool(v)?),
                "freeze-fs-on-backup" => a.freeze_fs_on_backup = Some(prop_bool(v)?),
                "fstrim_cloned_disks" => a.fstrim_cloned_disks = Some(prop_bool(v)?),
                _ => a.kind = Some(AgentType::parse_str(v)?),
            }
        }
        a.enabled = enabled.ok_or("agent has no enabled flag")?;
        Ok(a)
    }
    fn render(&self) -> String {
        let mut rest = Vec::new();
        push_bool(&mut rest, "freeze-fs", self.freeze_fs);
        push_bool(&mut rest, "freeze-fs-on-backup", self.freeze_fs_on_backup);
        push_bool(&mut rest, "fstrim_cloned_disks", self.fstrim_cloned_disks);
        push(&mut rest, "type", &self.kind);
        render_props(vec![render_bool(self.enabled)], rest)
    }
}

/// QEMU `memory`: `[current=]<MiB>`; older PVE sends a bare int.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct QemuMemory {
    pub current: u64,
}

impl PveStr for QemuMemory {
    fn parse_str(s: &str) -> Result<Self, Invalid> {
        let pairs = split_props(s, Some("current"), &["current"])?;
        Ok(Self {
            current: parse_digits(pairs[0].1)?,
        })
    }
    fn render(&self) -> String {
        self.current.to_string()
    }
}

json_via_str!(QemuMemory, Agent);
json_via_prop!(MountPoint, LxcNet, Features, Drive, QemuNet);

/// LXC `lxc`: raw `lxc.*` config lines as `[key, value]` pairs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct LxcRaw(pub Vec<(LxcRawKey, Text)>);

validated_str!(
    /// `^lxc\.[a-z0-9._-]+$`
    LxcRawKey,
    |s| {
        let ok = s.len() <= 128
            && s.strip_prefix("lxc.").is_some_and(|r| {
                !r.is_empty()
                    && all_bytes(r, |b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || matches!(b, b'.' | b'_' | b'-')
                    })
            });
        if !ok {
            return Err("raw lxc key must match lxc.[a-z0-9._-]+");
        }
        Ok(())
    }
);

fn string_pairs(v: &Value) -> Result<Vec<(&str, &str)>, Invalid> {
    v.as_array()
        .ok_or("expected an array of pairs")?
        .iter()
        .map(|p| match p.as_array().map(Vec::as_slice) {
            Some([Value::String(k), Value::String(v)]) => Ok((k.as_str(), v.as_str())),
            _ => Err("expected a [key, value] string pair"),
        })
        .collect()
}

fn pairs_json<K: fmt::Display>(pairs: &[(K, Text)]) -> Value {
    pairs
        .iter()
        .map(|(k, v)| Value::from(vec![k.to_string(), v.to_string()]))
        .collect()
}

impl PveValue for LxcRaw {
    fn from_json(v: &Value) -> Result<Self, Invalid> {
        string_pairs(v)?
            .into_iter()
            .map(|(k, v)| Ok((LxcRawKey::parse_str(k)?, Text::parse_str(v)?)))
            .collect::<Result<_, _>>()
            .map(Self)
    }
    fn to_json(&self) -> Value {
        pairs_json(&self.0)
    }
}

// ── Unknown keys ───────────────────────────────────────────────────────────

/// Value of a key the schema does not know. A closed set: nothing nests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub enum ExtraValue {
    Str(Text),
    Int(i64),
    Bool(bool),
    Pairs(Vec<(Text, Text)>),
}

impl PveValue for ExtraValue {
    fn from_json(v: &Value) -> Result<Self, Invalid> {
        match v {
            Value::String(s) => Text::parse_str(s).map(Self::Str),
            Value::Bool(b) => Ok(Self::Bool(*b)),
            Value::Number(n) => n
                .as_i64()
                .map(Self::Int)
                .ok_or("unknown key holds a non-integer number"),
            Value::Array(_) => string_pairs(v)?
                .into_iter()
                .map(|(k, v)| Ok((Text::parse_str(k)?, Text::parse_str(v)?)))
                .collect::<Result<_, _>>()
                .map(Self::Pairs),
            _ => Err("unknown key holds a nested value"),
        }
    }
    fn to_json(&self) -> Value {
        match self {
            Self::Str(s) => Value::String(s.render()),
            Self::Int(i) => Value::from(*i),
            Self::Bool(b) => Value::Bool(*b),
            Self::Pairs(p) => pairs_json(p),
        }
    }
}

/// Keys outside the schema, name-validated (`^[a-z][a-z0-9_-]{0,63}$`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
pub struct Extra(BTreeMap<String, ExtraValue>);

impl Extra {
    pub fn get(&self, key: &str) -> Option<&ExtraValue> {
        self.0.get(key)
    }

    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.0.keys().map(String::as_str)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Keep `key` if its name and value pass; otherwise the escaped key to
    /// record as dropped.
    fn absorb(&mut self, ctx: &str, key: &str, value: &Value) -> Result<(), String> {
        if !is_prop_key(key) {
            let shown = format!("{key:?}");
            log_limited(ctx, &shown, |k, n| {
                tracing::debug!(
                    ctx,
                    key = k,
                    refusals = n,
                    "proxmox config: dropped a key with an invalid name"
                )
            });
            return Err(shown);
        }
        match ExtraValue::from_json(value) {
            Ok(v) => {
                log_limited(ctx, key, |k, n| {
                    tracing::debug!(
                        ctx,
                        key = k,
                        refusals = n,
                        "proxmox config: unknown key kept as extra"
                    )
                });
                self.0.insert(key.to_string(), v);
                Ok(())
            }
            Err(why) => {
                log_limited(ctx, key, |k, n| {
                    tracing::debug!(
                        ctx,
                        key = k,
                        reason = why,
                        refusals = n,
                        "proxmox config: dropped unknown key"
                    )
                });
                Err(key.to_string())
            }
        }
    }
}

/// Every config value refused or dropped since start. Never rate-limited, so a
/// flood of distinct keys shows up here even while log lines are deduplicated.
pub static CONFIG_REFUSALS: AtomicU64 = AtomicU64::new(0);

const LOG_WINDOW: Duration = Duration::from_secs(3600);
const LOG_TABLE_MAX: usize = 4096;

/// Count the event and run `log` unless the same `(ctx, key)` was logged within
/// [`LOG_WINDOW`]. A full table is pruned of expired entries; if it is still
/// full the line is logged anyway, so filling the table cannot silence it.
fn log_limited(ctx: &str, key: &str, log: impl FnOnce(&str, u64)) {
    let total = CONFIG_REFUSALS.fetch_add(1, Ordering::Relaxed) + 1;
    static SEEN: OnceLock<Mutex<HashMap<(String, String), Instant>>> = OnceLock::new();
    let mut seen = SEEN
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    let id = (ctx.to_string(), key.to_string());
    if seen
        .get(&id)
        .is_some_and(|at| now.duration_since(*at) < LOG_WINDOW)
    {
        return;
    }
    if seen.len() >= LOG_TABLE_MAX {
        seen.retain(|_, at| now.duration_since(*at) < LOG_WINDOW);
    }
    if seen.len() < LOG_TABLE_MAX {
        seen.insert(id, now);
    }
    log(key, total);
}

/// `prefix<n>` with a canonical decimal `n < max`.
fn index_of(key: &str, prefix: &str, max: u16) -> Option<u16> {
    let n = key.strip_prefix(prefix)?;
    if n.is_empty() || (n.len() > 1 && n.starts_with('0')) || !n.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    n.parse().ok().filter(|i| *i < max)
}

// ── Configs ────────────────────────────────────────────────────────────────

macro_rules! guest_config {
    (
        $(#[$m:meta])* $name:ident / $model:ident {
            $($key:literal => $field:ident : $ty:ty,)*
        }
        indexed {
            $($ikey:literal < $max:expr => $ifield:ident : $ity:ty,)*
        }
    ) => {
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq)]
        pub struct $name {
            $(pub $field: Option<$ty>,)*
            $(pub $ifield: BTreeMap<u16, $ity>,)*
            pub extra: Extra,
            /// Known keys whose value failed validation; the value is dropped.
            pub rejected: BTreeMap<String, Invalid>,
            /// Unknown keys that could not be kept in `extra` (bad name or a
            /// value outside [`ExtraValue`]); names are escaped.
            pub dropped: BTreeSet<String>,
        }

        impl $name {
            pub fn from_map(map: &Map<String, Value>) -> Self {
                Self::from_map_ctx("", map)
            }

            /// `ctx` (a vmid, an endpoint) scopes the rate-limited logging.
            pub fn from_map_ctx(ctx: &str, map: &Map<String, Value>) -> Self {
                let mut out = Self::default();
                for (key, value) in map {
                    if value.is_null() {
                        continue;
                    }
                    match key.as_str() {
                        $($key => match <$ty as PveValue>::from_json(value) {
                            Ok(v) => out.$field = Some(v),
                            Err(why) => out.reject(ctx, key, why),
                        },)*
                        _ => {
                            $(if let Some(i) = index_of(key, $ikey, $max) {
                                match <$ity as PveValue>::from_json(value) {
                                    Ok(v) => {
                                        out.$ifield.insert(i, v);
                                    }
                                    Err(why) => out.reject(ctx, key, why),
                                }
                                continue;
                            })*
                            if let Err(name) = out.extra.absorb(ctx, key, value) {
                                out.dropped.insert(name);
                            }
                        }
                    }
                }
                out
            }

            fn reject(&mut self, ctx: &str, key: &str, why: Invalid) {
                log_limited(ctx, key, |k, n| {
                    tracing::warn!(ctx, key = k, reason = why, refusals = n, "proxmox config: dropped a value that failed validation")
                });
                self.rejected.insert(key.to_string(), why);
            }

            /// Whether every key was typed and kept: nothing rejected, dropped
            /// or parked in `extra`.
            pub fn is_fully_typed(&self) -> bool {
                self.rejected.is_empty() && self.dropped.is_empty() && self.extra.is_empty()
            }

            /// Refuse a config that is not fully typed, naming the keys: a key
            /// dropped from both a plan and its read-back would compare equal.
            pub fn require_fully_typed(&self, what: &str) -> anyhow::Result<()> {
                if self.is_fully_typed() {
                    return Ok(());
                }
                let bad: Vec<&str> = self
                    .rejected
                    .keys()
                    .chain(self.dropped.iter())
                    .chain(self.extra.0.keys())
                    .map(String::as_str)
                    .collect();
                anyhow::bail!("{what} config keys are not fully typed ({}); refusing to plan from them", bad.join(", "))
            }

            /// The PVE wire shape; `rejected` values are gone and not re-emitted.
            pub fn to_map(&self) -> Map<String, Value> {
                let mut map = Map::new();
                $(if let Some(v) = &self.$field {
                    map.insert($key.to_string(), v.to_json());
                })*
                $(for (i, v) in &self.$ifield {
                    map.insert(format!("{}{i}", $ikey), v.to_json());
                })*
                for (k, v) in &self.extra.0 {
                    map.insert(k.clone(), v.to_json());
                }
                map
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                Map::deserialize(d).map(|m| Self::from_map(&m))
            }
        }

        /// The typed model of [`
        #[doc = stringify!($name)]
        /// `]: every known key with its typed value, indexed keys by index,
        /// unknown keys as `extra`, and the names of keys that failed validation.
        #[derive(Debug, Clone, Serialize, Deserialize, schemars::JsonSchema)]
        pub struct $model {
            $(#[serde(rename = $key, default, skip_serializing_if = "Option::is_none")]
            pub $field: Option<$ty>,)*
            $(#[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
            pub $ifield: BTreeMap<u16, $ity>,)*
            #[serde(default, skip_serializing_if = "Extra::is_empty")]
            pub extra: Extra,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            pub unvalidated: Vec<String>,
        }

        impl $name {
            pub fn model(&self) -> $model {
                $model {
                    $($field: self.$field.clone(),)*
                    $($ifield: self.$ifield.clone(),)*
                    extra: self.extra.clone(),
                    unvalidated: self
                        .rejected
                        .keys()
                        .cloned()
                        .chain(self.dropped.iter().cloned())
                        .collect(),
                }
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                self.to_map().serialize(s)
            }
        }
    };
}

const MAX_LXC_MP: u16 = 256;
const MAX_SCSI: u16 = 31;
const MAX_VIRTIO: u16 = 16;
const MAX_SATA: u16 = 6;
const MAX_IDE: u16 = 4;

guest_config!(
    /// `GET /nodes/{node}/lxc/{vmid}/config`.
    LxcConfig / LxcConfigModel {
        "arch" => arch: LxcArch,
        "cmode" => cmode: Cmode,
        "console" => console: bool,
        "cores" => cores: u64,
        "cpulimit" => cpulimit: f64,
        "cpuunits" => cpuunits: u64,
        "debug" => debug: bool,
        "description" => description: Description,
        "digest" => digest: Digest,
        "entrypoint" => entrypoint: Text,
        "env" => env: Text,
        "features" => features: Features,
        "hookscript" => hookscript: VolumeId,
        "hostname" => hostname: DnsName,
        "lock" => lock: LxcLock,
        "lxc" => lxc: LxcRaw,
        "memory" => memory: u64,
        "nameserver" => nameserver: Text,
        "onboot" => onboot: bool,
        "ostype" => ostype: LxcOsType,
        "protection" => protection: bool,
        "rootfs" => rootfs: MountPoint,
        "searchdomain" => searchdomain: Text,
        "startup" => startup: PropText,
        "swap" => swap: u64,
        "tags" => tags: Text,
        "template" => template: bool,
        "timezone" => timezone: Timezone,
        "tty" => tty: u64,
        "unprivileged" => unprivileged: bool,
    }
    indexed {
        "dev" < 256 => dev: PropText,
        "mp" < MAX_LXC_MP => mp: MountPoint,
        "net" < 32 => net: LxcNet,
        "unused" < 256 => unused: VolumeId,
    }
);

guest_config!(
    /// `GET /nodes/{node}/qemu/{vmid}/config`.
    QemuConfig / QemuConfigModel {
        "acpi" => acpi: bool,
        "affinity" => affinity: PropText,
        "agent" => agent: Agent,
        "allow-ksm" => allow_ksm: bool,
        "amd-sev" => amd_sev: PropText,
        "arch" => arch: QemuArch,
        "args" => args: Text,
        "audio0" => audio0: PropText,
        "autostart" => autostart: bool,
        "balloon" => balloon: u64,
        "bios" => bios: Bios,
        "boot" => boot: PropText,
        "bootdisk" => bootdisk: PropText,
        "cdrom" => cdrom: PropText,
        "cicustom" => cicustom: PropText,
        "cipassword" => cipassword: Secret,
        "citype" => citype: CiType,
        "ciupgrade" => ciupgrade: bool,
        "ciuser" => ciuser: Secret,
        "cores" => cores: u64,
        "cpu" => cpu: PropText,
        "cpulimit" => cpulimit: f64,
        "cpuunits" => cpuunits: u64,
        "description" => description: Description,
        "digest" => digest: Digest,
        "efidisk0" => efidisk0: PropText,
        "freeze" => freeze: bool,
        "hookscript" => hookscript: VolumeId,
        "hotplug" => hotplug: PropText,
        "hugepages" => hugepages: Hugepages,
        "intel-tdx" => intel_tdx: PropText,
        "ivshmem" => ivshmem: PropText,
        "keephugepages" => keephugepages: bool,
        "keyboard" => keyboard: Keyboard,
        "kvm" => kvm: bool,
        "localtime" => localtime: bool,
        "lock" => lock: QemuLock,
        "machine" => machine: PropText,
        "memory" => memory: QemuMemory,
        "meta" => meta: PropText,
        "migrate_downtime" => migrate_downtime: f64,
        "migrate_speed" => migrate_speed: u64,
        "name" => name: DnsName,
        "nameserver" => nameserver: Text,
        "numa" => numa: bool,
        "onboot" => onboot: bool,
        "ostype" => ostype: QemuOsType,
        "parent" => parent: PropText,
        "protection" => protection: bool,
        "reboot" => reboot: bool,
        "rng0" => rng0: PropText,
        "running-nets-host-mtu" => running_nets_host_mtu: PropText,
        "runningcpu" => runningcpu: PropText,
        "runningmachine" => runningmachine: PropText,
        "scsihw" => scsihw: ScsiHw,
        "searchdomain" => searchdomain: Text,
        "shares" => shares: u64,
        "smbios1" => smbios1: Text,
        "smp" => smp: u64,
        "snaptime" => snaptime: u64,
        "sockets" => sockets: u64,
        "spice_enhancements" => spice_enhancements: PropText,
        "sshkeys" => sshkeys: Secret,
        "startdate" => startdate: Text,
        "startup" => startup: PropText,
        "tablet" => tablet: bool,
        "tags" => tags: Text,
        "tdf" => tdf: bool,
        "template" => template: bool,
        "tpmstate0" => tpmstate0: PropText,
        "vcpus" => vcpus: u64,
        "vga" => vga: PropText,
        "vmgenid" => vmgenid: PropText,
        "vmstate" => vmstate: VolumeId,
        "vmstatestorage" => vmstatestorage: StorageId,
        "watchdog" => watchdog: PropText,
    }
    indexed {
        "hostpci" < 16 => hostpci: PropText,
        "ide" < MAX_IDE => ide: Drive,
        "ipconfig" < 32 => ipconfig: PropText,
        "net" < 32 => net: QemuNet,
        "numa" < 8 => numa_node: PropText,
        "parallel" < 3 => parallel: PropText,
        "sata" < MAX_SATA => sata: Drive,
        "scsi" < MAX_SCSI => scsi: Drive,
        "serial" < 4 => serial: PropText,
        "unused" < 256 => unused: VolumeId,
        "usb" < 14 => usb: PropText,
        "virtio" < MAX_VIRTIO => virtio: Drive,
        "virtiofs" < 10 => virtiofs: PropText,
    }
);

// ── Kind-agnostic view ─────────────────────────────────────────────────────

/// A storage-capable guest disk key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DiskKey {
    Rootfs,
    Mp(u16),
    Scsi(u16),
    Virtio(u16),
    Sata(u16),
    Ide(u16),
}

impl DiskKey {
    pub fn parse(kind: GuestKind, key: &str) -> Option<Self> {
        match kind {
            GuestKind::Lxc if key == "rootfs" => Some(Self::Rootfs),
            GuestKind::Lxc => index_of(key, "mp", MAX_LXC_MP).map(Self::Mp),
            GuestKind::Qemu => index_of(key, "scsi", MAX_SCSI)
                .map(Self::Scsi)
                .or_else(|| index_of(key, "virtio", MAX_VIRTIO).map(Self::Virtio))
                .or_else(|| index_of(key, "sata", MAX_SATA).map(Self::Sata))
                .or_else(|| index_of(key, "ide", MAX_IDE).map(Self::Ide)),
        }
    }
}

impl fmt::Display for DiskKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rootfs => f.write_str("rootfs"),
            Self::Mp(i) => write!(f, "mp{i}"),
            Self::Scsi(i) => write!(f, "scsi{i}"),
            Self::Virtio(i) => write!(f, "virtio{i}"),
            Self::Sata(i) => write!(f, "sata{i}"),
            Self::Ide(i) => write!(f, "ide{i}"),
        }
    }
}

/// A guest disk value, typed per kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Disk {
    Mount(MountPoint),
    Drive(Drive),
}

impl Disk {
    pub fn parse(kind: GuestKind, value: &str) -> Result<Self, Invalid> {
        match kind {
            GuestKind::Lxc => MountPoint::parse_str(value).map(Self::Mount),
            GuestKind::Qemu => Drive::parse_str(value).map(Self::Drive),
        }
    }

    /// The storage volume, or `None` for bind mounts, passthrough, CD-ROMs and
    /// empty drives.
    pub fn volume(&self) -> Option<&VolumeId> {
        match self {
            Self::Mount(MountPoint {
                volume: MountSource::Volume(v),
                ..
            }) => Some(v),
            Self::Drive(d) if d.media == Some(Media::Cdrom) => None,
            Self::Drive(Drive {
                file: DriveSource::Volume(v),
                ..
            }) => Some(v),
            _ => None,
        }
    }

    pub fn has_discard(&self) -> bool {
        match self {
            Self::Mount(m) => m
                .mountoptions
                .as_ref()
                .is_some_and(|o| o.0.contains(&MountOption::Discard)),
            Self::Drive(d) => d.discard == Some(Discard::On),
        }
    }

    /// LXC: `discard` added to `mountoptions`. QEMU: `discard=on`.
    pub fn with_discard(&self) -> Self {
        let mut out = self.clone();
        match &mut out {
            Self::Mount(m) => {
                let opts = m.mountoptions.get_or_insert_with(MountOptions::default);
                if !opts.0.contains(&MountOption::Discard) {
                    opts.0.push(MountOption::Discard);
                }
            }
            Self::Drive(d) => d.discard = Some(Discard::On),
        }
        out
    }

    pub fn render(&self) -> String {
        match self {
            Self::Mount(m) => m.render(),
            Self::Drive(d) => d.render(),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum GuestConfig {
    Lxc(Box<LxcConfig>),
    Qemu(Box<QemuConfig>),
}

impl GuestConfig {
    pub fn from_map(kind: GuestKind, map: &Map<String, Value>) -> Self {
        Self::from_map_ctx(kind, "", map)
    }

    pub fn from_map_ctx(kind: GuestKind, ctx: &str, map: &Map<String, Value>) -> Self {
        match kind {
            GuestKind::Lxc => Self::Lxc(Box::new(LxcConfig::from_map_ctx(ctx, map))),
            GuestKind::Qemu => Self::Qemu(Box::new(QemuConfig::from_map_ctx(ctx, map))),
        }
    }

    /// Read a guest's config through the typed API op.
    pub fn fetch(kind: GuestKind, endpoint: &str, node: &str, vmid: u64) -> anyhow::Result<Self> {
        let op = crate::backup::config_op(kind, "get");
        let args = serde_json::json!({ "node": node, "vmid": vmid });
        let ctx = format!("{endpoint}/{vmid}");
        let map = match plugin_toolkit::api::call::<Value>(op, endpoint, args)? {
            Value::Object(map) => map,
            Value::Null => Map::new(),
            _ => {
                tracing::warn!(
                    ctx,
                    "proxmox config: reply is not an object; treated as empty"
                );
                Map::new()
            }
        };
        Ok(Self::from_map_ctx(kind, &ctx, &map))
    }

    pub fn require_fully_typed(&self, what: &str) -> anyhow::Result<()> {
        match self {
            Self::Lxc(c) => c.require_fully_typed(what),
            Self::Qemu(c) => c.require_fully_typed(what),
        }
    }

    /// Whether every key was typed and kept.
    pub fn is_fully_typed(&self) -> bool {
        match self {
            Self::Lxc(c) => c.is_fully_typed(),
            Self::Qemu(c) => c.is_fully_typed(),
        }
    }

    pub fn extra(&self) -> &Extra {
        match self {
            Self::Lxc(c) => &c.extra,
            Self::Qemu(c) => &c.extra,
        }
    }

    /// Unknown keys that could not be kept, escaped.
    pub fn dropped(&self) -> Vec<&str> {
        match self {
            Self::Lxc(c) => &c.dropped,
            Self::Qemu(c) => &c.dropped,
        }
        .iter()
        .map(String::as_str)
        .collect()
    }

    pub fn kind(&self) -> GuestKind {
        match self {
            Self::Lxc(_) => GuestKind::Lxc,
            Self::Qemu(_) => GuestKind::Qemu,
        }
    }

    pub fn digest(&self) -> Option<&Digest> {
        match self {
            Self::Lxc(c) => c.digest.as_ref(),
            Self::Qemu(c) => c.digest.as_ref(),
        }
    }

    pub fn is_template(&self) -> bool {
        match self {
            Self::Lxc(c) => c.template,
            Self::Qemu(c) => c.template,
        }
        .unwrap_or(false)
    }

    /// Why `key`'s value was dropped at parse time, if it was.
    pub fn rejection(&self, key: &str) -> Option<Invalid> {
        match self {
            Self::Lxc(c) => c.rejected.get(key),
            Self::Qemu(c) => c.rejected.get(key),
        }
        .copied()
    }

    /// Every NIC MAC, lowercased, in `net[n]` order.
    pub fn macs(&self) -> Vec<String> {
        let lower = |m: &Mac| m.as_str().to_ascii_lowercase();
        match self {
            Self::Lxc(c) => c
                .net
                .values()
                .filter_map(|n| n.hwaddr.as_ref())
                .map(lower)
                .collect(),
            Self::Qemu(c) => c
                .net
                .values()
                .filter_map(|n| n.macaddr.as_ref())
                .map(lower)
                .collect(),
        }
    }

    pub fn disk(&self, key: DiskKey) -> Option<Disk> {
        let mount = |m: Option<&MountPoint>| m.cloned().map(Disk::Mount);
        let drive = |d: Option<&Drive>| d.cloned().map(Disk::Drive);
        match (self, key) {
            (Self::Lxc(c), DiskKey::Rootfs) => mount(c.rootfs.as_ref()),
            (Self::Lxc(c), DiskKey::Mp(i)) => mount(c.mp.get(&i)),
            (Self::Qemu(c), DiskKey::Scsi(i)) => drive(c.scsi.get(&i)),
            (Self::Qemu(c), DiskKey::Virtio(i)) => drive(c.virtio.get(&i)),
            (Self::Qemu(c), DiskKey::Sata(i)) => drive(c.sata.get(&i)),
            (Self::Qemu(c), DiskKey::Ide(i)) => drive(c.ide.get(&i)),
            _ => None,
        }
    }

    pub fn disks(&self) -> Vec<(DiskKey, Disk)> {
        let keys: Vec<DiskKey> = match self {
            Self::Lxc(c) => c
                .rootfs
                .iter()
                .map(|_| DiskKey::Rootfs)
                .chain(c.mp.keys().map(|i| DiskKey::Mp(*i)))
                .collect(),
            Self::Qemu(c) => c
                .scsi
                .keys()
                .map(|i| DiskKey::Scsi(*i))
                .chain(c.virtio.keys().map(|i| DiskKey::Virtio(*i)))
                .chain(c.sata.keys().map(|i| DiskKey::Sata(*i)))
                .chain(c.ide.keys().map(|i| DiskKey::Ide(*i)))
                .collect(),
        };
        keys.into_iter()
            .filter_map(|k| Some((k, self.disk(k)?)))
            .collect()
    }

    /// Keys whose value failed validation, in key order.
    pub fn rejected_keys(&self) -> Vec<&str> {
        match self {
            Self::Lxc(c) => c.rejected.keys(),
            Self::Qemu(c) => c.rejected.keys(),
        }
        .map(String::as_str)
        .collect()
    }

    /// The PVE wire shape of every validated key.
    pub fn to_map(&self) -> Map<String, Value> {
        match self {
            Self::Lxc(c) => c.to_map(),
            Self::Qemu(c) => c.to_map(),
        }
    }

    /// `hostname` (LXC) or `name` (QEMU).
    pub fn name(&self) -> Option<&str> {
        match self {
            Self::Lxc(c) => c.hostname.as_ref(),
            Self::Qemu(c) => c.name.as_ref(),
        }
        .map(DnsName::as_str)
    }

    pub fn tags(&self) -> Option<&str> {
        match self {
            Self::Lxc(c) => c.tags.as_ref(),
            Self::Qemu(c) => c.tags.as_ref(),
        }
        .map(Text::as_str)
    }

    pub fn description(&self) -> Option<&str> {
        match self {
            Self::Lxc(c) => c.description.as_ref(),
            Self::Qemu(c) => c.description.as_ref(),
        }
        .map(Description::as_str)
    }
}

/// `tags` as PVE stores them: `;`-joined, each `^[A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}$`.
pub fn tag_list(tags: &[String]) -> Result<String, Invalid> {
    for t in tags {
        let ok = (1..=64).contains(&t.len())
            && (t.as_bytes()[0].is_ascii_alphanumeric() || t.starts_with('_'))
            && all_bytes(t, |b| {
                b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-')
            });
        if !ok {
            return Err("tag must match [A-Za-z0-9_][A-Za-z0-9_+.-]{0,63}");
        }
    }
    Ok(tags.join(";"))
}

/// A `net[n]` value (LXC or QEMU) re-rendered without its MAC so PVE assigns
/// a new one; `None` when it is neither NIC shape.
pub fn without_mac(value: &str) -> Option<String> {
    if let Ok(mut n) = LxcNet::parse_str(value) {
        n.hwaddr = None;
        return Some(n.render());
    }
    let mut n = QemuNet::parse_str(value).ok()?;
    n.macaddr = None;
    Some(n.render())
}

// ── Writing captured config back ───────────────────────────────────────────

/// PUT parameters that act instead of set (`delete=unused0` destroys a disk).
/// Never sent from captured data.
pub const CONTROL_KEYS: &[&str] = &["delete", "force", "revert", "skiplock", "background_delay"];

/// Settings that reach outside the guest. A PUT of captured config refuses each
/// one unless the caller lists it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Privileged {
    Hookscript,
    Args,
    Hostpci,
    Usb,
    Serial,
    Parallel,
    Dev,
    Cicustom,
    FeatureKeyctl,
    FeatureMknod,
    FeatureMount,
}

impl Privileged {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hookscript => "hookscript",
            Self::Args => "args",
            Self::Hostpci => "hostpci",
            Self::Usb => "usb",
            Self::Serial => "serial",
            Self::Parallel => "parallel",
            Self::Dev => "dev",
            Self::Cicustom => "cicustom",
            Self::FeatureKeyctl => "feature-keyctl",
            Self::FeatureMknod => "feature-mknod",
            Self::FeatureMount => "feature-mount",
        }
    }
}

/// How a captured key is treated when written to a guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyClass {
    Control,
    /// Per-instance or runtime state: left out, with why.
    Omit(&'static str),
    /// PVE returns it masked; writing it back would set the mask as the value.
    ResetRequired,
    Privileged(Privileged),
    Plain,
}

pub fn classify_key(key: &str) -> KeyClass {
    let indexed = |p: &str| index_of(key, p, u16::MAX).is_some();
    match key {
        k if CONTROL_KEYS.contains(&k) => KeyClass::Control,
        "digest" | "meta" | "lock" => KeyClass::Omit("per-write state"),
        "parent" | "snaptime" | "vmstate" => KeyClass::Omit("snapshot state"),
        "runningcpu" | "runningmachine" | "running-nets-host-mtu" => {
            KeyClass::Omit("runtime state")
        }
        "lxc" => KeyClass::Omit("raw lxc keys cannot be written through the API"),
        "cipassword" => KeyClass::ResetRequired,
        "hookscript" => KeyClass::Privileged(Privileged::Hookscript),
        "args" => KeyClass::Privileged(Privileged::Args),
        "cicustom" => KeyClass::Privileged(Privileged::Cicustom),
        _ if indexed("unused") => KeyClass::Omit("detached volume"),
        _ if indexed("hostpci") => KeyClass::Privileged(Privileged::Hostpci),
        _ if indexed("usb") => KeyClass::Privileged(Privileged::Usb),
        _ if indexed("serial") => KeyClass::Privileged(Privileged::Serial),
        _ if indexed("parallel") => KeyClass::Privileged(Privileged::Parallel),
        _ if indexed("dev") => KeyClass::Privileged(Privileged::Dev),
        _ => KeyClass::Plain,
    }
}

/// Whether `vol` belongs to guest `vmid`: its volume is `vm-`, `base-` or
/// `subvol-<vmid>-…`, either bare or under a `<vmid>/` or linked-clone
/// `base-…/` directory.
pub fn owned_by(vol: &VolumeId, vmid: u64) -> bool {
    let own = |name: &str| {
        ["vm", "base", "subvol"]
            .iter()
            .any(|p| name.starts_with(&format!("{p}-{vmid}-")))
    };
    match vol.volname.split('/').collect::<Vec<_>>().as_slice() {
        [name] => own(name),
        [dir, name] => own(name) && (*dir == vmid.to_string() || dir.starts_with("base-")),
        _ => false,
    }
}

/// An ISO attached as a CD-ROM: shared content, not a guest-owned volume.
fn is_shared_iso(d: &Drive) -> bool {
    d.media == Some(Media::Cdrom)
        && matches!(&d.file, DriveSource::Volume(v) if v.volname.starts_with("iso/"))
}

/// What a PUT of captured config sends, and what it leaves for the operator.
#[derive(Debug, Default, PartialEq)]
pub struct PutPlan {
    pub body: Map<String, Value>,
    /// Keys left out on purpose, with why.
    pub omitted: Vec<(String, &'static str)>,
    /// Credentials PVE returns masked; they must be set again by hand.
    pub reset_required: Vec<String>,
}

/// Every refusal of `cfg` as a write to guest `vmid`, collected so the
/// operator sees all of them at once.
fn put_refusals(cfg: &GuestConfig, vmid: u64, opt_in: &[Privileged]) -> Vec<String> {
    let mut out = Vec::new();
    let rejected = cfg.rejected_keys();
    if !rejected.is_empty() {
        out.push(format!("keys failed validation: {}", rejected.join(", ")));
    }
    let dropped = cfg.dropped();
    if !dropped.is_empty() {
        out.push(format!(
            "unknown keys could not be kept: {}",
            dropped.join(", ")
        ));
    }
    let extra: Vec<&str> = cfg.extra().keys().collect();
    if !extra.is_empty() {
        out.push(format!(
            "unknown keys are never written: {}",
            extra.join(", ")
        ));
    }
    let mut missing = Vec::new();
    let mut need = |p: Privileged, what: String| {
        if !opt_in.contains(&p) {
            missing.push(format!("{what} needs the '{}' opt-in", p.as_str()));
        }
    };
    let foreign = |key: String, vol: &VolumeId| {
        (!owned_by(vol, vmid))
            .then(|| format!("{key} volume {vol} does not belong to guest {vmid}"))
    };
    let mut volumes = Vec::new();
    match cfg {
        GuestConfig::Lxc(c) => {
            let mounts = c.rootfs.iter().map(|m| ("rootfs".to_string(), m));
            for (key, m) in mounts.chain(c.mp.iter().map(|(i, m)| (format!("mp{i}"), m))) {
                match &m.volume {
                    MountSource::Volume(v) => volumes.extend(foreign(key, v)),
                    MountSource::Path(p) => volumes.push(format!(
                        "{key} binds host path {p}; host-path binds are set with \
                         proxmox.guest.mount, which checks the endpoint's bind roots"
                    )),
                }
            }
            if let Some(f) = &c.features {
                if f.keyctl == Some(true) {
                    need(Privileged::FeatureKeyctl, "features keyctl=1".into());
                }
                if f.mknod == Some(true) {
                    need(Privileged::FeatureMknod, "features mknod=1".into());
                }
                if f.mount.is_some() {
                    need(Privileged::FeatureMount, "features mount=".into());
                }
            }
        }
        GuestConfig::Qemu(c) => {
            let drives = [
                ("scsi", &c.scsi),
                ("virtio", &c.virtio),
                ("sata", &c.sata),
                ("ide", &c.ide),
            ];
            for (prefix, map) in drives {
                for (i, d) in map {
                    let key = format!("{prefix}{i}");
                    match &d.file {
                        DriveSource::Volume(v) if !is_shared_iso(d) => {
                            volumes.extend(foreign(key, v))
                        }
                        DriveSource::Path(p) => {
                            volumes.push(format!("{key} passes through host device {p}"))
                        }
                        DriveSource::HostCdrom => {
                            volumes.push(format!("{key} passes through the host CD-ROM"))
                        }
                        _ => {}
                    }
                }
            }
            for (key, v) in [("efidisk0", &c.efidisk0), ("tpmstate0", &c.tpmstate0)] {
                let first = v
                    .as_ref()
                    .and_then(|p| p.0.split(',').next().map(str::to_string));
                if let Some(first) = first {
                    match VolumeId::parse_str(first.strip_prefix("file=").unwrap_or(&first)) {
                        Ok(vol) => volumes.extend(foreign(key.to_string(), &vol)),
                        Err(why) => volumes.push(format!("{key}: {why}")),
                    }
                }
            }
        }
    }
    for (key, _) in cfg.to_map() {
        match classify_key(&key) {
            KeyClass::Control => volumes.push(format!("'{key}' is a PUT control parameter")),
            KeyClass::Privileged(p) => need(p, format!("'{key}'")),
            _ => {}
        }
    }
    out.extend(missing);
    out.extend(volumes);
    out
}

/// The PUT body for writing captured `cfg` to guest `vmid`. Fails closed on
/// anything not fully typed, any control parameter, a privileged key not in
/// `opt_in`, or a volume another guest owns.
pub fn put_plan(cfg: &GuestConfig, vmid: u64, opt_in: &[Privileged]) -> Result<PutPlan, String> {
    let refusals = put_refusals(cfg, vmid, opt_in);
    if !refusals.is_empty() {
        return Err(refusals.join("; "));
    }
    let mut plan = PutPlan::default();
    for (key, value) in cfg.to_map() {
        match classify_key(&key) {
            KeyClass::Omit(why) => plan.omitted.push((key, why)),
            KeyClass::ResetRequired => plan.reset_required.push(key),
            KeyClass::Control => unreachable!("refused above"),
            KeyClass::Privileged(_) | KeyClass::Plain => {
                plan.body.insert(key, value);
            }
        }
    }
    Ok(plan)
}

/// Host paths never bound into a guest, at or below. Checked against both the
/// requested source and the path it resolves to.
const BIND_DENY: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/home",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/mnt/orca-guest",
    "/mnt/pve",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/tmp",
    "/usr",
    "/var/lib",
    "/var/log",
    "/var/run",
    "/var/spool",
    "/var/tmp",
];

fn at_or_below(path: &str, root: &str) -> bool {
    path == root || path.strip_prefix(root).is_some_and(|r| r.starts_with('/'))
}

fn denied(what: &str, p: &AbsPath) -> Result<(), String> {
    let p = p.as_str();
    if p == "/" {
        return Err(format!("{what} '/' exposes the whole host"));
    }
    match BIND_DENY.iter().find(|r| at_or_below(p, r)) {
        Some(root) => Err(format!(
            "{what} {p} is under {root}, which is never bound into a guest"
        )),
        None => Ok(()),
    }
}

/// The host data roots an endpoint lets guests bind: absolute paths outside
/// [`BIND_DENY`], comma- or whitespace-separated, never empty. Without one no
/// host path is bound.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BindRoots(Vec<AbsPath>);

impl BindRoots {
    pub fn parse(raw: &str) -> Result<Self, String> {
        let roots = raw
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|r| !r.is_empty())
            .map(|r| {
                let root =
                    AbsPath::parse_str(r).map_err(|why| format!("bind root '{r}': {why}"))?;
                denied("bind root", &root)?;
                Ok(root)
            })
            .collect::<Result<Vec<_>, String>>()?;
        if roots.is_empty() {
            return Err("bind roots: at least one absolute host path is required".into());
        }
        Ok(Self(roots))
    }

    fn contains(&self, p: &AbsPath) -> bool {
        self.0.iter().any(|r| at_or_below(p.as_str(), r.as_str()))
    }
}

impl std::str::FromStr for BindRoots {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        Self::parse(s)
    }
}

impl TryFrom<String> for BindRoots {
    type Error = String;
    fn try_from(s: String) -> Result<Self, String> {
        Self::parse(&s)
    }
}

impl From<BindRoots> for String {
    fn from(r: BindRoots) -> Self {
        r.to_string()
    }
}

impl fmt::Display for BindRoots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let roots: Vec<&str> = self.0.iter().map(AbsPath::as_str).collect();
        f.write_str(&roots.join(","))
    }
}

impl schemars::JsonSchema for BindRoots {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "BindRoots".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

/// Why a directory lets a guest or a non-root user swap what lies below it,
/// if it does.
fn guest_swappable(
    dir: &str,
    meta: &std::fs::Metadata,
    ids: &crate::bind_host::GuestIds,
) -> Option<String> {
    use std::os::unix::fs::MetadataExt;
    let mode = meta.mode();
    if meta.file_type().is_symlink() {
        Some(format!("{dir} is a symlink"))
    } else if mode & 0o002 != 0 {
        Some(format!("{dir} is world-writable"))
    } else if mode & 0o020 != 0 {
        Some(format!("{dir} is group-writable"))
    } else if ids.has_uid(meta.uid()) {
        Some(format!("{dir} is owned by container uid {}", meta.uid()))
    } else if ids.has_gid(meta.gid()) {
        Some(format!("{dir} belongs to container gid {}", meta.gid()))
    } else {
        None
    }
}

/// A requested bind source, the real path it names on this host, and any
/// directory above that path a guest could swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBind {
    requested: AbsPath,
    real: AbsPath,
    swappable: Option<String>,
    /// Host paths privileged CTs on this node bind, by vmid.
    privileged_binds: Vec<(u64, String)>,
}

impl ResolvedBind {
    /// Resolve every symlink in `src` on this host, then inspect each directory
    /// above the result. A source that does not resolve is never bound.
    pub fn on_this_host(src: &AbsPath) -> Result<Self, String> {
        let real = std::fs::canonicalize(src.as_str())
            .map_err(|e| format!("bind source {src} does not resolve on this host: {e}"))?;
        let real = real
            .to_str()
            .ok_or_else(|| format!("bind source {src} resolves to a non-UTF-8 path"))?;
        let real = AbsPath::parse_str(real)
            .map_err(|why| format!("bind source {src} resolves to '{real}': {why}"))?;
        let ids = crate::bind_host::GuestIds::load();
        let mut swappable = None;
        for dir in std::path::Path::new(real.as_str()).ancestors().skip(1) {
            let meta = std::fs::symlink_metadata(dir)
                .map_err(|e| format!("bind source {src}: stat {}: {e}", dir.display()))?;
            if let Some(why) = guest_swappable(&dir.display().to_string(), &meta, &ids) {
                swappable = Some(why);
                break;
            }
        }
        Ok(Self {
            requested: src.clone(),
            real,
            swappable,
            privileged_binds: crate::bind_host::privileged_binds(),
        })
    }

    pub fn real(&self) -> &AbsPath {
        &self.real
    }

    #[cfg(test)]
    pub fn resolved_to(requested: &str, real: &str) -> Self {
        Self {
            requested: AbsPath::parse_str(requested).unwrap(),
            real: AbsPath::parse_str(real).unwrap(),
            swappable: None,
            privileged_binds: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn with_privileged_bind(mut self, vmid: u64, src: &str) -> Self {
        self.privileged_binds.push((vmid, src.to_string()));
        self
    }

    #[cfg(test)]
    pub fn with_swappable(mut self, why: &str) -> Self {
        self.swappable = Some(why.to_string());
        self
    }
}

/// A host path cleared to bind into a guest. Only [`check_bind_source`] and
/// [`BindSource::orca_staging`] make one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BindSource(AbsPath);

impl BindSource {
    /// orca's own per-CT staging mount under `stage_dir`, which no caller names.
    pub fn orca_staging(path: &str, stage_dir: &str) -> Result<Self, String> {
        let p = AbsPath::parse_str(path).map_err(|why| format!("staging path '{path}': {why}"))?;
        if !at_or_below(p.as_str(), stage_dir) || p.as_str() == stage_dir {
            return Err(format!("staging path {p} is not under {stage_dir}"));
        }
        Ok(Self(p))
    }

    pub fn path(&self) -> &AbsPath {
        &self.0
    }
    #[cfg(test)]
    pub fn assumed(path: &str) -> Self {
        Self(AbsPath::parse_str(path).unwrap())
    }
}

/// The one check every host-path bind passes: neither the requested source
/// nor what it resolves to is `/` or under a [`BIND_DENY`] root, both sit
/// under one of `roots`, and no directory above the resolved path can be
/// swapped by a guest. The result names the resolved path, so a symlink
/// changed after the check is never followed. Run it on every apply.
///
/// Roots must not be guest-writable anywhere above a bind leaf.
pub fn check_bind_source(bind: &ResolvedBind, roots: &BindRoots) -> Result<BindSource, String> {
    denied("bind source", &bind.requested)?;
    denied(
        &format!("bind source {} resolves to", bind.requested),
        &bind.real,
    )?;
    for (what, p) in [
        ("bind source", &bind.requested),
        ("resolved path", &bind.real),
    ] {
        if !roots.contains(p) {
            return Err(format!(
                "{what} {p} is outside the endpoint's bind roots ({roots})"
            ));
        }
    }
    for root in roots
        .0
        .iter()
        .filter(|r| at_or_below(bind.real.as_str(), r.as_str()))
    {
        if let Some((vmid, src)) = bind.privileged_binds.iter().find(|(_, src)| {
            [root.as_str(), bind.real.as_str()]
                .iter()
                .any(|p| at_or_below(p, src) || at_or_below(src, p))
        }) {
            return Err(format!(
                "bind root {root} is refused: privileged CT {vmid} binds {src}, which overlaps it"
            ));
        }
    }
    if let Some(why) = &bind.swappable {
        return Err(format!(
            "bind source {} is refused: {why}, so a guest could swap the path",
            bind.requested
        ));
    }
    Ok(BindSource(bind.real.clone()))
}

/// The live section of an `/etc/pve/lxc/<vmid>.conf` as a typed config.
/// `lxc.*` lines become raw pairs; `#` notes, blank lines and everything from
/// the first `[section]` on are skipped.
pub fn lxc_from_conf(ctx: &str, conf: &str) -> LxcConfig {
    let mut map = Map::new();
    let mut raw = Vec::new();
    for line in conf
        .lines()
        .take_while(|l| !l.trim_start().starts_with('['))
    {
        let line = line.trim_end();
        if line.trim().is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim_start();
        if key.starts_with("lxc.") {
            raw.push(Value::from(vec![key.to_string(), value.to_string()]));
        } else {
            map.insert(key.to_string(), Value::String(value.to_string()));
        }
    }
    if !raw.is_empty() {
        map.insert("lxc".into(), Value::Array(raw));
    }
    LxcConfig::from_map_ctx(ctx, &map)
}

// ── /cluster/options ───────────────────────────────────────────────────────

fn num_value(s: &str) -> Result<(), Invalid> {
    parse_digits::<u64>(s).map(|_| ())
}

fn flag_value(s: &str) -> Result<(), Invalid> {
    prop_bool(s).map(|_| ())
}

fn token_value(s: &str) -> Result<(), Invalid> {
    Token::parse_str(s).map(|_| ())
}

/// A `;`-separated list of [`Token`]s.
fn list_value(s: &str) -> Result<(), Invalid> {
    s.split(';').try_for_each(token_value)
}

macro_rules! cluster_prop {
    ($(#[$m:meta])* $name:ident { $($k:literal : $check:ident),+ $(,)? }) => {
        $(#[$m])*
        #[derive(Debug, Clone, Default, PartialEq, Eq)]
        pub struct $name(BTreeMap<&'static str, String>);

        string_model!($name);

        impl $name {
            const KEYS: &'static [&'static str] = &[$($k),+];

            fn check(key: &str, v: &str) -> Result<(), Invalid> {
                match key {
                    $($k => $check(v),)+
                    _ => Err("property key not allowed"),
                }
            }

            fn insert(&mut self, key: &str, v: &str) -> Result<(), Invalid> {
                let key = *Self::KEYS.iter().find(|a| **a == key).ok_or("property key not allowed")?;
                Self::check(key, v)?;
                if self.0.insert(key, v.to_string()).is_some() {
                    return Err("duplicate property key");
                }
                Ok(())
            }
        }

        impl PveStr for $name {
            fn parse_str(s: &str) -> Result<Self, Invalid> {
                let mut out = Self::default();
                for (k, v) in split_props(s, None, Self::KEYS)? {
                    out.insert(k, v)?;
                }
                Ok(out)
            }
            fn render(&self) -> String {
                self.0.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")
            }
        }

        impl PveValue for $name {
            /// PVE's GET returns these as objects; captured or older data as
            /// property strings. Both go through the same per-key grammar.
            fn from_json(v: &Value) -> Result<Self, Invalid> {
                match v {
                    Value::String(s) => Self::parse_str(s),
                    Value::Object(o) => {
                        let mut out = Self::default();
                        for (k, v) in o {
                            let s = match v {
                                Value::String(s) => s.clone(),
                                Value::Number(n) => n.to_string(),
                                Value::Bool(b) => render_bool(*b),
                                _ => return Err("nested property value"),
                            };
                            out.insert(k, &s)?;
                        }
                        Ok(out)
                    }
                    _ => Err("expected a property string"),
                }
            }
            fn to_json(&self) -> Value {
                Value::String(self.render())
            }
        }
    };
}

cluster_prop!(BwLimit { "clone": num_value, "default": num_value, "migration": num_value, "move": num_value, "restore": num_value });
cluster_prop!(Crs { "ha": token_value, "ha-rebalance-on-start": flag_value });
cluster_prop!(HaOptions { "shutdown_policy": token_value });
cluster_prop!(MigrationOptions { "type": token_value, "network": token_value });
cluster_prop!(NextId { "lower": num_value, "upper": num_value });
cluster_prop!(Notify {
    "fencing": token_value, "package-updates": token_value, "replication": token_value,
    "target-fencing": token_value, "target-package-updates": token_value, "target-replication": token_value,
});
cluster_prop!(TagStyle { "case-sensitive": flag_value, "color-map": list_value, "ordering": token_value, "shape": token_value });
cluster_prop!(U2f { "appid": token_value, "origin": token_value });
cluster_prop!(UserTagAccess { "user-allow": token_value, "user-allow-list": list_value });
cluster_prop!(WebAuthn { "allow-subdomains": flag_value, "id": token_value, "origin": token_value, "rp": token_value });

pve_enum!(ConsoleViewer { Applet = "applet", Vv = "vv", Html5 = "html5", Xtermjs = "xtermjs" });
pve_enum!(Fencing { Watchdog = "watchdog", Hardware = "hardware", Both = "both" });
pve_enum!(Language {
    Ar = "ar", Ca = "ca", Da = "da", De = "de", En = "en", Es = "es", Eu = "eu", Fa = "fa",
    Fr = "fr", Hr = "hr", He = "he", It = "it", Ja = "ja", Ka = "ka", Kr = "kr", Nb = "nb",
    Nl = "nl", Nn = "nn", Pl = "pl", PtBr = "pt_BR", Ru = "ru", Sl = "sl", Sv = "sv", Tr = "tr",
    Ukr = "ukr", ZhCn = "zh_CN", ZhTw = "zh_TW",
});

json_via_str!(Token);

guest_config!(
    /// `GET /cluster/options` (datacenter.cfg).
    ClusterOptions / ClusterOptionsModel {
        "bwlimit" => bwlimit: BwLimit,
        "consent-text" => consent_text: Description,
        "console" => console: ConsoleViewer,
        "crs" => crs: Crs,
        "description" => description: Description,
        "digest" => digest: Digest,
        "email_from" => email_from: Token,
        "fencing" => fencing: Fencing,
        "ha" => ha: HaOptions,
        "http_proxy" => http_proxy: Token,
        "keyboard" => keyboard: Keyboard,
        "language" => language: Language,
        "mac_prefix" => mac_prefix: Token,
        "max_workers" => max_workers: u64,
        "migration" => migration: MigrationOptions,
        "migration_unsecure" => migration_unsecure: bool,
        "next-id" => next_id: NextId,
        "notify" => notify: Notify,
        "registered-tags" => registered_tags: Text,
        "tag-style" => tag_style: TagStyle,
        "u2f" => u2f: U2f,
        "user-tag-access" => user_tag_access: UserTagAccess,
        "webauthn" => webauthn: WebAuthn,
    }
    indexed {}
);

/// The `PUT /cluster/options` body for captured options: fully typed or
/// refused, never a control parameter, never the digest.
pub fn cluster_put_body(captured: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    if let Some(k) = captured.keys().find(|k| CONTROL_KEYS.contains(&k.as_str())) {
        return Err(format!("'{k}' is a PUT control parameter"));
    }
    let opts = ClusterOptions::from_map_ctx("cluster/options", captured);
    if !opts.is_fully_typed() {
        let mut bad: Vec<String> = opts.rejected.keys().cloned().collect();
        bad.extend(opts.dropped.iter().cloned());
        bad.extend(opts.extra.keys().map(str::to_string));
        return Err(format!("keys are not fully typed: {}", bad.join(", ")));
    }
    let mut body = opts.to_map();
    body.remove("digest");
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("pve-bind-{name}-{}", std::process::id()));
        if d.exists() {
            std::fs::remove_dir_all(&d).unwrap();
        }
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn a_symlink_swapped_after_the_check_is_never_followed() {
        let d = scratch("swap");
        let (real, link) = (d.join("real"), d.join("link"));
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let link_str = link.to_str().unwrap();
        let resolved = ResolvedBind::on_this_host(&AbsPath::parse_str(link_str).unwrap()).unwrap();
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("/bin", &link).unwrap();
        assert_eq!(resolved.real().as_str(), real.to_str().unwrap());
        let roots = BindRoots::parse("/srv").unwrap();
        let checked =
            check_bind_source(&ResolvedBind::resolved_to("/srv/link", "/srv/real"), &roots)
                .unwrap();
        assert_eq!(checked.path().as_str(), "/srv/real");
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_guest_swappable_directory_above_the_source_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("swappable");
        let open = d.join("open");
        std::fs::create_dir_all(open.join("leaf")).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        let leaf = open.join("leaf");
        let resolved =
            ResolvedBind::on_this_host(&AbsPath::parse_str(leaf.to_str().unwrap()).unwrap())
                .unwrap();
        assert!(resolved.swappable.is_some());
        let roots = BindRoots::parse("/srv").unwrap();
        let e = check_bind_source(
            &ResolvedBind::resolved_to("/srv/a", "/srv/a").with_swappable("/srv is world-writable"),
            &roots,
        )
        .unwrap_err();
        assert!(e.contains("could swap"), "{e}");
        assert!(check_bind_source(&ResolvedBind::resolved_to("/srv/a", "/srv/a"), &roots).is_ok());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn group_writable_and_container_owned_directories_are_swappable() {
        use std::os::unix::fs::PermissionsExt;
        let d = scratch("group");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o770)).unwrap();
        let meta = std::fs::symlink_metadata(&d).unwrap();
        let ids = crate::bind_host::GuestIds::pve_default();
        let why = guest_swappable("d", &meta, &ids).unwrap();
        assert!(why.contains("group-writable"), "{why}");
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let meta = std::fs::symlink_metadata(&d).unwrap();
        assert_eq!(guest_swappable("d", &meta, &ids), None);
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn a_root_a_privileged_ct_binds_at_or_above_is_refused() {
        let roots = BindRoots::parse("/srv/media").unwrap();
        let bind = |p: u64, src: &str| {
            check_bind_source(
                &ResolvedBind::resolved_to("/srv/media/tv", "/srv/media/tv")
                    .with_privileged_bind(p, src),
                &roots,
            )
        };
        for src in [
            "/srv",
            "/srv/media",
            "/srv/media/movies",
            "/srv/media/tv/sub",
        ] {
            let e = bind(101, src).unwrap_err();
            assert!(e.contains("privileged CT 101"), "{src}: {e}");
        }
        assert!(bind(101, "/srv/other").is_ok());
        assert!(bind(101, "/srv/mediaextra").is_ok());
    }

    #[test]
    fn orca_staging_is_never_a_caller_bind_source() {
        let roots = BindRoots::parse("/srv").unwrap();
        let p = "/mnt/orca-guest/110/media";
        assert!(check_bind_source(&ResolvedBind::resolved_to(p, p), &roots).is_err());
        assert!(BindRoots::parse("/mnt/orca-guest").is_err());
    }
    use serde_json::json;

    const DIGEST: &str = "0123456789abcdef0123456789abcdef01234567";

    fn lxc_fixture() -> Value {
        json!({
            "arch": "amd64",
            "cores": 4,
            "digest": DIGEST,
            "features": "fuse=1,mount=nfs;cifs,nesting=1",
            "hostname": "media-ct",
            "lxc": [
                ["lxc.cgroup2.devices.allow", "c 226:* rwm"],
                ["lxc.mount.entry", "/dev/dri dev/dri none bind,optional,create=dir"]
            ],
            "memory": 4096,
            "mp0": "local-lvm:vm-114-disk-1,mp=/cache,backup=1,mountoptions=noatime;discard,size=20G",
            "mp1": "/srv/media,mp=/media,ro=1",
            "net0": "name=eth0,bridge=vmbr0,firewall=1,gw=10.0.0.1,hwaddr=BC:24:11:F8:0F:AC,ip=10.0.0.5/24,type=veth",
            "onboot": 1,
            "ostype": "debian",
            "rootfs": "local-lvm:vm-114-disk-0,size=126G",
            "swap": 512,
            "unprivileged": 1,
            "unused0": "local-lvm:vm-114-disk-2"
        })
    }

    fn qemu_fixture() -> Value {
        json!({
            "agent": "1,fstrim_cloned_disks=1",
            "boot": "order=scsi0;ide2;net0",
            "cores": 2,
            "cpu": "x86-64-v2-AES",
            "digest": DIGEST,
            "ide2": "none,media=cdrom",
            "memory": "8192",
            "meta": "creation-qemu=9.0.2,ctime=1726000000",
            "name": "runner",
            "net0": "virtio=AA:BB:CC:DD:EE:02,bridge=vmbr1,firewall=1",
            "numa": 0,
            "ostype": "l26",
            "scsi0": "local-lvm:vm-102-disk-0,discard=on,iothread=1,size=380G",
            "scsihw": "virtio-scsi-single",
            "smbios1": "uuid=6d1c0e5e-1d4f-4b9b-9a49-1b1f0a2f7d11,base64=1,manufacturer=QUJD",
            "sockets": 1,
            "vmgenid": "5c5f2b7e-2a3a-4c0e-8a4c-3d7d6f0c1a2b"
        })
    }

    fn lxc(v: Value) -> LxcConfig {
        serde_json::from_value(v).unwrap()
    }

    fn qemu(v: Value) -> QemuConfig {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn lxc_fixture_types_every_key() {
        let c = lxc(lxc_fixture());
        assert!(c.rejected.is_empty(), "{:?}", c.rejected);
        assert_eq!(c.extra, Extra::default());
        assert_eq!(c.memory, Some(4096));
        assert_eq!(c.onboot, Some(true));
        assert_eq!(c.unprivileged, Some(true));
        assert_eq!(c.ostype, Some(LxcOsType::Debian));
        assert_eq!(c.lxc.as_ref().unwrap().0.len(), 2);
        assert_eq!(
            c.lxc.as_ref().unwrap().0[0].0.as_str(),
            "lxc.cgroup2.devices.allow"
        );
        let f = c.features.as_ref().unwrap();
        assert_eq!((f.fuse, f.nesting), (Some(true), Some(true)));
        assert_eq!(f.mount.as_ref().unwrap().0, vec!["nfs", "cifs"]);
        let net = &c.net[&0];
        assert_eq!(net.bridge.as_ref().unwrap().as_str(), "vmbr0");
        assert_eq!(
            net.ip,
            Some(IpConfig::Static("10.0.0.5".parse().unwrap(), 24))
        );
        assert_eq!(
            c.mp[&1].volume,
            MountSource::Path(AbsPath::parse_str("/srv/media").unwrap())
        );
        assert_eq!(c.unused[&0].storage(), "local-lvm");

        let g = GuestConfig::Lxc(Box::new(c));
        assert_eq!(g.digest().unwrap().as_str(), DIGEST);
        assert_eq!(g.macs(), vec!["bc:24:11:f8:0f:ac"]);
        let disks: Vec<String> = g.disks().iter().map(|(k, _)| k.to_string()).collect();
        assert_eq!(disks, vec!["rootfs", "mp0", "mp1"]);
        assert!(g.disk(DiskKey::Mp(0)).unwrap().has_discard());
        assert!(g.disk(DiskKey::Mp(1)).unwrap().volume().is_none());
    }

    #[test]
    fn qemu_fixture_types_every_key() {
        let c = qemu(qemu_fixture());
        assert!(c.rejected.is_empty(), "{:?}", c.rejected);
        assert_eq!(c.extra, Extra::default());
        assert_eq!(c.memory, Some(QemuMemory { current: 8192 }));
        assert!(c.agent.as_ref().unwrap().enabled);
        assert_eq!(c.scsihw, Some(ScsiHw::VirtioScsiSingle));
        assert_eq!(c.net[&0].model, NicModel::Virtio);
        assert_eq!(c.ide[&2].file, DriveSource::Empty);

        let g = GuestConfig::Qemu(Box::new(c));
        assert_eq!(g.macs(), vec!["aa:bb:cc:dd:ee:02"]);
        let scsi0 = g.disk(DiskKey::Scsi(0)).unwrap();
        assert_eq!(scsi0.volume().unwrap().storage(), "local-lvm");
        assert!(scsi0.has_discard());
        assert!(g.disk(DiskKey::Ide(2)).unwrap().volume().is_none());
    }

    #[test]
    fn lxc_and_qemu_fixtures_round_trip_exactly() {
        assert_eq!(
            serde_json::to_value(lxc(lxc_fixture())).unwrap(),
            lxc_fixture()
        );
        assert_eq!(
            serde_json::to_value(qemu(qemu_fixture())).unwrap(),
            qemu_fixture()
        );
    }

    #[test]
    fn unknown_keys_become_closed_extras_and_never_fail_the_parse() {
        let mut v = lxc_fixture();
        v["future-flag"] = json!(1);
        v["future-name"] = json!("x");
        v["future-bool"] = json!(true);
        v["future-pairs"] = json!([["a", "b"]]);
        v["future-float"] = json!(1.5);
        v["future-nested"] = json!({"k": "v"});
        v["Bad Key\n"] = json!("x");
        let c = lxc(v);
        assert_eq!(c.extra.get("future-flag"), Some(&ExtraValue::Int(1)));
        assert_eq!(c.extra.get("future-bool"), Some(&ExtraValue::Bool(true)));
        assert!(matches!(
            c.extra.get("future-name"),
            Some(ExtraValue::Str(_))
        ));
        assert!(matches!(c.extra.get("future-pairs"), Some(ExtraValue::Pairs(p)) if p.len() == 1));
        assert_eq!(
            c.extra.keys().collect::<Vec<_>>(),
            vec!["future-bool", "future-flag", "future-name", "future-pairs"]
        );
        assert_eq!(c.hostname.unwrap().as_str(), "media-ct");
    }

    #[test]
    fn one_malformed_known_key_is_rejected_alone() {
        let mut v = lxc_fixture();
        v["net1"] = json!("name=eth1,bridge=vmbr0;rm -rf /");
        let c = lxc(v);
        assert_eq!(c.rejected.keys().collect::<Vec<_>>(), vec!["net1"]);
        assert!(c.net.contains_key(&0) && !c.net.contains_key(&1));
    }

    #[test]
    fn injection_shapes_are_rejected() {
        let net = |s: &str| LxcNet::parse_str(s);
        assert!(
            net("name=eth0,bridge=vmbr0\nlxc.hook=/x").is_err(),
            "newline"
        );
        assert!(
            net("name=eth0,bridge=vmbr0,bridge=vmbr1").is_err(),
            "duplicate key"
        );
        assert!(
            net("name=eth0,bridge=vmbr0,evil=1").is_err(),
            "unlisted key"
        );
        assert!(net("name=eth0,bridge=vmbr0;rm").is_err(), "shell metachar");
        assert!(net("name=eth0,hwaddr=AA:BB:CC:DD:EE:FF;rm").is_err());
        assert!(net("name=eth0,ip=dhcp=1").is_err(), "'=' smuggling");
        assert!(
            Iface::parse_str("vmbr0,hwaddr=AA:BB:CC:DD:EE:FF").is_err(),
            ",key= smuggling"
        );

        for vol in [
            "local-lvm:../../etc/passwd",
            "local-lvm:vm-1/../x",
            "local-lvm:/abs",
            "local-lvm:vm-1;rm -rf /",
            "local-lvm:vm-1$(id)",
            "lo cal:vm-1",
            ":vm-1",
        ] {
            assert!(VolumeId::parse_str(vol).is_err(), "{vol}");
        }
        assert!(MountPoint::parse_str("/srv/../etc,mp=/x").is_err());
        assert!(MountPoint::parse_str("local-lvm:vm-1-disk-0,mp=/x\n").is_err());
        assert!(MountPoint::parse_str("local-lvm:vm-1-disk-0,mountoptions=noatime;rm").is_err());
        assert!(Drive::parse_str("local-lvm:vm-1-disk-0,serial=a`id`").is_err());
        assert!(Drive::parse_str("local-lvm:vm-1-disk-0,cache=none,size=1G,file=x:y").is_err());
        assert!(Mac::parse_str("AA:BB:CC:DD:EE:F").is_err());
        assert!(Digest::parse_str("abc").is_err());
        assert!(Text::parse_str("a\nb").is_err());
        assert!(LxcRawKey::parse_str("lxc.hook;x").is_err());
        assert!(PropText::parse_str("order=scsi0`id`").is_err());
    }

    #[test]
    fn with_discard_renders_through_the_typed_serializer() {
        let lxc = Disk::parse(
            GuestKind::Lxc,
            "local-lvm:vm-114-disk-0,mountoptions=noatime;lazytime,size=126G",
        )
        .unwrap();
        assert_eq!(
            lxc.with_discard().render(),
            "local-lvm:vm-114-disk-0,mountoptions=noatime;lazytime;discard,size=126G"
        );
        let vm = Disk::parse(
            GuestKind::Qemu,
            "local-lvm:vm-106-disk-0,discard=ignore,size=32G",
        )
        .unwrap();
        assert_eq!(
            vm.with_discard().render(),
            "local-lvm:vm-106-disk-0,discard=on,size=32G"
        );
    }

    #[test]
    fn tag_list_refuses_separator_and_value_smuggling() {
        assert_eq!(
            tag_list(&["lxc".into(), "media".into()]).unwrap(),
            "lxc;media"
        );
        for bad in ["a;b", "a,delete=rootfs", "a\nb", "a b", "", "-x"] {
            assert!(tag_list(&[bad.to_string()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn without_mac_drops_only_the_mac_and_refuses_bad_values() {
        assert_eq!(
            without_mac("name=eth0,bridge=vmbr0,hwaddr=BC:24:11:AA:BB:CC,ip=dhcp").unwrap(),
            "name=eth0,bridge=vmbr0,ip=dhcp"
        );
        assert_eq!(
            without_mac("virtio=BC:24:11:00:00:01,bridge=vmbr0").unwrap(),
            "model=virtio,bridge=vmbr0"
        );
        assert!(without_mac("name=eth0,bridge=vmbr0;rm").is_none());
        assert!(without_mac("name=eth0,bridge=vmbr0,bridge=vmbr1").is_none());
    }

    #[test]
    fn split_props_refuses_equals_smuggling_and_control_characters() {
        const KEYS: &[&str] = &["volume", "mp"];
        let tok = |s: &str| {
            split_props(s, Some("volume"), KEYS)
                .and_then(|pairs| pairs.into_iter().try_for_each(|(_, v)| token_value(v)))
        };
        assert!(tok("local:vm-1-disk-0,mp=/x").is_ok());
        for bad in [
            "a,mp=/x=y",
            "a,mp==/x",
            "a,=b",
            "a,mp=/x\0",
            "a,mp=/x\r",
            "a\r,mp=/x",
            "a,mp=/x\n",
            "a,mp=/x\u{7f}",
            "a,MP=/x",
            "a,mp=/x,mp=/y",
            "a,b",
        ] {
            assert!(tok(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn indexed_keys_out_of_range_or_with_leading_zeros_are_not_typed() {
        let c = lxc(json!({
            "net00": "name=eth0,bridge=vmbr0",
            "net01": "name=eth0,bridge=vmbr0",
            "mp256": "/srv/a,mp=/a",
            "net32": "name=eth0,bridge=vmbr0",
        }));
        assert!(c.net.is_empty() && c.mp.is_empty());
        assert_eq!(
            c.extra.keys().collect::<Vec<_>>(),
            ["mp256", "net00", "net01", "net32"]
        );
        assert!(!GuestConfig::Lxc(Box::new(c)).is_fully_typed());
        let q = qemu(json!({ "scsi31": "local-lvm:vm-1-disk-0", "ide4": "none,media=cdrom" }));
        assert!(q.scsi.is_empty() && q.ide.is_empty());
        assert_eq!(index_of("scsi30", "scsi", MAX_SCSI), Some(30));
        assert_eq!(index_of("scsi31", "scsi", MAX_SCSI), None);
        assert_eq!(index_of("mp255", "mp", MAX_LXC_MP), Some(255));
    }

    #[test]
    fn uppercase_nul_cr_and_invisible_characters_are_refused() {
        let c = lxc(json!({
            "Hostname": "x",
            "host\u{0}name": "x",
            "hostname": "web\u{200b}01",
        }));
        assert_eq!(c.dropped.len(), 2, "{:?}", c.dropped);
        assert!(c.rejected.contains_key("hostname"));
        for bad in [
            "a\u{0}b",
            "a\rb",
            "a\u{202e}b",
            "a\u{200d}b",
            "a\u{feff}",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{e0041}",
            "\u{ad}",
            " padded",
            "padded ",
        ] {
            assert!(Text::parse_str(bad).is_err(), "{bad:?}");
        }
        assert!(Description::parse_str("line one\nline two").is_ok());
        assert!(Description::parse_str("a\rb").is_err());
        assert!(Description::parse_str("a\u{202e}b").is_err());
        assert!(Timezone::parse_str("America/Denver").is_ok());
        assert!(Timezone::parse_str("../etc/passwd").is_err());
    }

    #[test]
    fn secrets_never_print_through_debug() {
        let c = qemu(
            json!({"cipassword": "hunter2", "sshkeys": "ssh-ed25519%20AAAA", "ciuser": "admin"}),
        );
        let shown = format!("{c:?}");
        assert!(
            !shown.contains("hunter2") && !shown.contains("AAAA"),
            "{shown}"
        );
        assert_eq!(c.cipassword.as_ref().unwrap().expose(), "hunter2");
    }

    #[test]
    fn unknown_keys_that_cannot_be_kept_are_recorded_as_dropped() {
        let c = lxc(json!({"future": {"nested": 1}, "Bad Key": 1, "later": "ok"}));
        assert_eq!(
            c.dropped.iter().collect::<Vec<_>>(),
            ["\"Bad Key\"", "future"]
        );
        assert!(c.extra.get("later").is_some());
        assert!(!c.is_fully_typed());
    }

    #[test]
    fn refusal_logging_cannot_be_silenced_by_filling_the_table() {
        let before = CONFIG_REFUSALS.load(Ordering::Relaxed);
        let mut logged = 0;
        for i in 0..(LOG_TABLE_MAX + 10) {
            log_limited("flood", &format!("k{i}"), |_, _| logged += 1);
        }
        assert_eq!(logged, LOG_TABLE_MAX + 10, "every distinct key still logs");
        let mut again = 0;
        log_limited("flood", "k0", |_, _| again += 1);
        assert_eq!(again, 0, "a repeat inside the window is deduplicated");
        assert!(CONFIG_REFUSALS.load(Ordering::Relaxed) >= before + LOG_TABLE_MAX as u64 + 11);
    }

    #[test]
    fn volume_ownership_is_by_vmid() {
        let v = |s: &str| VolumeId::parse_str(s).unwrap();
        assert!(owned_by(&v("local-lvm:vm-110-disk-0"), 110));
        assert!(owned_by(&v("local-lvm:base-110-disk-0"), 110));
        assert!(owned_by(&v("tank:subvol-110-disk-0"), 110));
        assert!(owned_by(&v("local:110/vm-110-disk-0.qcow2"), 110));
        assert!(owned_by(&v("local-lvm:base-100-disk-0/vm-110-disk-0"), 110));
        assert!(!owned_by(&v("local-lvm:vm-1100-disk-0"), 110));
        assert!(!owned_by(&v("local-lvm:vm-11-disk-0"), 110));
        assert!(!owned_by(&v("local:999/vm-110-disk-0.qcow2"), 110));
        assert!(!owned_by(&v("local-lvm:vm-999-disk-0"), 110));
    }

    #[test]
    fn lxc_conf_files_parse_through_the_typed_config() {
        let c = lxc_from_conf(
            "t",
            "#note\nhostname: web\nmp0: /srv/a,mp=/a,ro=1\nmp1: /srv/b,mp=/b\\nlxc.hook=x\n\
             lxc.mount.entry: tmpfs dev/shm tmpfs size=1g 0 0\n[snap]\nmp2: /srv/c,mp=/c\n",
        );
        assert_eq!(c.hostname.unwrap().as_str(), "web");
        assert_eq!(c.mp.keys().collect::<Vec<_>>(), [&0]);
        assert!(c.rejected.contains_key("mp1"));
        assert_eq!(c.lxc.unwrap().0.len(), 1);
    }

    #[test]
    fn disk_keys_are_kind_scoped() {
        assert_eq!(
            DiskKey::parse(GuestKind::Lxc, "rootfs"),
            Some(DiskKey::Rootfs)
        );
        assert_eq!(
            DiskKey::parse(GuestKind::Lxc, "mp12"),
            Some(DiskKey::Mp(12))
        );
        assert_eq!(DiskKey::parse(GuestKind::Lxc, "scsi0"), None);
        assert_eq!(
            DiskKey::parse(GuestKind::Qemu, "virtio3"),
            Some(DiskKey::Virtio(3))
        );
        assert_eq!(DiskKey::parse(GuestKind::Qemu, "scsihw"), None);
        assert_eq!(DiskKey::parse(GuestKind::Qemu, "scsi01"), None);
        assert_eq!(DiskKey::parse(GuestKind::Qemu, "ide4"), None);
        assert_eq!(DiskKey::parse(GuestKind::Qemu, "efidisk0"), None);
    }
}
