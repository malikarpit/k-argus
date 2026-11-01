use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::env;
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{FromRawFd, RawFd};
use std::path::{Component, Path};
use zeroize::Zeroizing;

const MAX_STATEMENT_BYTES: usize = 4 * 1024 * 1024;
const MAX_POLICY_BYTES: u64 = 16 * 1024;
const PAYLOAD_TYPE: &[u8] = b"application/vnd.in-toto+json";
const RETIRED_SIGNER_SHA256: &str =
    "090b4150bd0f4d279376c468004cdb240fb18465436f813af5dcf908134ffbd4";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevocationPolicy {
    version: u8,
    revoked_signer_sha256: Vec<String>,
}

#[derive(Serialize)]
struct Response {
    public_key: String,
    signature: String,
}

fn fail(code: &'static str) -> ! {
    eprintln!("{{\"error_code\":\"{code}\"}}");
    std::process::exit(1)
}

fn parse_args() -> (String, String, String) {
    let mut args = env::args_os().skip(1);
    let mut key_file = None;
    let mut expected = None;
    let mut policy = None;
    while let Some(arg) = args.next() {
        let value = args.next().unwrap_or_else(|| fail("INVALID_ARGUMENTS"));
        match arg.to_str() {
            Some("--signing-key-file") if key_file.is_none() => {
                key_file = value.into_string().ok();
            }
            Some("--expected-signer-sha256") if expected.is_none() => {
                expected = value.into_string().ok();
            }
            Some("--revocation-policy") if policy.is_none() => {
                policy = value.into_string().ok();
            }
            _ => fail("INVALID_ARGUMENTS"),
        }
    }
    let key_file = key_file.unwrap_or_else(|| fail("INVALID_ARGUMENTS"));
    let expected = expected.unwrap_or_else(|| fail("INVALID_ARGUMENTS"));
    let policy = policy.unwrap_or_else(|| fail("INVALID_ARGUMENTS"));
    if !Path::new(&key_file).is_absolute()
        || !Path::new(&policy).is_absolute()
        || !valid_fingerprint(&expected)
    {
        fail("INVALID_ARGUMENTS");
    }
    (key_file, expected, policy)
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn disable_core_dumps() -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `limit` is a valid initialized rlimit structure.
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    #[cfg(target_os = "linux")]
    {
        // SAFETY: prctl receives the documented PR_SET_DUMPABLE integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_absolute_nofollow(path: &Path) -> io::Result<File> {
    if !path.is_absolute() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute path required",
        ));
    }
    let mut parts = path.components().peekable();
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "absolute path required",
        ));
    }
    let root = CString::new("/").expect("literal has no NUL");
    // SAFETY: root is a valid nul-terminated path and flags are valid for open.
    let mut current = unsafe {
        libc::open(
            root.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if current < 0 {
        return Err(io::Error::last_os_error());
    }

    let mut components = parts.peekable();
    while let Some(component) = components.next() {
        let Component::Normal(name) = component else {
            // SAFETY: current is an owned descriptor opened above.
            unsafe { libc::close(current) };
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "unsafe path component",
            ));
        };
        let name = match CString::new(name.as_encoded_bytes()) {
            Ok(name) => name,
            Err(_) => {
                // SAFETY: current is an owned descriptor opened above.
                unsafe { libc::close(current) };
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid path component",
                ));
            }
        };
        let final_component = components.peek().is_none();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if final_component {
                0
            } else {
                libc::O_DIRECTORY
            };
        // SAFETY: current is a directory descriptor and name is nul-terminated.
        let next = unsafe { libc::openat(current, name.as_ptr(), flags) };
        // SAFETY: current is no longer needed after openat.
        unsafe { libc::close(current) };
        if next < 0 {
            return Err(io::Error::last_os_error());
        }
        current = next;
    }
    // SAFETY: current is a valid opened descriptor, now transferred to File.
    Ok(unsafe { File::from_raw_fd(current as RawFd) })
}

fn validate_key_metadata(file: &File) -> io::Result<libc::stat> {
    use std::os::fd::AsRawFd;
    // SAFETY: zeroed stat is initialized by fstat on success.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: file owns a valid descriptor and stat is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !key_stat_is_safe(&stat, unsafe { libc::geteuid() }) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unsafe key file",
        ));
    }
    Ok(stat)
}

fn key_stat_is_safe(stat: &libc::stat, effective_uid: libc::uid_t) -> bool {
    (stat.st_mode & libc::S_IFMT) == libc::S_IFREG
        && stat.st_uid == effective_uid
        && stat.st_nlink == 1
        && matches!(stat.st_mode & 0o7777, 0o400 | 0o600)
}

fn same_metadata(left: &libc::stat, right: &libc::stat) -> bool {
    left.st_dev == right.st_dev
        && left.st_ino == right.st_ino
        && left.st_mode == right.st_mode
        && left.st_uid == right.st_uid
        && left.st_nlink == right.st_nlink
        && left.st_size == right.st_size
        && left.st_mtime == right.st_mtime
        && mtime_nsec(left) == mtime_nsec(right)
        && left.st_ctime == right.st_ctime
        && ctime_nsec(left) == ctime_nsec(right)
}

#[cfg(target_os = "macos")]
fn mtime_nsec(stat: &libc::stat) -> i64 {
    stat.st_mtime_nsec
}

#[cfg(target_os = "linux")]
fn mtime_nsec(stat: &libc::stat) -> i64 {
    stat.st_mtime_nsec
}

#[cfg(target_os = "macos")]
fn ctime_nsec(stat: &libc::stat) -> i64 {
    stat.st_ctime_nsec
}

#[cfg(target_os = "linux")]
fn ctime_nsec(stat: &libc::stat) -> i64 {
    stat.st_ctime_nsec
}

fn load_seed(path: &Path) -> io::Result<Zeroizing<[u8; 32]>> {
    load_seed_with(path, |_| {})
}

fn load_seed_with(path: &Path, before_read: impl FnOnce(&File)) -> io::Result<Zeroizing<[u8; 32]>> {
    let mut file = open_absolute_nofollow(path)?;
    let before = validate_key_metadata(&file)?;
    if before.st_size != 32 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid key length",
        ));
    }
    before_read(&file);
    let mut bytes = Zeroizing::new([0_u8; 33]);
    file.read_exact(&mut bytes[..32])?;
    if file.read(&mut bytes[32..])? != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "trailing key bytes",
        ));
    }
    let after = validate_key_metadata(&file)?;
    if !same_metadata(&before, &after) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "key changed while reading",
        ));
    }
    let mut seed = Zeroizing::new([0_u8; 32]);
    seed.copy_from_slice(&bytes[..32]);
    Ok(seed)
}

fn read_policy(path: &Path) -> io::Result<RevocationPolicy> {
    let file = open_absolute_nofollow(path)?;
    let before = validate_policy_metadata(&file)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_POLICY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid policy file",
        ));
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    (&file).take(MAX_POLICY_BYTES + 1).read_to_end(&mut bytes)?;
    let after = validate_policy_metadata(&file)?;
    if bytes.len() as u64 != metadata.len() || !same_metadata(&before, &after) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "policy changed while reading",
        ));
    }
    let policy: RevocationPolicy = serde_json::from_slice(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid revocation policy"))?;
    if policy.version != 1
        || !policy
            .revoked_signer_sha256
            .iter()
            .all(|fingerprint| valid_fingerprint(fingerprint))
        || policy
            .revoked_signer_sha256
            .iter()
            .collect::<std::collections::HashSet<_>>()
            .len()
            != policy.revoked_signer_sha256.len()
        || !policy
            .revoked_signer_sha256
            .iter()
            .any(|fingerprint| fingerprint == RETIRED_SIGNER_SHA256)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid revocation policy",
        ));
    }
    Ok(policy)
}

fn validate_policy_metadata(file: &File) -> io::Result<libc::stat> {
    use std::os::fd::AsRawFd;
    // SAFETY: zeroed stat is initialized by fstat on success.
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: file owns a valid descriptor and stat is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut stat) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (stat.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid policy file",
        ));
    }
    Ok(stat)
}

fn dsse_pae(statement: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut pae = Zeroizing::new(Vec::with_capacity(
        PAYLOAD_TYPE.len() + statement.len() + 64,
    ));
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(PAYLOAD_TYPE.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(PAYLOAD_TYPE);
    pae.push(b' ');
    pae.extend_from_slice(statement.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(statement);
    pae
}

fn run() -> Result<Response, &'static str> {
    let (key_path, expected, policy_path) = parse_args();
    disable_core_dumps().map_err(|_| "PROCESS_HARDENING_FAILED")?;
    let policy = read_policy(Path::new(&policy_path)).map_err(|_| "REVOCATION_POLICY_INVALID")?;
    let mut statement = Zeroizing::new(Vec::with_capacity(4096));
    io::stdin()
        .take((MAX_STATEMENT_BYTES + 1) as u64)
        .read_to_end(&mut statement)
        .map_err(|_| "INPUT_READ_FAILED")?;
    if statement.is_empty() || statement.len() > MAX_STATEMENT_BYTES {
        return Err("STATEMENT_SIZE_INVALID");
    }
    let seed = load_seed(Path::new(&key_path)).map_err(|_| "SIGNING_KEY_INVALID")?;
    let key = SigningKey::from_bytes(&seed);
    let public_key = key.verifying_key().to_bytes();
    let fingerprint = format!("{:x}", Sha256::digest(public_key));
    if policy
        .revoked_signer_sha256
        .iter()
        .any(|revoked| revoked == &fingerprint)
    {
        return Err("SIGNER_REVOKED");
    }
    if fingerprint != expected {
        return Err("SIGNER_FINGERPRINT_MISMATCH");
    }
    let pae = dsse_pae(&statement);
    let signature = key.sign(&pae).to_bytes();
    Ok(Response {
        public_key: hex(&public_key),
        signature: hex(&signature),
    })
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

fn main() {
    match run() {
        Ok(response) => match serde_json::to_writer(io::stdout().lock(), &response) {
            Ok(()) => println!(),
            Err(_) => fail("OUTPUT_WRITE_FAILED"),
        },
        Err(code) => fail(code),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::{symlink, DirBuilderExt, OpenOptionsExt, PermissionsExt};

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            let mut random = [0_u8; 16];
            getrandom::getrandom(&mut random).expect("OS random source");
            let path = env::temp_dir().join(format!("kargus-release-sign-{}", hex(&random)));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("create private temp dir");
            Self(fs::canonicalize(path).expect("canonical temp dir"))
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn create_key(path: &Path, bytes: &[u8]) {
        let _ = fs::remove_file(path);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .expect("create private fixture")
            .write_all(bytes)
            .expect("write fixture");
    }

    fn random_seed() -> Zeroizing<[u8; 32]> {
        let mut seed = Zeroizing::new([0_u8; 32]);
        getrandom::getrandom(&mut *seed).expect("OS random source");
        seed
    }

    fn valid_policy() -> &'static str {
        r#"{"version":1,"revoked_signer_sha256":["090b4150bd0f4d279376c468004cdb240fb18465436f813af5dcf908134ffbd4"]}"#
    }

    #[test]
    fn accepts_only_exact_raw_seed_size() {
        let dir = TempDir::new();
        let key = dir.0.join("seed");
        let seed = random_seed();
        create_key(&key, &seed[..]);
        assert!(load_seed(&key).is_ok());
        fs::set_permissions(&key, fs::Permissions::from_mode(0o400)).expect("set read-only mode");
        assert!(load_seed(&key).is_ok());
        for invalid in [vec![], vec![1; 31], vec![2; 33], vec![b'a'; 64]] {
            create_key(&key, &invalid);
            assert!(load_seed(&key).is_err());
        }
    }

    #[test]
    fn rejects_symlink_hardlink_permissions_and_non_regular_files() {
        let dir = TempDir::new();
        let key = dir.0.join("seed");
        let seed = random_seed();
        create_key(&key, &seed[..]);
        let link = dir.0.join("symlink");
        symlink(&key, &link).expect("create symlink");
        assert!(load_seed(&link).is_err());

        let dir_link = dir.0.join("directory-link");
        symlink(&dir.0, &dir_link).expect("create directory symlink");
        assert!(load_seed(&dir_link.join("seed")).is_err());

        let hardlink = dir.0.join("hardlink");
        fs::hard_link(&key, &hardlink).expect("create hardlink");
        assert!(load_seed(&key).is_err());
        fs::remove_file(hardlink).expect("remove hardlink");

        fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("set unsafe mode");
        assert!(load_seed(&key).is_err());
        assert!(load_seed(&dir.0).is_err());
    }

    #[test]
    fn rejects_key_metadata_for_another_owner() {
        use std::os::unix::fs::MetadataExt;

        let dir = TempDir::new();
        let key = dir.0.join("seed");
        let seed = random_seed();
        create_key(&key, &seed[..]);
        let metadata = fs::metadata(&key).unwrap();
        // SAFETY: zeroed stat is only used as a synthetic policy fixture below.
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        stat.st_mode = (libc::S_IFREG as libc::mode_t) | metadata.mode() as libc::mode_t;
        stat.st_uid = metadata.uid().wrapping_add(1);
        stat.st_nlink = 1;
        assert!(!key_stat_is_safe(&stat, metadata.uid()));
        stat.st_uid = metadata.uid();
        for mode in [0o4600, 0o2600, 0o1600] {
            stat.st_mode = (libc::S_IFREG as libc::mode_t) | mode;
            assert!(!key_stat_is_safe(&stat, metadata.uid()));
        }
    }

    #[test]
    fn rejects_fifo_without_blocking() {
        let dir = TempDir::new();
        let fifo = dir.0.join("fifo");
        let c_path = CString::new(fifo.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: c_path is a valid path and mode is valid for mkfifo.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        assert!(load_seed(&fifo).is_err());
    }

    #[test]
    fn rejects_truncation_or_growth_after_open() {
        let dir = TempDir::new();
        let key = dir.0.join("seed");
        create_key(&key, &random_seed()[..]);
        assert!(load_seed_with(&key, |file| {
            let writer = fs::OpenOptions::new()
                .write(true)
                .open(&key)
                .expect("open test writer");
            writer.set_len(16).expect("truncate test key");
            let _ = file;
        })
        .is_err());

        create_key(&key, &random_seed()[..]);
        assert!(load_seed_with(&key, |_| {
            use std::io::Write;
            let mut writer = fs::OpenOptions::new()
                .append(true)
                .open(&key)
                .expect("open test writer");
            writer.write_all(&[9]).expect("append test byte");
        })
        .is_err());
    }

    #[test]
    fn path_replacement_after_open_keeps_the_validated_descriptor() {
        let dir = TempDir::new();
        let key = dir.0.join("seed");
        let moved = dir.0.join("opened-seed");
        let original_seed = random_seed();
        create_key(&key, &original_seed[..]);
        if let Ok(seed) = load_seed_with(&key, |_| {
            fs::rename(&key, &moved).expect("move opened key path");
            create_key(&key, &random_seed()[..]);
        }) {
            assert!(*seed == original_seed[..], "opened key identity changed");
        }
        assert!(
            *load_seed_with(&moved, |_| {}).unwrap() == original_seed[..],
            "opened key identity changed"
        );
    }

    #[test]
    fn revocation_policy_requires_the_compromised_fingerprint() {
        let dir = TempDir::new();
        let policy_path = dir.0.join("policy.json");
        fs::write(&policy_path, valid_policy()).unwrap();
        assert!(read_policy(&policy_path).is_ok());

        fs::write(&policy_path, r#"{"version":1,"revoked_signer_sha256":[]}"#).unwrap();
        assert!(read_policy(&policy_path).is_err());

        assert!(read_policy(&dir.0.join("missing-policy.json")).is_err());

        fs::write(
            &policy_path,
            r#"{"version":1,"revoked_signer_sha256":["090b4150bd0f4d279376c468004cdb240fb18465436f813af5dcf908134ffbd4"],"allow":true}"#,
        )
        .unwrap();
        assert!(read_policy(&policy_path).is_err());
    }

    #[test]
    fn dsse_pae_uses_the_fixed_type_and_byte_lengths() {
        let pae = dsse_pae(b"{}");
        assert_eq!(&*pae, b"DSSEv1 28 application/vnd.in-toto+json 2 {}");
        let signing_key = SigningKey::from_bytes(&random_seed());
        let signature = signing_key.sign(&pae);
        signing_key
            .verifying_key()
            .verify_strict(&pae, &signature)
            .unwrap();
    }
}
