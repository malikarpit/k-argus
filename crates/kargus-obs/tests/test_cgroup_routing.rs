use kargus_common::KargusEventRecord;
use kargus_obs::cgroup_routing::{CgroupRoute, CgroupRoutes, RouteError, MAX_ROUTES};

fn record(cgroup: u64, boot: [u8; 16]) -> KargusEventRecord {
    let mut record = KargusEventRecord::default();
    record.anchor.cgroup_uuid[..8].copy_from_slice(&cgroup.to_ne_bytes());
    record.anchor.host_boot_uuid = boot;
    record
}
fn route(node: u8, cgroup: u64) -> CgroupRoute {
    CgroupRoute {
        node,
        cgroup_id: cgroup,
    }
}

#[test]
fn unique_boot_and_raw_cgroup_map_without_changing_original() {
    let boot = [1; 16];
    let table = CgroupRoutes::new(boot, &[route(1, 42), route(2, 43)]).unwrap();
    let mut event = record(42, [0; 16]);
    event.anchor.cgroup_uuid[8..].copy_from_slice(&99u64.to_ne_bytes());
    let before = event;
    assert_eq!(table.lookup(&event, boot).unwrap(), 1);
    assert_eq!(event.anchor, before.anchor);
    assert_eq!(table.lookup(&record(43, boot), boot).unwrap(), 2);
    assert_eq!(
        table.lookup(&record(44, boot), boot),
        Err(RouteError::UnknownCgroup)
    );
    assert_eq!(table.lookup(&event, [2; 16]), Err(RouteError::BootMismatch));
    assert_eq!(
        table.lookup(&record(42, [2; 16]), boot),
        Err(RouteError::BootMismatch)
    );
}
#[test]
fn invalid_duplicate_and_bounded_inputs_refuse() {
    assert_eq!(
        CgroupRoutes::new([0; 16], &[route(1, 1)]).err(),
        Some(RouteError::InvalidBoot)
    );
    assert_eq!(
        CgroupRoutes::new([1; 16], &[]).err(),
        Some(RouteError::InvalidInventory)
    );
    assert_eq!(
        CgroupRoutes::new([1; 16], &[route(0, 1)]).err(),
        Some(RouteError::InvalidInventory)
    );
    assert_eq!(
        CgroupRoutes::new([1; 16], &[route(1, 0)]).err(),
        Some(RouteError::InvalidInventory)
    );
    assert_eq!(
        CgroupRoutes::new([1; 16], &[route(1, 1), route(1, 2)]).err(),
        Some(RouteError::DuplicateNode)
    );
    assert_eq!(
        CgroupRoutes::new([1; 16], &[route(1, 1), route(2, 1)]).err(),
        Some(RouteError::DuplicateCgroup)
    );
    let too_many: Vec<_> = (1..=MAX_ROUTES + 1)
        .map(|n| route(n as u8, n as u64))
        .collect();
    assert_eq!(
        CgroupRoutes::new([1; 16], &too_many).err(),
        Some(RouteError::InvalidInventory)
    );
}

#[test]
fn pinned_inventory_refuses_invalid_input_before_platform_access() {
    use kargus_obs::cgroup_routing::{CgroupLeaf, PinnedCgroupRoutes};
    let leaf = CgroupLeaf {
        node: 1,
        relative_path: "../escape".into(),
        cgroup_id: 0,
    };
    assert!(PinnedCgroupRoutes::open([1; 16], &[leaf]).is_err());
    assert!(PinnedCgroupRoutes::open([0; 16], &[]).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn linux_live_cgroup_descriptor_validates_inode_and_rejects_wrong_id() {
    use kargus_obs::cgroup_routing::{CgroupLeaf, PinnedCgroupRoutes};
    use std::os::unix::fs::MetadataExt;
    let entry = std::fs::read_dir("/sys/fs/cgroup")
        .unwrap()
        .filter_map(Result::ok)
        .find(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .expect("Linux cgroup-v2 test requires an existing child directory");
    let id = entry.metadata().unwrap().ino();
    let name = entry.file_name().into_string().unwrap();
    let good = CgroupLeaf {
        node: 1,
        relative_path: name.clone(),
        cgroup_id: id,
    };
    let table = PinnedCgroupRoutes::open([1; 16], &[good]).unwrap();
    assert!(table.validate_live([1; 16]).is_ok());
    assert!(table.validate_live([2; 16]).is_err());
    let bad = CgroupLeaf {
        node: 1,
        relative_path: name,
        cgroup_id: id ^ 1,
    };
    assert!(PinnedCgroupRoutes::open([1; 16], &[bad]).is_err());
}
