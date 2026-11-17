// SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
// Copyright (c) 2026 Arpit. All rights reserved.

//! # bpf_sys
//! Low-level kernel `bpf(2)` syscall definitions, structure layouts, and safe helpers.
//! Conforms to ADR-0003, ADR-0010, ADR-0015, and ADR-0020.

use std::io;
#[cfg(target_os = "linux")]
use std::os::unix::io::{AsRawFd, FromRawFd};
#[cfg(unix)]
use std::os::unix::io::{OwnedFd, RawFd};
#[cfg(unix)]
use std::path::Path;

pub const BPF_MAP_LOOKUP_ELEM: u32 = 1;
pub const BPF_MAP_UPDATE_ELEM: u32 = 2;
pub const BPF_MAP_DELETE_ELEM: u32 = 3;
pub const BPF_MAP_LOOKUP_BATCH: u32 = 24;
pub const BPF_PROG_GET_FD_BY_ID: u32 = 13;
pub const BPF_OBJ_PIN: u32 = 6;
pub const BPF_OBJ_GET: u32 = 7;
pub const BPF_OBJ_GET_INFO_BY_FD: u32 = 15;
pub const BPF_LINK_CREATE: u32 = 28;

pub const BPF_ANY: u64 = 0;
pub const BPF_NOEXIST: u64 = 1;
pub const BPF_EXIST: u64 = 2;

pub const BPF_MAP_TYPE_HASH: u32 = 1;
pub const BPF_MAP_TYPE_LPM_TRIE: u32 = 11;
pub const BPF_F_NO_PREALLOC: u32 = 1;
pub const BPF_PROG_TYPE_XDP: u32 = 6;
pub const BPF_PROG_TYPE_LSM: u32 = 29;
pub const BPF_ATTACH_TYPE_LSM_MAC: u32 = 27;
pub const BPF_LINK_TYPE_XDP: u32 = 6;
pub const BPF_LINK_TYPE_TRACING: u32 = 2;
pub const BPF_XDP: u32 = 37;

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BpfAttrMapElem {
    pub map_fd: u32,
    pub key: u64,
    pub value: u64,
    pub flags: u64,
}

#[repr(C, align(8))]
#[derive(Copy, Clone, Default)]
#[cfg(target_os = "linux")]
struct BpfAttrMapBatch {
    in_batch: u64,
    out_batch: u64,
    keys: u64,
    values: u64,
    count: u32,
    map_fd: u32,
    elem_flags: u64,
    flags: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BpfAttrObjGet {
    pub pathname: u64,
    pub bpf_fd: u32,
    pub file_flags: u32,
    pub path_fd: i32,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BpfAttrObjInfo {
    pub bpf_fd: u32,
    pub info_len: u32,
    pub info: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
#[cfg(target_os = "linux")]
struct BpfProgGetFdByIdAttr {
    prog_id: u32,
    next_id: u32,
    open_flags: u32,
}

/// Stable prefix through `map_ids` from Linux UAPI `struct bpf_prog_info`.
/// Newer kernel fields are intentionally not represented or read.
#[repr(C, align(8))]
#[derive(Copy, Clone, Default)]
#[cfg(target_os = "linux")]
struct BpfProgInfoMapIds {
    prog_type: u32,
    id: u32,
    tag: [u8; 8],
    jited_prog_len: u32,
    xlated_prog_len: u32,
    jited_prog_insns: u64,
    xlated_prog_insns: u64,
    load_time: u64,
    created_by_uid: u32,
    nr_map_ids: u32,
    map_ids: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct BpfAttrLinkCreate {
    pub target_ifindex: u32,
    pub attach_bpf_fd: u32,
    pub attach_type: u32,
    pub attach_flags: u32,
    pub replace_bpf_fd: u32,
    pub relative_fd: u32,
    pub expected_revision: u64,
}

#[repr(C)]
#[derive(Copy, Clone, Default, Debug, PartialEq, Eq)]
pub struct BpfMapInfo {
    pub map_type: u32,
    pub id: u32,
    pub key_size: u32,
    pub value_size: u32,
    pub max_entries: u32,
    pub map_flags: u32,
    pub name: [u8; 16],
    pub ifindex: u32,
    pub btf_vmlinux_value_type_id: u32,
    pub netns_dev: u64,
    pub netns_ino: u64,
    pub btf_id: u32,
    pub btf_key_type_id: u32,
    pub btf_value_type_id: u32,
    pub map_extra: u64,
}

#[repr(C, align(8))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BpfLinkInfo {
    pub link_type: u32,
    pub id: u32,
    pub prog_id: u32,
    /// Explicitly align the UAPI union to 8 bytes after its three-u32 prefix.
    pub union_alignment: u32,
    /// First `u32` in the link-type-specific union: tracing attach_type or XDP ifindex.
    pub attach_type_or_ifindex: u32,
    pub padding: [u8; 44],
}

impl Default for BpfLinkInfo {
    fn default() -> Self {
        Self {
            link_type: 0,
            id: 0,
            prog_id: 0,
            union_alignment: 0,
            attach_type_or_ifindex: 0,
            padding: [0u8; 44],
        }
    }
}

#[cfg(target_os = "linux")]
unsafe fn bpf_syscall(cmd: u32, attr_ptr: *const libc::c_void, size: usize) -> libc::c_long {
    libc::syscall(libc::SYS_bpf, cmd as libc::c_long, attr_ptr, size)
}

/// Opens an existing pinned BPF object (map or link) from the bpffs hierarchy.
#[cfg(unix)]
pub fn bpf_obj_get(path: &Path) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;

        let c_path = CString::new(path.as_os_str().as_bytes())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e))?;

        let attr = BpfAttrObjGet {
            pathname: c_path.as_ptr() as u64,
            bpf_fd: 0,
            file_flags: 0,
            path_fd: 0,
        };

        let fd = unsafe {
            bpf_syscall(
                BPF_OBJ_GET,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrObjGet>(),
            )
        };

        if fd < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_OBJ_GET) is only supported on Linux",
        ))
    }
}

/// Retrieves metadata about an open BPF map file descriptor (`BPF_OBJ_GET_INFO_BY_FD`).
#[cfg(unix)]
pub fn bpf_map_get_info(map_fd: RawFd) -> io::Result<BpfMapInfo> {
    #[cfg(target_os = "linux")]
    {
        let mut info = BpfMapInfo::default();
        let attr = BpfAttrObjInfo {
            bpf_fd: map_fd as u32,
            info_len: std::mem::size_of::<BpfMapInfo>() as u32,
            info: &mut info as *mut _ as u64,
        };

        let ret = unsafe {
            bpf_syscall(
                BPF_OBJ_GET_INFO_BY_FD,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrObjInfo>(),
            )
        };

        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(info)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = map_fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_OBJ_GET_INFO_BY_FD) is only supported on Linux",
        ))
    }
}

/// Retrieves metadata about an open BPF link file descriptor (`BPF_OBJ_GET_INFO_BY_FD`).
#[cfg(unix)]
pub fn bpf_link_get_info(link_fd: RawFd) -> io::Result<BpfLinkInfo> {
    #[cfg(target_os = "linux")]
    {
        let mut info = BpfLinkInfo::default();
        let attr = BpfAttrObjInfo {
            bpf_fd: link_fd as u32,
            info_len: std::mem::size_of::<BpfLinkInfo>() as u32,
            info: &mut info as *mut _ as u64,
        };

        let ret = unsafe {
            bpf_syscall(
                BPF_OBJ_GET_INFO_BY_FD,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrObjInfo>(),
            )
        };

        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(info)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = link_fd;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_OBJ_GET_INFO_BY_FD) is only supported on Linux",
        ))
    }
}

/// Checks kernel-reported program type and map references for a live BPF link.
/// A map fd alone is not evidence that any attached program consults that map.
#[cfg(unix)]
pub fn bpf_link_program_uses_map(
    link_fd: RawFd,
    expected_link_type: u32,
    expected_attach_or_ifindex: u32,
    expected_prog_type: u32,
    map_id: u32,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let link = bpf_link_get_info(link_fd)?;
        if link.link_type != expected_link_type
            || link.prog_id == 0
            || link.attach_type_or_ifindex != expected_attach_or_ifindex
        {
            return Ok(false);
        }

        let attr = BpfProgGetFdByIdAttr {
            prog_id: link.prog_id,
            next_id: 0,
            open_flags: 0,
        };
        let prog_fd = unsafe {
            bpf_syscall(
                BPF_PROG_GET_FD_BY_ID,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfProgGetFdByIdAttr>(),
            )
        };
        if prog_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let prog_fd = unsafe { OwnedFd::from_raw_fd(prog_fd as RawFd) };

        const MAX_PROGRAM_MAPS: usize = 64;
        let mut map_ids = [0u32; MAX_PROGRAM_MAPS];
        let mut info = BpfProgInfoMapIds {
            nr_map_ids: MAX_PROGRAM_MAPS as u32,
            map_ids: map_ids.as_mut_ptr() as u64,
            ..BpfProgInfoMapIds::default()
        };
        let info_attr = BpfAttrObjInfo {
            bpf_fd: prog_fd.as_raw_fd() as u32,
            info_len: std::mem::size_of::<BpfProgInfoMapIds>() as u32,
            info: &mut info as *mut _ as u64,
        };
        let result = unsafe {
            bpf_syscall(
                BPF_OBJ_GET_INFO_BY_FD,
                &info_attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrObjInfo>(),
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if info.id != link.prog_id || info.prog_type != expected_prog_type {
            return Ok(false);
        }
        let count = info.nr_map_ids as usize;
        if count > map_ids.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "BPF program references more maps than the bounded verification buffer",
            ));
        }
        Ok(map_ids[..count].contains(&map_id))
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (
            link_fd,
            expected_link_type,
            expected_attach_or_ifindex,
            expected_prog_type,
            map_id,
        );
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "BPF link verification is only supported on Linux",
        ))
    }
}

/// Updates an element in a BPF map (`BPF_MAP_UPDATE_ELEM`).
#[cfg(unix)]
pub fn bpf_map_update_elem(
    map_fd: RawFd,
    key_ptr: *const u8,
    value_ptr: *const u8,
    flags: u64,
) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let attr = BpfAttrMapElem {
            map_fd: map_fd as u32,
            key: key_ptr as u64,
            value: value_ptr as u64,
            flags,
        };

        let ret = unsafe {
            bpf_syscall(
                BPF_MAP_UPDATE_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapElem>(),
            )
        };

        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_fd, key_ptr, value_ptr, flags);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_MAP_UPDATE_ELEM) is only supported on Linux",
        ))
    }
}

/// Deletes an element from a BPF map (`BPF_MAP_DELETE_ELEM`).
#[cfg(unix)]
pub fn bpf_map_delete_elem(map_fd: RawFd, key_ptr: *const u8) -> io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let attr = BpfAttrMapElem {
            map_fd: map_fd as u32,
            key: key_ptr as u64,
            value: 0,
            flags: 0,
        };

        let ret = unsafe {
            bpf_syscall(
                BPF_MAP_DELETE_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapElem>(),
            )
        };

        if ret < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_fd, key_ptr);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_MAP_DELETE_ELEM) is only supported on Linux",
        ))
    }
}

/// Looks up an element in a BPF map (`BPF_MAP_LOOKUP_ELEM`).
#[cfg(unix)]
pub fn bpf_map_lookup_elem(
    map_fd: RawFd,
    key_ptr: *const u8,
    value_ptr: *mut u8,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let attr = BpfAttrMapElem {
            map_fd: map_fd as u32,
            key: key_ptr as u64,
            value: value_ptr as u64,
            flags: 0,
        };

        let ret = unsafe {
            bpf_syscall(
                BPF_MAP_LOOKUP_ELEM,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapElem>(),
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(err);
        }

        Ok(true)
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_fd, key_ptr, value_ptr);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_MAP_LOOKUP_ELEM) is only supported on Linux",
        ))
    }
}

/// Looks up one bounded batch of map entries. `Ok(false)` means the kernel
/// returned the final batch (which may still contain entries); callers must
/// process `count` entries before stopping. LPM tries support the generic batch
/// operation on the repository's Linux >= 5.15 baseline.
#[cfg(unix)]
pub fn bpf_map_lookup_batch(
    map_fd: RawFd,
    in_batch: Option<&[u8; 8]>,
    out_batch: &mut [u8; 8],
    keys: &mut [u8],
    values: &mut [u8],
    count: &mut u32,
) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    {
        let mut attr = BpfAttrMapBatch {
            in_batch: in_batch.map_or(0, |cursor| cursor.as_ptr() as u64),
            out_batch: out_batch.as_mut_ptr() as u64,
            keys: keys.as_mut_ptr() as u64,
            values: values.as_mut_ptr() as u64,
            count: *count,
            map_fd: map_fd as u32,
            elem_flags: 0,
            flags: 0,
        };
        let result = unsafe {
            bpf_syscall(
                BPF_MAP_LOOKUP_BATCH,
                &mut attr as *mut _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrMapBatch>(),
            )
        };
        *count = attr.count;
        if result < 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::ENOENT) {
                return Ok(false);
            }
            return Err(error);
        }
        Ok(true)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (map_fd, in_batch, out_batch, keys, values, count);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_MAP_LOOKUP_BATCH) is only supported on Linux",
        ))
    }
}

/// Attaches an XDP program to an interface using atomic BPF Link (`BPF_LINK_CREATE`).
#[cfg(unix)]
pub fn bpf_link_create_xdp(prog_fd: RawFd, ifindex: u32) -> io::Result<OwnedFd> {
    #[cfg(target_os = "linux")]
    {
        let attr = BpfAttrLinkCreate {
            target_ifindex: ifindex,
            attach_bpf_fd: prog_fd as u32,
            attach_type: BPF_XDP,
            attach_flags: 0,
            replace_bpf_fd: 0,
            relative_fd: 0,
            expected_revision: 0,
        };

        let link_fd = unsafe {
            bpf_syscall(
                BPF_LINK_CREATE,
                &attr as *const _ as *const libc::c_void,
                std::mem::size_of::<BpfAttrLinkCreate>(),
            )
        };

        if link_fd < 0 {
            return Err(io::Error::last_os_error());
        }

        Ok(unsafe { OwnedFd::from_raw_fd(link_fd as RawFd) })
    }

    #[cfg(not(target_os = "linux"))]
    {
        let _ = (prog_fd, ifindex);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "bpf(BPF_LINK_CREATE) is only supported on Linux",
        ))
    }
}

#[cfg(test)]
mod bpf_link_info_layout_tests {
    use super::{BPF_ATTACH_TYPE_LSM_MAC, BpfLinkInfo};
    use std::mem::{align_of, offset_of, size_of};

    #[test]
    fn bpf_link_info_matches_linux_uapi_union_alignment() {
        assert_eq!(BPF_ATTACH_TYPE_LSM_MAC, 27);
        assert_eq!(align_of::<BpfLinkInfo>(), 8);
        assert_eq!(offset_of!(BpfLinkInfo, union_alignment), 12);
        assert_eq!(offset_of!(BpfLinkInfo, attach_type_or_ifindex), 16);
        assert_eq!(size_of::<BpfLinkInfo>(), 64);
    }
}
