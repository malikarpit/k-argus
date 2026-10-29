//! Protobuf contract types matching proto/kargus/v1/common.proto and observation.proto.
//! Conforms to ADR-0004 and INV-E07.

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
pub struct ProcessAnchor {
    #[prost(string, tag = "1")]
    pub host_boot_uuid: String,
    #[prost(string, tag = "2")]
    pub cgroup_uuid: String,
    #[prost(uint64, tag = "3")]
    pub pidfd_birth_nsec: u64,
    #[prost(uint32, tag = "4")]
    pub host_pid: u32,
    #[prost(uint64, tag = "5")]
    pub mnt_ns_id: u64,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
pub struct TemporalCoordinate {
    #[prost(uint64, tag = "1")]
    pub event_time_ns: u64,
    #[prost(uint64, tag = "2")]
    pub observe_time_ns: u64,
    #[prost(uint64, tag = "3")]
    pub receive_time_ns: u64,
    #[prost(uint64, tag = "4")]
    pub process_time_ns: u64,
    #[prost(uint64, tag = "5")]
    pub validity_time_ns: u64,
    #[prost(uint32, tag = "6")]
    pub clock_dispersion_ns: u32,
}

#[derive(
    Clone,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    ::prost::Enumeration,
    serde::Serialize,
    serde::Deserialize,
)]
#[repr(i32)]
pub enum SyscallType {
    Unspecified = 0,
    BprmExec = 1,
    SocketConnect = 2,
    FileOpen = 3,
    ProcessLifecycle = 4,
    Mmap = 5,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProcessExecutionEvent {
    #[prost(message, optional, tag = "1")]
    pub anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    pub binary_path: String,
    #[prost(string, repeated, tag = "3")]
    pub argv: Vec<String>,
    #[prost(uint32, tag = "4")]
    pub uid: u32,
    #[prost(uint32, tag = "5")]
    pub gid: u32,
    #[prost(bytes = "vec", tag = "6")]
    pub sha256_binary: Vec<u8>,
    #[prost(uint32, tag = "7")]
    pub exec_flags: u32,
    #[prost(bool, tag = "8")]
    pub traversal_uncertainty: bool,
    #[prost(uint32, tag = "9")]
    pub parent_pid: u32,
    #[prost(message, optional, tag = "10")]
    pub parent_anchor: Option<ProcessAnchor>,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SocketConnectEvent {
    #[prost(message, optional, tag = "1")]
    pub anchor: Option<ProcessAnchor>,
    #[prost(uint32, tag = "2")]
    pub family: u32,
    #[prost(string, tag = "3")]
    pub remote_ip: String,
    #[prost(uint32, tag = "4")]
    pub remote_port: u32,
    #[prost(uint32, tag = "5")]
    pub protocol: u32,
    #[prost(uint32, tag = "6")]
    pub connect_flags: u32,
    #[prost(string, tag = "7")]
    pub unix_path: String,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct FileOpenEvent {
    #[prost(message, optional, tag = "1")]
    pub anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    pub file_path: String,
    #[prost(uint32, tag = "3")]
    pub open_flags: u32,
    #[prost(uint32, tag = "4")]
    pub mode: u32,
    #[prost(uint64, tag = "5")]
    pub inode: u64,
    #[prost(uint64, tag = "6")]
    pub device_id: u64,
    #[prost(uint32, tag = "7")]
    pub file_flags: u32,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ProcessLifecycleEvent {
    #[prost(message, optional, tag = "1")]
    pub anchor: Option<ProcessAnchor>,
    #[prost(uint32, tag = "2")]
    pub lifecycle_subtype: u32,
    #[prost(uint32, tag = "3")]
    pub child_pid: u32,
    #[prost(uint32, tag = "4")]
    pub exit_code: u32,
    #[prost(uint32, tag = "5")]
    pub new_uid: u32,
    #[prost(uint32, tag = "6")]
    pub new_gid: u32,
    #[prost(message, optional, tag = "7")]
    pub child_anchor: Option<ProcessAnchor>,
}

#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct MmapMemoryEvent {
    #[prost(message, optional, tag = "1")]
    pub anchor: Option<ProcessAnchor>,
    #[prost(string, tag = "2")]
    pub backing_path: String,
    #[prost(uint32, tag = "3")]
    pub prot: u32,
    #[prost(uint32, tag = "4")]
    pub flags: u32,
    #[prost(uint32, tag = "5")]
    pub mmap_flags: u32,
    #[prost(uint64, tag = "6")]
    pub addr: u64,
    #[prost(uint64, tag = "7")]
    pub len: u64,
}

#[derive(Clone, PartialEq, ::prost::Oneof, serde::Serialize, serde::Deserialize)]
pub enum ObservationPayload {
    #[prost(message, tag = "5")]
    Exec(ProcessExecutionEvent),
    #[prost(message, tag = "6")]
    Connect(SocketConnectEvent),
    #[prost(message, tag = "7")]
    File(FileOpenEvent),
    #[prost(message, tag = "8")]
    Lifecycle(ProcessLifecycleEvent),
    #[prost(message, tag = "9")]
    Mmap(MmapMemoryEvent),
}

/// ObservationEvent (O1): Normalized event emitted by Zone 1 broker
#[derive(Clone, PartialEq, ::prost::Message, serde::Serialize, serde::Deserialize)]
pub struct ObservationEvent {
    #[prost(string, tag = "1")]
    pub event_id: String,
    #[prost(message, optional, tag = "2")]
    pub temporal: Option<TemporalCoordinate>,
    #[prost(enumeration = "SyscallType", tag = "3")]
    pub syscall_type: i32,
    #[prost(uint64, tag = "4")]
    pub kernel_sequence: u64,
    #[prost(oneof = "ObservationPayload", tags = "5, 6, 7, 8, 9")]
    pub payload: Option<ObservationPayload>,
}
