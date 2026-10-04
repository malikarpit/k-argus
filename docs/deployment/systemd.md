# Systemd Sandboxing & Production Deployment

K-ARGUS daemons run as isolated systemd services adhering to least privilege:

| Daemon | Binary | UID | Linux Capabilities | Filesystem & Network Isolation |
|---|---|---|---|---|
| Zone 1 | `kargus-obs` | 10001 | `CAP_NET_ADMIN`, `CAP_BPF` | `ProtectSystem=strict`, IPC socket only |
| Zone 2 | `kargus-assess` | 65534 | **Zero Capabilities** | `PrivateNetwork=true`, strict seccomp profile |
| Zone 3 Auth | `kargus-auth` | 10002 | Isolated key memory | No network listener, local IPC only |
| Zone 3 PEP | `kargus-pep` | 10003 | `CAP_SYS_ADMIN`, `CAP_BPF` | Cgroup v2 freezer path access only |
| Mesh Gateway | `kargus-mesh` | `_kargus-mesh` | No Linux capabilities | Peer TLS listener; private durable replay state |

Systemd unit files are located in `deploy/systemd/`. The mesh binary requires
`--state-dir /var/lib/kargus/kargus-mesh` (or an equivalent service-owned,
mode-0700 directory); it refuses to start the listener without a healthy
durable replay store. The Debian package provisions the dedicated account and
directory, but a mesh systemd unit and production peer/key configuration still
need to be supplied by deployment packaging.
