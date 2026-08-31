# Systemd Sandboxing & Production Deployment

K-ARGUS daemons run as isolated systemd services adhering to least privilege:

| Daemon | Binary | UID | Linux Capabilities | Filesystem & Network Isolation |
|---|---|---|---|---|
| Zone 1 | `kargus-obs` | 10001 | `CAP_NET_ADMIN`, `CAP_BPF` | `ProtectSystem=strict`, IPC socket only |
| Zone 2 | `kargus-assess` | 65534 | **Zero Capabilities** | `PrivateNetwork=true`, strict seccomp profile |
| Zone 3 Auth | `kargus-auth` | 10002 | Isolated key memory | No network listener, local IPC only |
| Zone 3 PEP | `kargus-pep` | 10003 | `CAP_SYS_ADMIN`, `CAP_BPF` | Cgroup v2 freezer path access only |

Systemd unit files are located in `deploy/systemd/`.
