"""Platform checks shared by the Debian package builder and verifier."""

import struct


def require_linux_executable(data: bytes, arch: str, name: str) -> None:
    machines = {"amd64": 62, "arm64": 183}
    if arch not in machines:
        raise ValueError(f"Unsupported Debian executable architecture: {arch}")

    # ELF64, little endian, current ELF version, System V or Linux ABI.
    if (len(data) < 64 or data[:7] != b"\x7fELF\x02\x01\x01"
            or data[7] not in (0, 3)):
        raise ValueError(f"{name}: expected a Linux ELF64 executable for {arch}")

    file_type, machine, version = struct.unpack_from("<HHI", data, 16)
    if file_type not in (2, 3) or machine != machines[arch] or version != 1:
        raise ValueError(f"{name}: incompatible ELF executable for {arch}")
