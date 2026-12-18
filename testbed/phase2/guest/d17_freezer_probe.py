"""Check exact-leaf DAC access without writing a cgroup control file.

The controller invokes this helper after clearing supplementary groups and all
capabilities. This does not qualify the PEP's separate AppArmor policy or its
target-side admission, which remain runtime checks in the actual PEP.
"""
import argparse
import os
from pathlib import Path
import stat


def probe(path, device, directory_inode, freezer_inode, uid, gid):
    if os.geteuid() != uid or os.getegid() != gid:
        raise PermissionError("freezer probe is not running as the delegated PEP user")
    directory = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        if (info.st_dev, info.st_ino) != (device, directory_inode):
            raise ValueError("delegated cgroup changed before permission probe")
        fd = os.open("cgroup.freeze", os.O_WRONLY | os.O_NOFOLLOW, dir_fd=directory)
        try:
            info = os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or
                    (info.st_dev, info.st_ino, info.st_uid, info.st_gid) !=
                    (device, freezer_inode, uid, gid)):
                raise ValueError("delegated freezer identity or owner changed")
        finally:
            os.close(fd)
    finally:
        os.close(directory)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    for name in ("device", "directory_inode", "freezer_inode", "uid", "gid"):
        parser.add_argument(name, type=int)
    args = parser.parse_args()
    probe(args.path, args.device, args.directory_inode, args.freezer_inode, args.uid, args.gid)


if __name__ == "__main__":
    main()
