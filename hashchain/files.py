"""The one way this program touches files that matter.

Every such file is opened and written through here, so that three things
are true everywhere and not just where somebody remembered:

- **It reaches the disk.** On a Mac, fsync only hands data to the drive,
  which may keep it in its own memory; a power cut then loses what the
  program believed was saved. F_FULLFSYNC asks the drive to write it out.
  A new or renamed file also needs its folder written out.
- **It is an ordinary file.** Never a link (which could point at somebody
  else's file) and never a pipe (which would hang the program).
- **It is whole or absent.** A replaced file appears in one step; a crash
  leaves the old one or the new one, never half of each.
"""

import errno
import fcntl
import os
import stat
import tempfile


class NotOrdinary(OSError):
    """The path is a link, a pipe, a folder: anything but an ordinary file."""


def to_disk(fd: int) -> None:
    """Return only once what was written to `fd` is on the disk itself."""
    os.fsync(fd)
    full = getattr(fcntl, "F_FULLFSYNC", None)
    if full is not None:
        try:
            fcntl.fcntl(fd, full)
        except OSError as error:            # some file systems (network, FAT) do not offer it
            if error.errno not in (errno.ENOTSUP, errno.EINVAL, errno.ENOTTY, errno.EPERM):
                raise


def folder_to_disk(path: str) -> None:
    """Make a file's creation or renaming permanent, not just its contents."""
    fd = os.open(os.path.dirname(os.path.abspath(path)), os.O_RDONLY)
    try:
        to_disk(fd)                         # (on a Mac, fsync alone leaves it to the drive when)
    except OSError:
        pass                                # not every file system allows it; the data itself is safe
    finally:
        os.close(fd)


def open_ordinary(path: str, flags: int, mode: int = 0o600) -> int:
    """os.open for an ordinary file only. Raises FileNotFoundError as usual,
    NotOrdinary for a link, a pipe or anything else."""
    try:
        fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK, mode)
    except OSError as error:
        if error.errno in (errno.ELOOP, errno.ENXIO, errno.EISDIR, errno.EMLINK):
            raise NotOrdinary(error.errno, "must be an ordinary file, not a link or a pipe", path) from None
        raise
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise NotOrdinary(errno.EINVAL, "must be an ordinary file, not a link or a pipe", path)
    return fd


def read(path: str, limit: int) -> bytes:
    """Up to `limit` bytes of an ordinary file."""
    with os.fdopen(open_ordinary(path, os.O_RDONLY), "rb") as f:
        return f.read(limit)


def create(path: str, data: bytes) -> None:
    """A new file, readable by the owner only. Refuses to overwrite."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            to_disk(f.fileno())
    except BaseException:               # half a file is worse than none, and in the way of the next try
        os.unlink(path)
        raise
    folder_to_disk(path)


def replace(path: str, data: bytes) -> None:
    """Put `data` in place of whatever is at `path`, in one step, readable
    by the owner only. If `path` is a link, the link is replaced, not what
    it points at."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".new-", dir=folder)       # exclusive, mode 0600
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            to_disk(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    folder_to_disk(path)
