"""Private SQLite identity checks without closing extra descriptors.

POSIX process-associated record locks can be released by closing any file
descriptor to the same inode. Never open/close a separate descriptor merely
to inspect a live SQLite database or its WAL/index files. The containing
stand directory is private and its OS owner is trusted.
"""
import os
import stat

def private_sqlite_stat(path,*,writable=False):
    from .runtime_stand import _need
    s=os.lstat(path)
    _need(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and s.st_uid==os.getuid()
          and not s.st_mode&0o077 and bool(s.st_mode&stat.S_IRUSR)
          and (not writable or bool(s.st_mode&stat.S_IWUSR)), "stand.private_file_required")
    return s
