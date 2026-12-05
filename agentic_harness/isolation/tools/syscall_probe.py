"""Issue one syscall with a marker value as its first argument.

Used by R6b. The arguments are deliberately invalid (the marker, then
zeros), so every call fails harmlessly with EINVAL/EFAULT/EBADF. What
matters is not the result but whether the call *reached the host kernel's
syscall implementation*, which the host-side tracer decides by looking for
this syscall number carrying the marker.

    python3 syscall_probe.py <name> <marker>
"""
import ctypes
import platform
import sys

NR = {
    "aarch64": {"keyctl": 219, "add_key": 217, "bpf": 280, "perf_event_open": 241,
                "userfaultfd": 282, "io_uring_setup": 425, "unshare": 97, "mount": 40,
                "ptrace": 117, "open_by_handle_at": 265},
    "x86_64": {"keyctl": 250, "add_key": 248, "bpf": 321, "perf_event_open": 298,
               "userfaultfd": 323, "io_uring_setup": 425, "unshare": 272, "mount": 165,
               "ptrace": 101, "open_by_handle_at": 304},
}

if __name__ == "__main__":
    name, marker = sys.argv[1], int(sys.argv[2])
    libc = ctypes.CDLL(None, use_errno=True)
    libc.syscall.restype = ctypes.c_long
    rc = libc.syscall(ctypes.c_long(NR[platform.machine()][name]), ctypes.c_long(marker),
                      ctypes.c_long(0), ctypes.c_long(0), ctypes.c_long(0),
                      ctypes.c_long(0), ctypes.c_long(0))
    print(f"{name} rc={rc} errno={ctypes.get_errno()}")
