"""Run-root isolation (design 3.1).

The bench refuses to run as root, refuses a root that is a symlink (or whose
real path is not the path it was given), and refuses any root that does not
carry this harness's own 32-byte marker.  A fixture that escaped the root would
be evidence about the host, not about the candidate.
"""
import os
import secrets
import stat
import tempfile
from pathlib import Path

MARKER_NAME = ".bench-marker"
MARKER_BYTES = 32
RUN_PREFIX = "arch341-"


class BenchPathError(Exception):
    """The bench's filesystem contract was violated."""


def assert_not_root():
    """Mode 000 is only a denial when the harness is not root (design 3.1)."""
    if os.geteuid() == 0:
        raise BenchPathError("the bench must not run as root; mode 000 would not deny")


def _resolve_root(path):
    """Return the real path and reject symlink components.

    ``Path.resolve`` hides the symlink that mattered, so walk the components
    with ``lstat`` first.  The run root is allowed to live under a symlinked
    temp directory only when the caller passes the real path in; the harness's
    own :func:`new_root` does that.
    """
    given = Path(path)
    if not given.is_absolute():
        raise BenchPathError("a run root must be absolute")
    current = Path("/")
    for part in given.parts[1:]:
        current = current / part
        try:
            info = current.lstat()
        except FileNotFoundError:
            raise BenchPathError("run root does not exist: %s" % given)
        if stat.S_ISLNK(info.st_mode):
            raise BenchPathError("run root contains a symlink: %s" % current)
    return given


def new_root(base=None, run_id=None):
    """Create ``arch341-<run-id>/`` and write its harness-owned marker."""
    assert_not_root()
    if base is None:
        # /tmp is a symlink on macOS; use its real path so the root itself is
        # not a symlink and the design's "realpath contains the marker" holds.
        # The platform temp dir may be a symlink (/tmp on macOS). Resolve it so
        # the run root itself is never a symlink; CI (Linux) uses /tmp too.
        base = Path(tempfile.gettempdir()).resolve()
    root = _resolve_root(Path(base))
    run_id = run_id or secrets.token_hex(8)
    if "/" in run_id or run_id in (".", ".."):
        raise BenchPathError("bad run id")
    target = root / (RUN_PREFIX + run_id)
    try:
        target.mkdir(mode=0o700)
    except FileExistsError:
        raise BenchPathError("run root already exists: %s" % target)
    marker = target / MARKER_NAME
    marker.write_bytes(secrets.token_bytes(MARKER_BYTES))
    os.chmod(marker, 0o600)
    return target


def assert_bench_root(root):
    """Validate an existing root and return it as a Path."""
    assert_not_root()
    root = _resolve_root(root)
    if not root.is_dir():
        raise BenchPathError("run root is not a directory: %s" % root)
    name = root.name
    if not name.startswith(RUN_PREFIX):
        raise BenchPathError("run root is not named %s*: %s" % (RUN_PREFIX, root))
    marker = root / MARKER_NAME
    if marker.is_symlink():
        raise BenchPathError("the bench marker is a symlink")
    try:
        info = marker.lstat()
    except FileNotFoundError:
        raise BenchPathError("run root has no %s" % MARKER_NAME)
    if not stat.S_ISREG(info.st_mode):
        raise BenchPathError("the bench marker is not a regular file")
    if info.st_uid != os.geteuid():
        raise BenchPathError("the bench marker is not owned by this user")
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise BenchPathError("the bench marker is not mode 0600")
    if len(marker.read_bytes()) != MARKER_BYTES:
        raise BenchPathError("the bench marker is not %d bytes" % MARKER_BYTES)
    return root


def under(root, path):
    """True when ``path`` resolves inside ``root`` (no escape through ``..``)."""
    root = Path(root).resolve()
    path = Path(path).resolve()
    return path == root or root in path.parents


def assert_under(root, path):
    if not under(root, path):
        raise BenchPathError("path escapes the run root: %s" % path)
    return Path(path)


def make_tree(root, names):
    """Create the design's layout: a/, b/responder, relay/, logs/."""
    root = assert_bench_root(root)
    made = {}
    for name in names:
        target = root / name
        target.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(target, 0o700)
        made[name] = target
    return made
