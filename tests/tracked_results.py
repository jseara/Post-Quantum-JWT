"""The results git tracks, so that local experiment runs don't change what the tests check.

The README's experiment targets (make benchmark, make sweep, make load, ...) write new run
folders under results/, which stay untracked until someone adds them. Running those targets
before `make test` must not fail the suite, so the tests read the committed runs, not whatever
is on disk. Without git (a downloaded archive) every run on disk counts, as before.
"""

import subprocess
from collections.abc import Iterable
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
# results/ holds benchmark runs directly and the other targets' runs one level down.
RUN_GROUPS = {"claims", "cookies", "load", "refs", "transport"}


def tracked_files(directory: str) -> set[str] | None:
    """Repository-relative paths git tracks under directory, or None without git."""
    try:
        listing = subprocess.run(["git", "-C", str(REPO), "ls-files", "-z", "--", directory],
                                 capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return None
    return {path for path in listing.split("\0") if path}


def tracked_names(directory: str) -> set[str] | None:
    """Entry names directly under directory that hold a tracked file, or None without git."""
    files = tracked_files(directory)
    if files is None:
        return None
    prefix = directory.rstrip("/") + "/"
    return {path[len(prefix):].split("/", 1)[0] for path in files if path.startswith(prefix)}


def run_names(directory: Path) -> set[str]:
    """Run folder names in directory: the tracked ones, or every visible one without git."""
    names = tracked_names(directory.relative_to(REPO).as_posix())
    if names is None:
        names = {path.name for path in directory.iterdir() if not path.name.startswith(".")}
    return {name for name in names if (directory / name).is_dir()}


def committed(paths: Iterable[Path]) -> list[Path]:
    """The paths git tracks, in their order; every path without git."""
    paths = list(paths)
    files = tracked_files("results")
    if files is None:
        return paths
    return [path for path in paths if path.relative_to(REPO).as_posix() in files]


def run_folder(path: str) -> str:
    """The run folder a results/ path belongs to, e.g. results/load/<run> or results/<run>."""
    parts = path.split("/")
    return "/".join(parts[:3] if len(parts) > 2 and parts[1] in RUN_GROUPS else parts[:2])


def without_local_runs(untracked: list[str]) -> list[str]:
    """Untracked paths, without those in run folders git doesn't track at all (local runs).

    An untracked file inside a committed run folder is still reported.
    """
    files = tracked_files("results")
    if files is None:
        return untracked
    folders = {run_folder(path) for path in files}
    return [path for path in untracked
            if not (path.startswith("results/") and run_folder(path) not in folders)]
