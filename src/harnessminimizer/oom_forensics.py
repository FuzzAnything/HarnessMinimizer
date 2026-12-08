"""Collect container cgroup memory counters around killed reducer subprocesses."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import signal


def is_signal_kill_exit(returncode: int | None) -> bool:
    """Return True when a subprocess terminated via signal (< 0) or SIGKILL (137)."""
    return returncode is not None and (returncode < 0 or returncode == 137)


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None


def _parse_key_value_ints(path: Path, keys: tuple[str, ...]) -> dict[str, int]:
    text = _read_text(path)
    if text is None:
        return {}
    result: dict[str, int] = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] not in keys:
            continue
        try:
            result[parts[0]] = int(parts[1])
        except ValueError:
            continue
    return result


def _read_int_or_max(path: Path) -> int | str | None:
    text = _read_text(path)
    if text is None:
        return None
    if text == "max":
        return "max"
    try:
        return int(text)
    except ValueError:
        return None


def _resolve_cgroup_v2_dir(cgroup_root: Path, proc_cgroup: Path) -> Path | None:
    if (cgroup_root / "memory.events").is_file():
        return cgroup_root
    text = _read_text(proc_cgroup)
    if text is None:
        return None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and parts[0] == "0":
            rel = parts[2].lstrip("/")
            candidate = cgroup_root / rel if rel else cgroup_root
            if (candidate / "memory.events").is_file():
                return candidate
    return None


def _resolve_cgroup_v1_dir(cgroup_root: Path, proc_cgroup: Path) -> Path | None:
    for candidate in (cgroup_root / "memory", cgroup_root):
        if (candidate / "memory.oom_control").is_file():
            return candidate
    text = _read_text(proc_cgroup)
    if text is None:
        return None
    for line in text.splitlines():
        parts = line.split(":", 2)
        if len(parts) == 3 and "memory" in parts[1].split(","):
            rel = parts[2].lstrip("/")
            for base in (cgroup_root / "memory", cgroup_root):
                candidate = base / rel if rel else base
                if (candidate / "memory.oom_control").is_file():
                    return candidate
    return None


def snapshot_cgroup_memory(
    *,
    cgroup_root: Path = Path("/sys/fs/cgroup"),
    proc_cgroup: Path = Path("/proc/self/cgroup"),
) -> dict[str, int | str | None]:
    """Capture cgroup v2/v1 OOM counters and current memory usage without raising."""
    captured_at = datetime.now(timezone.utc).isoformat()
    v2_dir = _resolve_cgroup_v2_dir(cgroup_root, proc_cgroup)
    if v2_dir is not None:
        events = _parse_key_value_ints(
            v2_dir / "memory.events",
            ("oom", "oom_kill", "oom_group_kill"),
        )
        return {
            "cgroup_version": "v2",
            "captured_at": captured_at,
            "oom": events.get("oom"),
            "oom_kill": events.get("oom_kill"),
            "oom_group_kill": events.get("oom_group_kill"),
            "memory_current": _read_int_or_max(v2_dir / "memory.current"),
            "memory_peak": _read_int_or_max(v2_dir / "memory.peak"),
            "memory_max": _read_int_or_max(v2_dir / "memory.max"),
        }

    v1_dir = _resolve_cgroup_v1_dir(cgroup_root, proc_cgroup)
    if v1_dir is not None:
        oom_control = _parse_key_value_ints(v1_dir / "memory.oom_control", ("oom_kill",))
        return {
            "cgroup_version": "v1",
            "captured_at": captured_at,
            "oom": None,
            "oom_kill": oom_control.get("oom_kill"),
            "oom_group_kill": None,
            "memory_current": _read_int_or_max(v1_dir / "memory.usage_in_bytes"),
            "memory_peak": None,
            "memory_max": _read_int_or_max(v1_dir / "memory.limit_in_bytes"),
        }

    return {
        "cgroup_version": "unavailable",
        "captured_at": captured_at,
        "oom": None,
        "oom_kill": None,
        "oom_group_kill": None,
        "memory_current": None,
        "memory_peak": None,
        "memory_max": None,
    }


def _counter_delta(before: dict, after: dict, key: str) -> int | None:
    start = before.get(key)
    end = after.get(key)
    if type(start) is int and type(end) is int:
        return end - start
    return None


def _signal_info(returncode: int) -> tuple[int | None, str]:
    sig_num = -returncode if returncode < 0 else (returncode - 128 if returncode > 128 else None)
    if sig_num is None:
        return None, "UNKNOWN"
    try:
        return sig_num, signal.Signals(sig_num).name
    except ValueError:
        return sig_num, f"SIG{sig_num}"


def build_signal_forensics(
    before: dict,
    after: dict,
    *,
    returncode: int,
    started_at: str,
    exited_at: str,
) -> dict[str, object]:
    """Summarize cgroup OOM counter changes across a killed reducer execution."""
    signal_number, signal_name = _signal_info(returncode)
    oom_kill_delta = _counter_delta(before, after, "oom_kill")
    oom_delta = _counter_delta(before, after, "oom")
    oom_group_kill_delta = _counter_delta(before, after, "oom_group_kill")

    before_oom_kill = before.get("oom_kill")
    after_oom_kill = after.get("oom_kill")
    cgroup_version = after.get("cgroup_version") or before.get("cgroup_version") or "unavailable"
    if oom_kill_delta is not None and oom_kill_delta > 0:
        summary = (
            f"Reducer exited with {signal_name} (exit={returncode}) at {exited_at}; "
            f"cgroup oom_kill increased by {oom_kill_delta} "
            f"({before_oom_kill} -> {after_oom_kill})."
        )
    elif oom_kill_delta == 0:
        summary = (
            f"Reducer exited with {signal_name} (exit={returncode}) at {exited_at}; "
            f"cgroup oom_kill unchanged at {after_oom_kill} (delta=0)."
        )
    else:
        summary = (
            f"Reducer exited with {signal_name} (exit={returncode}) at {exited_at}; "
            f"cgroup oom_kill unavailable ({cgroup_version})."
        )

    return {
        "returncode": returncode,
        "signal_number": signal_number,
        "signal_name": signal_name,
        "started_at": started_at,
        "exited_at": exited_at,
        "oom_kill_delta": oom_kill_delta,
        "oom_delta": oom_delta,
        "oom_group_kill_delta": oom_group_kill_delta,
        "before": before,
        "after": after,
        "summary": summary,
    }
