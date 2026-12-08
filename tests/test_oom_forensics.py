"""Unit tests for cgroup OOM forensics around killed reducer subprocesses."""

import json
import subprocess
from pathlib import Path

from harnessminimizer.oom_forensics import (
    build_signal_forensics,
    is_signal_kill_exit,
    snapshot_cgroup_memory,
)
from harnessminimizer.reduction_engines import ReducerInvocation


def test_is_signal_kill_exit_matches_signals_and_137():
    assert is_signal_kill_exit(-9) is True
    assert is_signal_kill_exit(-15) is True
    assert is_signal_kill_exit(137) is True
    assert is_signal_kill_exit(0) is False
    assert is_signal_kill_exit(1) is False
    assert is_signal_kill_exit(124) is False
    assert is_signal_kill_exit(None) is False


def test_snapshot_cgroup_v2_and_delta_calculation(tmp_path):
    cg_root = tmp_path / "sys_fs_cgroup"
    nested = cg_root / "docker" / "container-1"
    nested.mkdir(parents=True)
    proc_cgroup = tmp_path / "proc_cgroup"
    proc_cgroup.write_text("0::/docker/container-1\n", encoding="utf-8")

    (nested / "memory.events").write_text("low 0\nhigh 0\nmax 3\noom 1\noom_kill 2\noom_group_kill 1\n")
    (nested / "memory.current").write_text("1048576\n")
    (nested / "memory.peak").write_text("2097152\n")
    (nested / "memory.max").write_text("4194304\n")
    before = snapshot_cgroup_memory(cgroup_root=cg_root, proc_cgroup=proc_cgroup)
    assert before["cgroup_version"] == "v2"
    assert before["oom_kill"] == 2
    assert before["memory_max"] == 4194304

    (nested / "memory.events").write_text("low 0\nhigh 0\nmax 4\noom 2\noom_kill 3\noom_group_kill 1\n")
    after = snapshot_cgroup_memory(cgroup_root=cg_root, proc_cgroup=proc_cgroup)

    forensics_hit = build_signal_forensics(
        before, after, returncode=-9, started_at="2026-12-08T04:00:00+00:00", exited_at="2026-12-08T04:06:00+00:00",
    )
    assert forensics_hit["signal_number"] == 9
    assert forensics_hit["signal_name"] == "SIGKILL"
    assert forensics_hit["oom_kill_delta"] == 1
    assert "cgroup oom_kill increased by 1 (2 -> 3)" in forensics_hit["summary"]

    forensics_unchanged = build_signal_forensics(
        before, before, returncode=-9, started_at="2026-12-08T04:00:00+00:00", exited_at="2026-12-08T04:06:00+00:00",
    )
    assert forensics_unchanged["oom_kill_delta"] == 0
    assert "cgroup oom_kill unchanged at 2 (delta=0)" in forensics_unchanged["summary"]


def test_snapshot_cgroup_v1_and_unavailable_fallback(tmp_path):
    cg_v1 = tmp_path / "v1"
    (cg_v1 / "memory").mkdir(parents=True)
    (cg_v1 / "memory" / "memory.oom_control").write_text("oom_kill_disable 0\nunder_oom 0\noom_kill 4\n")
    (cg_v1 / "memory" / "memory.usage_in_bytes").write_text("512000\n")
    (cg_v1 / "memory" / "memory.limit_in_bytes").write_text("1024000\n")
    v1_snap = snapshot_cgroup_memory(cgroup_root=cg_v1, proc_cgroup=tmp_path / "missing")
    assert v1_snap["cgroup_version"] == "v1"
    assert v1_snap["oom_kill"] == 4
    assert v1_snap["memory_current"] == 512000

    missing_snap = snapshot_cgroup_memory(cgroup_root=tmp_path / "none", proc_cgroup=tmp_path / "missing")
    assert missing_snap["cgroup_version"] == "unavailable"
    assert missing_snap["oom_kill"] is None
    forensics = build_signal_forensics(
        missing_snap, missing_snap, returncode=137,
        started_at="2026-12-08T04:00:00+00:00", exited_at="2026-12-08T04:06:00+00:00",
    )
    assert forensics["signal_name"] == "SIGKILL"
    assert "cgroup oom_kill unavailable" in forensics["summary"]


def test_reducer_invocation_records_oom_forensics_for_log_and_treereduce(tmp_path, monkeypatch, capsys):
    snapshots = iter([
        {"cgroup_version": "v2", "captured_at": "t0", "oom": 0, "oom_kill": 0, "oom_group_kill": 0, "memory_current": 100, "memory_peak": 200, "memory_max": 1000},
        {"cgroup_version": "v2", "captured_at": "t1", "oom": 1, "oom_kill": 1, "oom_group_kill": 0, "memory_current": 900, "memory_peak": 1000, "memory_max": 1000},
        {"cgroup_version": "v2", "captured_at": "t2", "oom": 1, "oom_kill": 1, "oom_group_kill": 0, "memory_current": 100, "memory_peak": 200, "memory_max": 1000},
        {"cgroup_version": "v2", "captured_at": "t3", "oom": 1, "oom_kill": 1, "oom_group_kill": 0, "memory_current": 100, "memory_peak": 200, "memory_max": 1000},
    ])
    monkeypatch.setattr("harnessminimizer.reduction_engines.snapshot_cgroup_memory", lambda: next(snapshots))

    perses_work = tmp_path / "perses_work"
    perses_work.mkdir()
    perses = ReducerInvocation(
        command=["java", "-jar", "perses.jar"],
        result=perses_work / "out.rs",
        destination=perses_work / "reduced.rs",
        metadata={"tool": "perses"},
        log_path=perses_work / "reducer.log",
    )
    perses_res = perses.run(lambda cmd, **kw: (kw["stdout"].write("working\n"), subprocess.CompletedProcess(cmd, -9))[1])
    assert perses_res.returncode == -9
    assert "oom_kill increased by 1" in perses_res.stdout
    meta = json.loads((perses_work / "reduction_engine.json").read_text())
    assert meta["exit_code"] == -9
    assert meta["oom_forensics"]["oom_kill_delta"] == 1

    tree_work = tmp_path / "tree_work"
    tree_work.mkdir()
    treereduce = ReducerInvocation(
        command=["treereduce-c"],
        result=tree_work / "reduced.c",
        destination=tree_work / "reduced.c",
        metadata={"tool": "treereduce"},
        log_path=None,
    )
    tree_res = treereduce.run(lambda cmd, **kw: subprocess.CompletedProcess(cmd, -9, "raw err", ""))
    assert tree_res.returncode == -9
    assert "oom_kill unchanged at 1 (delta=0)" in tree_res.stdout
    tree_meta = json.loads((tree_work / "reduction_engine.json").read_text())
    assert tree_meta["oom_forensics"]["oom_kill_delta"] == 0
    assert "[!] Reducer exited with SIGKILL" in capsys.readouterr().err
