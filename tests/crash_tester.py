#!/usr/bin/env python3
import time

_PROCESS_ENTRY_MONOTONIC_NS = time.perf_counter_ns()
_PROCESS_ENTRY_WALL_NS = time.time_ns()

import fcntl
import os
import json
import re
import resource
import subprocess
import sys
import tempfile
import argparse
from pathlib import Path

__script_dir__ = os.path.dirname(os.path.realpath(__file__))
__project_root__ = Path(__script_dir__).parent
sys.path.insert(0, str(__project_root__ / "src"))
PHASE3_SANITIZER_FLAGS = ["-fsanitize=address,fuzzer,undefined"]

from harnessminimizer.debug_log import open_debug_log
from harnessminimizer.safe_files import copy_regular_file

from harnessminimizer.process_supervisor import (
    run_supervised, termination_guard, runner_request, OutputLimitExceeded,
)
from harnessminimizer.crash_evidence import (
    CANDIDATE_EVIDENCE_ATTEMPTS, EvidenceResult, retry_missing_evidence,
)
from harnessminimizer.source_alias import (
    SOURCE_ALIASES_MARKER, SourceAliases, matches_crash_location, matches_crash_pattern,
)
from harnessminimizer.symbolized_trace import TRACE_SET_ENV, SymbolizedTraceReference, extract_stack_trace
from harnessminimizer.reduction_budget import CHECKPOINT_START_ENV
from harnessminimizer.source_language import C, CPP, RUST, language_for_path

from harnessminimizer.reducer_runner import (
    AMORTIZED_FALLBACK_STATE_SUFFIX,
    AUTO_VAR_INIT_PATTERN_FLAG,
    PHASE3_DIRECT_OPT_FLAGS,
    PHASE3_PCH_OPT_FLAGS,
    PHASE3_SPLIT_OPT_FLAGS,
    PHASE3_WARNING_FLAGS,
    PHASE3_PLUGIN_SANITIZER_FLAGS,
    RUNTIME_ERROR_PATTERN,
    UBSAN_PATTERN,
    STACK_FRAME_COUNT_PATTERN,
    LLVMFuzzerTestOneInput_PATTERN,
    _frame_matches_harness_source,
    count_first_stack_trace_frames,
    elf_defines_global_symbol,
    extract_first_dynamic_library_crash_site,
    extract_first_sanitizer_stack_trace,
    extract_symbolized_crash_location,
    fdp_wide_trace_path,
    runtime_library_env,
    sanitizer_asan_options,
)
# STACK_FRAME_COUNT_PATTERN = re.compile(r"^\s*#\d+\s+0x[0-9a-fA-F]+\b")
# LLVMFuzzerTestOneInput_PATTERN = re.compile(r"\bLLVMFuzzerTestOneInput\b")
UNINITIALIZED_COMPILE_ERROR_PATTERN = re.compile(r"(?i)(?:\[-Wuninitialized\]|uninitialized)")
AMORTIZED_UNDEFINED_SYMBOL_LOAD_PATTERN = re.compile(
    r"dlopen candidate failed: .*undefined symbol:"
)
LIBFUZZER_OOM_PATTERN = re.compile(r"ERROR:\s*libFuzzer:\s*out-of-memory\b")
POC_RUNTIME_ARG_MARKER = "HARNESSMINIMIZER_POC_RUNTIME_ARG="
AMORTIZED_FALLBACK_FAST_PROBE_INTERVAL = 1000


def _add_profile_duration(args: argparse.Namespace, field: str, started_ns: int) -> None:
    elapsed_ns = time.perf_counter_ns() - started_ns
    setattr(args, field, int(getattr(args, field, 0)) + elapsed_ns)


def _run_profiled_subprocess(
    args: argparse.Namespace,
    field: str,
    command: list[str],
    **kwargs,
) -> subprocess.CompletedProcess:
    started_ns = time.perf_counter_ns() if getattr(args, "profile_file", None) else None
    try:
        return run_supervised(command, **kwargs)
    except (subprocess.TimeoutExpired, OutputLimitExceeded) as exc:
        # A supervised build failure still goes through the normal checker
        # finalizer, preserving --profile records.
        def as_text(value):
            return value.decode("utf-8", errors="replace") if isinstance(value, bytes) else value or ""
        return subprocess.CompletedProcess(
            command, 124 if isinstance(exc, subprocess.TimeoutExpired) else 125,
            as_text(getattr(exc, "stdout", None)),
            as_text(getattr(exc, "stderr", None)) + str(exc),
        )
    finally:
        if started_ns is not None:
            _add_profile_duration(args, field, started_ns)


def _append_profile_record(args: argparse.Namespace, result_code: int) -> None:
    profile_file = getattr(args, "profile_file", None)
    if not profile_file:
        return

    oracle_started_ns = getattr(args, "_profile_oracle_started_ns", None)
    if oracle_started_ns is not None:
        _add_profile_duration(args, "_profile_oracle_ns", oracle_started_ns)
        args._profile_oracle_started_ns = None

    end_monotonic_ns = time.perf_counter_ns()
    end_wall_ns = time.time_ns()
    main_started_ns = int(
        getattr(args, "_profile_main_started_ns", _PROCESS_ENTRY_MONOTONIC_NS)
    )
    build_started_ns = int(getattr(args, "_profile_build_started_ns", main_started_ns))
    self_usage = resource.getrusage(resource.RUSAGE_SELF)
    child_usage = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        source_bytes = os.path.getsize(args.source)
    except OSError:
        source_bytes = 0

    record = {
        "schema_version": 1,
        "pid": os.getpid(),
        "start_wall_ns": _PROCESS_ENTRY_WALL_NS,
        "end_wall_ns": end_wall_ns,
        "source_bytes": source_bytes,
        "result_code": result_code,
        "compile_success": getattr(args, "_debug_compile_success", None),
        "mode": (
            "pch"
            if args.pch
            else "split"
            if args.split
            else "direct"
        ),
        "amortized_link": bool(args.amortized_runner_socket),
        "symbolize": bool(args.symbolize),
        "auto_var_init_pattern": bool(getattr(args, "auto_var_init_pattern", False)),
        "durations_ns": {
            "python_import_ns": max(0, main_started_ns - _PROCESS_ENTRY_MONOTONIC_NS),
            "argument_setup_ns": max(0, build_started_ns - main_started_ns),
            "compile_ns": int(getattr(args, "_profile_compile_ns", 0)),
            "compile_link_ns": int(getattr(args, "_profile_compile_link_ns", 0)),
            "link_ns": int(getattr(args, "_profile_link_ns", 0)),
            "execute_ns": int(getattr(args, "_profile_execute_ns", 0)),
            "oracle_ns": int(getattr(args, "_profile_oracle_ns", 0)),
            "total_ns": max(0, end_monotonic_ns - _PROCESS_ENTRY_MONOTONIC_NS),
        },
        "cpu_ns": {
            "self_user_ns": int(self_usage.ru_utime * 1_000_000_000),
            "self_system_ns": int(self_usage.ru_stime * 1_000_000_000),
            "children_user_ns": int(child_usage.ru_utime * 1_000_000_000),
            "children_system_ns": int(child_usage.ru_stime * 1_000_000_000),
        },
    }
    payload = (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")
    descriptor = os.open(
        profile_file,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND,
        0o644,
    )
    try:
        # O_APPEND plus one small write keeps concurrent candidate records
        # independent on the Linux filesystems used by the reducer.
        os.write(descriptor, payload)
    finally:
        os.close(descriptor)


def get_project_root():
    return __project_root__

def get_fdp_header_dir():
    return os.path.join(get_project_root(), "include")


def split_flags(flags: str | None) -> list[str]:
    return flags.split() if flags else []


def phase3_replay_flags(
    fdp_trace: str | None,
    *,
    external_replay_runtime: bool = False,
) -> list[str]:
    if not fdp_trace:
        return []
    flags = [f"-I{get_fdp_header_dir()}", "-DFDP_MIN_MODE_REPLAY"]
    if external_replay_runtime:
        flags.append("-DFDP_MIN_EXTERNAL_REPLAY_RUNTIME")
    return flags


def _finalize_result(args: argparse.Namespace, result_code: int) -> int:
    try:
        _append_profile_record(args, result_code)
    except Exception as exc:
        print(f"[PROFILE] Failed to append candidate record: {exc}", file=sys.stderr)
    try:
        _append_debug_record(args, result_code)
    except Exception as exc:
        print(f"[DEBUG] Failed to append candidate record: {exc}", file=sys.stderr)
    exec_time_ms = getattr(args, "_last_exec_time_ms", None)
    if getattr(args, "print_exec_time_ms", False) and exec_time_ms is not None:
        print(f"HARNESSMINIMIZER_EXEC_TIME_MS={exec_time_ms}")
    return result_code


def _debug_field(value) -> str:
    if value is None:
        return "not-evaluated"
    if isinstance(value, bool):
        return "yes" if value else "no"
    return str(value)


def _append_debug_record(args: argparse.Namespace, tester_return_code: int) -> None:
    debug_log = getattr(args, "debug_log", None)
    if not debug_log:
        return

    actual_site = getattr(args, "_debug_dynamic_crash_site", None)
    if actual_site is None:
        actual_site_text = "not-found"
    else:
        actual_site_text = f"{actual_site.library_path}+{actual_site.offset}"

    trace = getattr(args, "_debug_first_stack_trace", None)
    compile_error = getattr(args, "_last_compile_error", None)
    compile_cmd = getattr(args, "_last_compile_cmd", None)
    lines = [
        "===== candidate =====",
        f"stage: {getattr(args, 'debug_stage', 'unspecified')}",
        f"pid: {os.getpid()}",
        f"source_path: {Path(args.source).resolve()}",
        f"compile_success: {_debug_field(getattr(args, '_debug_compile_success', None))}",
        f"first_execution_return_code: {_debug_field(getattr(args, '_debug_first_execution_return_code', None))}",
        f"execution_return_code: {_debug_field(getattr(args, '_debug_execution_return_code', None))}",
        f"oom_retry_attempted: {_debug_field(getattr(args, '_debug_oom_retry_attempted', None))}",
        f"tester_return_code: {tester_return_code}",
        f"returned_77: {_debug_field(tester_return_code == 77)}",
        f"crash_pattern_matched: {_debug_field(getattr(args, '_debug_crash_pattern_matched', None))}",
        f"dynamic_crash_site_found: {_debug_field(getattr(args, '_debug_dynamic_crash_site_found', None))}",
        f"dynamic_crash_site_matched: {_debug_field(getattr(args, '_debug_dynamic_crash_site_matched', None))}",
        f"dynamic_crash_site: {actual_site_text}",
    ]
    if compile_cmd:
        lines.append(f"compile_command: {' '.join(compile_cmd)}")
    if compile_error:
        lines.extend(["compile_error:", compile_error])
    lines.extend(
        [
            "first_stack_trace:",
            trace or "<no-first-stack-trace-found>",
            "===== end candidate =====",
            "",
        ]
    )

    with open_debug_log(Path(debug_log)) as handle:
        handle.write("\n".join(lines))
        handle.flush()
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _update_last_interesting_file(source_path: str, snapshot_path: str | None) -> None:
    if not snapshot_path:
        return
    # Budgeted searches checkpoint only during their final four minutes. Check
    # before mkdir/comparison/copy so earlier accepted candidates do no snapshot
    # filesystem work. Unbounded explicit snapshots retain their usual behavior.
    checkpoint_start = os.environ.get(CHECKPOINT_START_ENV)
    if checkpoint_start is not None and time.monotonic() < float(checkpoint_start):
        return

    snapshot = Path(snapshot_path)
    copy_regular_file(Path(source_path), snapshot, skip_empty=True, create_parent=True,
                      skip_identical=True)


def compile_error_mentions_uninitialized(error_text: str | None) -> bool:
    return bool(error_text and UNINITIALIZED_COMPILE_ERROR_PATTERN.search(error_text))


def _remember_compile_failure(
    args: argparse.Namespace,
    *,
    err_msg: str,
    compile_cmd: list[str],
) -> None:
    args._last_compile_error = err_msg
    args._last_compile_cmd = list(compile_cmd)
    args._last_compile_uninitialized = compile_error_mentions_uninitialized(err_msg)


def _reset_compile_failure_state(args: argparse.Namespace) -> None:
    args._last_compile_error = None
    args._last_compile_cmd = None
    args._last_compile_uninitialized = False


def _amortized_fallback_state_path(socket_path: str) -> Path:
    return Path(socket_path + AMORTIZED_FALLBACK_STATE_SUFFIX)


def _parse_amortized_fallback_remaining(text: str) -> int:
    try:
        return max(0, int(text.strip() or "0"))
    except ValueError:
        return 0


def _read_locked_amortized_fallback_remaining(handle) -> int:
    handle.seek(0)
    return _parse_amortized_fallback_remaining(handle.read())


def _write_locked_amortized_fallback_remaining(handle, remaining: int) -> None:
    handle.seek(0)
    handle.truncate()
    handle.write(f"{max(0, remaining)}\n")
    handle.flush()


def _fallback_link_flags(args: argparse.Namespace) -> str | None:
    return getattr(args, "amortized_plugin_fallback_link_flags", None)


def _enable_amortized_fallback_first(
    args: argparse.Namespace,
    *,
    probe_interval: int = AMORTIZED_FALLBACK_FAST_PROBE_INTERVAL,
) -> None:
    socket_path = getattr(args, "amortized_runner_socket", None)
    if not socket_path or not _fallback_link_flags(args):
        return

    state_path = _amortized_fallback_state_path(socket_path)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    with state_path.open("a+", encoding="utf-8") as handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        remaining = _read_locked_amortized_fallback_remaining(handle)
        _write_locked_amortized_fallback_remaining(
            handle,
            max(remaining, probe_interval),
        )
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _reserve_amortized_fallback_first(args: argparse.Namespace) -> bool:
    socket_path = getattr(args, "amortized_runner_socket", None)
    if not socket_path or not _fallback_link_flags(args):
        return False

    state_path = _amortized_fallback_state_path(socket_path)
    try:
        handle = state_path.open("r+", encoding="utf-8")
    except FileNotFoundError:
        return False

    with handle:
        fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        remaining = _read_locked_amortized_fallback_remaining(handle)
        if remaining <= 0:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
            return False
        _write_locked_amortized_fallback_remaining(handle, remaining - 1)
        fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        return True


def amortized_initial_plugin_link_flags(args: argparse.Namespace) -> str | None:
    required = getattr(args, "amortized_plugin_required_link_flags", None)
    if required:
        return required
    fallback_link_flags = _fallback_link_flags(args)
    if fallback_link_flags and _reserve_amortized_fallback_first(args):
        return fallback_link_flags
    return None


def auto_var_init_flags(args: argparse.Namespace) -> list[str]:
    return [AUTO_VAR_INIT_PATTERN_FLAG] if getattr(args, "auto_var_init_pattern", False) else []


def source_language(args: argparse.Namespace):
    selected = getattr(args, "source_language", None)
    if selected is not None:
        if selected == "c":
            return C
        if selected == "rust":
            return RUST
        return CPP
    return language_for_path(args.source)


def compile_rust(args: argparse.Namespace, output_path: str) -> tuple[int, str | None]:
    _reset_compile_failure_state(args)
    from harnessminimizer.rust_support import compile_rust_candidate

    started_ns = time.perf_counter_ns() if getattr(args, "profile_file", None) else None
    try:
        rc, compile_cmd, err_msg = compile_rust_candidate(
            args.source,
            output_path,
            args.compile_flags,
            args.link_flags,
        )
    finally:
        if started_ns is not None:
            _add_profile_duration(args, "_profile_compile_link_ns", started_ns)
    if rc != 0:
        err_text = err_msg or "Unknown Rust compilation error"
        _remember_compile_failure(args, err_msg=err_text, compile_cmd=compile_cmd)
        print(f"Rust compilation failed: {compile_cmd} {err_text}", file=sys.stderr)
        return -1, None
    return 0, None


def compile_direct(args: argparse.Namespace, output_path: str) -> tuple[int, str | None]:
    _reset_compile_failure_state(args)
    compile_cmd = [
        source_language(args).compiler,
        *phase3_replay_flags(args.fdp_trace),
        *PHASE3_SANITIZER_FLAGS,
        *PHASE3_DIRECT_OPT_FLAGS,
        *PHASE3_WARNING_FLAGS,
        *auto_var_init_flags(args),
        *split_flags(args.compile_flags),
        *source_language(args).source_args(args.source),
        "-o",
        output_path,
        *split_flags(args.link_flags),
    ]

    compile_proc = _run_profiled_subprocess(
        args,
        "_profile_compile_link_ns",
        compile_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        err_msg = compile_proc.stderr.strip() or compile_proc.stdout.strip() or "Unknown compilation error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
        print(f"Compilation failed: {compile_cmd} {err_msg}", file=sys.stderr)
        return -1, None
    return 0, None


def compile_split(args: argparse.Namespace, output_path: str) -> tuple[int, str | None]:
    _reset_compile_failure_state(args)
    pid = os.getpid()
    with tempfile.NamedTemporaryFile(prefix=f"poc_{pid}_", suffix=".o", delete=False, dir=os.environ.get("HARNESSMINIMIZER_TMPDIR", "/tmp")) as obj_file:
        object_path = obj_file.name

    compile_cmd = [
        source_language(args).compiler,
        "-Qunused-arguments",
        *phase3_replay_flags(args.fdp_trace),
        *PHASE3_SANITIZER_FLAGS,
        *PHASE3_SPLIT_OPT_FLAGS,
        *PHASE3_WARNING_FLAGS,
        *auto_var_init_flags(args),
        "-c",
        *split_flags(args.compile_flags),
        *source_language(args).source_args(args.source),
        "-o",
        object_path,
    ]

    compile_proc = _run_profiled_subprocess(
        args,
        "_profile_compile_ns",
        compile_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        err_msg = compile_proc.stderr.strip() or compile_proc.stdout.strip() or "Unknown compilation error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
        print(f"Compilation failed: {compile_cmd} {err_msg}", file=sys.stderr)
        return -1, object_path

    link_cmd = [
        source_language(args).compiler,
        "-Qunused-arguments",
        *PHASE3_SANITIZER_FLAGS,
        object_path,
        "-o",
        output_path,
        *split_flags(args.link_flags),
    ]
    link_proc = _run_profiled_subprocess(
        args,
        "_profile_link_ns",
        link_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if link_proc.returncode != 0:
        err_msg = link_proc.stderr.strip() or link_proc.stdout.strip() or "Unknown link error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=link_cmd)
        print(f"Linking failed: {link_cmd} {err_msg}", file=sys.stderr)
        return -1, object_path
    return 0, object_path


def compile_with_pch(args: argparse.Namespace, output_path: str) -> tuple[int, str | None]:
    _reset_compile_failure_state(args)
    if not args.pch_path:
        _remember_compile_failure(args, err_msg="--pch requires --pch-path", compile_cmd=[source_language(args).compiler])
        print("Compilation failed: --pch requires --pch-path", file=sys.stderr)
        return -1, None
    if not os.path.exists(args.pch_path):
        _remember_compile_failure(
            args,
            err_msg=f"PCH file does not exist: {args.pch_path}",
            compile_cmd=[source_language(args).compiler, "-include-pch", args.pch_path],
        )
        print(f"Compilation failed: PCH file does not exist: {args.pch_path}", file=sys.stderr)
        return -1, None

    pid = os.getpid()
    with tempfile.NamedTemporaryFile(prefix=f"poc_{pid}_", suffix=".o", delete=False, dir=os.environ.get("HARNESSMINIMIZER_TMPDIR", "/tmp")) as obj_file:
        object_path = obj_file.name

    sanitizer_flags = (
        PHASE3_PLUGIN_SANITIZER_FLAGS
        if getattr(args, "pch_amortized_link", False)
        else PHASE3_SANITIZER_FLAGS
    )

    compile_cmd = [
        source_language(args).compiler,
        "-Qunused-arguments",
        "-include-pch",
        args.pch_path,
        *phase3_replay_flags(
            args.fdp_trace,
            external_replay_runtime=bool(
                getattr(args, "amortized_runner_socket", None)
                or getattr(args, "pch_amortized_link", False)
            ),
        ),
        *sanitizer_flags,
        *PHASE3_PCH_OPT_FLAGS,
        *PHASE3_WARNING_FLAGS,
        *auto_var_init_flags(args),
        *(["-fPIC"] if getattr(args, "pch_amortized_link", False) else []),
        "-c",
        *split_flags(args.compile_flags),
        *source_language(args).source_args(args.source),
        "-o",
        object_path,
    ]

    compile_proc = _run_profiled_subprocess(
        args,
        "_profile_compile_ns",
        compile_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        err_msg = compile_proc.stderr.strip() or compile_proc.stdout.strip() or "Unknown compilation error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
        print(f"Compilation failed: {compile_cmd} {err_msg}", file=sys.stderr)
        return -1, object_path

    link_cmd = [
        source_language(args).compiler,
        "-Qunused-arguments",
        *PHASE3_SANITIZER_FLAGS,
        object_path,
        "-o",
        output_path,
        *split_flags(args.link_flags),
    ]
    link_proc = _run_profiled_subprocess(
        args,
        "_profile_link_ns",
        link_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if link_proc.returncode != 0:
        err_msg = link_proc.stderr.strip() or link_proc.stdout.strip() or "Unknown link error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=link_cmd)
        print(f"Linking failed: {link_cmd} {err_msg}", file=sys.stderr)
        return -1, object_path
    return 0, object_path


def compile_amortized_plugin(
    args: argparse.Namespace,
    output_path: str,
    link_flags: str | None = None,
) -> tuple[int, str | None]:
    """Compile a candidate as a small DSO without relinking target libraries."""
    _reset_compile_failure_state(args)
    args._amortized_plugin_fallback_linked = False
    pid = os.getpid()
    with tempfile.NamedTemporaryFile(
        prefix=f"poc_{pid}_", suffix=".o", delete=False, dir=os.environ.get("HARNESSMINIMIZER_TMPDIR", "/tmp")
    ) as obj_file:
        object_path = obj_file.name

    compile_cmd = [source_language(args).compiler, "-Qunused-arguments"]
    if args.pch:
        if not args.pch_path or not os.path.exists(args.pch_path):
            err_msg = f"PCH file does not exist: {args.pch_path}"
            _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
            print(f"Compilation failed: {err_msg}", file=sys.stderr)
            return -1, object_path
        compile_cmd.extend(["-include-pch", args.pch_path])
        opt_flags = PHASE3_PCH_OPT_FLAGS
    else:
        opt_flags = PHASE3_SPLIT_OPT_FLAGS
    compile_cmd.extend(
        [
            *phase3_replay_flags(
                args.fdp_trace,
                external_replay_runtime=bool(args.amortized_runner_socket),
            ),
            *PHASE3_PLUGIN_SANITIZER_FLAGS,
            *opt_flags,
            *PHASE3_WARNING_FLAGS,
            *auto_var_init_flags(args),
            "-fPIC",
            "-c",
            *split_flags(args.compile_flags),
            *source_language(args).source_args(args.source),
            "-o",
            object_path,
        ]
    )
    compile_proc = _run_profiled_subprocess(
        args,
        "_profile_compile_ns",
        compile_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if compile_proc.returncode != 0:
        err_msg = compile_proc.stderr.strip() or compile_proc.stdout.strip() or "Unknown compilation error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
        print(f"Compilation failed: {compile_cmd} {err_msg}", file=sys.stderr)
        return -1, object_path

    required_symbol = getattr(args, "require_entry_symbol", None)
    if required_symbol and not elf_defines_global_symbol(object_path, required_symbol):
        err_msg = f"Missing required entry symbol: {required_symbol}"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=compile_cmd)
        print(f"Compilation failed: {err_msg}", file=sys.stderr)
        return -1, object_path

    if link_amortized_plugin(args, object_path, output_path, link_flags) != 0:
        return -1, object_path
    args._amortized_plugin_fallback_linked = bool(link_flags)
    return 0, object_path


def link_amortized_plugin(
    args: argparse.Namespace,
    object_path: str,
    output_path: str,
    link_flags: str | None = None,
) -> int:
    link_cmd = [
        source_language(args).compiler,
        "-Qunused-arguments",
        "-shared",
        *PHASE3_PLUGIN_SANITIZER_FLAGS,
        object_path,
        *split_flags(link_flags),
        "-o",
        output_path,
    ]
    link_proc = _run_profiled_subprocess(
        args,
        "_profile_link_ns",
        link_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )
    if link_proc.returncode != 0:
        err_msg = link_proc.stderr.strip() or link_proc.stdout.strip() or "Unknown plugin link error"
        _remember_compile_failure(args, err_msg=err_msg, compile_cmd=link_cmd)
        print(f"Plugin linking failed: {link_cmd} {err_msg}", file=sys.stderr)
        return -1
    return 0


def run_with_amortized_runner(socket_path: str, plugin_path: str, exec_timeout_ms: int | None = None) -> tuple[int, str]:
    timeout = 300 if exec_timeout_ms is None else max(1, (exec_timeout_ms + 999) // 1000)
    header, output = runner_request(socket_path, plugin_path, timeout=timeout + 5)
    if len(header) != 2:
        raise RuntimeError("Invalid amortized-link runner response")
    return int(header[0]), output.decode("utf-8", errors="replace")


def run_executable(
    exec_cmd: list[str],
    *,
    env: dict[str, str],
    exec_timeout_ms: int | None,
) -> tuple[int, str, int]:
    timeout_seconds = (
        None
        if exec_timeout_ms is None or exec_timeout_ms <= 0
        else exec_timeout_ms / 1000.0
    )
    started_at = time.monotonic()
    try:
        run_proc = run_supervised(
            exec_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=env,
            check=False,
            timeout=timeout_seconds,
        )
        status = run_proc.returncode
        run_log = run_proc.stdout + run_proc.stderr
    except subprocess.TimeoutExpired as exc:
        status = 124
        parts: list[str] = []
        if exc.stdout:
            parts.append(exc.stdout if isinstance(exc.stdout, str) else exc.stdout.decode("utf-8", errors="replace"))
        if exc.stderr:
            parts.append(exc.stderr if isinstance(exc.stderr, str) else exc.stderr.decode("utf-8", errors="replace"))
        if timeout_seconds is None:
            parts.append("Execution timed out.\n")
        else:
            parts.append(f"Execution timed out after {timeout_seconds:.3f} seconds.\n")
        run_log = "".join(parts)
    except OutputLimitExceeded as exc:
        status, run_log = 125, str(exc) + "\n"
    elapsed_ms = max(1, int((time.monotonic() - started_at) * 1000))
    return status, run_log, elapsed_ms


def _standalone_retry_exec_cmd_without_rss_limit(exec_cmd: list[str]) -> list[str]:
    if not exec_cmd:
        return exec_cmd
    return [exec_cmd[0], "-rss_limit_mb=0", *exec_cmd[1:]]


def _should_retry_without_rss_limit(
    args: argparse.Namespace,
    run_log: str,
) -> bool:
    return bool(
        getattr(args, "retry_oom_without_rss_limit", False)
        and LIBFUZZER_OOM_PATTERN.search(run_log)
    )


def run_standalone_candidate(
    args: argparse.Namespace,
    exec_cmd: list[str],
    *,
    env: dict[str, str],
) -> tuple[int, str, int]:
    status, run_log, exec_time_ms = run_executable(
        exec_cmd,
        env=env,
        exec_timeout_ms=args.exec_timeout_ms,
    )
    args._debug_first_execution_return_code = status
    args._debug_oom_retry_attempted = False

    if not _should_retry_without_rss_limit(args, run_log):
        return status, run_log, exec_time_ms

    args._debug_oom_retry_attempted = True
    retry_cmd = _standalone_retry_exec_cmd_without_rss_limit(exec_cmd)
    retry_status, retry_log, retry_exec_time_ms = run_executable(
        retry_cmd,
        env=env,
        exec_timeout_ms=args.exec_timeout_ms,
    )
    if retry_status == 77:
        print(f"{POC_RUNTIME_ARG_MARKER}-rss_limit_mb=0")
    return retry_status, retry_log, retry_exec_time_ms


def should_retry_amortized_plugin_with_fallback(status: int, run_log: str) -> bool:
    return status == 125 and bool(AMORTIZED_UNDEFINED_SYMBOL_LOAD_PATTERN.search(run_log))


def run_with_amortized_runner_timed(
    socket_path: str,
    plugin_path: str,
    exec_timeout_ms: int | None = None,
) -> tuple[int, str, int]:
    started_at = time.monotonic()
    status, run_log = run_with_amortized_runner(socket_path, plugin_path, exec_timeout_ms)
    elapsed_ms = max(1, int((time.monotonic() - started_at) * 1000))
    return status, run_log, elapsed_ms


def run_with_amortized_runner_maybe_fallback(
    args: argparse.Namespace,
    output_path: str,
    object_path: str | None,
) -> tuple[int | None, str]:
    status, run_log = run_with_amortized_runner(
        args.amortized_runner_socket,
        output_path,
        getattr(args, "exec_timeout_ms", None),
    )
    fallback_link_flags = getattr(args, "amortized_plugin_fallback_link_flags", None)
    if (
        object_path
        and fallback_link_flags
        and not bool(getattr(args, "_amortized_plugin_fallback_linked", False))
        and should_retry_amortized_plugin_with_fallback(status, run_log)
    ):
        if link_amortized_plugin(
            args,
            object_path,
            output_path,
            fallback_link_flags,
        ) != 0:
            return None, ""
        args._amortized_plugin_fallback_linked = True
        _enable_amortized_fallback_first(args)
        status, run_log = run_with_amortized_runner(
            args.amortized_runner_socket,
            output_path,
            getattr(args, "exec_timeout_ms", None),
        )
    return status, run_log


def run_with_amortized_runner_maybe_fallback_timed(
    args: argparse.Namespace,
    output_path: str,
    object_path: str | None,
) -> tuple[int | None, str, int | None]:
    status, run_log, exec_time_ms = run_with_amortized_runner_timed(
        args.amortized_runner_socket,
        output_path,
        getattr(args, "exec_timeout_ms", None),
    )
    fallback_link_flags = getattr(args, "amortized_plugin_fallback_link_flags", None)
    if (
        object_path
        and fallback_link_flags
        and not bool(getattr(args, "_amortized_plugin_fallback_linked", False))
        and should_retry_amortized_plugin_with_fallback(status, run_log)
    ):
        if link_amortized_plugin(
            args,
            object_path,
            output_path,
            fallback_link_flags,
        ) != 0:
            return None, "", None
        args._amortized_plugin_fallback_linked = True
        _enable_amortized_fallback_first(args)
        status, run_log, exec_time_ms = run_with_amortized_runner_timed(
            args.amortized_runner_socket,
            output_path,
            getattr(args, "exec_timeout_ms", None),
        )
    return status, run_log, exec_time_ms


def _check_stack_trace(
    run_log: str,
    stack_trace_file: str,
    source_path: str,
) -> bool:
    """Check the stack trace from a symbolize=1 run against the stored pattern."""
    stored_pattern = Path(stack_trace_file).read_text(encoding="utf-8").strip()
    if not stored_pattern:
        print("[*] No stored stack trace pattern; skipping stack trace check.")
        return True

    raw_trace = extract_stack_trace(run_log, harness_path=source_path)
    if raw_trace is None:
        print("[-] No stack trace found in symbolized output.")
        return False

    if re.search(stored_pattern, raw_trace) is not None:
        print("[+] Stack trace validation passed.")
        return True

    print("[-] Stack trace does not match the stored pattern.")
    return False


def _classify_dynamic_crash_site(
    run_log: str,
    expected_library: str,
    expected_offset: str,
) -> EvidenceResult:
    site = extract_first_dynamic_library_crash_site(
        run_log,
        expected_library=expected_library,
    )
    if site is None:
        print(
            "[-] Dynamic crash-site offset did not match. "
            f"Could not find a frame for {expected_library} in the first stack trace."
        )
        return EvidenceResult.MISSING_EVIDENCE

    if site.offset.lower() == expected_offset.lower():
        print("[+] Dynamic crash-site offset validation passed.")
        return EvidenceResult.MATCH

    print(
        "[-] Dynamic crash-site offset did not match. "
        f"Expected {expected_library}+{expected_offset.lower()}, "
        f"got {site.library_path}+{site.offset}."
    )
    return EvidenceResult.MISMATCH


def _check_dynamic_crash_site(
    run_log: str,
    expected_library: str,
    expected_offset: str,
) -> bool:
    return _classify_dynamic_crash_site(
        run_log, expected_library, expected_offset,
    ) is EvidenceResult.MATCH


def _classify_crash_location_pattern(
    run_log: str,
    stored_pattern: str,
    source_path: str,
    *,
    aliases: SourceAliases | None = None,
) -> EvidenceResult:
    pattern = stored_pattern.strip()
    if not pattern:
        print("[*] No stored crash-location pattern; skipping crash-location check.")
        return EvidenceResult.MATCH

    location = extract_symbolized_crash_location(run_log, harness_path=source_path)
    if location is None:
        print("[-] No symbolized crash location found in the first stack trace.")
        return EvidenceResult.MISSING_EVIDENCE

    if matches_crash_location(pattern, location, aliases):
        print("[+] Symbolized crash-location validation passed.")
        return EvidenceResult.MATCH

    print(
        "[-] Symbolized crash location did not match. "
        f"Expected pattern {pattern!r}, got {location!r}."
    )
    return EvidenceResult.MISMATCH


def _check_crash_location_pattern(
    run_log: str,
    stored_pattern: str,
    source_path: str,
) -> bool:
    return _classify_crash_location_pattern(
        run_log, stored_pattern, source_path,
    ) is EvidenceResult.MATCH


def _check_crash_location(
    run_log: str,
    crash_location_file: str,
    source_path: str,
) -> bool:
    stored_pattern = Path(crash_location_file).read_text(encoding="utf-8").strip()
    return _check_crash_location_pattern(run_log, stored_pattern, source_path)


def _stack_depth_is_advisory(
    args: argparse.Namespace,
    *,
    use_symbolize: bool,
) -> bool:
    if getattr(args, "strict_stack_depth", False):
        return False
    if use_symbolize:
        return True
    return bool(args.dynamic_crash_site_library and args.dynamic_crash_site_offset)


def _evaluate_candidate_crash(
    args: argparse.Namespace, status: int, run_log: str,
) -> tuple[EvidenceResult, str | None]:
    """Evaluate one report without combining evidence or finalizing the candidate."""
    use_symbolize = args.symbolize
    aliases = getattr(args, "_source_aliases", None)
    trace_reference = getattr(args, "_reference_traces", None)
    if args.debug_log:
        args._debug_execution_return_code = status
        args._debug_crash_pattern_matched = (
            None
            if args.skip_crash_pattern
            else matches_crash_pattern(args.crash_pattern, run_log, aliases)
        )
        args._debug_dynamic_crash_site = extract_first_dynamic_library_crash_site(
            run_log,
            args.link_flags,
            expected_library=args.dynamic_crash_site_library,
        )
        args._debug_dynamic_crash_site_found = (
            args._debug_dynamic_crash_site is not None
        )
        if args.dynamic_crash_site_library and args.dynamic_crash_site_offset:
            args._debug_dynamic_crash_site_matched = bool(
                args._debug_dynamic_crash_site is not None
                and args._debug_dynamic_crash_site.offset.lower()
                == args.dynamic_crash_site_offset.lower()
            )
        args._debug_first_stack_trace = extract_first_sanitizer_stack_trace(run_log)

    if source_language(args) == RUST:
        from harnessminimizer.rust_support import is_rust_crash_exit_code
        crash_exit = is_rust_crash_exit_code(status, run_log)
    else:
        crash_exit = status == 77
    if not crash_exit:
        print(
            f"Crash did not reproduce. Exit status: {status}\n"
            f"Execution log:\n{run_log}"
        )
        return EvidenceResult.MISMATCH, None

    # First: crash pattern must match unless a caller intentionally uses
    # this run only for symbolized stack/depth validation.
    relaxed_ubsan = False
    if not args.skip_crash_pattern and not matches_crash_pattern(args.crash_pattern, run_log, aliases):
        relaxed_ubsan = bool(
            use_symbolize and getattr(args, "allow_ubsan_pattern_mismatch", False)
            and re.search(r"runtime(?:\\s[+*]?|\\ |\s)+error|UndefinedBehaviorSanitizer", args.crash_pattern, re.IGNORECASE)
            and (RUNTIME_ERROR_PATTERN.search(run_log) or UBSAN_PATTERN.search(run_log))
        )
        if not relaxed_ubsan:
            print(f"Crash pattern did not match. Exit status: {status}\n, crash pattern: {args.crash_pattern}\nExecution log:\n{run_log}")
            return EvidenceResult.MISMATCH, None

    # A known mismatch takes precedence over missing evidence in another check.
    missing = None
    if not use_symbolize and args.dynamic_crash_site_library and args.dynamic_crash_site_offset:
        result = _classify_dynamic_crash_site(
            run_log, args.dynamic_crash_site_library, args.dynamic_crash_site_offset,
        )
        if result is EvidenceResult.MISMATCH:
            print(f"Execution log:\n{run_log}")
            return result, None
        if result is EvidenceResult.MISSING_EVIDENCE:
            missing = "dynamic crash-site evidence (symbolize=0)"

    location_pattern = args.crash_location_pattern
    if not location_pattern and args.crash_location_file and os.path.exists(args.crash_location_file):
        location_pattern = Path(args.crash_location_file).read_text(encoding="utf-8").strip()
    if relaxed_ubsan and not location_pattern:
        print(
            "[-] Relaxed UBSan validation rejected: missing symbolized crash-location pattern.\n"
            f"Execution log:\n{run_log}"
        )
        return EvidenceResult.MISMATCH, None
    if location_pattern:
        result = _classify_crash_location_pattern(
            run_log, location_pattern, args.source, aliases=aliases,
        )
        if result is EvidenceResult.MISMATCH:
            print(f"Execution log:\n{run_log}")
            return result, None
        if result is EvidenceResult.MISSING_EVIDENCE:
            missing = f"symbolized crash-location evidence (symbolize={int(use_symbolize)})"

    # Stack-depth handling depends on the active oracle.  When a crash-site
    # anchor is available (symbolized crash location or fast-path DSO+offset),
    # depth is advisory.  In fast non-symbolized mode without a dynamic
    # crash-site anchor, depth becomes part of the hard equivalence check.
    if use_symbolize and trace_reference is not None:
        result, variant = trace_reference.evaluate(run_log, args.source, aliases)
        if result is EvidenceResult.MISMATCH:
            print(f"[-] Unrecorded symbolized reference trace; rejecting candidate.\nExecution log:\n{run_log}")
            return result, None
        if result is EvidenceResult.MISSING_EVIDENCE:
            missing = "symbolized reference-trace evidence"
        else:
            print(f"[+] Symbolized reference trace matched variant {variant}/{len(trace_reference.normalized_patterns)}.")

    if trace_reference is None and args.stack_depth is not None:
        candidate_stack_depth = count_first_stack_trace_frames(run_log)
        if candidate_stack_depth != args.stack_depth:
            if _stack_depth_is_advisory(args, use_symbolize=use_symbolize):
                print(
                    "[!] Warning: stack depth did not match. "
                    f"Expected {args.stack_depth}, got {candidate_stack_depth}. "
                    "Treating as advisory for the active crash-site oracle."
                )
            else:
                print(
                    "[-] Stack depth did not match. "
                    f"Expected {args.stack_depth}, got {candidate_stack_depth}. "
                    "No dynamic crash-site anchor is available in non-symbolized mode.\n"
                    f"Execution log:\n{run_log}"
                )
                return EvidenceResult.MISMATCH, None
        else:
            print("[+] Stack depth validation passed.")

    if relaxed_ubsan and trace_reference is None:
        path = Path(args.stack_trace_file) if args.stack_trace_file else None
        if path is None or not path.is_file():
            print(
                "[-] Relaxed UBSan validation rejected: stored stack trace file is missing.\n"
                f"Execution log:\n{run_log}"
            )
            return EvidenceResult.MISMATCH, None
        stored = path.read_text(encoding="utf-8").strip()
        if not stored:
            print(
                "[-] Relaxed UBSan validation rejected: stored stack trace file is empty.\n"
                f"Execution log:\n{run_log}"
            )
            return EvidenceResult.MISMATCH, None
        result, _ = SymbolizedTraceReference((stored,), 1).evaluate(run_log, args.source, aliases)
        if result is EvidenceResult.MISMATCH:
            print(
                "[-] Relaxed UBSan validation rejected: symbolized stack trace did not match stored reference.\n"
                f"Execution log:\n{run_log}"
            )
            return result, None
        if result is EvidenceResult.MISSING_EVIDENCE:
            missing = "symbolized reference-trace evidence"
    if missing is not None:
        return EvidenceResult.MISSING_EVIDENCE, missing
    if relaxed_ubsan:
        print("[!] UBSan diagnostic text differs; recorded crash location and full library trace match.")

    # Advisory full symbolized stack-trace check.  The recorded trace can
    # differ run-to-run for multithreaded targets (different worker thread
    # reaches the crash first, different intermediate frames), so a regex
    # mismatch is logged as a warning rather than rejecting the candidate.
    # The crash-location anchor above is the authoritative gate.
    if use_symbolize and trace_reference is None and args.stack_trace_file and os.path.exists(args.stack_trace_file):
        if not _check_stack_trace(run_log, args.stack_trace_file, args.source):
            print(
                "[!] Warning: full symbolized stack trace did not match the "
                "stored pattern. Treating as advisory; crash-location anchor "
                "already validated."
            )

    return EvidenceResult.MATCH, None


@termination_guard()
def main() -> int:
    main_started_ns = time.perf_counter_ns()
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=str, help="Source file to compile")
    parser.add_argument("crash_pattern", type=str, help="Regex pattern to identify the crash in the output")
    parser.add_argument("--crash-input", type=str, default=None, help="Optional input to feed to the binary during execution")
    parser.add_argument("--compile-flags", type=str, default=None, help="Optional flags used while compiling/preprocessing")
    parser.add_argument("--link-flags", type=str, default=None, help="Optional flags used while linking")
    parser.add_argument("--fdp-trace", type=str, default=None, help="Optional FDP trace path used for replay-mode execution")
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument("--direct", "--single-step", dest="direct", action="store_true", help="Use the single-step Phase 3 compile/link command")
    mode_group.add_argument("--split", action="store_true", help="Use split Phase 3 mode: compile the full source to an object, then link")
    mode_group.add_argument("--pch", action="store_true", help="Use PCH Phase 3 mode: compile object with -include-pch, then link")
    parser.add_argument("--pch-path", type=str, default=None, help="Path to harness_prefix.pch when --pch is used")
    parser.add_argument("--pch-amortized-link", action="store_true", help=argparse.SUPPRESS)
    # Stack trace validation arguments
    parser.add_argument("--symbolize", action="store_true", help="Force symbolize=1 for this run (used for stack trace validation)")
    parser.add_argument("--skip-crash-pattern", action="store_true", help="Require exit 77 but do not match the crash regex")
    parser.add_argument("--stack-trace-file", type=str, default=None, help="Path to stored normalized stack trace pattern")
    parser.add_argument("--allow-ubsan-pattern-mismatch", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--amortized-plugin-required-link-flags", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--require-reference-traces", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--crash-location-pattern", type=str, default=None, help="Normalized symbolized crash-location pattern")
    parser.add_argument("--crash-location-file", type=str, default=None, help="Path to stored normalized symbolized crash-location pattern")
    parser.add_argument("--source-aliases", default=None, help=argparse.SUPPRESS)
    parser.add_argument("--record-source-aliases", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--stack-depth", type=int, default=None, help="Expected frame count of the first stack trace")
    parser.add_argument("--strict-stack-depth", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--dynamic-crash-site-library", type=str, default=None, help="Expected target shared library in the first stack trace")
    parser.add_argument("--dynamic-crash-site-offset", type=str, default=None, help="Expected target shared-library offset in the first stack trace")
    parser.add_argument("--last-interesting-file", type=str, default=None, help="Stable snapshot path for the latest candidate that returns 77")
    parser.add_argument("--amortized-runner-socket", type=str, default=None, help="Unix socket for persistent amortized-link execution")
    parser.add_argument("--require-entry-symbol", type=str, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--exec-timeout-ms", type=int, default=None, help="Execution-only timeout in milliseconds")
    parser.add_argument("--print-exec-time-ms", action="store_true", help="Print the measured execution time marker")
    parser.add_argument("--debug-log", type=str, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--debug-stage", type=str, default="unspecified", help=argparse.SUPPRESS)
    parser.add_argument("--profile-file", type=str, default=None, help=argparse.SUPPRESS)
    parser.add_argument("--auto-var-init-pattern", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--retry-oom-without-rss-limit", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument(
        "--evidence-attempts",
        type=int,
        default=CANDIDATE_EVIDENCE_ATTEMPTS,
        help=argparse.SUPPRESS,
    )
    parser.add_argument(
        "--amortized-plugin-fallback-link-flags",
        "--amortized-plugin-link-flags",
        dest="amortized_plugin_fallback_link_flags",
        type=str,
        default=None,
        help=argparse.SUPPRESS,
    )
    parser.add_argument("--source-language", choices=("c", "c++", "rust"), default=None, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.source_language is None:
        try:
            args.source_language = language_for_path(args.source).name
        except ValueError as exc:
            parser.error(str(exc))
    if args.source_language in {"c", "rust"} and args.fdp_trace:
        parser.error(f"{args.source_language} harnesses use direct input, not C++ FDP replay")
    args._reference_traces = None
    if args.require_reference_traces:
        if not args.symbolize:
            parser.error("--require-reference-traces requires --symbolize")
        try:
            args._reference_traces = SymbolizedTraceReference.from_json(os.environ.get(TRACE_SET_ENV, ""))
        except (ValueError, TypeError, re.error) as exc:
            parser.error(f"Missing or invalid symbolized reference traces: {exc}")
    args._source_aliases = SourceAliases.from_json(
        args.source_aliases or "[]",
        allow_verification=bool(args.record_source_aliases) or (args.source_aliases is None and not args.require_reference_traces),
    )
    args.evidence_attempts = max(1, args.evidence_attempts)
    args._profile_main_started_ns = main_started_ns
    args._profile_compile_ns = 0
    args._profile_compile_link_ns = 0
    args._profile_link_ns = 0
    args._profile_execute_ns = 0
    args._profile_oracle_ns = 0
    args._profile_oracle_started_ns = None
    args._last_exec_time_ms = None
    args._debug_compile_success = None
    args._debug_first_execution_return_code = None
    args._debug_execution_return_code = None
    args._debug_oom_retry_attempted = None
    args._debug_crash_pattern_matched = None
    args._debug_dynamic_crash_site_found = None
    args._debug_dynamic_crash_site_matched = None
    args._debug_dynamic_crash_site = None
    args._debug_first_stack_trace = None
    args._last_compile_error = None
    args._last_compile_cmd = None
    pid = os.getpid()

    with tempfile.NamedTemporaryFile(prefix=f"poc_{pid}_", suffix=".out", delete=False, dir=os.environ.get("HARNESSMINIMIZER_TMPDIR", "/tmp")) as out_file:
        output_path = out_file.name
    object_path = None
    args._profile_build_started_ns = time.perf_counter_ns()

    try:
        if source_language(args) == RUST:
            compile_status, object_path = compile_rust(args, output_path)
        elif args.amortized_runner_socket:
            if args.direct:
                print("Compilation failed: amortized linking does not support direct mode", file=sys.stderr)
                return _finalize_result(args, -1)
            initial_link_flags = amortized_initial_plugin_link_flags(args)
            compile_status, object_path = compile_amortized_plugin(
                args,
                output_path,
                initial_link_flags,
            )
        elif args.pch:
            compile_status, object_path = compile_with_pch(args, output_path)
        elif args.split:
            compile_status, object_path = compile_split(args, output_path)
        else:
            compile_status, object_path = compile_direct(args, output_path)
        if compile_status != 0:
            args._debug_compile_success = False
            return _finalize_result(args, -1)
        args._debug_compile_success = True

        use_symbolize = args.symbolize

        env = runtime_library_env(args.link_flags, symbolize=use_symbolize)
        if source_language(args) == RUST:
            env["RUST_BACKTRACE"] = "full"
        if use_symbolize:
            env["ASAN_OPTIONS"] = sanitizer_asan_options(symbolize=True)
            env["UBSAN_OPTIONS"] = "exitcode=77:symbolize=1:halt_on_error=1:print_stacktrace=1"
        else:
            env["ASAN_OPTIONS"] = sanitizer_asan_options(symbolize=False)
            env["UBSAN_OPTIONS"] = "exitcode=77:symbolize=0:halt_on_error=1:print_stacktrace=1"
        if args.fdp_trace:
            env["FDP_TRACE_PATH"] = args.fdp_trace
            env["FDP_WIDE_TRACE_PATH"] = fdp_wide_trace_path(args.fdp_trace)

        for attempt in range(1, args.evidence_attempts + 1):
            execution_started_ns = time.perf_counter_ns() if args.profile_file else None
            execution_failure = None
            try:
                if args.amortized_runner_socket:
                    try:
                        status, run_log, exec_time_ms = run_with_amortized_runner_maybe_fallback_timed(
                            args, output_path, object_path,
                        )
                        args._last_exec_time_ms = exec_time_ms
                        if status is None:
                            execution_failure = -1
                    except Exception as exc:
                        print(f"Amortized-link execution failed: {exc}", file=sys.stderr)
                        execution_failure = 1
                else:
                    exec_cmd = [output_path, args.crash_input] if args.crash_input else [output_path]
                    status, run_log, exec_time_ms = run_standalone_candidate(
                        args, exec_cmd, env=env,
                    )
                    # Keep calibration a single execution measurement, not a retry sum.
                    args._last_exec_time_ms = exec_time_ms
            finally:
                if execution_started_ns is not None:
                    _add_profile_duration(args, "_profile_execute_ns", execution_started_ns)
            if execution_failure is not None:
                return _finalize_result(args, execution_failure)

            if args.profile_file:
                args._profile_oracle_started_ns = time.perf_counter_ns()
            result, missing = _evaluate_candidate_crash(args, status, run_log)
            if result is EvidenceResult.MATCH:
                break
            if result is EvidenceResult.MISMATCH:
                return _finalize_result(args, 1)
            if not retry_missing_evidence(
                missing, attempt, args.evidence_attempts, context="candidate",
            ):
                print(f"[-] Rejecting candidate without required evidence. Execution log:\n{run_log}")
                return _finalize_result(args, 1)
            if args._profile_oracle_started_ns is not None:
                _add_profile_duration(args, "_profile_oracle_ns", args._profile_oracle_started_ns)
                args._profile_oracle_started_ns = None

        # Publish new pairs only after the entire original-plugin check passes.
        # Reduction candidates receive a read-only set through --source-aliases.
        if args.record_source_aliases:
            print(SOURCE_ALIASES_MARKER + args._source_aliases.to_json())
        _update_last_interesting_file(args.source, args.last_interesting_file)
        print("execution log: ")
        print(run_log)
        print("Crash behavior preserved.")
        return _finalize_result(args, 77)
    finally:
        if object_path:
            try:
                os.remove(object_path)
            except FileNotFoundError:
                pass
        try:
            os.remove(output_path)
        except FileNotFoundError:
                pass


if __name__ == "__main__":
    sys.exit(main())
