"""Reference trace identity, alternatives, and verified path aliases."""

import os
import re
import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from harnessminimizer import reducer_runner as runner
from harnessminimizer.crash_evidence import EvidenceResult
from harnessminimizer.source_alias import SourceAliases, matches_crash_location
from harnessminimizer.symbolized_trace import (
    TRACE_SET_ENV, SymbolizedTraceReference, extract_stack_trace, normalize_crash_signature,
)
from tests.crash_tester import _evaluate_candidate_crash


def report(frames, *, harness="/tmp/harness.cpp", address=0x100):
    lines = [
        f"    #{index} 0x{address + index:x} in {name} {path}:{line}:3"
        for index, (name, path, line) in enumerate(frames)
    ]
    lines.append(f"    #{len(frames)} 0x{address + len(frames):x} in LLVMFuzzerTestOneInput {harness}:5:1")
    return "\n".join(lines) + "\n"


LIBRARY = "/src/library.cc"
A = [("crash", LIBRARY, 7), ("via_a", LIBRARY, 12)]
B = [("crash", LIBRARY, 7), ("via_b", LIBRARY, 15), ("dispatch", LIBRARY, 20)]


def reference(*reports):
    return SymbolizedTraceReference(tuple(dict.fromkeys(
        normalize_crash_signature(extract_stack_trace(value, "/tmp/harness.cpp"), escape=True)
        for value in reports
    )), 20)


def test_address_and_harness_changes_are_ignored_but_library_changes_are_not():
    recorded = reference(report(A))
    assert recorded.evaluate(report(A, harness="/tmp/reduced.cpp", address=0xabc), "/tmp/reduced.cpp") == (EvidenceResult.MATCH, 1)
    for frames in ([("crash", LIBRARY, 8), A[1]], [A[0], ("different", LIBRARY, 12)],
                   [A[0]], [A[1], A[0]], [*A, ("extra", LIBRARY, 21)]):
        assert recorded.evaluate(report(frames), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH


def test_runtime_wrappers_do_not_change_the_same_target_crash_identity():
    def stack(image, build, *, wrapper="__asan_memcpy", line=69):
        return (
            f"    #0 0x5555559e763e in {wrapper} ({image}+0x49363e) (BuildId: {build})\n"
            f"    #1 0x555555bb816e in DcmBufferConsumer::write(void const*, long) /src/dcostrmb.cc:{line}:5\n"
            "    #2 0x555555a4ca57 in LLVMFuzzerTestOneInput /tmp/harness.cpp:307:21\n"
        )
    recorded = reference(stack("/work/poc.out", "7ba0f8a649554c22"))
    for image in ["/work/calibration/1.out", "/work/pch/candidate.out", "/work/harness_runner"]:
        assert recorded.evaluate(stack(image, "f12cdb87d4f0fa99"), "/tmp/harness.cpp")[0] is EvidenceResult.MATCH
    assert recorded.evaluate(stack("/work/candidate.out", "abc", line=70), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH
    assert recorded.evaluate(stack("/work/candidate.out", "abc", wrapper="__asan_memmove"), "/tmp/harness.cpp")[0] is EvidenceResult.MATCH


def test_runtime_internal_memmove_image_does_not_change_the_same_target_crash_identity():
    def stack(image, build, *, line=3345):
        return (
            f"    #0 0x620af9b9e670 in __sanitizer_internal_memmove "
            f"({image}+0x24b670) (BuildId: {build})\n"
            f"    #1 0x620af9b833fa in __asan_memmove "
            f"({image}+0x2303fa) (BuildId: {build})\n"
            f"    #2 0x620af9c3fb5c in TIFFReadRGBATileExt "
            f"/job/source/libtiff/tif_getimage.c:{line}:9\n"
            "    #3 0x620af9bcad72 in LLVMFuzzerTestOneInput /job/source/harness.cpp:40:17\n"
        )

    recorded = reference(stack(
        "/tmp/stack_depth_stability_probes/symbolize1_1.out", "9d7e563e3f1c864f",
    ))
    replay = stack("/tmp/precheck/poc.out", "abcdef0123456789")
    assert recorded.evaluate(replay, "/job/source/harness.cpp") == (EvidenceResult.MATCH, 1)

    changed_library_line = stack("/tmp/precheck/poc.out", "abcdef0123456789", line=3346)
    assert recorded.evaluate(changed_library_line, "/job/source/harness.cpp")[0] is EvidenceResult.MISMATCH


@pytest.mark.parametrize("frame", [
    "target_memcpy (/work/reference.out+0x123) (BuildId: abc)",
    "target_memmove /project/sanitizer/buffer.cpp:12:4 (/work/reference.out+0x123) (BuildId: abc)",
])
def test_unknown_image_identity_and_source_coordinates_remain_strict(frame):
    stack = "    #0 0x123 in " + frame + "\n" + report(A)
    recorded = reference(stack)
    assert recorded.evaluate(stack.replace("reference.out", "different.out"), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH


def runtime_report(runtime_frames, *, library_frames=A):
    frames = [*runtime_frames, *(
        f"in {name} {path}:{line}:3" for name, path, line in library_frames
    ), "in helper /tmp/harness.cpp:99:1", "in outer /src/outer.cc:1:1"]
    return "\n".join(f"    #{index} 0x{index+100:x} {frame}" for index, frame in enumerate(frames)) + "\n"


@pytest.mark.parametrize("runtime", [
    "in __sanitizer_internal_memmove (/tmp/ref.out+0x123) (BuildId: abc)",
    "in __sanitizer::BufferedStackTrace::UnwindImpl(int) /rt/unwind.cpp:9:2",
    "in __asan::ReportGenericError(int) (/tmp/ref.out+0x456)",
    "in __ubsan_handle_type_mismatch_v1 (/tmp/ref.out+0x789)",
    "in __ubsan::Diag::~Diag() /rt/ubsan_diag.cpp:12:2",
    "in __msan_warning (/tmp/ref.out+0x123)",
    "in __tsan::ReportRace() (/tmp/ref.out+0x123)",
    "in __hwasan_tag_mismatch4 (/tmp/ref.out+0x123)",
    "in __lsan::CheckForLeaks() (/tmp/ref.out+0x123)",
    "in __interceptor_strlen (/tmp/ref.out+0x123)",
    "in ___interceptor_strcmp (/tmp/ref.out+0x123)",
    "in malloc /opt/llvm/compiler-rt/lib/asan/asan_malloc_linux.cpp:65:7",
    "in Use /opt/llvm/compiler-rt/lib/asan/../sanitizer_common/sanitizer_allocator_dlsym.h:27:43",
    "in HandleAllocation /build/compiler-rt/lib/msan/msan_allocator.cpp:92:1",
    "(/usr/lib/libasan.so.8+0x123)",
    "(/opt/clang/lib/libclang_rt.ubsan_standalone-x86_64.so+0x123)",
    "in abort /build/glibc/stdlib/abort.c:79:7",
])
def test_runtime_families_are_removed_from_all_symbolized_oracles(runtime):
    output = runtime_report([runtime])
    trace = extract_stack_trace(output, "/tmp/harness.cpp")
    assert normalize_crash_signature(trace) == normalize_crash_signature(
        extract_stack_trace(report(A), "/tmp/harness.cpp"),
    )
    assert runner.extract_symbolized_crash_location(output, "/tmp/harness.cpp") == "/src/library.cc:7:3"
    assert runner.count_first_stack_trace_frames(output) == 5
    assert runner.extract_harness_crash_location(output, "/tmp/harness.cpp") is None
    # The same filtering still exposes an actual crash inside a harness helper.
    harness_crash = runtime_report([runtime], library_frames=[])
    assert runner.extract_harness_crash_location(harness_crash, "/tmp/harness.cpp") == "/tmp/harness.cpp:99:1"
    assert extract_stack_trace(harness_crash, "/tmp/harness.cpp") is None


def test_runtime_count_and_positions_do_not_change_library_trace_identity(tmp_path):
    original = runtime_report(["in __asan_memcpy (/tmp/ref.out+0x123)"])
    replay = """    #0 0xaaa in __sanitizer_internal_memmove (/work/candidate.out+0x123) (BuildId: def)
    #1 0xbbb in __asan_memmove (/work/candidate.out+0x456)
    #2 0xccc in crash /src/library.cc:7:3
    #3 0xddd in __interceptor_strlen (/work/candidate.out+0x789)
    #4 0xeee in via_a /src/library.cc:12:3
    #5 0xfff in helper /tmp/harness.cpp:40:1
    #6 0x123 in should_not_be_included /src/later.cc:50:1
"""
    recorded = reference(original, replay)
    assert len(recorded.normalized_patterns) == 1
    assert recorded.evaluate(replay, "/tmp/harness.cpp") == (EvidenceResult.MATCH, 1)
    assert recorded.evaluate(replay.replace("via_a", "via_b"), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH
    assert recorded.evaluate(replay.replace("library.cc:7:3", "library.cc:8:3"), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH
    assert recorded.evaluate(replay.replace("    #4 0xeee in via_a /src/library.cc:12:3\n", ""), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH
    # Legacy stack-file validation must compare the filtered trace too.
    from tests.crash_tester import _check_stack_trace
    pattern = tmp_path / "stack.pattern"
    pattern.write_text(recorded.normalized_patterns[0])
    assert _check_stack_trace(replay, str(pattern), "/tmp/harness.cpp")


@pytest.mark.parametrize("frame", [
    "in target_memcpy /src/target.cpp:1:2",
    "in my__asan_memcpy /src/target.cpp:1:2",
    "in sanitize_buffer /project/sanitizer/process.cpp:2:3",
    "in check_condition /src/library/assert.c:3:4",
    "in call(__sanitizer::Thing*) /src/target.cpp:1:2",
    "(/usr/lib/libasan_helper.so+0x123)",
    "(/tmp/candidate.out+0x123) (BuildId: abc)",
])
def test_unknown_or_target_frames_are_not_discarded(frame):
    output = runtime_report([frame])
    assert frame in extract_stack_trace(output, "/tmp/harness.cpp")
    assert reference(report(A)).evaluate(output, "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH


def test_runtime_only_first_trace_does_not_fall_through_to_another_trace():
    output = "    #0 0xaaa in __asan::ReportGenericError() (/tmp/poc.out+0x123)\n\n" + report(A)
    assert extract_stack_trace(output, "/tmp/harness.cpp") is None
    assert runner.extract_symbolized_crash_location(output, "/tmp/harness.cpp") is None
    assert reference(report(A)).evaluate(output, "/tmp/harness.cpp")[0] is EvidenceResult.MISSING_EVIDENCE


def test_recorded_alternatives_match_without_learning_another():
    recorded = reference(report(A), report(B), report(A, address=0x444))
    assert len(recorded.normalized_patterns) == 2
    assert recorded.evaluate(report(B, address=0x999), "/tmp/harness.cpp") == (EvidenceResult.MATCH, 2)
    assert recorded.evaluate(report([A[0], ("third", LIBRARY, 28)]), "/tmp/harness.cpp")[0] is EvidenceResult.MISMATCH
    assert len(recorded.normalized_patterns) == 2


def test_only_first_stack_is_used_and_missing_trace_is_distinct():
    recorded = reference(report(A))
    assert recorded.evaluate(report(A) + "\nallocation stack:\n" + report(B), "/tmp/harness.cpp")[0] is EvidenceResult.MATCH
    assert recorded.evaluate("SUMMARY: AddressSanitizer: error\n", "/tmp/harness.cpp")[0] is EvidenceResult.MISSING_EVIDENCE
    assert recorded.evaluate(report([], harness="/tmp/harness.cpp"), "/tmp/harness.cpp")[0] is EvidenceResult.MISSING_EVIDENCE


def test_candidate_distinguishes_missing_evidence_from_unrecorded_trace():
    args = SimpleNamespace(
        symbolize=True, _source_aliases=SourceAliases(), _reference_traces=reference(report(A)),
        debug_log=None, crash_pattern="division by zero", skip_crash_pattern=False,
        crash_location_pattern=normalize_crash_signature(f"{LIBRARY}:7:3", escape=True),
        crash_location_file=None, source="/tmp/harness.cpp", stack_depth=999,
        strict_stack_depth=True, stack_trace_file=None,
    )
    matching = f"{LIBRARY}:7:3: runtime error: division by zero\n" + report(A)
    missing = f"{LIBRARY}:7:3: runtime error: division by zero\n"
    unknown = f"{LIBRARY}:7:3: runtime error: division by zero\n" + report([A[0], ("third", LIBRARY, 22)])
    assert _evaluate_candidate_crash(args, 77, matching)[0] is EvidenceResult.MATCH
    assert _evaluate_candidate_crash(args, 77, missing)[0] is EvidenceResult.MISSING_EVIDENCE
    assert _evaluate_candidate_crash(args, 77, unknown)[0] is EvidenceResult.MISMATCH


def test_verified_aliases_apply_to_every_frame_without_rereading_files(tmp_path, monkeypatch):
    originals = [tmp_path / "build" / name for name in ("crash.cc", "caller.cc")]
    aliases = [tmp_path / "src" / name for name in ("crash.cc", "caller.cc")]
    originals[0].parent.mkdir()
    aliases[0].parent.mkdir()
    for original, alias in zip(originals, aliases):
        original.write_text("same source")
        alias.write_bytes(original.read_bytes())
    frames = [(name, str(path), line) for (name, _, line), path in zip(A, originals)]
    alternative = [(name, str(path), line) for (name, _, line), path in zip(A, aliases)]
    recorded = reference(report(frames))
    learning = SourceAliases(allow_verification=True)
    assert recorded.evaluate(report([alternative[0], ("wrong", str(aliases[1]), 12)]),
                             "/tmp/harness.cpp", learning)[0] is EvidenceResult.MISMATCH
    assert not learning.pairs
    assert recorded.evaluate(report(alternative), "/tmp/harness.cpp", learning)[0] is EvidenceResult.MATCH
    assert len(learning.pairs) == 2
    frozen = SourceAliases(learning.pairs)
    monkeypatch.setattr("harnessminimizer.source_alias.filecmp.cmp", lambda *a, **k: (_ for _ in ()).throw(AssertionError("reread")))
    assert recorded.evaluate(report(alternative, address=0x777), "/tmp/harness.cpp", frozen)[0] is EvidenceResult.MATCH
    assert recorded.evaluate(report([alternative[0], ("wrong", str(aliases[1]), 12)]),
                             "/tmp/harness.cpp", frozen)[0] is EvidenceResult.MISMATCH


@pytest.fixture
def collection_state(tmp_path, monkeypatch):
    monkeypatch.setattr(runner, "TREEDUCER_DIR", None)
    monkeypatch.setattr(runner, "_IS_USER_WORK_DIR", False)
    runner.configure_work_dir(str(tmp_path / "work"))
    runner.reset_stack_trace_state()
    runner.set_reference_crash_patterns(symbolize_0=r"division by zero", symbolize_1=r"division by zero")
    runner.set_symbolized_reference_crash_location_pattern(re.escape(f"{LIBRARY}:7:3"))
    yield
    runner.reset_stack_trace_state()


def test_collector_keeps_twenty_valid_samples_and_initial_report(collection_state):
    initial = f"{LIBRARY}:7:3: runtime error: division by zero\n" + report(A)
    variants = [f"{LIBRARY}:7:3: runtime error: division by zero\n" + report(A if index % 2 else B)
                for index in range(runner.STACK_DEPTH_STABILITY_RUNS)]
    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")) as compile_run, patch.object(
        runner, "_capture_crash_reference_with_evidence",
        side_effect=[subprocess.CompletedProcess([], 77, "", value) for value in variants],
    ) as run:
        result = runner._collect_symbolized_reference_traces(
            "/tmp/harness.cpp", "seed", compile_flags=None, link_flags=None,
            initial_output=initial,
        )
    assert run.call_count == compile_run.call_count == runner.STACK_DEPTH_STABILITY_RUNS == 20
    assert result.samples_completed == 20
    assert len(result.normalized_patterns) == 2
    assert result.evaluate(variants[1], "/tmp/harness.cpp")[0] is EvidenceResult.MATCH


def test_collector_fails_on_changed_crash_and_never_publishes_partial_set(collection_state):
    initial = f"{LIBRARY}:7:3: runtime error: division by zero\n" + report(A)
    changed = initial.replace("division by zero", "signed integer overflow")
    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")), patch.object(
        runner, "_capture_crash_reference_with_evidence",
        return_value=subprocess.CompletedProcess([], 77, "", changed),
    ):
        with pytest.raises(ValueError, match="Crash pattern changed"):
            runner._collect_symbolized_reference_traces(
                "/tmp/harness.cpp", "seed", compile_flags=None, link_flags=None,
                initial_output=initial,
            )
    assert runner.SYMBOLIZED_TRACE_REFERENCE is None


def test_collector_bounds_missing_reference_evidence(collection_state):
    initial = f"{LIBRARY}:7:3: runtime error: division by zero\n" + report(A)
    incomplete = f"{LIBRARY}:7:3: runtime error: division by zero\n"
    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")), patch.object(
        runner, "_run_harness_for_crash_reference",
        return_value=subprocess.CompletedProcess([], 77, "", incomplete),
    ) as run:
        with pytest.raises(ValueError, match="Missing or changed crash location"):
            runner._collect_symbolized_reference_traces(
                "/tmp/harness.cpp", "seed", compile_flags=None, link_flags=None,
                initial_output=initial,
            )
    assert run.call_count == runner.REFERENCE_EVIDENCE_ATTEMPTS


def test_trace_set_is_reset_between_reductions(collection_state):
    runner.set_symbolized_reference_traces(reference(report(A)), required=True)
    assert runner.reference_trace_tester_args() == ["--require-reference-traces"]
    assert runner.stack_depth_tester_args(symbolized=True) == []
    runner.reset_stack_trace_state()
    assert runner.reference_trace_tester_args() == []
    assert runner.SYMBOLIZED_TRACE_REFERENCE is None


def test_recovery_attempt_restores_reference_set(collection_state, tmp_path):
    original = reference(report(A))
    runner.set_symbolized_reference_traces(original, required=True)
    with runner.isolated_attempt_work_dir(tmp_path / "retry"):
        runner.set_symbolized_reference_traces(reference(report(B)), required=True)
    assert runner.SYMBOLIZED_TRACE_REFERENCE is original
    assert runner.reference_trace_tester_args() == ["--require-reference-traces"]


@pytest.mark.parametrize("payload", ["", "{}", '{"schema_version":1,"normalized_patterns":[]}'])
def test_checker_rejects_missing_or_invalid_required_trace_set(payload):
    command = [sys.executable, runner.get_crash_tester_path(), "/tmp/candidate.cpp", ".*",
               "--symbolize", "--require-reference-traces"]
    process = subprocess.run(command, capture_output=True, text=True, timeout=10,
                             env={**os.environ, TRACE_SET_ENV: payload})
    assert process.returncode == 2
    assert "Missing or invalid symbolized reference traces" in process.stderr


def test_daily_ubsan_exception_requires_same_location_and_recorded_library_trace(tmp_path):
    args = SimpleNamespace(
        symbolize=True, _source_aliases=SourceAliases(), _reference_traces=reference(report(A)),
        debug_log=None, crash_pattern=r'runtime\s+error:\s+division by zero',
        skip_crash_pattern=False, allow_ubsan_pattern_mismatch=True,
        crash_location_pattern=re.escape(f'{LIBRARY}:7:3'),
        crash_location_file=None, source='/tmp/harness.cpp', stack_depth=None,
        strict_stack_depth=False, stack_trace_file=None,
    )
    changed = f'{LIBRARY}:7:3: runtime error: signed integer overflow\n' + report(A)
    assert _evaluate_candidate_crash(args, 77, changed)[0] is EvidenceResult.MATCH
    for log in (
        changed.replace(':7:3', ':8:3'),
        changed.replace('via_a', 'different_caller'),
        'SUMMARY: AddressSanitizer: heap-buffer-overflow\n' + report(A),
    ):
        assert _evaluate_candidate_crash(args, 77, log)[0] is EvidenceResult.MISMATCH
    assert _evaluate_candidate_crash(args, 77, changed.split('    #0')[0])[0] is EvidenceResult.MISSING_EVIDENCE
    args._source_aliases = SourceAliases([(LIBRARY, '/build/library.cc')])
    assert _evaluate_candidate_crash(args, 77, changed.replace(LIBRARY, '/build/library.cc'))[0] is EvidenceResult.MATCH
    args._source_aliases = SourceAliases()
    args.symbolize = False
    assert _evaluate_candidate_crash(args, 77, changed)[0] is EvidenceResult.MISMATCH
    args.symbolize = True
    args.allow_ubsan_pattern_mismatch = False
    assert _evaluate_candidate_crash(args, 77, changed)[0] is EvidenceResult.MISMATCH
    args.allow_ubsan_pattern_mismatch = True
    # The older, explicitly recorded single-trace mode stays supported, but
    # the exception never permits missing trace evidence.
    args._reference_traces = None
    assert _evaluate_candidate_crash(args, 77, changed)[0] is EvidenceResult.MISMATCH
    trace = tmp_path / 'trace.txt'
    trace.write_text(reference(report(A)).normalized_patterns[0])
    args.stack_trace_file = str(trace)
    assert _evaluate_candidate_crash(args, 77, changed)[0] is EvidenceResult.MATCH
    assert _evaluate_candidate_crash(args, 77, changed.replace('via_a', 'wrong'))[0] is EvidenceResult.MISMATCH


def test_ubsan_exception_is_forwarded_to_final_validation_with_in_memory_traces(collection_state, monkeypatch):
    runner.set_symbolized_reference_traces(reference(report(A)), required=True)
    commands = []

    def execute(command, *args, **kwargs):
        commands.append(command)
        return subprocess.CompletedProcess(command, 77, report(A), '')

    monkeypatch.setattr(runner, 'run_command', execute)
    assert runner.ubsan_pattern_variation_tester_args() == ['--allow-ubsan-pattern-mismatch']
    assert runner.validate_symbolized_crash_pattern_depth_location(
        '/tmp/harness.cpp', r'runtime error: division by zero', 'seed', None, None,
    )
    command, = commands
    assert '--require-reference-traces' in command
    assert '--allow-ubsan-pattern-mismatch' in command
    assert '--stack-trace-file' not in command


def test_collector_differentiates_missing_vs_changed_crash_location_and_records_json(collection_state, tmp_path):
    import json
    from pathlib import Path

    runner.set_reference_crash_patterns(symbolize_0=r"panicked at", symbolize_1=r"panicked at")
    expected_loc = "/src/rkyv/rkyv/src/access.rs:42:9"
    runner.set_symbolized_reference_crash_location_pattern(re.escape(expected_loc))
    initial = (
        f"thread 'main' panicked at {expected_loc}:\nboom\n"
        "stack backtrace:\n"
        f"   0: rkyv::check\n             at {expected_loc}\n"
    )
    missing_loc_out = "thread 'main' panicked at <unknown>:0:0:\nboom\nstack backtrace:\n   0: rust_begin_unwind\n"
    changed_loc_out = (
        "thread 'main' panicked at /src/rkyv/rkyv/src/other.rs:99:1:\nboom\n"
        "stack backtrace:\n"
        "   0: rkyv::other\n             at /src/rkyv/rkyv/src/other.rs:99:1\n"
    )

    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")), patch.object(
        runner, "_capture_crash_reference_with_evidence",
        return_value=subprocess.CompletedProcess([], 77, "", missing_loc_out),
    ):
        with pytest.raises(ValueError) as missing_exc:
            runner._collect_symbolized_reference_traces(
                "/tmp/harness_000.rs", "seed", compile_flags=None, link_flags=None, initial_output=initial,
            )
    assert "run 1/3" in str(missing_exc.value)
    assert "failed to extract symbolized crash location" in str(missing_exc.value)
    assert f"expected_pattern={re.escape(expected_loc)!r}" in str(missing_exc.value)

    stability = json.loads(Path(runner.get_stack_depth_stability_file()).read_text())["modes"]["symbolize_1"]
    assert stability["observed_location"] is None
    assert stability["expected_location_pattern"] == re.escape(expected_loc)
    assert Path(stability["failure_log"]).is_file()

    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")), patch.object(
        runner, "_capture_crash_reference_with_evidence",
        return_value=subprocess.CompletedProcess([], 77, "", changed_loc_out),
    ):
        with pytest.raises(ValueError) as changed_exc:
            runner._collect_symbolized_reference_traces(
                "/tmp/harness_000.rs", "seed", compile_flags=None, link_flags=None, initial_output=initial,
            )
    assert "run 1/3" in str(changed_exc.value)
    assert "does not match expected pattern" in str(changed_exc.value)
    assert "/src/rkyv/rkyv/src/other.rs:99:1" in str(changed_exc.value)


def test_extract_stack_trace_falls_back_when_asan_frames_unsymbolized_and_normalizes_v0():
    from harnessminimizer.symbolized_trace import extract_stack_trace, normalize_crash_signature

    unsymbolized_asan_plus_bt = (
        "thread 'main' panicked at /src/rkyv/src/lib.rs:10:5:\nboom\n"
        "stack backtrace:\n"
        "   0: std[abcdef1234567890]::panicking::begin_panic::<&str>\n"
        "   1: rkyv[1122334455667788]::parse::<u64>\n"
        "             at /src/rkyv/src/lib.rs:10:5\n"
        "   2: poc_driver[99aabbccddeeff00]::main::{closure#0}\n"
        "             at /tmp/hm_rustc_abcd12/poc_driver.rs:20:3\n"
        "==100==ERROR: AddressSanitizer: ABRT on unknown address\n"
        "    #0 0x7fff00001000 in raise (/lib/x86_64-linux-gnu/libc.so.6+0x45)\n"
        "    #1 0x555500002000  (/tmp/poc.out+0x2000)\n"
    )
    trace = extract_stack_trace(unsymbolized_asan_plus_bt, harness_path="/tmp/harness_000.rs")
    assert trace is not None
    assert "rkyv[1122334455667788]::parse::<u64> /src/rkyv/src/lib.rs:10:5" in trace
    assert "poc_driver" not in trace
    norm_regex = normalize_crash_signature(trace, escape=True)
    different_hash_trace = trace.replace("1122334455667788", "fedcba9876543210").strip()
    assert re.fullmatch(norm_regex, different_hash_trace)


def test_collector_accepts_reordered_rust_stack_frames_with_stable_panic_location(collection_state):
    runner.set_reference_crash_patterns(symbolize_0=r"panicked at", symbolize_1=r"panicked at")
    initial_output = (
        "thread 'main' panicked at rkyv/src/iter.rs:272:37:\n"
        "boom\n"
        "stack backtrace:\n"
        "   0: rkyv::iter::step\n"
        "             at /src/rkyv/rkyv/src/iter.rs:43:29\n"
        "   1: rkyv::iter::panic_site\n"
        "             at /src/rkyv/rkyv/src/iter.rs:272:37\n"
    )
    reordered_output = (
        "thread 'main' panicked at rkyv/src/iter.rs:272:37:\n"
        "boom\n"
        "stack backtrace:\n"
        "   0: rkyv::iter::panic_site\n"
        "             at /src/rkyv/rkyv/src/iter.rs:272:37\n"
        "   1: rkyv::iter::step\n"
        "             at /src/rkyv/rkyv/src/iter.rs:43:29\n"
    )
    omitted_frame_output = (
        "thread 'main' panicked at rkyv/src/iter.rs:272:37:\n"
        "boom\n"
        "stack backtrace:\n"
        "   0: rkyv::iter::step\n"
        "             at /src/rkyv/rkyv/src/iter.rs:43:29\n"
    )

    assert (
        runner.extract_symbolized_crash_location(initial_output, harness_path="/tmp/harness_000.rs")
        == "/src/rkyv/rkyv/src/iter.rs:272:37"
    )
    assert (
        runner.extract_symbolized_crash_location(reordered_output, harness_path="/tmp/harness_000.rs")
        == "/src/rkyv/rkyv/src/iter.rs:272:37"
    )

    recorded_pattern = runner._record_symbolized_reference_crash_location(
        initial_output, "/tmp/harness_000.rs", required=True,
    )
    assert recorded_pattern == re.escape("/src/rkyv/rkyv/src/iter.rs:272:37")

    with patch.object(runner, "run_command", return_value=subprocess.CompletedProcess([], 0, "", "")), patch.object(
        runner, "_capture_crash_reference_with_evidence",
        return_value=subprocess.CompletedProcess([], 77, "", reordered_output),
    ):
        reference = runner._collect_symbolized_reference_traces(
            "/tmp/harness_000.rs", "seed", compile_flags=None, link_flags=None, initial_output=initial_output,
        )

    assert reference.samples_completed == 3
    assert len(reference.normalized_patterns) == 2
    assert reference.evaluate(initial_output, "/tmp/harness_000.rs")[0] is EvidenceResult.MATCH
    assert reference.evaluate(reordered_output, "/tmp/harness_000.rs")[0] is EvidenceResult.MATCH

    omitted_location = runner.extract_symbolized_crash_location(
        omitted_frame_output, harness_path="/tmp/harness_000.rs"
    )
    assert omitted_location == "rkyv/src/iter.rs:272:37"
    assert matches_crash_location(recorded_pattern, omitted_location)
