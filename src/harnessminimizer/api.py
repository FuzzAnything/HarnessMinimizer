from __future__ import annotations

from dataclasses import dataclass, replace
import json
import os
from pathlib import Path
import re

from harnessminimizer import reducer_runner as _reducer_runner

from harnessminimizer.safe_files import open_regular_file, replace_regular_file, copy_regular_file
from harnessminimizer.process_supervisor import termination_guard
from harnessminimizer.source_cleanup import clean_reduced_source
from harnessminimizer.source_language import (
    C, CPP, RUST, SourceLanguage, language_for_path, language_scope,
    iter_nodes as _iter_nodes, node_text as _node_text,
)
from harnessminimizer.reduction_engines import check_perses, validate_tool
from harnessminimizer.fdp_transform import (
    VALUES_HEADER_NAME,
    count_fdp_calls,
    inline_source_with_report,
    inject_ids,
    load_trace,
    strip_injected_ids,
)
from harnessminimizer.reducer_runner import (
    PHASE3_DIRECT,
    PHASE3_SPLIT,
    DEFAULT_TREEREDUCE_JOBS,
    MAX_TREEREDUCE_JOBS,
    POST_REDUCTION_VALIDATION_ATTEMPTS,
    apply_coverage_guided_slice,
    append_exec_timeout_tester_args,
    candidate_files_match,
    check_reducer_crash_pattern,
    check_reducer_symbolized_reduction_oracle,
    check_reducer_symbolized_crash_pattern,
    check_tree_reducer,
    extract_crash_pattern_from_output,
    extract_first_dynamic_library_crash_site,
    extract_first_sanitizer_stack_trace,
    get_crash_tester_path,
    get_dynamic_reference_crash_site,
    get_last_interesting_file,
    get_last_reference_exit_code,
    get_poc_runtime_args,
    get_reference_crash_pattern_symbolize_1,
    check_harness_compilation,
    compile_dump_mode_harness,
    configure_debug_logging,
    configure_work_dir,
    dump_fdp_trace,
    format_reduced_harness,
    get_work_dir,
    has_static_target_libraries,
    HarnessCrashDetected,
    reset_stack_trace_state,
    reset_last_interesting_state,
    reset_poc_runtime_args,
    resolve_amortized_link_inputs,
    run_treereducer,
    run_command,
    set_current_exec_timeout_ms,
    source_alias_tester_args,
    validate_crash_pattern,
    validate_symbolized_crash_pattern_depth_location,
    validate_crash_pattern_and_stack_trace,
    validate_stack_trace,
    validate_compilation_mode,
    DEFAULT_EXEC_TIMEOUT_MS,
)

ADDITIONAL_HEADERS = [
    "#include <cstddef>",
    "#include <cstring>",
    "#include <string>",
    "#include <vector>",
    "#include <deque>",
    "#include <fstream>",
    "#include <map>",
    "#include <mutex>",
    "#include <sstream>",
    "#include <cmath>",
    "#include <iomanip>",
    "#include <limits>",
]

DIRECT_INPUT_HEADER_NAME = VALUES_HEADER_NAME

INLINE_SKIP_REASON_LABELS = {
    "missing-trace-record": "missing matching record",
    "unsupported-result-type": "unsupported type",
    "unsupported-record-format": "unsupported record format",
    "unsupported-repeated-trace-id": "unsupported record format",
}


@dataclass(frozen=True)
class TaggedHarness:
    path: str
    fdp_callsite_count: int

    def __fspath__(self) -> str:
        return self.path

    def __str__(self) -> str:
        return self.path

@dataclass(frozen=True)
class ReductionConfig:
    harness_path: str
    compile_flags: str | None = None
    link_flags: str | None = None
    crash_input: str | None = None
    work_dir: str | None = None
    start_id: int = 100000
    marker: str = "FDP_ID"
    stable: bool = False
    compilation_mode: str = PHASE3_SPLIT
    slice_enabled: bool = False
    debug: bool = False
    snapshot: bool = False
    amortize_link: bool = False
    symbolize: bool = True
    jobs: int = DEFAULT_TREEREDUCE_JOBS
    profile: bool = False
    protect_initializers: bool = False
    auto_var_init_pattern: bool = False
    tool: str = "treereduce"
    # Budget recovery checkpoints accepted candidates only in the final four
    # minutes; no initial candidate is saved. None leaves snapshot behavior alone.
    reduction_timeout_seconds: float | None = None
    # Optional caller envelope: reference compilation/calibration consumes this
    # budget too, leaving the caller time for export and independent PoC replay.
    search_timeout_seconds: float | None = None


@dataclass(frozen=True)
class ReductionResult:
    reduced_harness: str
    tagged_harness: str
    fdp_trace: str | None
    generated_headers: tuple[str, ...] = ()
    poc_runtime_args: tuple[str, ...] = ()
    success: bool = True
    failure_reason: str | None = None
    validation_log: str | None = None
    stage_diagnostics_log: str | None = None
    first_failing_stage: str | None = None


class PostReductionOutcome(tuple):
    """Backward-compatible (path, headers) pair with explicit validation status."""

    def __new__(
        cls, path: str, headers: tuple[str, ...] = (), *, validated: bool = True,
        stage: str = "final-output", log: str | None = None,
        stage_diagnostics_log: str | None = None,
        first_failing_stage: str | None = None,
    ):
        result = super().__new__(cls, (path, headers))
        result.validated = validated
        result.stage = stage
        result.log = log
        result.stage_diagnostics_log = stage_diagnostics_log
        result.first_failing_stage = first_failing_stage
        return result


@dataclass(frozen=True)
class DirectInputEntry:
    insert_pos: int
    data_name: str | None
    size_name: str | None
    data_uses_canonical_type: bool
    size_uses_canonical_type: bool


@dataclass(frozen=True)
class PreparedHarnessSource:
    path: str
    compile_flags: str | None


def tag_harness_with_fdp_ids(
    harness_path: str,
    start_id: int,
    marker: str,
) -> TaggedHarness:
    source_path = Path(harness_path)
    source = source_path.read_bytes().decode("utf-8")
    if language_for_path(source_path) in {C, RUST}:
        transformed, count = source, 0
    else:
        transformed, count = inject_ids(source, start_id, marker)

    # Keep the instrumented source separate from the input even when the user
    # chooses the input's directory as --work-dir.
    suffix = source_path.suffix or ".cpp"
    tagged_name = f"{source_path.stem}.tagged{suffix}"
    tagged_harness_file = str(Path(get_work_dir()) / tagged_name)
    replace_regular_file(Path(tagged_harness_file), transformed.encode("utf-8"))
    print(f"Injected {count} FDP callsite IDs into {tagged_harness_file}")
    return TaggedHarness(tagged_harness_file, count)


def _tagged_harness_path(tagged: TaggedHarness | str) -> str:
    return tagged.path if isinstance(tagged, TaggedHarness) else str(tagged)


def _tagged_harness_fdp_count(tagged: TaggedHarness | str) -> int:
    # Backward-compatible fallback for tests or callers that mock the older
    # string return value.
    return tagged.fdp_callsite_count if isinstance(tagged, TaggedHarness) else 1


def _read_source_file(path: Path):
    with open_regular_file(path) as handle:
        return handle.read().decode("utf-8"), os.fstat(handle.fileno())


def _with_additional_headers(source: str) -> str:
    newline = "\r\n" if source.partition("\n")[0].endswith("\r") else "\n"
    return "".join(header + newline for header in ADDITIONAL_HEADERS if header not in source) + source


def _clean_source_file(path: Path, start_id: int | None, marker: str, *, add_headers=False):
    source, original = _read_source_file(path)
    cleaned, removed = (strip_injected_ids(source, start_id=start_id, marker=marker)
                        if start_id is not None else (source, 0))
    if add_headers:
        cleaned = _with_additional_headers(cleaned)
    if cleaned != source:
        replace_regular_file(path, cleaned.encode("utf-8"), original)
    return removed


def _prepend_additional_headers(harness_path: str) -> None:
    if language_for_path(harness_path) in {C, RUST}:
        return
    _clean_source_file(Path(harness_path), None, "FDP_ID", add_headers=True)



def _finalize_fallback_harness(reduced_harness_path: str, start_id: int | None, marker: str = "FDP_ID") -> str:
    if language_for_path(reduced_harness_path) in {C, RUST}:
        return reduced_harness_path
    removed = _clean_source_file(Path(reduced_harness_path), start_id, marker, add_headers=True)
    if removed:
        print(f"Removed {removed} injected FDP IDs from fallback harness.")
    return reduced_harness_path



def _finalize_budget_checkpoint(final_source: str) -> None:
    """Replace the checkpoint with the validated portable source, atomically."""
    checkpoint = Path(get_last_interesting_file())
    if checkpoint == Path(final_source) or not checkpoint.exists():
        return
    copy_regular_file(Path(final_source), checkpoint, skip_empty=True)



def _append_validation_summary(
    validation_log_path: str,
    *,
    validation_label: str,
    harness_path: str,
    fdp_trace_file: str | None,
    crash_preserved: bool,
    auto_var_init_pattern: bool = False,
) -> None:
    trace_text = fdp_trace_file if fdp_trace_file is not None else "<none>"
    result_text = "passed" if crash_preserved else "failed"
    auto_init_text = "pattern" if auto_var_init_pattern else "disabled"
    with Path(validation_log_path).open("a", encoding="utf-8") as handle:
        handle.write(
            "\n===== HarnessMinimizer post-reduction validation =====\n"
            f"stage: {validation_label}\n"
            f"harness: {harness_path}\n"
            f"fdp_trace_file: {trace_text}\n"
            f"auto_var_init: {auto_init_text}\n"
            f"result: {result_text}\n"
            "===== end HarnessMinimizer post-reduction validation =====\n"
        )


def _auto_var_init_retry_log_path(validation_log_path: str) -> str:
    path = Path(validation_log_path)
    return str(path.with_name(f"{path.stem}.auto-var-init-pattern{path.suffix}"))


def _validate_post_reduction_harness(
    harness_path: str,
    crash_pattern_symbolize_1: str | None,
    crash_pattern_symbolize_0: str,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    *,
    fdp_trace_file: str | None,
    compilation_mode: str,
    symbolize: bool,
    validation_log_path: str,
    debug_stage: str,
    validation_label: str,
    auto_var_init_pattern_fallback: bool = False,
) -> bool:
    def _run_validation(*, auto_var_init_pattern: bool, log_path: str) -> bool:
        effective_label = (
            f"{validation_label} auto-var-init-pattern retry"
            if auto_var_init_pattern else validation_label
        )
        effective_debug_stage = (
            f"{debug_stage}_auto_var_init_pattern"
            if auto_var_init_pattern else debug_stage
        )
        if symbolize:
            if crash_pattern_symbolize_1 is None:
                raise ValueError(
                    "--symbolize inline validation requires a symbolize=1 crash pattern."
                )
            preserved = validate_symbolized_crash_pattern_depth_location(
                harness_path,
                crash_pattern_symbolize_1,
                crash_input,
                compile_flags,
                link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=compilation_mode,
                validation_log_path=log_path,
                debug_stage=effective_debug_stage,
                retry_oom_without_rss_limit=True,
                evidence_attempts=POST_REDUCTION_VALIDATION_ATTEMPTS,
                auto_var_init_pattern=auto_var_init_pattern,
            )
        else:
            preserved = validate_crash_pattern_and_stack_trace(
                harness_path,
                crash_pattern_symbolize_0,
                crash_pattern_symbolize_1,
                crash_input,
                compile_flags,
                link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=compilation_mode,
                validation_log_path=log_path,
                debug_stage=effective_debug_stage,
                retry_oom_without_rss_limit=True,
                evidence_attempts=POST_REDUCTION_VALIDATION_ATTEMPTS,
                auto_var_init_pattern=auto_var_init_pattern,
            )
        _append_validation_summary(
            log_path,
            validation_label=effective_label,
            harness_path=harness_path,
            fdp_trace_file=fdp_trace_file,
            crash_preserved=preserved,
            auto_var_init_pattern=auto_var_init_pattern,
        )
        return preserved

    crash_preserved = _run_validation(
        auto_var_init_pattern=False,
        log_path=validation_log_path,
    )
    if crash_preserved or not auto_var_init_pattern_fallback:
        return crash_preserved

    retry_log_path = _auto_var_init_retry_log_path(validation_log_path)
    print(
        "[!] Post-reduction validation failed without auto-var-init; retrying "
        f"with -ftrivial-auto-var-init=pattern. Retry log: {retry_log_path}"
    )
    crash_preserved = _run_validation(
        auto_var_init_pattern=True,
        log_path=retry_log_path,
    )
    if crash_preserved:
        print(
            "[+] Post-reduction validation preserved crash behavior with "
            "-ftrivial-auto-var-init=pattern."
        )
    else:
        print(
            "[-] Post-reduction validation also failed with "
            f"-ftrivial-auto-var-init=pattern. Retry log: {retry_log_path}"
        )
    return crash_preserved


def _finalize_and_validate_fallback_harness(
    reduced_harness_path: str,
    start_id: int,
    crash_pattern_symbolize_1: str | None,
    crash_pattern_symbolize_0: str,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    *,
    compilation_mode: str,
    symbolize: bool,
    fallback_label: str,
    auto_var_init_pattern_fallback: bool = False,
    marker: str = "FDP_ID",
) -> PostReductionOutcome:
    fallback_path = _finalize_fallback_harness(reduced_harness_path, start_id, marker)
    validation_log_path = f"{fallback_path}.fallback.validation.log"
    print(
        "Verifying crash preservation for cleaned fallback harness without FDP replay: "
        f"{fallback_path}"
    )
    crash_preserved = _validate_post_reduction_harness(
        fallback_path,
        crash_pattern_symbolize_1,
        crash_pattern_symbolize_0,
        crash_input,
        compile_flags,
        link_flags,
        fdp_trace_file=None,
        compilation_mode=compilation_mode,
        symbolize=symbolize,
        validation_log_path=validation_log_path,
        debug_stage="post_reduction_fallback",
        validation_label=f"{fallback_label} fallback final-output",
        auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
    )
    if crash_preserved:
        print("[+] Cleaned fallback harness preserved crash behavior.")
    else:
        print(
            "[-] Cleaned fallback harness did not pass final validation. "
            f"Validation log: {validation_log_path}"
        )
    return PostReductionOutcome(
        fallback_path, validated=crash_preserved, stage="cleaned-fallback",
        log=validation_log_path,
    )


def _format_inline_skip(skip) -> str:
    reason = INLINE_SKIP_REASON_LABELS.get(skip.reason, skip.reason)
    id_text = f"ID {skip.key}" if skip.key is not None else "no injected ID"
    record_text = f", {skip.record_count} record(s)" if skip.record_count else ""
    return f"{id_text}: {skip.method} ({reason}{record_text})"


def _report_inline_replacement_result(
    inline_result,
    *,
    inline_harness_path: str,
    remaining_calls: int,
) -> None:
    print(
        f"Replaced {inline_result.replaced} FDP callsites with recorded values in "
        f"{inline_harness_path}"
    )
    if inline_result.skipped:
        print("[!] FDP callsites left unchanged:")
        for skip in inline_result.skipped:
            print(f"    - {_format_inline_skip(skip)}")
    if remaining_calls == 0:
        print(
            "[+] No FDP callsites remain after replacement; validating final output "
            "without FDP replay."
        )
    else:
        print(
            f"[!] {remaining_calls} FDP callsite(s) remain after replacement; "
            "validating with FDP replay first, then validating the cleaned output "
            "without FDP replay."
        )


def _run_inline_stack_diagnostic(
    harness_path: str,
    crash_pattern: str,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    fdp_trace_file: str | None,
    *,
    symbolize: bool,
) -> tuple[int, str, str | None]:
    cmd = [
        get_crash_tester_path(),
        harness_path,
        crash_pattern,
        "--crash-input",
        crash_input or "",
        f"--compile-flags={compile_flags or ''}",
        f"--link-flags={link_flags or ''}",
    ]
    if fdp_trace_file:
        cmd.extend(["--fdp-trace", fdp_trace_file])
    if symbolize:
        cmd.append("--symbolize")
    cmd.extend(source_alias_tester_args())
    append_exec_timeout_tester_args(cmd)

    proc = run_command(
        cmd,
        "Inline stack diagnostic failed",
        ignore_errors=True,
    )
    output = proc.stdout + "\n" + proc.stderr
    return proc.returncode, output, extract_first_sanitizer_stack_trace(output)


def _append_inline_stack_diagnostics(
    log_path: str,
    *,
    before_path: str,
    after_path: str,
    crash_pattern: str,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    fdp_trace_file: str | None,
    crash_pattern_symbolize_0: str | None = None,
) -> None:
    expected_dynamic_site = get_dynamic_reference_crash_site()
    lines = [
        "\n===== inline before/after stack diagnostics =====",
        "These diagnostics are not used for the pass/fail decision above.",
    ]
    if expected_dynamic_site is not None:
        lines.extend(
            [
                "expected_dynamic_crash_site:",
                f"  library: {expected_dynamic_site.library_path}",
                f"  offset: {expected_dynamic_site.offset}",
            ]
        )

    for label, source_path in (
        ("before_inlining", before_path),
        ("after_inlining", after_path),
    ):
        lines.append(f"\n--- {label}: {source_path} ---")
        for symbolize in (False, True):
            pattern = (
                crash_pattern
                if symbolize
                else crash_pattern_symbolize_0 or crash_pattern
            )
            returncode, output, trace = _run_inline_stack_diagnostic(
                source_path,
                pattern,
                crash_input,
                compile_flags,
                link_flags,
                fdp_trace_file,
                symbolize=symbolize,
            )
            mode_label = f"symbolize={int(symbolize)}"
            lines.append(f"{mode_label} returncode: {returncode}")
            if expected_dynamic_site is not None:
                actual_site = extract_first_dynamic_library_crash_site(
                    output,
                    link_flags,
                    expected_library=expected_dynamic_site.library_path,
                )
                if actual_site is None:
                    lines.append(f"{mode_label} dynamic_crash_site: <not found>")
                else:
                    lines.append(
                        f"{mode_label} dynamic_crash_site: "
                        f"{actual_site.library_path}+{actual_site.offset}"
                    )
            lines.append(f"{mode_label} first_stack_trace:")
            lines.append(trace if trace else "<no-first-stack-trace-found>")

    lines.append("===== end inline before/after stack diagnostics =====\n")
    with Path(log_path).open("a", encoding="utf-8") as handle:
        handle.write("\n".join(lines))


def _cpp_byte(value: int) -> str:
    return f"0x{value & 0xFF:02x}"


def _direct_input_header_source(
    data: bytes, *, language: SourceLanguage = CPP,
    input_names: tuple[str, str] = ("fuzz_values", "fuzz_index"),
) -> str:
    data_name, size_name = input_names
    byte_values = list(data)
    if byte_values:
        lines = ["{"]
        for start in range(0, len(byte_values), 16):
            chunk = byte_values[start : start + 16]
            suffix = "," if start + 16 < len(byte_values) else ""
            byte_text = ", ".join(_cpp_byte(value) for value in chunk)
            lines.append("    " + byte_text + suffix)
        lines.append("}")
        initializer = "\n".join(lines)
        size_expression = f"sizeof({data_name})"
        declaration = f"static uint8_t {data_name}[] = {initializer};"
    else:
        declaration = f"static uint8_t {data_name}[1] = {{0x00}};"
        size_expression = "0"

    return (
        "#pragma once\n"
        "#include <stddef.h>\n"
        "#include <stdint.h>\n\n"
        f"{declaration}\n"
        f"static {'const' if language == C else 'constexpr'} size_t {size_name} = {size_expression};\n"
    )


def _find_first_descendant(node, node_type: str):
    stack = [node]
    while stack:
        current = stack.pop()
        if current.type == node_type:
            return current
        stack.extend(reversed(current.children))
    return None


def _declarator_identifier_text(node, source_bytes: bytes) -> str | None:
    """Follow the declared name, never identifiers in types, sizes or defaults."""
    while node is not None:
        if node.type == "identifier":
            return _node_text(source_bytes, node).strip()
        child = node.child_by_field_name("declarator")
        if child is None and node.type in {"parenthesized_declarator", "attributed_declarator"}:
            children = [n for n in node.named_children if n.type != "comment"]
            child = children[0] if children else None
        node = child
    return None


def _function_declarator_has_name(
    node,
    source_bytes: bytes,
    expected_name: str,
) -> bool:
    return _declarator_identifier_text(node, source_bytes) == expected_name


def _normalized_type_text(text: str) -> str:
    return " ".join(text.strip().split())


def _parameter_name_and_shape(node, source_bytes: bytes) -> tuple[str | None, str, str]:
    type_node = node.child_by_field_name("type")
    declarator_node = node.child_by_field_name("declarator")
    if type_node is None or node.has_error:
        raise ValueError("Unsupported input parameter declaration.")
    name = _declarator_identifier_text(declarator_node, source_bytes)
    if declarator_node is not None:
        if any(child.type in {
            "function_declarator", "abstract_function_declarator",
            "reference_declarator", "abstract_reference_declarator",
            "pointer_type_declarator", "variadic_declarator",
        } for child in _iter_nodes(declarator_node)):
            raise ValueError("Unsupported input parameter declarator.")
        if name is None and not declarator_node.type.startswith("abstract_"):
            raise ValueError("Could not identify the input parameter name safely.")
        # Assigning to a const pointer is invalid. Pointee constness, which is
        # outside the pointer declarator, remains supported.
        if name is not None and declarator_node.type == "pointer_declarator" and any(
            child.type == "type_qualifier" and _node_text(source_bytes, child) == "const"
            for child in declarator_node.children
        ):
            raise ValueError("The input pointer parameter is not assignable.")
    if name is not None and declarator_node.type == "identifier" and any(
        child.type == "type_qualifier" and _node_text(source_bytes, child) == "const"
        for child in node.children
    ):
        raise ValueError("The input parameter is not assignable.")
    return (
        name,
        _normalized_type_text(_node_text(source_bytes, type_node)),
        _node_text(source_bytes, declarator_node) if declarator_node is not None else "",
    )


def _is_canonical_direct_data_parameter(type_text: str, declarator_text: str) -> bool:
    byte_types = {"uint8_t", "std::uint8_t", "unsigned char"}
    return type_text in byte_types and (
        "*" in declarator_text or "[" in declarator_text
    )


def _is_canonical_direct_size_parameter(type_text: str) -> bool:
    return type_text in {"size_t", "std::size_t"}


def _last_body_statement_type(body) -> str | None:
    for child in reversed(body.named_children):
        if child.type != "comment":
            return child.type
    return None


def _append_compile_include_dir(
    compile_flags: str | None,
    include_dir: Path,
) -> str:
    resolved_include_dir = include_dir.resolve()
    flag = f"-I{resolved_include_dir}"
    if not compile_flags:
        return flag
    tokens = compile_flags.split()
    for index, token in enumerate(tokens):
        if token == flag:
            return compile_flags
        if token == "-I" and index + 1 < len(tokens):
            try:
                if Path(tokens[index + 1]).resolve() == resolved_include_dir:
                    return compile_flags
            except OSError:
                pass
        elif token.startswith("-I"):
            try:
                if Path(token[2:]).resolve() == resolved_include_dir:
                    return compile_flags
            except OSError:
                pass
    return f"{compile_flags} {flag}"


def _prepare_fuzzer_entry_return(
    harness_path: str,
    compile_flags: str | None,
    work_dir: str,
) -> PreparedHarnessSource:
    source_path = Path(harness_path)
    if not source_path.is_file():
        return PreparedHarnessSource(harness_path, compile_flags)
    language = language_for_path(source_path)
    if language == RUST:
        return PreparedHarnessSource(harness_path, compile_flags)

    source = source_path.read_bytes().decode("utf-8")
    source_bytes = source.encode("utf-8")
    tree = language.parser().parse(source_bytes)
    matches = []
    for node in _iter_nodes(tree.root_node):
        if node.type != "function_definition":
            continue
        declarator = node.child_by_field_name("declarator")
        if declarator is None or not _function_declarator_has_name(
            declarator, source_bytes, "LLVMFuzzerTestOneInput"
        ):
            continue
        matches.append(node)

    if len(matches) != 1:
        return PreparedHarnessSource(harness_path, compile_flags)

    node = matches[0]
    return_type = node.child_by_field_name("type")
    body = node.child_by_field_name("body")
    if return_type is None or body is None or body.type != "compound_statement":
        return PreparedHarnessSource(harness_path, compile_flags)
    if _normalized_type_text(_node_text(source_bytes, return_type)) == "void":
        return PreparedHarnessSource(harness_path, compile_flags)
    if _last_body_statement_type(body) == "return_statement":
        return PreparedHarnessSource(harness_path, compile_flags)

    insert_at = body.end_byte - 1
    indentation = "\n  return 0;\n"
    transformed = (
        source_bytes[:insert_at]
        + indentation.encode("utf-8")
        + source_bytes[insert_at:]
    ).decode("utf-8")
    prepared_name = (
        f"{source_path.stem}.return-prepared{source_path.suffix or '.cpp'}"
    )
    prepared_path = Path(work_dir) / prepared_name
    replace_regular_file(prepared_path, transformed.encode("utf-8"))
    prepared_flags = _append_compile_include_dir(
        compile_flags,
        source_path.resolve().parent,
    )
    print(
        "[+] Added explicit return 0 to LLVMFuzzerTestOneInput in prepared harness: "
        f"{prepared_path}"
    )
    return PreparedHarnessSource(str(prepared_path), prepared_flags)


def _find_fuzzer_entry_for_direct_input(
    source: str, *, language: SourceLanguage = CPP,
) -> DirectInputEntry:
    source_bytes = source.encode("utf-8")
    tree = language.parser().parse(source_bytes)

    entries = []
    for node in _iter_nodes(tree.root_node):
        if node.type != "function_definition":
            continue
        declarator = node.child_by_field_name("declarator")
        if declarator is None or not _function_declarator_has_name(
            declarator, source_bytes, "LLVMFuzzerTestOneInput"
        ):
            continue

        entries.append((node, declarator))

    if len(entries) != 1:
        raise ValueError("Could not identify a unique LLVMFuzzerTestOneInput definition.")
    node, declarator = entries[0]
    function = _find_first_descendant(declarator, "function_declarator")
    parameter_list = function.child_by_field_name("parameters") if function is not None else None
    body = node.child_by_field_name("body")
    if declarator.has_error or parameter_list is None or body is None or body.type != "compound_statement":
        raise ValueError("Unsupported LLVMFuzzerTestOneInput definition.")
    parameter_nodes = [n for n in parameter_list.named_children if n.type != "comment"]
    if any(n.type not in {"parameter_declaration", "optional_parameter_declaration"} for n in parameter_nodes) or any(
        n.type == "..." for n in parameter_list.children
    ):
        raise ValueError("Unsupported LLVMFuzzerTestOneInput parameter list.")

    # Keep unnamed parameters in their original positions. Filtering them out
    # would misidentify a remaining length parameter as the data pointer.
    parameters = [_parameter_name_and_shape(n, source_bytes) for n in parameter_nodes]
    if not parameters or parameters == [(None, "void", "")]:
        return DirectInputEntry(body.start_byte + 1, None, None, False, False)
    if len(parameters) != 2:
        raise ValueError("Cannot safely map a reduced parameter list to data and size.")
    data_name, data_type, data_declarator = parameters[0]
    size_name, size_type, _size_declarator = parameters[1]
    return DirectInputEntry(
        insert_pos=body.start_byte + 1,
        data_name=data_name,
        size_name=size_name,
        data_uses_canonical_type=_is_canonical_direct_data_parameter(data_type, data_declarator),
        size_uses_canonical_type=_is_canonical_direct_size_parameter(size_type),
    )


def _c_input_names(source: str) -> tuple[str, str]:
    # Include preprocessor names and inactive branches, not just parsed locals.
    identifiers = set(re.findall(r"[A-Za-z_][A-Za-z_0-9]*", source))
    index = 0
    while True:
        names = (f"hm_input_bytes_{index}", f"hm_input_size_{index}")
        if not identifiers.intersection(names):
            return names
        index += 1


def _inline_direct_input_source(
    source: str, header_name: str, *, language: SourceLanguage = CPP,
    input_names: tuple[str, str] | None = None,
) -> str:
    entry = _find_fuzzer_entry_for_direct_input(source, language=language)
    if entry.data_name is None and entry.size_name is None:
        return source
    data_value = (
        "::fuzz_values"
        if entry.data_uses_canonical_type
        else f"reinterpret_cast<decltype({entry.data_name})>(::fuzz_values)"
    )
    size_value = (
        "::fuzz_index"
        if entry.size_uses_canonical_type
        else f"static_cast<decltype({entry.size_name})>(::fuzz_index)"
    )
    if language == C:
        data_value, size_value = input_names or _c_input_names(source)
    assignments = []
    if entry.data_name is not None:
        assignments.append(f"    {entry.data_name} = {data_value};")
    if entry.size_name is not None:
        assignments.append(f"    {entry.size_name} = {size_value};")
    assignment = "\n" + "\n".join(assignments) + "\n"
    # Tree-sitter offsets are UTF-8 byte offsets, not Python string indices.
    source_bytes = source.encode("utf-8")
    transformed = (
        source_bytes[: entry.insert_pos] + assignment.encode("utf-8") + source_bytes[entry.insert_pos :]
    ).decode("utf-8")
    include_line = f'#include "{header_name}"\n'
    if include_line.strip() not in transformed:
        transformed = include_line + transformed
    return transformed


def _inline_direct_input_in_reduced_harness(
    reduced_harness_path: str,
    crash_pattern_symbolize_1: str | None,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    start_id: int,
    compilation_mode: str,
    snapshot: bool,
    crash_pattern_symbolize_0: str,
    symbolize: bool = False,
    auto_var_init_pattern_fallback: bool = False,
    marker: str = "FDP_ID",
) -> tuple[str, tuple[str, ...]]:
    if not crash_input:
        print(
            "[!] Direct-input inlining requires --crash-input. "
            "Returning the non-inlined reduced harness without final validation."
        )
        return PostReductionOutcome(
            _finalize_fallback_harness(reduced_harness_path, start_id, marker),
            validated=False, stage="missing-input",
        )

    crash_input_path = Path(crash_input)
    if not crash_input_path.exists():
        print(
            f"[!] Direct-input inlining could not find crash input {crash_input}. "
            "Returning the non-inlined reduced harness without final validation."
        )
        return PostReductionOutcome(
            _finalize_fallback_harness(reduced_harness_path, start_id, marker),
            validated=False, stage="missing-input",
        )

    crash_bytes = crash_input_path.read_bytes()
    language = language_for_path(reduced_harness_path)

    def _attempt_direct_inline(
        base_harness_path: str,
        *,
        attempt_label: str,
    ) -> tuple[str, tuple[str, ...]] | None:
        source = Path(base_harness_path).read_bytes().decode("utf-8")
        inline_harness_path = str(Path(base_harness_path).with_suffix(f".inline{language.suffix}"))
        header_path = Path(inline_harness_path).with_name(DIRECT_INPUT_HEADER_NAME)
        generated_headers: tuple[str, ...] = ()
        if language == RUST:
            from harnessminimizer.rust_support import inline_rust_direct_input
            try:
                transformed = inline_rust_direct_input(source, crash_bytes)
            except ValueError as exc:
                transformed = source
                print(
                    "[!] Rust input parameter could not be mapped safely; validating without "
                    f"direct-input inlining for the {attempt_label} harness: {exc}"
                )
            else:
                if transformed != source:
                    print(
                        f"Inlined direct crash input ({len(crash_bytes)} bytes) into "
                        f"self-contained Rust harness {inline_harness_path}"
                    )
                else:
                    print(
                        "[+] No named Rust input parameter remains; validating without "
                        "direct-input inlining."
                    )
        else:
            language_kwargs = (
                {"language": language, "input_names": _c_input_names(source)} if language == C else {}
            )
            try:
                transformed = _inline_direct_input_source(
                    source,
                    DIRECT_INPUT_HEADER_NAME,
                    **language_kwargs,
                )
            except ValueError as exc:
                transformed = source
                print(
                    "[!] Input parameters could not be mapped safely; validating without "
                    f"direct-input inlining for the {attempt_label} harness: {exc}"
                )
            else:
                if transformed == source:
                    print(
                        "[+] No named input parameters remain; validating without "
                        "direct-input inlining."
                    )

            if transformed != source:
                replace_regular_file(header_path, (_direct_input_header_source(crash_bytes, **language_kwargs)).encode("utf-8"))
                generated_headers = (str(header_path),)
                print(
                    f"Inlined direct crash input ({len(crash_bytes)} bytes) into "
                    f"{inline_harness_path} using {header_path}"
                )
        replace_regular_file(Path(inline_harness_path), transformed.encode("utf-8"))
        _prepend_additional_headers(inline_harness_path)

        validation_log_path = f"{inline_harness_path}.validation.log"
        print(
            "Verifying crash preservation for post-reduction harness: "
            f"{inline_harness_path}"
        )
        crash_preserved = _validate_post_reduction_harness(
            inline_harness_path,
            crash_pattern_symbolize_1,
            crash_pattern_symbolize_0,
            crash_input,
            compile_flags,
            link_flags,
            fdp_trace_file=None,
            compilation_mode=compilation_mode,
            symbolize=symbolize,
            validation_log_path=validation_log_path,
            debug_stage="post_reduction_direct_input_inline",
            validation_label="direct-input final-output",
            auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
        )
        if crash_preserved:
            print("[+] Post-reduction validation preserved crash behavior.")
            return PostReductionOutcome(
                inline_harness_path, generated_headers,
            )

        print(
            f"[-] Post-reduction validation failed to preserve crash behavior for "
            f"the {attempt_label} harness. Validation log: {validation_log_path}"
        )
        _append_inline_stack_diagnostics(
            validation_log_path,
            before_path=base_harness_path,
            after_path=inline_harness_path,
            crash_pattern=crash_pattern_symbolize_1 or crash_pattern_symbolize_0,
            crash_pattern_symbolize_0=crash_pattern_symbolize_0,
            crash_input=crash_input,
            compile_flags=compile_flags,
            link_flags=link_flags,
            fdp_trace_file=None,
        )
        return None

    direct_result = _attempt_direct_inline(
        reduced_harness_path,
        attempt_label="reduced",
    )
    if direct_result is not None:
        return direct_result

    if snapshot:
        last_interesting_path = get_last_interesting_file()
        if (
            os.path.exists(last_interesting_path)
            and not candidate_files_match(reduced_harness_path, last_interesting_path)
        ):
            print(
                "[!] Retrying direct-input preparation and validation from the last interesting "
                f"snapshot: {last_interesting_path}"
            )
            snapshot_result = _attempt_direct_inline(
                last_interesting_path,
                attempt_label="last interesting snapshot",
            )
            if snapshot_result is not None:
                return snapshot_result
            print(
                "[-] Snapshot post-reduction validation also failed. "
                "Returning the non-inlined last interesting snapshot harness "
                "after fallback validation."
            )
            return _finalize_and_validate_fallback_harness(
                last_interesting_path,
                start_id,
                crash_pattern_symbolize_1,
                crash_pattern_symbolize_0,
                crash_input,
                compile_flags,
                link_flags,
                compilation_mode=compilation_mode,
                symbolize=symbolize,
                fallback_label="last interesting snapshot",
                auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
                marker=marker,
            )

    print(
        "[-] Returning the non-inlined reduced harness after fallback validation."
    )
    return _finalize_and_validate_fallback_harness(
        reduced_harness_path,
        start_id,
        crash_pattern_symbolize_1,
        crash_pattern_symbolize_0,
        crash_input,
        compile_flags,
        link_flags,
        compilation_mode=compilation_mode,
        symbolize=symbolize,
        fallback_label="reduced",
        auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
        marker=marker,
    )


def inline_literals_in_reduced_harness(
    reduced_harness_path: str,
    fdp_trace_file: str | None,
    crash_pattern_symbolize_1: str | None,
    crash_input: str | None,
    compile_flags: str | None,
    link_flags: str | None,
    start_id: int = 100000,
    compilation_mode: str = PHASE3_DIRECT,
    snapshot: bool = False,
    crash_pattern_symbolize_0: str | None = None,
    symbolize: bool = False,
    auto_var_init_pattern_fallback: bool = False,
    marker: str = "FDP_ID",
) -> tuple[str, tuple[str, ...]]:
    fast_crash_pattern = crash_pattern_symbolize_0 or crash_pattern_symbolize_1
    if not fast_crash_pattern:
        raise ValueError("A symbolize=0 crash pattern is required for inline validation.")
    if fdp_trace_file is None:
        return _inline_direct_input_in_reduced_harness(
            reduced_harness_path,
            crash_pattern_symbolize_1,
            crash_input,
            compile_flags,
            link_flags,
            start_id,
            compilation_mode,
            snapshot,
            fast_crash_pattern,
            symbolize,
            auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
            marker=marker,
        )

    def _attempt_inline(base_harness_path: str, *, attempt_label: str) -> tuple[str, tuple[str, ...]] | None:
        source = Path(base_harness_path).read_bytes().decode("utf-8")
        streams = load_trace(Path(fdp_trace_file))
        inline_result = inline_source_with_report(source, streams, marker=marker)
        transformed = inline_result.source
        inline_harness_path = str(Path(base_harness_path).with_suffix(".inline.cpp"))
        replace_regular_file(Path(inline_harness_path), transformed.encode("utf-8"))

        generated_headers: list[str] = []
        if inline_result.header_source and inline_result.header_name:
            header_path = Path(inline_harness_path).with_name(inline_result.header_name)
            replace_regular_file(header_path, inline_result.header_source.encode("utf-8"))
            generated_headers.append(str(header_path))
            details = []
            if inline_result.loop_replaced:
                details.append(f"{inline_result.loop_replaced} repeated")
            if inline_result.large_buffer_replaced:
                details.append(f"{inline_result.large_buffer_replaced} large-buffer")
            detail_text = f" ({', '.join(details)})" if details else ""
            print(
                f"Moved {inline_result.header_replaced} FDP callsites{detail_text} into "
                f"header-backed values: {header_path}"
            )

        _prepend_additional_headers(inline_harness_path)
        remaining_calls = count_fdp_calls(Path(inline_harness_path).read_text(
            encoding="utf-8", errors="ignore"
        ))
        _report_inline_replacement_result(
            inline_result,
            inline_harness_path=inline_harness_path,
            remaining_calls=remaining_calls,
        )

        if remaining_calls:
            replay_validation_log_path = f"{inline_harness_path}.replay.validation.log"
            print(
                "Verifying crash preservation for replay-prepared harness: "
                f"{inline_harness_path}"
            )
            replay_preserved = _validate_post_reduction_harness(
                inline_harness_path,
                crash_pattern_symbolize_1,
                fast_crash_pattern,
                crash_input,
                compile_flags,
                link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=compilation_mode,
                symbolize=symbolize,
                validation_log_path=replay_validation_log_path,
                debug_stage="post_reduction_fdp_replay",
                validation_label="fdp-replay",
                auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
            )
            if not replay_preserved:
                print(
                    f"[-] Replay validation failed to preserve crash behavior for the "
                    f"{attempt_label} harness. Validation log: {replay_validation_log_path}"
                )
                _append_inline_stack_diagnostics(
                    replay_validation_log_path,
                    before_path=base_harness_path,
                    after_path=inline_harness_path,
                    crash_pattern=crash_pattern_symbolize_1 or fast_crash_pattern,
                    crash_pattern_symbolize_0=fast_crash_pattern,
                    crash_input=crash_input,
                    compile_flags=compile_flags,
                    link_flags=link_flags,
                    fdp_trace_file=fdp_trace_file,
                )
                return None
            print("[+] Replay validation preserved crash behavior.")

        inline_source_text = Path(inline_harness_path).read_bytes().decode("utf-8")
        cleaned, removed = strip_injected_ids(inline_source_text, start_id=start_id, marker=marker)
        if removed:
            replace_regular_file(Path(inline_harness_path), cleaned.encode("utf-8"))
            print(f"Removed {removed} remaining injected FDP IDs from inline harness.")

        print(
            "Verifying crash preservation for final output without FDP replay: "
            f"{inline_harness_path}"
        )
        validation_log_path = f"{inline_harness_path}.validation.log"
        crash_preserved = _validate_post_reduction_harness(
            inline_harness_path,
            crash_pattern_symbolize_1,
            fast_crash_pattern,
            crash_input,
            compile_flags,
            link_flags,
            fdp_trace_file=None,
            compilation_mode=compilation_mode,
            symbolize=symbolize,
            validation_log_path=validation_log_path,
            debug_stage="post_reduction_final_output",
            validation_label="final-output",
            auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
        )
        if crash_preserved:
            print("[+] Final output preserved crash behavior.")
            return PostReductionOutcome(
                inline_harness_path, tuple(generated_headers),
            )

        print(
            f"[-] Final output validation failed to preserve crash behavior for the {attempt_label} harness. "
            f"Validation log: {validation_log_path}"
        )
        return None

    inline_result = _attempt_inline(reduced_harness_path, attempt_label="reduced")
    if inline_result is not None:
        return inline_result

    if snapshot:
        last_interesting_path = get_last_interesting_file()
        if (
            os.path.exists(last_interesting_path)
            and not candidate_files_match(reduced_harness_path, last_interesting_path)
        ):
            print(
                "[!] Retrying inline reduction from the last interesting snapshot: "
                f"{last_interesting_path}"
            )
            snapshot_inline_result = _attempt_inline(
                last_interesting_path,
                attempt_label="last interesting snapshot",
            )
            if snapshot_inline_result is not None:
                return snapshot_inline_result
            print(
                "[-] Snapshot post-reduction validation also failed. "
                "Returning the non-inlined last interesting snapshot harness "
                "after fallback validation."
            )
            return _finalize_and_validate_fallback_harness(
                last_interesting_path,
                start_id,
                crash_pattern_symbolize_1,
                fast_crash_pattern,
                crash_input,
                compile_flags,
                link_flags,
                compilation_mode=compilation_mode,
                symbolize=symbolize,
                fallback_label="last interesting snapshot",
                auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
                marker=marker,
            )

    print(
        "[-] Returning the non-inlined reduced harness after fallback validation."
    )
    return _finalize_and_validate_fallback_harness(
        reduced_harness_path,
        start_id,
        crash_pattern_symbolize_1,
        fast_crash_pattern,
        crash_input,
        compile_flags,
        link_flags,
        compilation_mode=compilation_mode,
        symbolize=symbolize,
        fallback_label="reduced",
        auto_var_init_pattern_fallback=auto_var_init_pattern_fallback,
        marker=marker,
    )


def _extract_exec_exit_status(output: str) -> int | None:
    match = re.search(r"Crash (?:did not reproduce|pattern did not match)\.\s*Exit status:\s*(-?\d+)", output)
    if match:
        return int(match.group(1))
    return None


def _run_stage_probe(
    *,
    stage_name: str,
    harness_path: str,
    crash_pattern: str,
    crash_input: str,
    compile_flags: str | None,
    link_flags: str | None,
    fdp_trace_file: str | None,
    symbolize: bool,
    pch_path: str | None = None,
) -> dict[str, object]:
    """Run one post-reduction candidate stage directly through crash_tester.py."""
    cmd = [
        get_crash_tester_path(),
        harness_path,
        crash_pattern or ".*",
        "--crash-input", crash_input,
        f"--compile-flags={compile_flags or ''}",
        f"--link-flags={link_flags or ''}",
        "--evidence-attempts", "1",
    ]
    if fdp_trace_file:
        cmd.extend(["--fdp-trace", fdp_trace_file])
    if pch_path:
        cmd.extend(["--pch", "--pch-path", pch_path])
    else:
        cmd.append("--single-step")
    if symbolize:
        cmd.append("--symbolize")
        try:
            cmd.extend(_reducer_runner.reference_trace_tester_args())
        except ValueError:
            pass
        if not _reducer_runner.SYMBOLIZED_TRACE_REQUIRED:
            cmd.extend(_reducer_runner.stack_depth_tester_args(symbolized=True))
        cmd.extend(_reducer_runner.symbolized_crash_location_tester_args())
        cmd.extend(_reducer_runner.ubsan_pattern_variation_tester_args())
    else:
        cmd.extend(_reducer_runner.dynamic_crash_site_tester_args())
        cmd.extend(_reducer_runner.stack_depth_tester_args(symbolized=False))
    cmd.extend(source_alias_tester_args())
    append_exec_timeout_tester_args(cmd)
    proc = run_command(cmd, f"Stage diagnostic probe ({stage_name}) failed", ignore_errors=True)
    combined = f"{proc.stdout}\n{proc.stderr}"
    exec_status = _extract_exec_exit_status(combined)
    return {
        "stage": stage_name,
        "source": harness_path,
        "mode": "pch" if pch_path else PHASE3_DIRECT,
        "fdp_replay": bool(fdp_trace_file),
        "tester_returncode": proc.returncode,
        "preserved": proc.returncode == 77,
        "exec_exit_status": 77 if proc.returncode == 77 else exec_status,
        "output_tail": combined[-2048:],
    }


def _collect_post_reduction_stage_diagnostics(
    *,
    config: ReductionConfig,
    work_dir: Path,
    checkpoints_dir: Path,
    stage_paths: dict[str, Path | None],
    outcome: PostReductionOutcome,
    fdp_trace_file: str | None,
    crash_pattern_symbolize_0: str,
    crash_pattern_symbolize_1: str | None,
    compile_flags: str | None,
) -> tuple[str | None, str | None]:
    """Identify the earliest post-reduction transform where crash preservation stopped."""
    if not config.crash_input or not Path(config.crash_input).is_file():
        return None, None
    poc_out = work_dir / "poc.out"
    if not poc_out.is_file() or not os.access(poc_out, os.X_OK):
        return None, None

    crash_pattern = (
        crash_pattern_symbolize_1 if config.symbolize and crash_pattern_symbolize_1
        else crash_pattern_symbolize_0
    )
    probes: list[tuple[str, Path, str | None, str | None]] = []
    engine_meta_path = work_dir / "reduction_engine.json"
    suffix = language_for_path(config.harness_path).suffix
    if config.compilation_mode == _reducer_runner.PHASE3_PCH and engine_meta_path.is_file():
        pch_file = work_dir / _reducer_runner.PCH_PREFIX_FILE_NAME
        if pch_file.is_file():
            try:
                engine_meta = json.loads(engine_meta_path.read_text(encoding="utf-8"))
                engine_dir = Path(str(engine_meta.get("engine_directory") or ""))
                raw_candidate = engine_dir / "output" / f"candidate{suffix}"
                if raw_candidate.is_file():
                    probes.append(("perses_raw_pch", raw_candidate, fdp_trace_file, str(pch_file)))
            except (OSError, ValueError, TypeError):
                pass

    previous_src: Path | None = None
    for stage_name in ("post_restore", "post_clean", "post_format"):
        candidate = stage_paths.get(stage_name)
        if candidate is None or not candidate.is_file():
            continue
        if previous_src is not None and candidate_files_match(str(previous_src), str(candidate)):
            continue
        probes.append((stage_name, candidate, fdp_trace_file, None))
        previous_src = candidate

    fallback_path = Path(outcome[0])
    inline_path = (
        Path(config.work_dir or str(work_dir)) / f"reduced_harness.inline{suffix}"
        if suffix == ".rs"
        else fallback_path.with_suffix(f".inline{suffix}")
    )
    if (
        inline_path.is_file()
        and inline_path.resolve() != fallback_path.resolve()
        and not candidate_files_match(str(inline_path), str(fallback_path))
    ):
        probes.append(("inline_final", inline_path, None, None))
    if fallback_path.is_file():
        probes.append((outcome.stage, fallback_path, None, None))

    if not probes:
        return None, None

    records: list[dict[str, object]] = []
    first_failing: str | None = None
    for stage_name, candidate, replay_file, pch_path in probes:
        record = _run_stage_probe(
            stage_name=stage_name,
            harness_path=str(candidate),
            crash_pattern=crash_pattern,
            crash_input=config.crash_input,
            compile_flags=compile_flags,
            link_flags=config.link_flags,
            fdp_trace_file=replay_file,
            symbolize=config.symbolize,
            pch_path=pch_path,
        )
        records.append(record)
        if first_failing is None and not record["preserved"]:
            first_failing = stage_name

    checkpoints_dir.mkdir(parents=True, exist_ok=True)
    json_path = checkpoints_dir / "post_reduction_stages.json"
    log_path = checkpoints_dir / "post_reduction_stages.log"
    json_path.write_text(
        json.dumps({"first_failing_stage": first_failing, "stages": records}, indent=2) + "\n",
        encoding="utf-8",
    )
    lines = [
        "===== HarnessMinimizer post-reduction stage attribution =====",
        f"first_failing_stage: {first_failing or '<none>'}",
    ]
    for rec in records:
        lines.append(
            f"- {rec['stage']}: preserved={rec['preserved']} mode={rec['mode']} "
            f"fdp_replay={rec['fdp_replay']} tester_rc={rec['tester_returncode']} "
            f"exec_status={rec['exec_exit_status']} source={rec['source']}"
        )
    for rec in records:
        if not rec["preserved"]:
            lines.extend(["", f"--- {rec['stage']} failure tail ---", str(rec["output_tail"]).strip()])
    lines.append("===== end post-reduction stage attribution =====")
    summary_text = "\n".join(lines) + "\n"
    log_path.write_text(summary_text, encoding="utf-8")
    if outcome.log:
        outcome_log = Path(outcome.log)
        if outcome_log.is_file() and not outcome_log.is_symlink():
            with outcome_log.open("a", encoding="utf-8") as handle:
                handle.write("\n" + summary_text)
    print(f"[!] Post-reduction stage attribution recorded ({first_failing or 'none'}): {log_path}")
    return str(log_path), first_failing


def _reduction_attempt(
    config: ReductionConfig, tagged_harness_file: str, fdp_trace_file: str | None,
    crash_pattern_symbolize_0: str, recorded_symbolized_pattern: str | None,
    compile_flags: str | None, protection=None,
) -> PostReductionOutcome:
    crash_pattern_symbolize_1 = recorded_symbolized_pattern
    reduction_compilation_mode = config.compilation_mode
    validation_compilation_mode = PHASE3_DIRECT
    reduced_harness = run_treereducer(
        tagged_harness_file,
        fdp_trace_file,
        crash_pattern_symbolize_1 if config.symbolize else crash_pattern_symbolize_0,
        compile_flags,
        config.link_flags,
        config.crash_input,
        stable=config.stable,
        compilation_mode=reduction_compilation_mode,
        snapshot=config.snapshot,
        amortize_link=config.amortize_link,
        symbolize=config.symbolize,
        jobs=config.jobs,
        profile=config.profile,
        auto_var_init_pattern=config.auto_var_init_pattern,
        tool=config.tool,
        reduction_timeout_seconds=config.reduction_timeout_seconds,
    )
    work_dir_path = Path(get_work_dir())
    checkpoints_dir = work_dir_path / "post_reduction_checkpoints"
    suffix = language_for_path(reduced_harness).suffix

    def _snapshot_stage(stage_name: str, src_path: str) -> Path | None:
        src = Path(src_path)
        if not src.is_file() or src.is_symlink():
            return None
        checkpoints_dir.mkdir(parents=True, exist_ok=True)
        dst = checkpoints_dir / f"{stage_name}{suffix}"
        copy_regular_file(src, dst, skip_empty=False, create_parent=True)
        return dst

    if protection is not None:
        protection.restore_file(reduced_harness)
        if config.snapshot:
            protection.restore_file(get_last_interesting_file())
    stage_post_restore = _snapshot_stage("stage_post_restore", reduced_harness)
    # PCH includes and temporary macro definitions have been restored by the
    # reducer runner. Clean the source before formatting and crash validation.
    clean_reduced_source(reduced_harness, preserve_marker=config.marker)
    if config.snapshot:
        last_interesting = Path(get_last_interesting_file())
        if last_interesting.is_file() and not last_interesting.is_symlink():
            clean_reduced_source(str(last_interesting), preserve_marker=config.marker)
    stage_post_clean = _snapshot_stage("stage_post_clean", reduced_harness)
    format_reduced_harness(reduced_harness)
    stage_post_format = _snapshot_stage("stage_post_format", reduced_harness)
    if config.debug:
        print(
            "[DEBUG] Recording direct post-reduction validation for the "
            "reduced harness."
        )
        if config.symbolize:
            validate_symbolized_crash_pattern_depth_location(
                reduced_harness,
                crash_pattern_symbolize_1,
                config.crash_input,
                compile_flags,
                config.link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=validation_compilation_mode,
                debug_stage="post_reduction_tree_harness_symbolize_1",
                retry_oom_without_rss_limit=True,
            )
        else:
            validate_crash_pattern(
                reduced_harness,
                crash_pattern_symbolize_0,
                config.crash_input,
                compile_flags,
                config.link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=validation_compilation_mode,
                debug_stage="post_reduction_tree_harness_symbolize_0",
                retry_oom_without_rss_limit=True,
            )
            validate_stack_trace(
                reduced_harness,
                crash_pattern_symbolize_1,
                config.crash_input,
                compile_flags,
                config.link_flags,
                fdp_trace_file=fdp_trace_file,
                compilation_mode=validation_compilation_mode,
                require_crash_pattern=crash_pattern_symbolize_1 is not None,
                debug_stage="post_reduction_tree_harness_symbolize_1",
                retry_oom_without_rss_limit=True,
            )
    reset_poc_runtime_args()
    outcome = inline_literals_in_reduced_harness(
        reduced_harness,
        fdp_trace_file,
        recorded_symbolized_pattern,
        config.crash_input,
        compile_flags,
        config.link_flags,
        config.start_id,
        compilation_mode=validation_compilation_mode,
        snapshot=config.snapshot,
        crash_pattern_symbolize_0=crash_pattern_symbolize_0,
        symbolize=config.symbolize,
        auto_var_init_pattern_fallback=config.auto_var_init_pattern,
        marker=config.marker,
    )
    if not getattr(outcome, "validated", True):
        # Recover an earlier pre-format or pre-cleanup checkpoint if formatting or
        # comment stripping changed crash behavior.
        recovery_candidates: list[tuple[str, Path | None, Path | None]] = [
            ("post-clean", stage_post_clean, stage_post_format),
            ("post-restore", stage_post_restore, stage_post_clean),
        ]
        for label, earlier, later in recovery_candidates:
            if (
                earlier is None
                or later is None
                or not earlier.is_file()
                or candidate_files_match(str(earlier), str(later))
            ):
                continue
            print(
                f"[!] Final validation failed after {label}; retrying inlining/validation "
                f"from {label} checkpoint: {earlier}"
            )
            recover_path = checkpoints_dir / f"recover_{label.replace('-', '_')}{suffix}"
            copy_regular_file(earlier, recover_path, skip_empty=False, create_parent=True)
            reset_poc_runtime_args()
            recovered = inline_literals_in_reduced_harness(
                str(recover_path),
                fdp_trace_file,
                recorded_symbolized_pattern,
                config.crash_input,
                compile_flags,
                config.link_flags,
                config.start_id,
                compilation_mode=validation_compilation_mode,
                snapshot=False,
                crash_pattern_symbolize_0=crash_pattern_symbolize_0,
                symbolize=config.symbolize,
                auto_var_init_pattern_fallback=config.auto_var_init_pattern,
                marker=config.marker,
            )
            if getattr(recovered, "validated", True):
                recovered_src = Path(recovered[0])
                recovered_headers = tuple(recovered[1])
                if (
                    recovered_src.is_file()
                    and recovered_src.parent.resolve() == checkpoints_dir.resolve()
                ):
                    target_name = (
                        f"reduced_harness.inline{suffix}"
                        if ".inline" in recovered_src.name
                        else Path(reduced_harness).name
                    )
                    target_path = work_dir_path / target_name
                    copy_regular_file(recovered_src, target_path, skip_empty=False, create_parent=True)
                    relocated_headers: list[str] = []
                    for header in recovered_headers:
                        header_path = Path(header)
                        if (
                            header_path.is_file()
                            and header_path.parent.resolve() == checkpoints_dir.resolve()
                        ):
                            dest_header = work_dir_path / header_path.name
                            copy_regular_file(
                                header_path, dest_header, skip_empty=False, create_parent=True
                            )
                            relocated_headers.append(str(dest_header))
                        else:
                            relocated_headers.append(str(header_path))
                    recovered = PostReductionOutcome(
                        str(target_path),
                        tuple(relocated_headers),
                        validated=recovered.validated,
                        stage=recovered.stage,
                        log=recovered.log,
                        stage_diagnostics_log=getattr(recovered, "stage_diagnostics_log", None),
                        first_failing_stage=getattr(recovered, "first_failing_stage", None),
                    )
                outcome = recovered
                break
    if not getattr(outcome, "validated", True):
        stage_log_path, first_failing_stage = _collect_post_reduction_stage_diagnostics(
            config=config,
            work_dir=work_dir_path,
            checkpoints_dir=checkpoints_dir,
            stage_paths={
                "post_restore": stage_post_restore,
                "post_clean": stage_post_clean,
                "post_format": stage_post_format,
            },
            outcome=outcome,
            fdp_trace_file=fdp_trace_file,
            crash_pattern_symbolize_0=crash_pattern_symbolize_0,
            crash_pattern_symbolize_1=crash_pattern_symbolize_1,
            compile_flags=compile_flags,
        )
        outcome = PostReductionOutcome(
            outcome[0],
            outcome[1],
            validated=outcome.validated,
            stage=outcome.stage,
            log=outcome.log,
            stage_diagnostics_log=stage_log_path,
            first_failing_stage=first_failing_stage,
        )
    if config.reduction_timeout_seconds is not None and getattr(outcome, "validated", True):
        _finalize_budget_checkpoint(outcome[0])
    return outcome


@termination_guard()
def reduce_with_config(config: ReductionConfig) -> ReductionResult:
    from harnessminimizer.reduction_budget import search_budget
    validate_tool(config.tool)
    if config.search_timeout_seconds is not None and config.reduction_timeout_seconds is None:
        raise ValueError("A search timeout requires a bounded reduction.")
    if config.reduction_timeout_seconds is not None:
        import math

        if not math.isfinite(config.reduction_timeout_seconds) or config.reduction_timeout_seconds <= 0:
            raise ValueError("Reduction timeout must be finite and positive.")
    language = language_for_path(config.harness_path)
    if language.has_tree_sitter:
        language.parser()  # Check the grammar dependency before expensive setup.
    with language_scope(language), search_budget(config.search_timeout_seconds):
        return _reduce_with_config(config)


def _reduce_with_config(config: ReductionConfig) -> ReductionResult:
    configure_work_dir(config.work_dir)
    language = language_for_path(config.harness_path)
    if language == RUST:
        effective_tool = "perses" if config.tool == "treereduce" else config.tool
        config = replace(
            config,
            compilation_mode=PHASE3_DIRECT,
            amortize_link=False,
            slice_enabled=False,
            protect_initializers=False,
            tool=effective_tool,
        )
    if config.protect_initializers and config.slice_enabled:
        raise ValueError(
            "--protect-initializers cannot currently be combined with --slice; "
            "this additional reduction stage is outside the protected recovery."
        )
    configure_debug_logging(config.debug)
    if not 1 <= config.jobs <= MAX_TREEREDUCE_JOBS:
        raise ValueError(
            f"jobs must be between 1 and {MAX_TREEREDUCE_JOBS}."
        )
    set_current_exec_timeout_ms(DEFAULT_EXEC_TIMEOUT_MS)
    reset_stack_trace_state()
    reset_last_interesting_state()
    reset_poc_runtime_args()
    validate_compilation_mode(config.compilation_mode)
    if config.amortize_link and config.compilation_mode == PHASE3_DIRECT:
        raise ValueError("--amortize-link requires split or PCH mode; it cannot be used with direct/single-step mode.")
    if config.amortize_link:
        resolve_amortized_link_inputs(config.link_flags)
    if language != RUST and has_static_target_libraries(config.link_flags):
        print("[WARN] Static target libraries were detected. Cannot fully guarantee final crash preservation.")
    validation_compilation_mode = PHASE3_DIRECT
    if config.tool == "treereduce":
        check_tree_reducer()
    else:
        check_perses()
    prepared_source = _prepare_fuzzer_entry_return(
        config.harness_path,
        config.compile_flags,
        get_work_dir(),
    )
    harness_path = prepared_source.path
    compile_flags = prepared_source.compile_flags
    check_harness_compilation(harness_path, compile_flags, config.link_flags)
    if language == RUST:
        from harnessminimizer.rust_support import RUST_DIRECT_PLAN_FILE

        plan_path = Path(get_work_dir()) / RUST_DIRECT_PLAN_FILE
        if plan_path.is_file() and "--rust-plan-file" not in (compile_flags or ""):
            plan_flag = f"--rust-plan-file={plan_path}"
            compile_flags = f"{compile_flags} {plan_flag}".strip() if compile_flags else plan_flag
    crash_pattern_kwargs = {}
    if config.symbolize:
        crash_pattern_kwargs["record_symbolized_crash_location"] = True
        crash_pattern_kwargs["record_symbolized_trace_set"] = True
    try:
        crash_pattern_symbolize_0 = extract_crash_pattern_from_output(
            config.crash_input,
            harness_path=harness_path,
            compile_flags=compile_flags,
            link_flags=config.link_flags,
            **crash_pattern_kwargs,
        )
    except HarnessCrashDetected as exc:
        print(f"[!] Warning: Crash location is inside the harness: {exc.location}")
        print(
            "[*] Harness minimization stopped early because this is a harness "
            "crash, not a library crash."
        )
        return ReductionResult(
            reduced_harness="",
            tagged_harness="",
            fdp_trace="",
            success=False,
            failure_reason=f"Reference execution stopped inside the harness at {exc.location}.",
        )
    if not crash_pattern_symbolize_0:
        ref_exit_code = get_last_reference_exit_code()
        failure_reason = (
            f"Reference execution supplied no crash pattern (exit_code={ref_exit_code})."
            if ref_exit_code is not None
            else "Reference execution supplied no crash pattern."
        )
        return ReductionResult(
            reduced_harness="",
            tagged_harness="",
            fdp_trace="",
            success=False,
            failure_reason=failure_reason,
        )
    recorded_symbolized_pattern = get_reference_crash_pattern_symbolize_1()
    crash_pattern_symbolize_1 = recorded_symbolized_pattern

    print(f"[+] Extracted symbolize=0 crash pattern: {crash_pattern_symbolize_0}")
    if recorded_symbolized_pattern:
        print(f"[+] Using symbolize=1 crash pattern: {recorded_symbolized_pattern}")
    else:
        print(
            "[!] No separate symbolize=1 crash pattern was recorded; "
            "symbolized stack validations will not require a symbolized crash regex."
        )
    if config.symbolize:
        if crash_pattern_symbolize_1 is None:
            raise ValueError(
                "--symbolize requires an extractable symbolize=1 crash pattern."
            )
        check_reducer_symbolized_reduction_oracle(
            harness_path,
            crash_pattern_symbolize_1,
            config.crash_input,
            compile_flags,
            config.link_flags,
            compilation_mode=validation_compilation_mode,
        )
    else:
        check_reducer_crash_pattern(
            harness_path,
            crash_pattern_symbolize_0,
            config.crash_input,
            compile_flags,
            config.link_flags,
            compilation_mode=validation_compilation_mode,
        )
        check_reducer_symbolized_crash_pattern(
            harness_path,
            recorded_symbolized_pattern,
            config.crash_input,
            compile_flags,
            config.link_flags,
            compilation_mode=validation_compilation_mode,
        )
    if config.slice_enabled:
        effective_harness_path = apply_coverage_guided_slice(
            harness_path,
            recorded_symbolized_pattern,
            config.crash_input,
            compile_flags,
            config.link_flags,
            compilation_mode=validation_compilation_mode,
            crash_pattern_symbolize_0=crash_pattern_symbolize_0,
            symbolize=config.symbolize,
        )
    else:
        effective_harness_path = harness_path
    tagged_harness = tag_harness_with_fdp_ids(
        effective_harness_path,
        start_id=config.start_id,
        marker=config.marker,
    )
    tagged_harness_file = _tagged_harness_path(tagged_harness)
    fdp_callsite_count = _tagged_harness_fdp_count(tagged_harness)
    fdp_trace_file: str | None = None
    if fdp_callsite_count > 0:
        tagged_harness_bin = compile_dump_mode_harness(
            tagged_harness_file,
            compile_flags,
            config.link_flags,
        )
        fdp_trace_file = dump_fdp_trace(
            tagged_harness_bin,
            config.crash_input,
            config.link_flags,
            harness_path=tagged_harness_file,
            symbolize=config.symbolize,
        )
        if fdp_trace_file is None:
            # Restore the pre-tag source so calls on unexecuted branches remain
            # compatible with the public FDP header during direct-input builds.
            replace_regular_file(Path(tagged_harness_file), Path(effective_harness_path).read_bytes())
            print(
                "[+] No FDP values were recorded, but the expected crash was verified; "
                "using the original input without FDP replay."
            )
    else:
        print(
            "[+] No FDP callsites detected; using direct crash input during "
            "reduction and direct-input inlining after reduction."
        )
    def attempt(source: str, attempt_flags: str | None, protection=None):
        return _reduction_attempt(
            config, source, fdp_trace_file, crash_pattern_symbolize_0,
            recorded_symbolized_pattern, attempt_flags, protection,
        )

    if config.protect_initializers:
        from harnessminimizer.initializer_recovery import reduce_with_initializer_recovery
        outcome = reduce_with_initializer_recovery(
            attempt, tagged_harness_file, compile_flags,
            replay=fdp_trace_file is not None, plugin=config.amortize_link,
            profile=config.profile, jobs=config.jobs,
        )
    else:
        outcome = attempt(tagged_harness_file, compile_flags)
    post_inline_harness, generated_headers = outcome
    if not getattr(outcome, "validated", True):
        first_stage = getattr(outcome, "first_failing_stage", None)
        failure_reason = f"Reduction output failed validation at stage {outcome.stage}."
        if first_stage:
            failure_reason += f" First failing post-reduction stage: {first_stage}."
        return ReductionResult(
            reduced_harness=post_inline_harness, tagged_harness=tagged_harness_file,
            fdp_trace=fdp_trace_file, generated_headers=generated_headers, success=False,
            failure_reason=failure_reason,
            validation_log=outcome.log,
            stage_diagnostics_log=getattr(outcome, "stage_diagnostics_log", None),
            first_failing_stage=first_stage,
        )
    return ReductionResult(
        reduced_harness=post_inline_harness,
        tagged_harness=tagged_harness_file,
        fdp_trace=fdp_trace_file,
        generated_headers=generated_headers,
        poc_runtime_args=get_poc_runtime_args(),
        success=True,
    )


def process(
    harness_path: str,
    compile_flags: str | None = None,
    crash_input: str | None = None,
    link_flags: str | None = None,
    work_dir: str | None = None,
    compilation_mode: str = PHASE3_SPLIT,
    slice_enabled: bool = False,
    debug: bool = False,
    snapshot: bool = False,
    amortize_link: bool = False,
    symbolize: bool = True,
    jobs: int = DEFAULT_TREEREDUCE_JOBS,
    profile: bool = False,
    protect_initializers: bool = False,
    auto_var_init_pattern: bool = False,
    tool: str = "treereduce",
) -> str | None:
    config = ReductionConfig(
        harness_path=harness_path,
        compile_flags=compile_flags,
        link_flags=link_flags,
        crash_input=crash_input,
        work_dir=work_dir,
        compilation_mode=compilation_mode,
        amortize_link=amortize_link,
        slice_enabled=slice_enabled,
        debug=debug,
        snapshot=snapshot,
        symbolize=symbolize,
        jobs=jobs,
        profile=profile,
        protect_initializers=protect_initializers,
        auto_var_init_pattern=auto_var_init_pattern,
        tool=tool,
    )
    result = reduce_with_config(config)
    return result.reduced_harness if result.success else None
