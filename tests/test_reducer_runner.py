import unittest
import importlib.util
import io
import json
import subprocess
import tempfile
import os
from contextlib import nullcontext, redirect_stdout
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from harnessminimizer import reducer_runner
from harnessminimizer.dynamic_slicer import CoverageMap
from harnessminimizer.macro_headers import MacroPreparation
from harnessminimizer.source_alias import SourceAliases


class _Proc:
    def __init__(self, returncode=0, stdout="", stderr=""):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class TestReducerRunner(unittest.TestCase):
    def setUp(self):
        # These command-routing tests mock the reducer and use nonexistent
        # source/output paths. Real preparation and restoration have separate
        # filesystem/native tests in test_macro_headers and test_reduction_engines.
        for mock in (
            patch("harnessminimizer.reducer_runner.nonempty_regular_file", return_value=True),
            patch("harnessminimizer.reduction_engines.prepare_macro_headers",
                  side_effect=lambda source, work: MacroPreparation(source)),
            patch("harnessminimizer.reduction_engines.ReducerInvocation.publish_result"),
        ):
            mock.start()
            self.addCleanup(mock.stop)
        reducer_runner.TREEDUCER_DIR = None
        reducer_runner._IS_USER_WORK_DIR = False
        reducer_runner.set_normal_reference_stack_depth(None)
        reducer_runner.set_symbolized_reference_stack_depth(None)
        reducer_runner.set_normal_reference_stack_depth_strict(False)
        reducer_runner.set_symbolized_reference_stack_depth_strict(False)
        reducer_runner.set_dynamic_reference_crash_site(None)
        reducer_runner.set_symbolized_reference_crash_location_pattern(None)
        reducer_runner.set_reference_source_aliases(None)
        reducer_runner.set_last_reference_exit_code(None)
        reducer_runner.reset_poc_runtime_args()
        reducer_runner.set_current_exec_timeout_ms(reducer_runner.DEFAULT_EXEC_TIMEOUT_MS)
        reducer_runner.configure_debug_logging(False)

    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_command_success(self, mock_run):
        mock_run.return_value = _Proc(returncode=0, stdout="ok", stderr="")
        proc = reducer_runner.run_command(["echo", "ok"], "failed")
        self.assertEqual(proc.stdout, "ok")

    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_command_failure(self, mock_run):
        mock_run.return_value = _Proc(returncode=2, stdout="", stderr="err")
        with self.assertRaises(RuntimeError):
            reducer_runner.run_command(["false"], "failed")

    def test_sanitizer_asan_options_can_disable_odr_violation(self):
        self.assertEqual(
            reducer_runner.sanitizer_asan_options(symbolize=False),
            "exitcode=77:symbolize=0:handle_abort=1",
        )
        self.assertEqual(
            reducer_runner.sanitizer_asan_options(
                symbolize=True,
                detect_odr_violation=False,
            ),
            "exitcode=77:symbolize=1:handle_abort=1:detect_odr_violation=0",
        )

    def test_only_explicit_leak_policy_is_inherited(self):
        for value in ("0", "1"):
            with self.subTest(value=value), patch.dict(os.environ, {
                "ASAN_OPTIONS": f"detect_leaks={value}:suppressions=/tmp/ignored:exitcode=0:symbolize=0",
            }):
                self.assertEqual(reducer_runner.sanitizer_asan_options(symbolize=True),
                                 f"exitcode=77:symbolize=1:handle_abort=1:detect_leaks={value}")

    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_sets_env(self, mock_run, mock_exists):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True
        reducer_runner.set_normal_reference_stack_depth(12)
        reducer_runner.set_normal_reference_stack_depth_strict(True)

        out = reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file="/tmp/trace.log",
            crash_pattern="AddressSanitizer",
            compile_flags="-std=c++17",
            link_flags="-lm",
            crash_input="seed.bin",
        )

        self.assertTrue(out.endswith("reduced_harness.cpp"))
        cmd = mock_run.call_args.args[0]
        self.assertIn("--compile-flags=-std=c++17", cmd)
        self.assertIn("--link-flags=-lm", cmd)
        self.assertIn("--fdp-trace", cmd)
        self.assertIn("/tmp/trace.log", cmd)
        self.assertIn("--split", cmd)
        self.assertIn("--stack-depth", cmd)
        self.assertIn("12", cmd)
        self.assertIn("--strict-stack-depth", cmd)
        self.assertNotIn("--last-interesting-file", cmd)
        self.assertNotIn("--symbolize", cmd)

    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_normal_reduction_has_no_measurement_side_effects(self, mock_run):

        mock_run.return_value = _Proc(returncode=0)
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            reducer_runner.configure_work_dir(tmpdir)
            reducer_runner.set_symbolized_reference_stack_depth(3)
            reducer_runner.set_symbolized_reference_crash_location_pattern(r"/src/target\.cpp:7")
            source = root / "in.cpp"
            source.write_text("int main() { return 0; }\n")
            output = root / "reduced_harness.cpp"
            output.write_text(source.read_text())
            with patch("harnessminimizer.reducer_runner.initialize_candidate_profile_events_file",
                       side_effect=AssertionError("profiling is disabled")), \
                    patch("harnessminimizer.reducer_runner.write_profile_summary",
                          side_effect=AssertionError("profiling is disabled")):
                self.assertEqual(
                    reducer_runner.run_treereducer(
                        str(source), None, "AddressSanitizer", None, None, None,
                        jobs=1,
                    ),
                    str(output),
                )
            command = mock_run.call_args.args[0]
            self.assertIn("--symbolize", command)
            self.assertNotIn("--profile-file", command)
            self.assertFalse(any(arg.startswith("--oracle-") for arg in command))
            self.assertEqual(command[command.index("--timeout") + 1], "300")
            for artifact in (
                "candidate_profile.jsonl", "reduction_profile.json", "reduction_profile.txt",
                "reduced_harness.raw.cpp", "paired_execution.json",
            ):
                self.assertFalse((root / artifact).exists(), artifact)

    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_defaults_to_symbolized_oracle(self, mock_run):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            Path(tmpdir, "reduced_harness.cpp").write_text("", encoding="utf-8")
            reducer_runner.set_symbolized_reference_stack_depth(6)
            reducer_runner.set_symbolized_reference_stack_depth_strict(True)
            reducer_runner.set_symbolized_reference_crash_location_pattern(
                r"/src/lib\.c:10:3"
            )
            reducer_runner.set_dynamic_reference_crash_site(
                reducer_runner.DynamicCrashSite(
                    library_path="/tmp/build/lib/libtarget.so",
                    library_name="libtarget.so",
                    offset="0xbeaf0",
                )
            )

            reducer_runner.run_treereducer(
                harness_path="/tmp/in.cpp",
                fdp_trace_file="/tmp/trace.log",
                crash_pattern="SymbolizedPattern",
                compile_flags=None,
                link_flags="-lm",
                crash_input=None,
            )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--symbolize", cmd)
        self.assertIn("SymbolizedPattern", cmd)
        self.assertIn("--stack-depth", cmd)
        self.assertIn("6", cmd)
        self.assertIn("--strict-stack-depth", cmd)
        self.assertIn("--crash-location-pattern", cmd)
        self.assertIn(r"/src/lib\.c:10:3", cmd)
        self.assertNotIn("--crash-location-file", cmd)
        self.assertNotIn("--dynamic-crash-site-library", cmd)
        self.assertNotIn("--dynamic-crash-site-offset", cmd)

    @patch("harnessminimizer.reducer_runner.run_amortized_reference_candidate")
    @patch("harnessminimizer.reducer_runner.start_amortized_runner")
    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_uses_amortized_runner_and_calibrated_depth(
        self,
        mock_run,
        mock_exists,
        mock_start_runner,
        mock_reference,
    ):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True
        mock_start_runner.return_value = nullcontext(
            SimpleNamespace(socket_path="/tmp/harness-runner.sock")
        )
        pairs = [["/reference/lib.c", "/plugin/lib.c"]]
        def record_reference(*args, **kwargs):
            reducer_runner.set_reference_source_aliases(SourceAliases(pairs))
            return "#0 0x111111 in target\n#1 0x222222 in LLVMFuzzerTestOneInput\n"
        mock_reference.side_effect = record_reference
        reducer_runner.set_normal_reference_stack_depth_strict(True)

        reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file="/tmp/trace.log",
            crash_pattern="AddressSanitizer",
            compile_flags=None,
            link_flags="/tmp/libtarget.so",
            crash_input=None,
            compilation_mode="split",
            amortize_link=True,
        )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--amortized-runner-socket", cmd)
        self.assertIn("/tmp/harness-runner.sock", cmd)
        self.assertIn("--stack-depth", cmd)
        self.assertIn("2", cmd)
        self.assertIn("--strict-stack-depth", cmd)
        self.assertEqual(
            {frozenset(pair) for pair in json.loads(cmd[cmd.index("--source-aliases") + 1])},
            {frozenset(pair) for pair in pairs},
        )
        self.assertNotIn("--record-source-aliases", cmd)
        mock_reference.assert_called_once()

    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_passes_snapshot_flag_when_enabled(self, mock_run, mock_exists):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True

        reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file="/tmp/trace.log",
            crash_pattern="AddressSanitizer",
            compile_flags=None,
            link_flags=None,
            crash_input=None,
            snapshot=True,
        )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--last-interesting-file", cmd)


    @patch("harnessminimizer.reducer_runner.write_profile_summary")
    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_profiles_candidates_and_uses_requested_jobs(
        self,
        mock_run,
        mock_exists,
        mock_write_profile,
    ):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True
        mock_write_profile.return_value = {
            "reducer": {
                "profiled_checks": 3,
                "wall_seconds": 1.0,
                "checks_per_second": 3.0,
            }
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            source = Path(tmpdir) / "in.cpp"
            source.write_text("int main() { return 0; }\n", encoding="utf-8")
            reducer_runner.run_treereducer(
                symbolize=False,
                harness_path=str(source),
                fdp_trace_file=None,
                crash_pattern="AddressSanitizer",
                compile_flags=None,
                link_flags=None,
                crash_input=None,
                jobs=7,
                profile=True,
            )

        cmd = mock_run.call_args.args[0]
        jobs_index = cmd.index("-j")
        self.assertEqual(cmd[jobs_index + 1], "7")
        self.assertIn("--profile-file", cmd)
        mock_write_profile.assert_called_once()
        configuration = mock_write_profile.call_args.kwargs["configuration"]
        self.assertEqual(configuration["compilation_mode"], "split")
        self.assertFalse(configuration["symbolize"])

    def test_run_treereducer_rejects_out_of_range_jobs(self):
        with self.assertRaisesRegex(ValueError, "between 1 and 63"):
            reducer_runner.run_treereducer(
                harness_path="/tmp/in.cpp",
                fdp_trace_file=None,
                crash_pattern="AddressSanitizer",
                compile_flags=None,
                link_flags=None,
                crash_input=None,
                jobs=64,
            )

    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_adds_normal_path_debug_log(self, mock_run, mock_exists):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True

        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            debug_log = reducer_runner.configure_debug_logging(True)
            reducer_runner.run_treereducer(
                symbolize=False,
                harness_path="/tmp/in.cpp",
                fdp_trace_file=None,
                crash_pattern="AddressSanitizer",
                compile_flags=None,
                link_flags=None,
                crash_input=None,
            )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--debug-log", cmd)
        self.assertIn(debug_log, cmd)
        self.assertIn("--debug-stage", cmd)
        self.assertIn("reduction_candidate", cmd)

    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_uses_split_mode_flag(self, mock_run, mock_exists):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True

        reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file="/tmp/trace.log",
            crash_pattern="AddressSanitizer",
            compile_flags=None,
            link_flags=None,
            crash_input=None,
            compilation_mode="split",
        )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--split", cmd)

    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_passes_auto_var_init_pattern_to_checker(self, mock_run, mock_exists):
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        mock_exists.return_value = True

        reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file=None,
            crash_pattern="AddressSanitizer",
            compile_flags=None,
            link_flags=None,
            crash_input=None,
            auto_var_init_pattern=True,
        )

        cmd = mock_run.call_args.args[0]
        self.assertIn("--auto-var-init-pattern", cmd)

    @patch("harnessminimizer.reducer_runner.tempfile.mkdtemp")
    def test_configure_work_dir_uses_user_dir_without_tmp_create(self, mock_mkdtemp):
        work_dir = "/tmp/hm_fixed"
        got = reducer_runner.configure_work_dir(work_dir)
        self.assertEqual(got, str(Path(work_dir).resolve()))
        self.assertEqual(reducer_runner.TREEDUCER_DIR, str(Path(work_dir).resolve()))
        self.assertTrue(reducer_runner._IS_USER_WORK_DIR)
        mock_mkdtemp.assert_not_called()

    @patch("harnessminimizer.reducer_runner.tempfile.mkdtemp")
    def test_get_work_dir_creates_tmp_when_not_configured(self, mock_mkdtemp):
        mock_mkdtemp.return_value = "/tmp/hm_auto"
        got = reducer_runner.get_work_dir()
        self.assertEqual(got, "/tmp/hm_auto")
        self.assertEqual(reducer_runner.TREEDUCER_DIR, "/tmp/hm_auto")
        self.assertFalse(reducer_runner._IS_USER_WORK_DIR)
        mock_mkdtemp.assert_called_once()

    def test_parse_llvm_cov_show_text_uses_executable_line_semantics(self):
        report = (
            "    1|      2|int main() {\n"
            "    2|      2|  if (x) {\n"
            "    3|      0|    dead();\n"
            "    4|       |  }\n"
            "    5|      2|  live();\n"
        )

        coverage = reducer_runner._parse_llvm_cov_show_text(report)

        self.assertEqual(coverage.executable_lines, frozenset({1, 2, 3, 5}))
        self.assertEqual(coverage.covered_lines, frozenset({1, 2, 5}))

    def test_coverage_count_is_nonzero_handles_scaled_and_zero_counts(self):
        self.assertTrue(reducer_runner._coverage_count_is_nonzero("1"))
        self.assertTrue(reducer_runner._coverage_count_is_nonzero("1.2k"))
        self.assertFalse(reducer_runner._coverage_count_is_nonzero("0"))
        self.assertFalse(reducer_runner._coverage_count_is_nonzero("0.0k"))
        self.assertFalse(reducer_runner._coverage_count_is_nonzero(""))

    def test_validate_compilation_mode_accepts_single_step_alias(self):
        self.assertEqual(
            reducer_runner.validate_compilation_mode("single-step"),
            reducer_runner.PHASE3_DIRECT,
        )

    def test_phase3_compile_flags_use_strict_reduction_warnings(self):
        self.assertEqual(reducer_runner.PHASE3_DIRECT_OPT_FLAGS, ["-gline-tables-only", "-O0"])
        self.assertEqual(reducer_runner.PHASE3_SPLIT_OPT_FLAGS, ["-O0", "-gline-tables-only"])
        self.assertEqual(reducer_runner.PHASE3_PCH_OPT_FLAGS, ["-O0", "-gline-tables-only"])
        self.assertEqual(
            reducer_runner.PHASE3_WARNING_FLAGS,
            [
                "-Werror=uninitialized",
                "-Werror=return-type",
            ],
        )
        self.assertEqual(reducer_runner.POST_REDUCTION_VALIDATION_ATTEMPTS, 5)

    def test_pch_tester_args_preserve_amortized_link_compile_mode(self):
        artifacts = reducer_runner.PchArtifacts(
            body_source="/tmp/body.cpp",
            prefix_header="/tmp/harness_prefix.h",
            pch_file="/tmp/harness_prefix.pch",
            restore_prefix="#include <demo.h>\n",
            amortize_link=True,
        )

        self.assertEqual(
            reducer_runner.pch_tester_args(artifacts, reducer_runner.PHASE3_PCH),
            [
                "--pch",
                "--pch-path",
                "/tmp/harness_prefix.pch",
                "--pch-amortized-link",
            ],
        )


    @patch("harnessminimizer.reducer_runner.run_command")
    def test_dump_fdp_trace_clears_stale_trace_before_run(self, mock_run_command):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            trace_path = Path(tmpdir) / "fdp_trace.log"
            wide_trace_path = Path(reducer_runner.fdp_wide_trace_path(trace_path))
            trace_path.write_text("stale trace\n", encoding="utf-8")
            wide_trace_path.write_text("stale wide trace\n", encoding="utf-8")

            def write_fresh_trace(*args, **kwargs):
                self.assertFalse(trace_path.exists())
                self.assertFalse(wide_trace_path.exists())
                self.assertEqual(
                    kwargs["env"]["LD_LIBRARY_PATH"].split(os.pathsep)[0],
                    "/tmp/shared",
                )
                self.assertEqual(kwargs["env"]["FDP_WIDE_TRACE_PATH"], str(wide_trace_path))
                trace_path.write_text("S 100000 1\n", encoding="utf-8")
                wide_trace_path.write_text("V 100001 U 16 1 7\n", encoding="utf-8")
                return _Proc(returncode=77)

            mock_run_command.side_effect = write_fresh_trace

            result = reducer_runner.dump_fdp_trace(
                "/tmp/tagged.out",
                "seed.bin",
                "-L/tmp/shared -ltarget",
            )

            self.assertEqual(result, str(trace_path))
            self.assertEqual(trace_path.read_text(encoding="utf-8"), "S 100000 1\n")
            self.assertEqual(
                wide_trace_path.read_text(encoding="utf-8"),
                "V 100001 U 16 1 7\n",
            )

    @patch("harnessminimizer.reducer_runner.validate_crash_pattern_and_stack_trace")
    @patch("harnessminimizer.reducer_runner.collect_harness_coverage")
    @patch("harnessminimizer.reducer_runner.compile_coverage_harness")
    def test_apply_coverage_guided_slice_returns_sliced_path_on_validation_success(
        self,
        mock_compile_cov,
        mock_collect_cov,
        mock_validate_trace,
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            source_path = Path(tmpdir) / "harness.cpp"
            source_path.write_text(
                "extern \"C\" int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
                "  if (size) {\n"
                "    live();\n"
                "  } else {\n"
                "    dead();\n"
                "  }\n"
                "  return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            mock_compile_cov.return_value = str(Path(tmpdir) / "poc_cov.out")
            mock_collect_cov.return_value = CoverageMap(
                executable_lines=frozenset({1, 2, 4, 7}),
                covered_lines=frozenset({1, 2, 7}),
            )
            mock_validate_trace.return_value = True

            out = reducer_runner.apply_coverage_guided_slice(
                str(source_path),
                "AddressSanitizer",
                "seed.bin",
                "-std=c++17",
                "-lm",
            )

            self.assertTrue(out.endswith(".sliced.cpp"))
            self.assertTrue(Path(out).exists())
            self.assertNotIn("else", Path(out).read_text(encoding="utf-8"))
            mock_validate_trace.assert_called_once()

    @patch("harnessminimizer.reducer_runner.validate_crash_pattern_and_stack_trace")
    @patch("harnessminimizer.reducer_runner.collect_harness_coverage")
    @patch("harnessminimizer.reducer_runner.compile_coverage_harness")
    def test_apply_coverage_guided_slice_falls_back_on_stack_trace_mismatch(
        self,
        mock_compile_cov,
        mock_collect_cov,
        mock_validate_trace,
    ):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            source_path = Path(tmpdir) / "harness.cpp"
            source_path.write_text(
                "extern \"C\" int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size) {\n"
                "  if (size) {\n"
                "    live();\n"
                "  } else {\n"
                "    dead();\n"
                "  }\n"
                "  return 0;\n"
                "}\n",
                encoding="utf-8",
            )
            mock_compile_cov.return_value = str(Path(tmpdir) / "poc_cov.out")
            mock_collect_cov.return_value = CoverageMap(
                executable_lines=frozenset({1, 2, 4, 7}),
                covered_lines=frozenset({1, 2, 7}),
            )
            mock_validate_trace.return_value = False

            out = reducer_runner.apply_coverage_guided_slice(
                str(source_path),
                "AddressSanitizer",
                "seed.bin",
                None,
                None,
            )

            self.assertEqual(out, str(source_path))
            mock_validate_trace.assert_called_once()

    @patch("harnessminimizer.reducer_runner._capture_crash_reference_with_evidence")
    def test_extract_crash_pattern_retains_failure_log_and_exit_code(self, mock_capture):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            mock_capture.return_value = _Proc(returncode=0, stdout="normal out", stderr="normal err")
            self.assertIsNone(
                reducer_runner.extract_crash_pattern_from_output(
                    "seed.bin",
                    harness_path="/tmp/h.cpp",
                )
            )
            self.assertEqual(reducer_runner.get_last_reference_exit_code(), 0)
            log_path = Path(tmpdir) / "crash_reference.symbolize0.failure.log"
            self.assertTrue(log_path.is_file())
            text = log_path.read_text(encoding="utf-8")
            self.assertIn("exit_code=0", text)
            self.assertIn("normal out", text)
            self.assertIn("normal err", text)

            mock_capture.return_value = _Proc(returncode=77, stdout="unrecognized crash", stderr="tail")
            with self.assertRaisesRegex(ValueError, "Raw sanitizer output:"):
                reducer_runner.extract_crash_pattern_from_output(
                    "seed.bin",
                    harness_path="/tmp/h.cpp",
                )
            self.assertEqual(reducer_runner.get_last_reference_exit_code(), 77)
            text = log_path.read_text(encoding="utf-8")
            self.assertIn("exit_code=77", text)
            self.assertIn("unrecognized crash", text)

    @patch("harnessminimizer.reducer_runner.run_command")
    def test_run_amortized_reference_candidate_raises_amortized_link_error_and_logs(self, mock_run_cmd):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            mock_run_cmd.return_value = _Proc(
                returncode=1, stdout="plugin stdout", stderr="plugin stderr"
            )
            with self.assertRaises(reducer_runner.AmortizedLinkError) as ctx:
                reducer_runner.run_amortized_reference_candidate(
                    "h.cpp",
                    None,
                    "AddressSanitizer",
                    None,
                    "-lfoo",
                    "seed.bin",
                    reducer_runner.PHASE3_SPLIT,
                    "/tmp/runner.sock",
                    None,
                    symbolize=True,
                )
            self.assertIsInstance(ctx.exception, RuntimeError)
            log_path = Path(tmpdir) / reducer_runner.AMORTIZED_REFERENCE_FAILURE_LOG_NAME
            self.assertTrue(log_path.is_file())
            text = log_path.read_text(encoding="utf-8")
            self.assertIn("exit_code=1", text)
            self.assertIn("plugin stdout", text)
            self.assertIn("plugin stderr", text)

    @staticmethod
    def _load_crash_tester_module():
        path = Path(__file__).resolve().with_name("crash_tester.py")
        spec = importlib.util.spec_from_file_location("test_crash_tester_mod", path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module

    @patch("harnessminimizer.reducer_runner.calibrate_exec_timeout_ms", return_value=2500)
    @patch("harnessminimizer.reducer_runner.os.path.exists")
    @patch("harnessminimizer.reducer_runner.run_supervised")
    def test_run_treereducer_restores_default_exec_timeout_on_success_and_error(
        self,
        mock_run,
        mock_exists,
        _mock_calibrate,
    ):
        mock_exists.return_value = True
        mock_run.return_value = _Proc(returncode=0, stdout="", stderr="")
        reducer_runner.set_normal_reference_stack_depth(2)
        reducer_runner.run_treereducer(
            symbolize=False,
            harness_path="/tmp/in.cpp",
            fdp_trace_file=None,
            crash_pattern="AddressSanitizer",
            compile_flags=None,
            link_flags=None,
            crash_input=None,
        )
        cmd = mock_run.call_args.args[0]
        self.assertIn("--exec-timeout-ms=2500", cmd)
        self.assertEqual(
            reducer_runner.get_current_exec_timeout_ms(),
            reducer_runner.DEFAULT_EXEC_TIMEOUT_MS,
        )

        mock_run.return_value = _Proc(returncode=1, stdout="", stderr="failed")
        with self.assertRaises(RuntimeError):
            reducer_runner.run_treereducer(
                symbolize=False,
                harness_path="/tmp/in.cpp",
                fdp_trace_file=None,
                crash_pattern="AddressSanitizer",
                compile_flags=None,
                link_flags=None,
                crash_input=None,
            )
        self.assertEqual(
            reducer_runner.get_current_exec_timeout_ms(),
            reducer_runner.DEFAULT_EXEC_TIMEOUT_MS,
        )

    def test_elf_defines_global_symbol_and_crash_tester_requires_entry_symbol(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            good_cpp = root / "good.cpp"
            missing_cpp = root / "missing.cpp"
            static_cpp = root / "static_entry.cpp"
            mangled_cpp = root / "mangled.cpp"
            good_obj = root / "good.o"
            missing_obj = root / "missing.o"
            static_obj = root / "static.o"
            mangled_obj = root / "mangled.o"

            good_cpp.write_text(
                '#include <stddef.h>\n#include <stdint.h>\n'
                'extern "C" int LLVMFuzzerTestOneInput(const uint8_t *, size_t) { return 0; }\n',
                encoding="utf-8",
            )
            missing_cpp.write_text('int helper() { return 1; }\n', encoding="utf-8")
            static_cpp.write_text(
                '#include <stddef.h>\n#include <stdint.h>\n'
                'static int LLVMFuzzerTestOneInput(const uint8_t *, size_t) { return 0; }\n'
                'int use_it() { return LLVMFuzzerTestOneInput(nullptr, 0); }\n',
                encoding="utf-8",
            )
            mangled_cpp.write_text(
                '#include <stddef.h>\n#include <stdint.h>\n'
                'int LLVMFuzzerTestOneInput(const uint8_t *, size_t) { return 0; }\n',
                encoding="utf-8",
            )

            for src, obj in (
                (good_cpp, good_obj),
                (missing_cpp, missing_obj),
                (static_cpp, static_obj),
                (mangled_cpp, mangled_obj),
            ):
                proc = subprocess.run(
                    ["clang++", "-c", str(src), "-o", str(obj)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)

            self.assertTrue(reducer_runner.elf_defines_global_symbol(good_obj, "LLVMFuzzerTestOneInput"))
            self.assertFalse(reducer_runner.elf_defines_global_symbol(missing_obj, "LLVMFuzzerTestOneInput"))
            self.assertFalse(reducer_runner.elf_defines_global_symbol(static_obj, "LLVMFuzzerTestOneInput"))
            self.assertFalse(reducer_runner.elf_defines_global_symbol(mangled_obj, "LLVMFuzzerTestOneInput"))
            self.assertFalse(reducer_runner.elf_defines_global_symbol(root / "nonexistent.o", "LLVMFuzzerTestOneInput"))
            bad_file = root / "not_elf.o"
            bad_file.write_bytes(b"NOTELF")
            self.assertFalse(reducer_runner.elf_defines_global_symbol(bad_file, "LLVMFuzzerTestOneInput"))

            crash_tester = self._load_crash_tester_module()
            args = SimpleNamespace(
                source=str(missing_cpp),
                pch=False,
                pch_path=None,
                fdp_trace=None,
                amortized_runner_socket="/tmp/fake-runner.sock",
                compile_flags="",
                auto_var_init_pattern=False,
                require_entry_symbol="LLVMFuzzerTestOneInput",
                source_language="c++",
                profile_file=None,
            )
            with patch.object(crash_tester, "link_amortized_plugin") as mock_link:
                rc, obj_path = crash_tester.compile_amortized_plugin(
                    args, str(root / "out.so"),
                )
            try:
                self.assertEqual(rc, -1)
                self.assertEqual(args._last_compile_error, "Missing required entry symbol: LLVMFuzzerTestOneInput")
                mock_link.assert_not_called()
            finally:
                if obj_path and os.path.exists(obj_path):
                    os.remove(obj_path)

    def test_crash_tester_logs_explicit_reasons_for_relaxed_ubsan_and_mismatch_paths(self):
        crash_tester = self._load_crash_tester_module()
        run_log = (
            "/src/target.c:10:5: runtime error: signed integer overflow\n"
            "    #0 0x1234 in target_fn /src/target.c:10:5\n"
            "    #1 0x5678 in LLVMFuzzerTestOneInput /src/harness.cpp:4:3\n"
        )
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            trace_file = tmp / "stack_trace.pattern"

            def _run_eval(**overrides):
                base = dict(
                    symbolize=True,
                    skip_crash_pattern=False,
                    crash_pattern=r"runtime error: shift exponent",
                    allow_ubsan_pattern_mismatch=True,
                    dynamic_crash_site_library=None,
                    dynamic_crash_site_offset=None,
                    crash_location_pattern=r"/src/target\.c:10:5",
                    crash_location_file=None,
                    stack_depth=None,
                    strict_stack_depth=False,
                    stack_trace_file=str(trace_file),
                    source="/src/harness.cpp",
                    debug_log=None,
                    link_flags=None,
                    source_language="c++",
                    _source_aliases=SourceAliases([]),
                    _reference_traces=None,
                )
                base.update(overrides)
                buf = io.StringIO()
                with redirect_stdout(buf):
                    res, _ = crash_tester._evaluate_candidate_crash(SimpleNamespace(**base), 77, run_log)
                return res, buf.getvalue()

            res, out = _run_eval(crash_location_pattern=None)
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("missing symbolized crash-location pattern", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

            res, out = _run_eval(stack_trace_file=str(tmp / "absent.pattern"))
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("stored stack trace file is missing", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

            trace_file.write_text("", encoding="utf-8")
            res, out = _run_eval()
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("stored stack trace file is empty", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

            trace_file.write_text(r"unmatched_frame", encoding="utf-8")
            res, out = _run_eval()
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("symbolized stack trace did not match stored reference", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

            res, out = _run_eval(
                crash_pattern=r"runtime error: signed integer overflow",
                crash_location_pattern=r"/src/other\.c:99:1",
            )
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("Symbolized crash location did not match", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

            ref_traces = crash_tester.SymbolizedTraceReference((r"#0 .*other_fn.*",), 1)
            res, out = _run_eval(
                crash_pattern=r"runtime error: signed integer overflow",
                _reference_traces=ref_traces,
            )
            self.assertEqual(res, crash_tester.EvidenceResult.MISMATCH)
            self.assertIn("Unrecorded symbolized reference trace", out)
            self.assertIn(f"Execution log:\n{run_log}", out)

    @patch("harnessminimizer.reducer_runner.run_command")
    def test_reference_and_fdp_dump_retry_without_rss_limit_on_libfuzzer_oom(self, mock_run_cmd):
        with tempfile.TemporaryDirectory() as tmpdir:
            reducer_runner.configure_work_dir(tmpdir)
            oom_proc = _Proc(
                returncode=71,
                stdout="",
                stderr="==1== ERROR: libFuzzer: out-of-memory (used: 2050Mb; limit: 2048Mb)\n",
            )
            crash_proc = _Proc(
                returncode=77,
                stdout="",
                stderr="==2== ERROR: AddressSanitizer: heap-buffer-overflow on address 0x1\n",
            )
            mock_run_cmd.side_effect = [oom_proc, crash_proc]

            got = reducer_runner._run_harness_for_crash_reference(
                "/tmp/poc.out", "seed.bin", symbolize=False,
            )
            self.assertIs(got, crash_proc)
            self.assertEqual(mock_run_cmd.call_count, 2)
            self.assertEqual(mock_run_cmd.call_args_list[0].args[0], ["/tmp/poc.out", "seed.bin"])
            self.assertEqual(
                mock_run_cmd.call_args_list[1].args[0],
                ["/tmp/poc.out", "-rss_limit_mb=0", "seed.bin"],
            )
            self.assertEqual(reducer_runner.get_poc_runtime_args(), ("-rss_limit_mb=0",))

            reducer_runner.reset_poc_runtime_args()
            mock_run_cmd.reset_mock()
            trace_path = Path(tmpdir) / "fdp_trace.log"

            def _dump_side_effect(cmd, *_args, **_kwargs):
                if "-rss_limit_mb=0" not in cmd:
                    trace_path.write_text("", encoding="utf-8")
                    return oom_proc
                self.assertFalse(trace_path.exists())
                trace_path.write_text("S 100000 1\n", encoding="utf-8")
                return crash_proc

            mock_run_cmd.side_effect = _dump_side_effect
            res_trace = reducer_runner.dump_fdp_trace("/tmp/tagged.out", "seed.bin")
            self.assertEqual(res_trace, str(trace_path))
            self.assertEqual(mock_run_cmd.call_count, 2)
            self.assertEqual(reducer_runner.get_poc_runtime_args(), ("-rss_limit_mb=0",))


if __name__ == "__main__":
    unittest.main()
