import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import selectors
import signal
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

SPEC = importlib.util.spec_from_file_location('native_ci', Path(__file__).with_name('ci.py'))
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)
budget = ci.load_budget()

EMPTY_EVIDENCE = {
    'ps_timeout': dict.fromkeys(('phase', 'exit_code', 'stdout_eof', 'stderr_eof')),
    'measurements': dict.fromkeys((
        'elapsed_seconds', 'deadline_overshoot_seconds',
        'max_observed_ps_duration_seconds', 'max_observed_sample_start_gap_seconds',
        'sample_count', 'positive_sample_count', 'peak_sample_process_count',
        'sampled_aggregate_peak_kib')),
    'build_hashes': dict.fromkeys((
        'native_archive_sha256', 'fixture_source_sha256', 'go_executable_sha256',
        'python_executable_sha256', 'native-history-fixture', 'native-profile-oracle',
        'history-fixture-source.json', 'build_receipt_sha256')),
}


class PublicFailureTests(unittest.TestCase):
    def failed_report(self, work, label='compile-history'):
        # Force a real monitor setup refusal without overwriting the untrusted
        # receipt fixture or running a command. Exercise the existing step API.
        (work / (label + '-logs')).mkdir(exist_ok=True)
        report = io.StringIO()
        with contextlib.redirect_stderr(report), self.assertRaises(RuntimeError):
            ci.step(work.resolve(), label, 5, 256, ['/usr/bin/false'], os.environ.copy(), work)
        self.assertNotEqual(report.getvalue(), '', 'failed step omitted its public diagnostic')
        self.assertNotIn('SECRET', report.getvalue())
        result = json.loads(report.getvalue())
        self.assertIn(result.pop('monitor_exit'), (1, 2))
        return result

    def test_ordered_failures_and_bounded_evidence_preserve_privacy(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            failures = ['ps_deadline_exceeded', 'SECRET_REASON', 'group_signal_failure',
                        'command_exit_nonzero']
            measurements = {
                'elapsed_seconds': 2.5, 'deadline_overshoot_seconds': 0,
                'max_observed_ps_duration_seconds': .23,
                'max_observed_sample_start_gap_seconds': .11,
                'sample_count': 3, 'positive_sample_count': 2,
                'peak_sample_process_count': 4, 'sampled_aggregate_peak_kib': 1024,
            }
            (work / 'compile-history.json').write_text(json.dumps({
                'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                'failures': failures, 'command_exit_code': -15, **measurements,
                'cleanup': {'owned_pgid': 'SECRET_PID', 'errno': 'SECRET_ERRNO'},
                'stdout': 'SECRET_STDOUT', 'uid': 'SECRET_UID',
            }))
            (work / 'stage').mkdir()
            build = {'schema': 1, 'native_archive_sha256': ci.ARCHIVE_SHA,
                     'independent_runtime_approval': False,
                     'fixture_source_sha256': 'a' * 64,
                     'go_executable_sha256': 'b' * 64,
                     'python_executable_sha256': 'SECRET_HASH',
                     'build_outputs': {'native-history-fixture': 'c' * 64,
                                       'native-profile-oracle': 'd' * 64,
                                       'history-fixture-source.json': 'e' * 64,
                                       'SECRET_PATH': 'SECRET_VALUE'},
                     'command_receipts': [{'argv': 'SECRET_ARGV'}]}
            raw = json.dumps(build).encode()
            (work / 'stage/build-provenance.json').write_bytes(raw)
            result = self.failed_report(work)
            self.assertEqual(result, {
                'stage': 'compile-history', 'command_exit': -15,
                'ps_timeout': EMPTY_EVIDENCE['ps_timeout'],
                'reasons': ['ps_deadline_exceeded', 'unclassified_failure',
                            'group_signal_failure', 'command_exit_nonzero'],
                'measurements': measurements,
                'build_hashes': {'native_archive_sha256': ci.ARCHIVE_SHA,
                                'fixture_source_sha256': 'a' * 64,
                                'go_executable_sha256': 'b' * 64,
                                'python_executable_sha256': None,
                                'native-history-fixture': 'c' * 64,
                                'native-profile-oracle': 'd' * 64,
                                'history-fixture-source.json': 'e' * 64,
                                'build_receipt_sha256': hashlib.sha256(raw).hexdigest()},
            })

    def test_timeout_observations_are_strictly_projected(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            empty = EMPTY_EVIDENCE['ps_timeout']
            cases = [
                ({'phase': 'pre_completion_check', 'exit_code': None,
                  'stdout_eof': False, 'stderr_eof': True, 'SECRET_PID': 'SECRET'},
                 {'phase': 'pre_completion_check', 'exit_code': None,
                  'stdout_eof': False, 'stderr_eof': True}),
                ({'phase': 'post_parse', 'exit_code': 0,
                  'stdout_eof': True, 'stderr_eof': True},
                 {'phase': 'post_parse', 'exit_code': 0,
                  'stdout_eof': True, 'stderr_eof': True}),
                ({'phase': 'SECRET_PHASE', 'exit_code': 0}, empty),
                ({'phase': ['SECRET_PHASE']}, empty),
                ({'phase': 'post_parse', 'exit_code': True,
                  'stdout_eof': 1, 'stderr_eof': 'SECRET_EOF'},
                 {'phase': 'post_parse', 'exit_code': None,
                  'stdout_eof': None, 'stderr_eof': None}),
                ({'phase': 'pre_completion_check', 'exit_code': 256},
                 {'phase': 'pre_completion_check', 'exit_code': None,
                  'stdout_eof': None, 'stderr_eof': None}),
            ]
            for observation, expected in cases:
                (work / 'compile-history.json').write_text(json.dumps({
                    'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                    'failures': ['ps_deadline_exceeded'], 'ps_timeout': observation}))
                self.assertEqual(self.failed_report(work)['ps_timeout'], expected)
            (work / 'compile-history.json').write_text(json.dumps({
                'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                'failures': ['command_exit_nonzero'], 'ps_timeout': cases[1][0]}))
            self.assertEqual(self.failed_report(work)['ps_timeout'], empty)

    def test_invalid_measurements_and_build_receipts_are_unavailable(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'stage').mkdir()
            build_path = work / 'stage/build-provenance.json'
            for invalid in ['SECRET_VALUE', True, -1, float('nan'), float('inf'), 1 << 100]:
                with self.subTest(kind=type(invalid).__name__):
                    (work / 'compile-history.json').write_text(json.dumps({
                        'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                        'failures': ['ps_deadline_exceeded'],
                        **dict.fromkeys(EMPTY_EVIDENCE['measurements'], invalid),
                    }))
                    build_path.write_text(json.dumps({'schema': 1,
                        'native_archive_sha256': 'SECRET_WRONG_ARCHIVE',
                        'independent_runtime_approval': False,
                        'build_outputs': {'native-history-fixture': 'a' * 64}}))
                    result = self.failed_report(work)
                    self.assertEqual(result['measurements'], EMPTY_EVIDENCE['measurements'])
                    self.assertEqual(result['build_hashes'], EMPTY_EVIDENCE['build_hashes'])
            for raw in ['SECRET_MALFORMED', 'SECRET_OVERSIZE' * (1 << 20)]:
                build_path.write_text(raw)
                self.assertEqual(self.failed_report(work)['build_hashes'],
                                 EMPTY_EVIDENCE['build_hashes'])

    def test_reports_fixed_codes_without_private_receipt_data(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            (work / 'compile-history.json').write_text(json.dumps({
                'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                'failures': ['rss_budget_exceeded', 'SECRET_REASON\nforged log'],
                'command_exit_code': -9, 'argv': ['SECRET_ARG'],
                'environment': {'TOKEN': 'SECRET_ENV'}, 'stderr': 'SECRET_STDERR',
            }))
            self.assertEqual(self.failed_report(work), {
                'stage': 'compile-history', 'command_exit': -9,
                **EMPTY_EVIDENCE,
                'reasons': ['rss_budget_exceeded', 'unclassified_failure'],
            })

    def test_untrusted_or_unavailable_receipts_remain_redacted(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            path = work / 'compile-history.json'
            cases = [None, 'SECRET_MALFORMED', 'SECRET_OVERSIZE' * (128 << 10),
                     json.dumps({'schema': 'native-budget-monitor/v1',
                                 'label': 'SECRET_WRONG_STAGE', 'failures': ['deadline_exceeded']}),
                     json.dumps({'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                                 'failures': [{'SECRET_KEY': 'SECRET_VALUE'}]})]
            for payload in cases:
                with self.subTest(case='unavailable' if payload is None else len(payload)):
                    if payload is None:
                        path.mkdir()
                    else:
                        if path.is_dir():
                            path.rmdir()
                        path.write_text(payload)
                    self.assertEqual(self.failed_report(work), {
                        'stage': 'compile-history', 'command_exit': None,
                        'reasons': ['receipt_unavailable'],
                        **EMPTY_EVIDENCE,
                    })

    def test_unknown_stage_and_noninteger_exit_do_not_leak(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            self.assertEqual(self.failed_report(work, 'SECRET_STAGE\nforged log'), {
                'stage': 'unknown', 'command_exit': None,
                'reasons': ['receipt_unavailable'],
                **EMPTY_EVIDENCE,
            })
            for exit_code in ['SECRET_EXIT', True, 1 << 100]:
                (work / 'compile-history.json').write_text(json.dumps({
                    'schema': 'native-budget-monitor/v1', 'label': 'compile-history',
                    'failures': ['command_exit_nonzero'], 'command_exit_code': exit_code,
                }))
                result = self.failed_report(work)
                self.assertIsNone(result['command_exit'])
                self.assertEqual(result['reasons'], ['command_exit_nonzero'])

    def test_failed_step_emits_only_safe_report_and_still_refuses(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            report = io.StringIO()
            command = [sys.executable, '-I', '-S', '-c',
                       'import sys,time; print("SECRET_STDOUT"); '
                       'print("SECRET_STDERR", file=sys.stderr); time.sleep(.2); sys.exit(7)']
            with contextlib.redirect_stderr(report), self.assertRaises(RuntimeError):
                ci.step(work, 'go-version', 5, 256, command, os.environ.copy(), work)
            self.assertNotIn('SECRET', report.getvalue())
            result = json.loads(report.getvalue())
            self.assertEqual(set(result), {'stage', 'monitor_exit', 'command_exit', 'reasons',
                                          'measurements', 'build_hashes', 'ps_timeout'})
            self.assertEqual(result['stage'], 'go-version')
            if os.getuid() == 0:
                self.assertEqual(result['monitor_exit'], 2)
                self.assertEqual(result['reasons'], ['receipt_unavailable'])
            else:
                self.assertEqual(result['monitor_exit'], 1)
                self.assertEqual(result['command_exit'], 7)
                self.assertIn('command_exit_nonzero', result['reasons'])


class ConsoleTests(unittest.TestCase):
    def test_unloadable_budget_is_refused_without_a_traceback(self):
        with tempfile.TemporaryDirectory() as directory:
            checks = Path(directory).resolve() / 'checks' / 'native-history-fixture'
            checks.mkdir(parents=True)
            script = checks / 'ci.py'
            script.write_bytes(Path(ci.__file__).read_bytes())
            (checks / 'budget.py').write_text('SECRET syntax error\n')
            result = subprocess.run(
                [sys.executable, '-I', '-S', '-B', str(script), 'run',
                 '--work', str(checks / 'work'), '--export', str(checks / 'export'),
                 '--go', '/nonexistent/go', '--manifest-sha256', '0' * 64,
                 '--run-id', '1', '--attempt', '1', '--head', 'a' * 40,
                 '--workflow-head', 'a' * 40],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 1)
            self.assertRegex(result.stderr, r'\Apublic native workflow refused: \w+\n\Z')


class MonitorMessageTests(unittest.TestCase):
    @unittest.skipIf(os.getuid() == 0, 'the monitor refuses to run as root')
    def test_failure_message_names_the_reasons(self):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            result = subprocess.run(
                [sys.executable, '-I', '-S', '-B', str(Path(__file__).with_name('budget.py')),
                 '--label', 'go-version', '--seconds', '5', '--rss-mib', '256',
                 '--log-dir', str(work / 'logs'), '--receipt', str(work / 'receipt.json'),
                 '--allow-unmeasured', '--', sys.executable, '-I', '-S', '-c',
                 'import sys,time; print("SECRET", file=sys.stderr); time.sleep(.2); sys.exit(7)'],
                capture_output=True, text=True, timeout=30)
            failures = json.loads((work / 'receipt.json').read_text())['failures']
            self.assertIn('command_exit_nonzero', failures)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stderr, 'budget: failed: ' + ', '.join(failures) + '\n')

    @unittest.skipIf(os.getuid() == 0, 'the monitor refuses to run as root')
    def test_lost_receipt_is_named_beside_other_failures(self):
        for code, want in ((0, 'receipt_unavailable'),
                           (7, 'command_exit_nonzero, receipt_unavailable')):
            with self.subTest(code=code), tempfile.TemporaryDirectory() as directory:
                work = Path(directory).resolve()
                argv = ['budget.py', '--label', 'go-version', '--seconds', '5',
                        '--rss-mib', '256', '--log-dir', str(work / 'logs'),
                        '--receipt', str(work / 'receipt.json'), '--allow-unmeasured', '--',
                        sys.executable, '-I', '-S', '-c',
                        f'import sys,time; time.sleep(.2); sys.exit({code})']
                report = io.StringIO()
                with mock.patch.object(sys, 'argv', argv), \
                        mock.patch.object(budget.Outputs, 'save_receipt',
                                          side_effect=OSError('SECRET')), \
                        contextlib.redirect_stderr(report):
                    self.assertEqual(budget.main(), 1)
                self.assertEqual(report.getvalue(),
                                 'budget: receipt persistence failed; result is not success\n'
                                 'budget: failed: ' + want + '\n')

    @unittest.skipIf(os.getuid() == 0, 'the monitor refuses to run as root')
    def test_signal_after_the_interrupted_check_sets_no_unexplained_exit(self):
        synced = []

        class LateSignal(budget.Monitor):
            @property
            def started(self):
                if synced:  # main's own read, after its interrupted check
                    self.interrupted = signal.SIGTERM
                return self.start_time

            @started.setter
            def started(self, value):
                self.start_time = value

        sync_logs = budget.Outputs.sync_logs

        def sync(outputs):
            sync_logs(outputs)
            synced.append(True)

        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory).resolve()
            argv = ['budget.py', '--label', 'go-version', '--seconds', '5',
                    '--rss-mib', '256', '--log-dir', str(work / 'logs'),
                    '--receipt', str(work / 'receipt.json'), '--allow-unmeasured', '--',
                    sys.executable, '-I', '-S', '-c', 'import time; time.sleep(.2)']
            report = io.StringIO()
            with mock.patch.object(sys, 'argv', argv), \
                    mock.patch.object(budget, 'Monitor', LateSignal), \
                    mock.patch.object(budget.Outputs, 'sync_logs', sync), \
                    contextlib.redirect_stderr(report):
                self.assertEqual(budget.main(), 0)
            self.assertEqual(synced, [True])
            self.assertEqual(report.getvalue(), '')
            receipt = json.loads((work / 'receipt.json').read_text())
            self.assertEqual((receipt['status'], receipt['interrupted_signal'],
                              receipt['monitor_exit_code']), ('ok', None, 0))

    def test_failure_codes_are_a_closed_public_set(self):
        monitor = budget.Monitor(SimpleNamespace(rss_mib=1), None)
        for code in ('SECRET\nforged log', 'ps_failed', '/SECRET/path'):
            monitor.fail(code)
        self.assertEqual(monitor.failures, ['unclassified_failure', 'ps_failed'])


class SamplingPolicyTests(unittest.TestCase):
    def sample(self):
        monitor = budget.Monitor(SimpleNamespace(rss_mib=1), None)
        parent = os.getpid()
        leader = parent + 1
        monitor.proc = SimpleNamespace(pid=leader)
        monitor.pgid = leader
        monitor.ps = SimpleNamespace(poll=lambda: 0, returncode=0)
        monitor.ps_started = 0
        monitor.ps_eof = {'stdout': True, 'stderr': True}
        monitor.ps_buffers = {
            'stdout': f'{parent} 1 {parent} 100 S\n{leader} {parent} {leader} 64 S\n'.encode(),
            'stderr': b'',
        }
        monitor.deadline = 10
        return monitor

    def test_sample_accepts_trial_window_and_refuses_deadline_overrun(self):
        for elapsed in (.49, .50):
            with self.subTest(elapsed=elapsed):
                monitor = self.sample()
                with mock.patch.object(budget.time, 'monotonic', return_value=elapsed):
                    self.assertFalse(monitor.finish_sample(elapsed))
                self.assertEqual((monitor.samples, monitor.positive_samples, monitor.peak_kib),
                                 (1, 1, 64))
                self.assertEqual(monitor.failures, [])
                self.assertIsNone(monitor.ps)
        monitor = self.sample()
        with self.assertRaisesRegex(budget.MonitorProblem, '^ps_deadline_exceeded$'):
            monitor.finish_sample(.500001)
        self.assertEqual(monitor.samples, 0)
        self.assertEqual(monitor.ps_timeout, {
            'phase': 'pre_completion_check', 'exit_code': 0,
            'stdout_eof': True, 'stderr_eof': True})

    def test_sample_deadline_includes_parse_completion(self):
        for completed, rejected in ((.50, False), (.500001, True)):
            with self.subTest(completed=completed):
                monitor = self.sample()
                with mock.patch.object(budget.time, 'monotonic', return_value=completed):
                    if rejected:
                        with self.assertRaisesRegex(budget.MonitorProblem,
                                                    '^ps_deadline_exceeded$'):
                            monitor.finish_sample(.49)
                    else:
                        self.assertFalse(monitor.finish_sample(.49))
                self.assertEqual(monitor.samples, 1)
                self.assertEqual(monitor.peak_kib, 64)
                self.assertEqual(monitor.max_sample_duration, completed)
                self.assertEqual(monitor.ps_timeout, {
                    'phase': 'post_parse', 'exit_code': 0,
                    'stdout_eof': True, 'stderr_eof': True} if rejected else None)

    def test_timeout_preserves_cached_state_without_polling_or_cleanup_changes(self):
        monitor = self.sample()
        monitor.ps.returncode = None
        monitor.ps.poll = mock.Mock(side_effect=AssertionError('unexpected poll'))
        monitor.ps_eof = {'stdout': False, 'stderr': True}
        with self.assertRaisesRegex(budget.MonitorProblem, '^ps_deadline_exceeded$'):
            monitor.finish_sample(.6)
        self.assertEqual(monitor.ps_timeout, {
            'phase': 'pre_completion_check', 'exit_code': None,
            'stdout_eof': False, 'stderr_eof': True})
        monitor.ps.returncode = -9
        monitor.ps_eof['stdout'] = True
        self.assertEqual(monitor.ps_timeout['exit_code'], None)
        self.assertFalse(monitor.ps_timeout['stdout_eof'])
        self.assertEqual(monitor.samples, 0)
        self.assertEqual(monitor.stage, 'running')

    def test_sampling_start_gap_accepts_trial_window_and_refuses_overrun(self):
        for gap in (.65, .75, .750001):
            with self.subTest(gap=gap):
                monitor = budget.Monitor(SimpleNamespace(rss_mib=1), None)
                monitor.started = 0
                monitor.selector = selectors.DefaultSelector()
                try:
                    with mock.patch.object(budget.time, 'monotonic', return_value=gap):
                        if gap > .75:
                            with self.assertRaisesRegex(budget.MonitorProblem,
                                                        '^sampling_gap_exceeded$'):
                                monitor.start_sample(0)
                            self.assertIsNone(monitor.ps)
                            continue
                        monitor.start_sample(0)
                    out, err = monitor.ps.communicate(timeout=5)
                    self.assertEqual((monitor.ps.returncode, err), (0, b''))
                    self.assertIn(str(os.getpid()).encode(),
                                  [line.split()[0] for line in out.splitlines()])
                    self.assertEqual(monitor.max_sample_gap, gap)
                finally:
                    if monitor.ps is not None and monitor.ps.poll() is None:
                        monitor.ps.kill()
                        monitor.ps.communicate(timeout=5)
                    monitor.selector.close()



if __name__ == '__main__':
    unittest.main()
