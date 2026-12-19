"""Test the original CLI and FIFO/signals using the actual /usr/bin/vim."""
from contextlib import ExitStack, contextmanager
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
SERVER = str(ROOT / "ssu_ofm")
CLIENT = str(ROOT / "ssu_vim")
PRE24 = "b1c9bca0fcce985092f77f7ba38db917771bedb8"
PRE28 = "7c5088d447fea22d11cab8513abdc979f3eeb812"
PRE29 = "b74033d455ea3dbc047ecb512863486b14834242"
PRE30 = "1ee6b638550ced0741c163b72a9899c246f00a52"
PRE31 = "109f938da7411860c96ebe64ec9f4613e74106ef"
PRE35 = "7cf13d0cb1b48ac68852818bba2762f1d616271c"
DAEMON_START = re.compile(
    r"^(?:\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] )?"
    r"<<Daemon Process Initialized with pid : ([1-9]\d*)>>$", re.MULTILINE)

VIMRC = r'''
set nocompatible noswapfile noundofile nobackup nowritebackup
set viminfo=
function! TestEdit()
  let marker = $CASE_ROOT . '/started-' . $CASE_LABEL
  call writefile([string(getpid())], marker . '.pending')
  call rename(marker . '.pending', marker)
  if $CASE_GATE == '1'
    let started = reltime()
    while !filereadable($CASE_ROOT . '/gate-' . $CASE_LABEL)
      if reltimefloat(reltime(started)) > 60
        cquit
      endif
      sleep 10m
    endwhile
  endif
  if $CASE_LABEL == 'failed-exit'
    cquit 73
  endif
  if $CASE_LABEL != 'noop'
    call append(line('$'), $CASE_LABEL)
    silent write
  endif
  qall!
endfunction
autocmd VimEnter * call TestEdit()
'''


def latest_daemon_pid(records):
    pids = DAEMON_START.findall(records)
    return int(pids[-1]) if pids else None


def sample_path(length):
    # Pad one separator so only the total path length changes.
    return "." + "/" * (length - 1 - len("sample.txt")) + "sample.txt"


class OriginalContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rw-contract-")
        self.root = Path(self.temp.name)
        self.target = self.root / "sample.txt"
        self.target.write_text("original\n")
        os.utime(self.target, (946684800, 946684800))
        rc = self.root / "test.vim"
        rc.write_text(VIMRC)
        self.env = dict(os.environ, VIMINIT="source " + str(rc), TERM="xterm",
                        CASE_ROOT=str(self.root), CASE_LABEL="edited", CASE_GATE="0", TZ="UTC")
        self.clients = []
        self.daemon = None

    def tearDown(self):
        diagnostics = []
        for client in self.clients:
            try:
                os.killpg(client.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                _, stderr = client.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                os.killpg(client.pid, signal.SIGKILL)
                _, stderr = client.communicate(timeout=3)
            diagnostics.append(stderr)
        if self.daemon:
            try:
                os.kill(self.daemon, signal.SIGCONT)
                os.kill(self.daemon, signal.SIGTERM)
            except ProcessLookupError:
                pass
            self.wait_for(lambda: not self.process_alive(self.daemon))
        self.temp.cleanup()
        for stderr in diagnostics:
            self.assertNotIn("ERROR: AddressSanitizer", stderr)
            self.assertNotIn("runtime error:", stderr)

    @staticmethod
    def process_alive(pid):
        try:
            value = Path(f"/proc/{pid}/stat").read_text()
            return value.rsplit(")", 1)[1].split()[0] != "Z"
        except (FileNotFoundError, ProcessLookupError):
            # /proc can report ESRCH if the process disappears after open().
            return False

    def find_test_daemon(self, *, work=None, executable=SERVER):
        # Identify this fixture's daemon independently of the log under test.
        for entry in Path("/proc").iterdir():
            if not entry.name.isdigit():
                continue
            try:
                if (os.readlink(entry / "cwd") == str(work or self.root) and
                        os.path.samefile(entry / "exe", executable)):
                    return int(entry.name)
            except (FileNotFoundError, ProcessLookupError, PermissionError):
                continue
        return None

    def wait_for(self, predicate, timeout=8):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return
            time.sleep(0.02)
        self.fail("Timed out waiting for test condition")

    def start_server(self, *options, executable=SERVER, target="sample.txt", env=None,
                     ignore_sigchld=False):
        directory = self.root
        if "-p" in options:
            directory /= options[options.index("-p") + 1]
        self.log = directory / "ssu_log.txt"
        # The daemon appends to an existing log. Only this launch can prove readiness.
        offset = self.log.stat().st_size if self.log.exists() else 0

        def ignore_children():
            signal.signal(signal.SIGCHLD, signal.SIG_IGN)

        result = subprocess.run([executable, target, *options], cwd=self.root,
                                preexec_fn=ignore_children if ignore_sigchld else None,
                                env=env or self.env, text=True, capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "Daemon Process Initialization\n")
        self.assertTrue(self.log.exists(), "Daemon did not create its log")
        with self.log.open("rb") as stream:
            stream.seek(offset)
            startup = stream.read().decode()
        self.daemon = latest_daemon_pid(startup)
        self.assertIsNotNone(self.daemon, "No new daemon PID in the startup log")
        self.assertIn("Initialized with Default", startup,
                      "Daemon returned ready before flushing startup log")

    def run_client(self, *options, input=None, target="sample.txt", env=None):
        result = subprocess.run([CLIENT, target, *options], cwd=self.root,
                                env=env or self.env, input=input, text=True,
                                capture_output=True, timeout=12)
        self.assertNotIn("ERROR: AddressSanitizer", result.stderr)
        self.assertNotIn("runtime error:", result.stderr)
        return result

    def spawn_client(self, label, gate=False, *options, executable=CLIENT, env=None):
        environment = dict(env or self.env, CASE_LABEL=label, CASE_GATE="1" if gate else "0")
        process = subprocess.Popen([executable, "sample.txt", "-w", *options], cwd=self.root,
                                   env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   text=True, start_new_session=True)
        self.clients.append(process)
        return process

    def started(self, label):
        return (self.root / ("started-" + label)).exists()

    def release(self, label):
        (self.root / ("gate-" + label)).touch()

    def finish(self, client, timeout=12):
        try:
            stdout, stderr = client.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            self.fail(f"Client {client.pid} did not finish in {timeout}s. "
                      f"Target: {self.target.read_text()!r}; log: {self.log.read_text()!r}")
        self.assertEqual(client.returncode, 0, stdout + stderr)
        return stdout

    def test_only_original_three_files_are_needed_to_build(self):
        self.check_three_file_build()

    def test_three_file_build_with_selected_compiler(self):
        self.check_three_file_build(compiler=os.environ.get("TEST_CC", "gcc"),
                                    sanitize=os.environ.get("TEST_SANITIZE") == "true")

    def check_three_file_build(self, *, compiler=None, sanitize=False):
        build = self.root / "isolated"
        build.mkdir()
        for name in ("ssu_ofm.c", "ssu_vim.c", "Makefile"):
            shutil.copyfile(ROOT / name, build / name)
        # Keep the default make invocation independent of the CI matrix.
        command = ["make"]
        if compiler is not None:
            command.append(f"CC={compiler}")
        if sanitize:
            command += ["CFLAGS=-O1 -g -std=c11 -Wall -Wextra -Wpedantic -Werror "
                        "-fsanitize=address,undefined -fno-omit-frame-pointer -fno-pie",
                        "LDFLAGS=-fsanitize=address,undefined -no-pie"]
        result = subprocess.run(command, cwd=build, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        commands = [line.split() for line in result.stdout.splitlines()]
        for target in ("ssu_ofm", "ssu_vim"):
            self.assertTrue((build / target).is_file())
            if compiler is not None:
                # Check what make actually ran for each source, even if CC is ignored.
                matches = [args for args in commands if f"{target}.c" in args]
                self.assertEqual(len(matches), 1, result.stdout)
                self.assertEqual(matches[0][0], compiler, result.stdout)
                self.assertEqual("-fsanitize=address,undefined" in matches[0], sanitize,
                                 result.stdout)
        self.assertEqual(sorted(p.name for p in ROOT.glob("*.c")), ["ssu_ofm.c", "ssu_vim.c"])
        self.assertFalse(list(ROOT.glob("*.h")))

        # Exercise both binaries from the isolated build, not the CI checkout.
        self.start_server(executable=build / "ssu_ofm")
        client = self.spawn_client("isolated", executable=build / "ssu_vim")
        self.finish(client)
        self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in self.log.read_text())
        read = subprocess.run([build / "ssu_vim", "sample.txt", "-r"], cwd=self.root,
                              env=self.env, capture_output=True, text=True, timeout=12)
        self.assertEqual((read.returncode, read.stdout, read.stderr),
                         (0, "original\nisolated\n", ""))
        self.assertEqual(self.target.read_text(), read.stdout)
        self.assertFalse(list(self.root.glob("temp??????")))

    def test_read_only_stdout_is_unchanged(self):
        result = self.run_client("-r", "-s", "-d")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "original\n")

    def test_ignored_sigchld_does_not_turn_successful_children_into_failure(self):
        self.start_server()
        completed = 0
        for mode in ("-r", "-w", "-rw"):
            with self.subTest(mode=mode):
                self.target.write_text("original\n")
                os.utime(self.target, (946684800, 946684800))
                options = [mode] if mode == "-r" else [mode, "-t", "-s", "-d"]
                result = subprocess.run([CLIENT, "sample.txt", *options], cwd=self.root,
                                        env=self.env, input="yes\n", text=True,
                                        capture_output=True, timeout=15,
                                        preexec_fn=lambda: signal.signal(signal.SIGCHLD, signal.SIG_IGN))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("ERROR: AddressSanitizer", result.stderr)
                self.assertNotIn("runtime error:", result.stderr)
                if mode == "-r":
                    self.assertEqual(result.stdout, "original\n")
                    self.assertEqual(self.target.read_text(), "original\n")
                else:
                    completed += 1
                    self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == completed)
                    self.assertEqual(self.target.read_text(), "original\nedited\n")
                    self.assertIn("There was modification.\n", result.stdout)
                    self.assertIn("Before modification : 9(bytes)\nAfter modification : 16(bytes)\n", result.stdout)
                    self.assertIn("1a2\n> edited\n", result.stdout)
                    self.assertLess(result.stdout.index("1a2\n> edited\n"),
                                    result.stdout.index("##[Compare with Previous File]##\n"))
                    self.assertFalse(list(self.root.glob("temp??????")))
                    if mode == "-rw":
                        self.assertIn("Would you like to modify 'sample.txt'? (yes/no) : ", result.stdout)

    def test_time_labels_and_values(self):
        result = self.run_client("-r", "-t")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"^original\n##\[Modification Time\]##\nLast Modification time of 'sample.txt': \[2000-01-01 00:00:00\]\nCurrent time: \[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]\n$")

    def test_no_daemon_behavior_includes_rw_no(self):
        for mode in ("-w", "-rw"):
            result = self.run_client(mode, input="no\n")
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, "where is ssu_ofm?\nssu_vim error\n")

    def test_disappeared_pid_does_not_hide_live_daemon(self):
        self.start_server()
        departed = subprocess.Popen(["/bin/true"])
        departed.wait(timeout=3)
        with self.assertRaises(ProcessLookupError):
            os.kill(departed.pid, 0)
        # Model a process exiting after ps took its snapshot. Keep the real
        # daemon and Vim; only make the stale process-list ordering repeatable.
        bindir = self.root / "lookup"
        bindir.mkdir()
        lookup = bindir / "ps"
        lookup.write_text("#!/bin/sh\nprintf 'PID TTY TIME CMD\\n"
                          f"{departed.pid} ? 00:00:00 ssu_ofm\\n"
                          f"{self.daemon} ? 00:00:00 ssu_ofm\\n'\n")
        lookup.chmod(0o755)
        environment = dict(self.env, PATH=str(bindir) + os.pathsep + self.env["PATH"])
        result = self.run_client("-w", env=environment)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())
        self.assertEqual(self.log.read_text().count("Requested Process ID"), 1)
        self.assertNotIn("where is ssu_ofm?", result.stdout)
        self.assertNotIn("write error in fifo write", result.stdout)

    def test_new_options_are_removed(self):
        for options in (("-r", "--timeout", "1"), ("-r", "--socket", "x"), ("--help",)):
            result = self.run_client(*options)
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        for options in (("-f",), ("--socket", "x"), ("--help",)):
            result = subprocess.run([SERVER, "sample.txt", *options], cwd=self.root,
                                    capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 1)

    def test_missing_and_conflicting_arguments_fail_safely(self):
        for command in ([CLIENT], [CLIENT, "sample.txt"], [CLIENT, "sample.txt", "-r", "-w"],
                        [SERVER], [SERVER, "sample.txt", "-n"], [SERVER, "sample.txt", "-p"]):
            result = subprocess.run(command, cwd=self.root, capture_output=True, text=True, timeout=3)
            self.assertEqual(result.returncode, 1)
            self.assertNotIn("runtime error:", result.stderr)

    def test_default_queue_and_fifo_path(self):
        self.start_server()
        self.assertTrue(stat.S_ISFIFO((self.root / "tmp" / "fifo").stat().st_mode))
        self.assertIn("Initialized with Default Value : 16\n", self.log.read_text())
        self.assertFalse(list((self.root / "tmp").glob("*.sock*")))

    def assert_restart_log(self, previous, first, *, timed, baseline=False):
        records = self.log.read_bytes()
        self.assertEqual(records[:len(previous)], previous)
        separator = b"" if baseline or previous.endswith(b"\n") else b"\n"
        stamp = rb"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] " if timed else b""
        header = f"<<Daemon Process Initialized with pid : {self.daemon}>>\n".encode()
        self.assertRegex(records[len(previous):], b"^" + separator + stamp + header +
                         rb"Initialized with Default Value : 16\n\Z")
        # Apply the README's grep expression to the entire file, not just the
        # suffix read by start_server. Never use this result to signal a PID.
        pattern = r"^(\[[0-9: -]+\] )?<<Daemon Process Initialized with pid : [1-9][0-9]*>>$"
        rows = subprocess.check_output(["grep", "-E", pattern, str(self.log)], timeout=5)
        expected = first if baseline else self.daemon
        self.assertEqual(latest_daemon_pid(rows.splitlines()[-1].decode()), expected)
        self.assertEqual(latest_daemon_pid(records.decode()), expected)

    def check_clean_restart(self, *, timed):
        path = ("-p", "logs") if timed else ()
        self.start_server(*path)
        first = self.daemon
        previous = self.log.read_bytes()
        os.kill(first, signal.SIGTERM)
        self.wait_for(lambda: not self.process_alive(first))
        self.daemon = None

        try:
            options = (*path, "-t") if timed else path
            self.start_server(*options)
            selected = self.daemon
        finally:
            # Even if the helper selects the old PID, clean up the live daemon.
            self.daemon = self.find_test_daemon()
        self.assertIsNotNone(self.daemon)
        self.assertNotEqual(self.daemon, first)
        self.assertEqual(selected, self.daemon, "Selected a stale daemon PID after restart")
        self.assert_restart_log(previous, first, timed=timed)
        client = self.spawn_client("restarted")
        self.finish(client)
        self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in self.log.read_text())
        self.assertIn(f"Requested Process ID : {client.pid}, Requested Filename : sample.txt\n".encode(),
                      self.log.read_bytes()[len(previous):])
        self.assertEqual(self.target.read_text(), "original\nrestarted\n")

    def test_restart_uses_pid_from_new_log_entries(self):
        self.check_clean_restart(timed=True)

    def test_restart_clean_log_without_time(self):
        self.check_clean_restart(timed=False)

    def check_restart_after_partial_log(self, *, timed, baseline=False):
        server = self.log_test_daemon(revision=PRE31) if baseline else SERVER
        path = ("-p", "logs") if timed else ()
        with self.reap_server():
            self.start_server(*path, executable=server)
            first = self.daemon
            client = self.spawn_client("before", True)
            self.wait_for(lambda: self.started("before"))
            before = self.log.read_bytes()
            self.assertIn(f"Requested Process ID : {client.pid},".encode(), before)
            # Stop after an actual short write, before the running daemon
            # has a chance to repair the boundary on its next request.
            with self.limit_log_growth(extra=9):
                self.release("before")
                self.finish(client)
                self.wait_for(lambda: self.log.stat().st_size > len(before))
                previous = self.log.read_bytes()
                self.assertEqual(previous, before + b"Finished ")

        try:
            options = (*path, "-t") if timed else path
            self.start_server(*options, executable=server)
            selected = self.daemon
        finally:
            self.daemon = self.find_test_daemon(executable=server)
        self.assertIsNotNone(self.daemon)
        self.assertNotEqual(first, self.daemon)
        self.assertEqual(selected, self.daemon)
        self.assert_restart_log(previous, first, timed=timed, baseline=baseline)
        after = self.spawn_client("after")
        self.finish(after)
        self.wait_for(lambda: f"Finished Process ID : {after.pid}\n" in self.log.read_text())
        self.assertEqual(self.target.read_bytes(), b"original\nbefore\nafter\n")
        self.assertIn(f"Requested Process ID : {after.pid},".encode(), self.log.read_bytes()[len(previous):])

    def test_pre31_restart_partial_log_selects_stale_pid(self):
        self.check_restart_after_partial_log(timed=False, baseline=True)

    def test_pre31_restart_partial_log_selects_stale_pid_with_time(self):
        self.check_restart_after_partial_log(timed=True, baseline=True)

    def test_restart_partial_log_selects_live_pid(self):
        self.check_restart_after_partial_log(timed=False)

    def test_restart_partial_log_selects_live_pid_with_time(self):
        self.check_restart_after_partial_log(timed=True)

    def test_duplicate_daemon_does_not_disrupt_active_and_queued_edits(self):
        self.start_server()
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        second = self.spawn_client("second")
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 2)
        fifo = self.root / "tmp" / "fifo"
        before = fifo.stat()
        records = self.log.read_bytes()
        try:
            duplicate = subprocess.run([SERVER, "sample.txt", "-n", "0"], cwd=self.root,
                                       env=self.env, capture_output=True, text=True, timeout=8)
            self.assertEqual(duplicate.returncode, 1, duplicate.stdout + duplicate.stderr)
            self.assertEqual(duplicate.stdout, "Daemon Process Initialization\n")
            self.assertEqual(duplicate.stderr, "ssu_daemon_init failed\n")
            after = fifo.stat()
            self.assertTrue(stat.S_ISFIFO(after.st_mode))
            self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
            self.assertEqual(self.log.read_bytes(), records)
            self.assertTrue(self.process_alive(self.daemon))
            self.assertIsNone(first.poll())
            self.assertIsNone(second.poll())
            self.assertFalse(self.started("second"))
            self.assertEqual(self.target.read_text(), "original\n")

            third = self.spawn_client("third")
            self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 3)
            self.assertFalse(self.started("third"))
            self.release("first")
            for client in (first, second, third):
                self.finish(client)
            self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == 3)
            self.assertEqual(self.target.read_text(), "original\nfirst\nsecond\nthird\n")
            records = self.log.read_text()
            self.assertEqual(records.count("<<Daemon Process Initialized"), 1)
            for earlier, later in ((first, second), (second, third)):
                self.assertLess(records.index(f"Finished Process ID : {earlier.pid}\n"),
                                records.index(f"Finished Process ID : {later.pid}\n"))
        finally:
            # Also clean up an incorrectly started duplicate if this guard
            # regresses. Only PIDs recorded in this test's own log are used.
            for pid in set(map(int, DAEMON_START.findall(self.log.read_text()))):
                if pid != self.daemon:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    self.wait_for(lambda: not self.process_alive(pid))

    def test_daemon_starts_with_stdin_and_stderr_closed(self):
        def close_unused_streams():
            os.close(0)
            os.close(2)

        result = subprocess.run([SERVER, "sample.txt"], cwd=self.root,
                                env=self.env, stdout=subprocess.PIPE,
                                text=True, timeout=8, preexec_fn=close_unused_streams)
        # Record the daemon before asserting the launch status: the regression
        # leaves a live daemon even though its launcher reports failure.
        self.log = self.root / "ssu_log.txt"
        self.wait_for(lambda: self.log.exists() and "Initialized with Default" in self.log.read_text())
        self.daemon = latest_daemon_pid(self.log.read_text())
        self.assertIsNotNone(self.daemon)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertEqual(result.stdout, "Daemon Process Initialization\n")
        self.assertTrue(self.process_alive(self.daemon))
        edited = self.run_client("-w")
        self.assertEqual(edited.returncode, 0, edited.stdout + edited.stderr)
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())

    def test_daemon_starts_with_stdout_closed(self):
        result = subprocess.run([SERVER, "sample.txt"], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=8,
                                preexec_fn=lambda: os.close(1))
        self.log = self.root / "ssu_log.txt"
        self.wait_for(lambda: self.log.exists() and "Initialized with Default" in self.log.read_text())
        self.daemon = latest_daemon_pid(self.log.read_text())
        self.assertIsNotNone(self.daemon)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "")
        edited = self.run_client("-w")
        self.assertEqual(edited.returncode, 0, edited.stdout + edited.stderr)
        self.assertEqual(self.target.read_text(), "original\nedited\n")

    def test_initial_log_write_failure_does_not_report_ready(self):
        log = self.root / "ssu_log.txt"
        # /dev/full opens successfully but rejects writes with ENOSPC.
        log.symlink_to("/dev/full")
        result = subprocess.run([SERVER, "sample.txt"], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=8)
        # The unfixed daemon remains alive without a readable startup log.
        # Find only this test's daemon so tearDown can clean it on failure.
        self.daemon = self.find_test_daemon()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "Daemon Process Initialization\n")
        self.assertEqual(result.stderr, "ssu_daemon_init failed\n")
        if self.daemon is not None:
            self.wait_for(lambda: not self.process_alive(self.daemon))
        self.assertEqual(self.target.read_text(), "original\n")
        # A failed launch must release the FIFO lock for a healthy retry.
        log.unlink()
        self.start_server()
        edited = self.run_client("-w")
        self.assertEqual(edited.returncode, 0, edited.stdout + edited.stderr)
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())

    def open_log_pipe(self, path):
        import fcntl
        os.mkfifo(path)
        fd = os.open(path, os.O_RDWR | os.O_NONBLOCK)
        self.addCleanup(os.close, fd)
        return fd, b"x" * fcntl.fcntl(fd, fcntl.F_GETPIPE_SZ)

    def assert_pipe_record(self, fd, expected):
        import select
        self.assertTrue(select.select([fd], [], [], 8)[0], "Missing FIFO log record")
        self.assertEqual(os.read(fd, 4096), expected.encode())

    def test_pre35_full_log_fifo_blocks_edit_until_drained(self):
        self.check_full_log_fifo(baseline=True)

    def test_full_log_fifo_allows_edits_and_resumes_logging(self):
        self.check_full_log_fifo(baseline=False)

    def check_full_log_fifo(self, *, baseline):
        server = self.log_test_daemon(revision=PRE35) if baseline else SERVER
        log = self.root / "ssu_log.txt"
        fd, padding = self.open_log_pipe(log)
        with self.reap_server():
            result = subprocess.run([server, "sample.txt"], cwd=self.root, env=self.env,
                                    capture_output=True, text=True, timeout=8)
            self.daemon = self.find_test_daemon(executable=server)
            self.assertIsNotNone(self.daemon)
            self.assertEqual((result.returncode, result.stdout, result.stderr),
                             (0, "Daemon Process Initialization\n", ""))
            self.assert_pipe_record(fd, f"<<Daemon Process Initialized with pid : {self.daemon}>>\n"
                                        "Initialized with Default Value : 16\n")
            self.assertEqual(os.write(fd, padding), len(padding))
            with self.assertRaises(BlockingIOError):
                os.write(fd, b"x")

            # The daemon consumes the request before writing the log and
            # granting permission. Verify that step before draining the pipe.
            proc = Path(f"/proc/{self.daemon}")

            def bytes_read():
                return int(re.search(r"^rchar: (\d+)", (proc / "io").read_text(), re.M).group(1))

            before = bytes_read()
            first = self.spawn_client("first", True)
            if baseline:
                self.wait_for(lambda: bytes_read() >= before + len("sample.txt"))
                self.wait_for(lambda: (proc / "stat").read_text().rsplit(")", 1)[1].split()[0] == "S")
                self.assertIsNone(first.poll())
                self.assertFalse(self.started("first"))
                print(f"Full log FIFO: capacity={len(padding)} wait={(proc / 'wchan').read_text().strip()}",
                      flush=True)
                self.assertEqual(os.read(fd, len(padding)), padding)
                self.assert_pipe_record(fd, f"Requested Process ID : {first.pid}, "
                                            "Requested Filename : sample.txt\n")
            self.wait_for_edit_after_log_error("first")
            second = self.spawn_client("second", True)
            if baseline:
                self.assert_pipe_record(fd, f"Requested Process ID : {second.pid}, "
                                            "Requested Filename : sample.txt\n")
            self.release("first")
            self.finish(first)
            self.wait_for_edit_after_log_error("second")
            if baseline:
                self.assert_pipe_record(fd, f"Finished Process ID : {first.pid}\n")
            else:
                # Both requests and the first completion made progress
                # without a single byte being read from the full log.
                self.assertEqual(os.read(fd, len(padding)), padding)
            self.assertEqual(self.target.read_bytes(), b"original\nfirst\n")
            self.release("second")
            self.finish(second)
            self.assert_pipe_record(fd, f"Finished Process ID : {second.pid}\n")
            self.assertEqual(self.target.read_bytes(), b"original\nfirst\nsecond\n")
            self.assertTrue(os.path.samestat(os.fstat(fd), log.lstat()))
            self.assertFalse(list(self.root.glob("temp??????")))

    def test_full_log_fifo_at_startup_preserves_link_and_allows_retry(self):
        folder = self.root / "logs"
        folder.mkdir()
        pipe = folder / "pipe"
        fd, padding = self.open_log_pipe(pipe)
        log = folder / "ssu_log.txt"
        log.symlink_to(pipe.name)
        link = log.lstat()
        self.assertEqual(os.write(fd, padding), len(padding))
        try:
            result = subprocess.run([SERVER, "sample.txt", "-p", "logs"], cwd=self.root,
                                    env=self.env, capture_output=True, text=True, timeout=8)
        finally:
            self.daemon = self.find_test_daemon()
        self.assertEqual((result.returncode, result.stdout, result.stderr),
                         (1, "Daemon Process Initialization\n", "ssu_daemon_init failed\n"))
        self.assertIsNone(self.daemon)
        self.assertTrue(os.path.samestat(link, log.lstat()))
        self.assertTrue(os.path.samestat(os.fstat(fd), pipe.lstat()))
        self.assertEqual(os.read(fd, len(padding)), padding)
        self.assertEqual(self.target.read_bytes(), b"original\n")

        # A normal file behind the same symlink must still log and back up.
        pipe.rename(folder / "saved-pipe")
        pipe.write_bytes(b"existing\n")
        self.start_server("-p", "logs", "-l")
        client = self.spawn_client("retry")
        self.finish(client)
        self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in log.read_text())
        self.wait_for_backup_name()
        backup, = [p for p in folder.iterdir() if p.name.startswith("[")]
        self.assertEqual(backup.read_bytes(), pipe.read_bytes())
        self.assertTrue(pipe.read_bytes().startswith(b"existing\n<<Daemon Process Initialized"))
        self.assertTrue(os.path.samestat(link, log.lstat()))
        self.assertEqual(self.target.read_bytes(), b"original\nretry\n")

    def test_n_no_artificial_1024_limit(self):
        self.start_server("-n", "1025")
        self.assertIn("Initialized with Default Value : 1025\n", self.log.read_text())

    def assert_invalid_daemon_options(self, *options):
        result = subprocess.run([SERVER, "sample.txt", *options], cwd=self.root,
                                env=dict(self.env, LC_ALL="C"), capture_output=True,
                                text=True, timeout=8)
        if result.returncode == 0:
            self.daemon = self.find_test_daemon()
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.stderr, "Invalid Daemon Option\n: Invalid argument\n")
        self.assertFalse((self.root / "tmp").exists())
        self.assertFalse((self.root / "ssu_log.txt").exists())

    def test_queue_size_argument_boundaries(self):
        # The last valid -n wins. Parse INT_MAX without allocating that queue.
        for invalid in ("", "-1", "1x", "2147483648", "9" * 80, " \t\n", "+ ",
                        "-1 ", "2x", "2 x", "2 3", "2147483648 ", "9" * 80 + " "):
            with self.subTest(value=invalid):
                self.assert_invalid_daemon_options("-n", invalid, "-n", "1")
        self.start_server("-n", "2147483647", "-n", "+001")
        self.assertIn("Initialized with Default Value : 1\n", self.log.read_text())

    def test_log_directory_byte_limit_before_creation(self):
        # "./" + DIR + "/ssu_log.txt" + NUL must fit into 512 bytes.
        prefix = "a" * 200 + "/" + "b" * 200
        (self.root / prefix).mkdir(parents=True)
        accepted = prefix + "/" + "한" * 31 + "ab"
        rejected = accepted + "c"
        self.assertEqual(len(os.fsencode(accepted)), 497)
        self.assertEqual(len(os.fsencode(rejected)), 498)
        self.assert_invalid_daemon_options("-p", rejected)
        self.assertFalse((self.root / rejected).exists(), "Rejected -p created a directory")
        self.start_server("-p", accepted)
        self.assertTrue((self.root / accepted / "ssu_log.txt").is_file())

    def test_log_directory_error_precedence_matches_pre20(self):
        # The original daemon used an unbounded sprintf. The last version
        # before review 20 checked the length, but only after calling mkdir.
        revision = "53b32866223a21efa297669862b9f11c4267bf0d"
        source = self.root / "before.c"
        source.write_bytes(subprocess.check_output(
            ["git", "show", revision + ":ssu_ofm.c"], cwd=ROOT, timeout=10))
        previous = self.root / "before"
        subprocess.run(["gcc", "-std=c11", str(source), "-o", str(previous)],
                       check=True, timeout=20)

        def rejected(binary, work, directory):
            result = subprocess.run([binary, "sample.txt", "-p", directory], cwd=work,
                                    env=dict(self.env, LC_ALL="C"), timeout=8,
                                    text=True, capture_output=True)
            if result.returncode == 0:
                # A regression may have left a daemon in either comparison root.
                pid = self.find_test_daemon(work=work, executable=binary)
                if pid is not None:
                    try:
                        os.kill(pid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    self.wait_for(lambda: not self.process_alive(pid))
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertEqual(result.stdout, "")
            self.assertFalse((work / "tmp").exists())
            return result.stderr

        # Separate roots: the earlier binary can leave an empty directory.
        old = self.root / "old"
        new = self.root / "new"
        base = "a" * 200 + "/" + "b" * 200
        for work in (old, new):
            (work / base).mkdir(parents=True)
            shutil.copyfile(self.target, work / "sample.txt")
            (work / base / "file").write_text("keep\n")
            (work / base / "link").symlink_to("missing")
            (work / base / "loop").symlink_to("loop")
            (work / base / "locked").mkdir(mode=0o555)

        def padded(leaf, size=498):
            # Keep the raw separators in argv without changing the final entry.
            count = size - len(os.fsencode(base + leaf))
            self.assertGreater(count, 0)
            return base + "/" * count + leaf

        before = set(new.rglob("*"))
        cases = []
        for size in (497, 498):
            for parent in ("missing", "file", "link", "loop"):
                prefix = f"{base}/{parent}/"
                cases.append((parent, prefix + "x" * (size - len(prefix))))
            cases.append(("long component", "x" * size))
        cases.append(("absent leaf", base + "/" + "x" * 96))
        cases.append(("trailing slash", base + "/" + "y" * 95 + "/"))
        for leaf in ("file", "link", "loop"):
            cases.append(("final " + leaf, padded(leaf)))
            cases.append(("final " + leaf + "/", padded(leaf + "/")))
        # Linux counts the terminating NUL and checks length before trimming '/'.
        for size in (4095, 4096):
            cases.append(("directory with trailing slashes", padded("", size)))
            cases.append(("absent leaf at path limit", padded(f"fresh-{size}", size)))
        cases.append(("unwritable parent", base + "/locked/" + "x" * 89))
        for kind, directory in cases:
            with self.subTest(kind=kind, size=len(os.fsencode(directory))):
                if kind == "unwritable parent" and os.access(new / base / "locked", os.W_OK):
                    self.skipTest("Test user can write to the mode 0555 directory")
                expected = rejected(previous, old, directory)
                self.assertEqual(rejected(SERVER, new, directory), expected)
                self.assertEqual(set(new.rglob("*")), before)
        self.assertEqual((new / "sample.txt").read_bytes(), self.target.read_bytes())
        self.assertEqual((new / base / "file").read_text(), "keep\n")
        self.assertEqual(os.readlink(new / base / "link"), "missing")
        self.assertEqual(os.readlink(new / base / "loop"), "loop")
        # Successful control for the 497-byte case exercised above on SERVER.
        (self.root / base).mkdir(parents=True)
        self.start_server("-p", base + "/" + "한" * 31 + "ab", executable=str(previous))

    def test_cancel_keeps_literal_temp_file_and_exact_prompt(self):
        self.start_server()
        literal = self.root / "tempXXXXXX"
        literal.write_text("keep\n")
        result = self.run_client("-rw", input="no\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "original\n\nWould you like to modify 'sample.txt'? (yes/no) : ")
        self.assertEqual(literal.read_text(), "keep\n")
        self.assertNotIn("Requested Process", self.log.read_text())

    def test_cancel_time_footer_and_unknown_answer(self):
        self.start_server()
        for answer in ("no\n", "x" * 5000 + "\n", ""):
            result = self.run_client("-rw", "-t", input=answer)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue(result.stdout.endswith("##[Modification Time]##\nThere was no modification.\n"))
        self.assertEqual(self.target.read_text(), "original\n")

    def test_write_uses_original_vim_diff_and_size_labels(self):
        self.start_server()
        result = self.run_client("-w", "-t", "-s", "-d",
                                 env=dict(self.env, EDITOR="/nonexistent/ignored"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("There was modification.\n", result.stdout)
        self.assertIn("##[File Size]##\nBefore modification : 9(bytes)\nAfter modification : 16(bytes)\n", result.stdout)
        self.assertIn("1a2\n> edited\n", result.stdout)
        self.assertLess(result.stdout.index("1a2\n> edited\n"),
                        result.stdout.index("##[Compare with Previous File]##\n"))
        self.assertNotIn("@@", result.stdout)
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.assertFalse(list(self.root.glob("temp??????")))

    def test_rw_yes_still_edits(self):
        self.start_server()
        result = self.run_client("-rw", input="yes\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Would you like to modify 'sample.txt'? (yes/no) : ", result.stdout)
        self.assertEqual(self.target.read_text(), "original\nedited\n")

    def test_no_change_does_not_print_size_or_diff(self):
        self.start_server()
        result = self.run_client("-w", "-t", "-s", "-d", env=dict(self.env, CASE_LABEL="noop"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("There was no modification.\n", result.stdout)
        self.assertNotIn("##[File Size]##", result.stdout)
        self.assertNotIn("##[Compare with Previous File]##", result.stdout)

    def test_log_identity_timestamp_and_backup_filename(self):
        import pwd
        user = pwd.getpwuid(os.getuid())
        self.start_server("-t", "-id", "-l", "-p", "logs")
        result = self.run_client("-w")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())
        self.assertIn(f"User : {user.pw_name}, UID : {user.pw_uid}, GID : {user.pw_gid}\n", self.log.read_text())
        self.assertRegex(self.log.read_text(), r"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] Requested Process ID : \d+, Requested Filename : sample.txt")
        self.wait_for_backup_name()
        backups = [p for p in self.log.parent.iterdir() if p.name != "ssu_log.txt"]
        self.assertEqual(len(backups), 1)
        self.assertRegex(backups[0].name, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]$")
        self.assertIn("Finished Process ID", backups[0].read_text())

    def wait_for_backup_name(self):
        # Wait for the published name, not an in-progress temporary copy.
        self.wait_for(lambda: any(p.name.startswith("[") for p in self.log.parent.iterdir()))

    @contextmanager
    def limit_log_growth(self, extra=0):
        import resource
        # Change only this live daemon's soft limit. The clients and Vim
        # can still save, and no filesystem needs to run out of space.
        limits = resource.prlimit(self.daemon, resource.RLIMIT_FSIZE)
        resource.prlimit(self.daemon, resource.RLIMIT_FSIZE, (self.log.stat().st_size + extra, limits[1]))
        try:
            yield
        finally:
            if self.process_alive(self.daemon):
                resource.prlimit(self.daemon, resource.RLIMIT_FSIZE, limits)

    def wait_for_edit_after_log_error(self, label):
        self.wait_for(lambda: self.started(label) or not self.process_alive(self.daemon))
        self.assertTrue(self.process_alive(self.daemon), "Daemon exited on a runtime log write")
        self.assertTrue(self.started(label))

    def check_recovered_backup(self, client, label, contents):
        self.release(label)
        self.finish(client)
        self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in self.log.read_text())
        self.assertEqual(self.target.read_text(), contents)
        self.assertFalse(list(self.root.glob("temp??????")))
        # A previous backup can already have the same timestamp.
        self.wait_for(lambda: any(p.name.startswith("[") and p.read_bytes() == self.log.read_bytes()
                                  for p in self.log.parent.iterdir()))
        backups = [p for p in self.log.parent.iterdir() if p != self.log]
        self.assertEqual(len(backups), 1)
        self.assertRegex(backups[0].name, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]$")

    def test_log_limit_on_request_recovers_before_completion(self):
        self.start_server("-l", "-t", "-id", "-p", "logs")
        before = self.log.read_bytes()
        with self.limit_log_growth():
            client = self.spawn_client("edited", True)
            self.wait_for_edit_after_log_error("edited")
            self.assertEqual(self.log.read_bytes(), before)
        self.check_recovered_backup(client, "edited", "original\nedited\n")
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def queued_log_clients(self, executable=SERVER, *, ignore_sigchld=False):
        self.start_server("-l", "-t", "-p", "logs", executable=executable,
                          ignore_sigchld=ignore_sigchld)
        first = self.spawn_client("first", True, "-t", "-s", "-d")
        self.wait_for(lambda: self.started("first"))
        second = self.spawn_client("second", True)
        self.wait_for(lambda: f"Requested Process ID : {second.pid}," in self.log.read_text())
        self.assertFalse(self.started("second"))
        return first, second

    def test_log_limit_on_completion_releases_queued_editor(self):
        first, second = self.queued_log_clients()
        before = self.log.read_bytes()
        with self.limit_log_growth():
            self.release("first")
            self.assertIn("1a2\n> first\n", self.finish(first))
            self.wait_for_edit_after_log_error("second")
            self.assertEqual(self.target.read_text(), "original\nfirst\n")
            self.assertEqual(self.log.read_bytes(), before)
            # A failed completion record must not produce a stale backup.
            self.assertEqual(list(self.log.parent.iterdir()), [self.log])
        self.check_recovered_backup(second, "second", "original\nfirst\nsecond\n")
        self.assertNotIn(f"Finished Process ID : {first.pid}\n", self.log.read_text())

    def test_backup_path_failure_releases_queued_editor(self):
        first, second = self.queued_log_clients()
        # The open log remains writable, but the configured directory is gone.
        directory = self.log.parent
        moved = directory.rename(self.root / "moved")
        try:
            self.release("first")
            self.assertIn("1a2\n> first\n", self.finish(first))
            self.wait_for_edit_after_log_error("second")
            self.assertEqual(self.target.read_text(), "original\nfirst\n")
            self.assertFalse(directory.exists())
            log = moved / self.log.name
            self.assertEqual(list(moved.iterdir()), [log])
            self.assertIn(f"Finished Process ID : {first.pid}\n", log.read_text())
        finally:
            moved.rename(directory)
        self.check_recovered_backup(second, "second", "original\nfirst\nsecond\n")
        records = self.log.read_text()
        self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                        records.index(f"Finished Process ID : {second.pid}\n"))

    def log_test_daemon(self, *, revision=None, control_copy=False):
        build = self.root / "log-test"
        build.mkdir()
        if revision is not None:
            code = subprocess.check_output(["git", "show", revision + ":ssu_ofm.c"],
                                           cwd=ROOT, timeout=10)
        else:
            code = (ROOT / "ssu_ofm.c").read_bytes()
        source = build / "daemon.c"
        source.write_bytes(code)
        if control_copy:
            # Freeze the backup name and control only the real cp child.
            # A second name lets us inspect its output even after cleanup.
            source = build / "controlled.c"
            source.write_text(r'''
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdio.h>
#include <sys/resource.h>
#include <time.h>
#include <unistd.h>
static int copy_log_test(const char *program, const char *name,
                         const char *source, const char *destination)
{
    if (access("swap-source", F_OK) == 0) {
        if (rename("logs/ssu_log.txt", "active-log") < 0 ||
            rename("swap-source", "logs/ssu_log.txt") < 0 ||
            linkat(AT_FDCWD, destination, AT_FDCWD, "observed-copy", AT_SYMLINK_FOLLOW) < 0)
            _exit(125);
    }
    if (access("limit-copy", F_OK) == 0) {
        struct rlimit limit = {13, 13};
        if (linkat(AT_FDCWD, destination, AT_FDCWD, "partial-copy", AT_SYMLINK_FOLLOW) < 0 ||
            setrlimit(RLIMIT_FSIZE, &limit) < 0)
            _exit(125);
        return execl(program, name, "--reflink=never", source, destination, (char *)NULL);
    }
    return execl(program, name, source, destination, (char *)NULL);
}
#define time(arg) ((time_t)946684800)
#define execl(path, name, src, dst, end) copy_log_test(path, name, src, dst)
#include "daemon.c"
''')
        executable = build / "ssu_ofm"
        command = [os.environ.get("TEST_CC", "gcc"), "-std=c11", "-Wall", "-Wextra",
                   "-Wpedantic", "-Werror", "-O1", "-g"]
        if os.environ.get("TEST_SANITIZE") == "true":
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                        "-fno-pie", "-no-pie"]
        subprocess.run([*command, str(source), "-o", str(executable)], check=True, timeout=20)
        return str(executable)

    def check_backup_after_ignored_sigchld(self, *, baseline):
        server = self.log_test_daemon(revision=PRE28) if baseline else SERVER
        self.start_server("-l", "-p", "logs", executable=server, ignore_sigchld=True)
        proc = Path(f"/proc/{self.daemon}")
        status = (proc / "status").read_text()
        ignored = int(re.search(r"^SigIgn:\s+([a-f0-9]+)", status, re.M)[1], 16)
        self.assertEqual(bool(ignored & (1 << (signal.SIGCHLD - 1))), baseline)
        (self.root / "other").write_text("keep\n")
        client = self.spawn_client("edited")
        self.finish(client)
        self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in self.log.read_text())
        # Completion is logged before cp. Wait for the daemon to serve another
        # request before checking either the presence or absence of a backup.
        self.reject_resource_probe()
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.assertEqual((proc / "task" / str(self.daemon) / "children").read_text().strip(), "")
        self.assertEqual(self.log.read_text(),
                         f"<<Daemon Process Initialized with pid : {self.daemon}>>\n"
                         "Initialized with Default Value : 16\n"
                         f"Requested Process ID : {client.pid}, Requested Filename : sample.txt\n"
                         f"Finished Process ID : {client.pid}\n")
        backups = [p for p in self.log.parent.iterdir() if p != self.log]
        self.assertEqual(len(backups), 0 if baseline else 1)
        if not baseline:
            self.assertRegex(backups[0].name, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]$")
            self.assertEqual(backups[0].read_bytes(), self.log.read_bytes())

    def test_pre28_ignored_sigchld_loses_daemon_backup(self):
        self.check_backup_after_ignored_sigchld(baseline=True)

    def test_ignored_sigchld_preserves_daemon_backup(self):
        self.check_backup_after_ignored_sigchld(baseline=False)

    def test_partial_request_keeps_next_record_separate(self):
        self.start_server("-l", "-id", "-p", "logs")
        before = self.log.read_bytes()
        with self.limit_log_growth(extra=9):
            client = self.spawn_client("edited", True)
            self.wait_for_edit_after_log_error("edited")
            self.assertEqual(self.log.read_bytes(), before + b"Requested")
        self.check_recovered_backup(client, "edited", "original\nedited\n")
        self.assertEqual(self.log.read_bytes(), before + b"Requested\n" +
                         f"Finished Process ID : {client.pid}\n".encode())

    def check_partial_completion(self, *, baseline):
        server = self.log_test_daemon(revision=PRE24) if baseline else SERVER
        first, second = self.queued_log_clients(server)
        before = self.log.read_bytes()
        with self.limit_log_growth(extra=31):
            self.release("first")
            self.assertIn("1a2\n> first\n", self.finish(first))
            self.wait_for_edit_after_log_error("second")
            partial = self.log.read_bytes()
            self.assertEqual(partial[:len(before)], before)
            self.assertRegex(partial[len(before):], rb"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] Finished $")
            self.assertEqual(list(self.log.parent.iterdir()), [self.log])
        self.check_recovered_backup(second, "second", "original\nfirst\nsecond\n")
        records = self.log.read_bytes()
        self.assertTrue(records.startswith(partial))
        # The pinned pre-fix daemon joined the next timestamp to the fragment.
        separator = b"" if baseline else b"\n"
        self.assertRegex(records[len(partial):], b"^" + separator +
                         rb"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] Finished Process ID : " +
                         str(second.pid).encode() + b"\n\\Z")

    def test_pre24_partial_completion_joins_records(self):
        self.check_partial_completion(baseline=True)

    def test_partial_completion_keeps_next_record_separate(self):
        self.check_partial_completion(baseline=False)

    def check_interrupted_copy(self, *, baseline, existing, ignore_sigchld=False):
        server = self.log_test_daemon(revision=PRE24 if baseline else None, control_copy=True)
        first, second = self.queued_log_clients(server, ignore_sigchld=ignore_sigchld)
        backup = self.log.parent / "[2000-01-01 00:00:00]"
        before = self.log.read_bytes()
        if existing:
            backup.write_bytes(before)
            backup.chmod(0o640)
        marker = self.root / "limit-copy"
        marker.touch()
        self.release("first")
        self.assertIn("1a2\n> first\n", self.finish(first))
        self.wait_for_edit_after_log_error("second")
        self.assertEqual((self.root / "partial-copy").read_bytes(), before[:13])
        self.assertEqual(self.target.read_text(), "original\nfirst\n")
        self.assertIn(f"Finished Process ID : {first.pid}\n", self.log.read_text())
        if existing:
            self.assertEqual(backup.read_bytes(), before[:13] if baseline else before)
        expected = {self.log, backup} if existing else {self.log}
        self.assertEqual(set(self.log.parent.iterdir()), expected)
        marker.unlink()
        self.check_recovered_backup(second, "second", "original\nfirst\nsecond\n")
        self.assertEqual(set(self.log.parent.iterdir()), {self.log, backup})
        mode = 0o640 if existing else stat.S_IMODE(self.log.stat().st_mode)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), mode)

    def test_pre24_interrupted_copy_truncates_existing_backup(self):
        self.check_interrupted_copy(baseline=True, existing=True)

    def test_interrupted_copy_preserves_existing_backup(self):
        self.check_interrupted_copy(baseline=False, existing=True)

    def test_ignored_sigchld_interrupted_copy_preserves_backup_and_recovers(self):
        self.check_interrupted_copy(baseline=False, existing=True, ignore_sigchld=True)

    def test_interrupted_copy_leaves_no_new_backup(self):
        self.check_interrupted_copy(baseline=False, existing=False)

    def feed_pre30_fifo(self, data):
        import errno

        # Opening a nonblocking writer succeeds only when a reader is present.
        # Supply a finite input so the old cp and queued editor can both finish.
        def feed():
            try:
                writer = os.open(self.log, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as error:
                if error.errno == errno.ENXIO:
                    return False
                raise
            try:
                self.assertFalse(self.started("second"))
                self.assertEqual(os.write(writer, data), len(data))
            finally:
                os.close(writer)
            return True

        self.wait_for(feed)

    def check_replaced_log(self, kind, *, baseline=False):
        server = self.log_test_daemon(revision=PRE30 if baseline else None, control_copy=True)
        first, second = self.queued_log_clients(server)
        backup = self.log.parent / "[2000-01-01 00:00:00]"
        before = self.log.read_bytes()
        backup.write_bytes(before)
        backup.chmod(0o640)
        saved_backup = backup.stat()
        active = self.root / "active-log"
        unrelated = self.root / "unrelated"
        data = b"unrelated input\n"
        unrelated.write_bytes(data)
        if kind == "late":
            # Replace the source after the daemon's initial check, just before exec.
            unrelated.rename(self.root / "swap-source")
        else:
            self.log.rename(active)
            if kind == "file":
                unrelated.rename(self.log)
            elif kind == "link":
                self.log.symlink_to(unrelated)
            elif kind == "fifo":
                os.mkfifo(self.log)
            else:
                self.assertEqual(kind, "missing")
        entry = self.log.lstat() if kind not in ("missing", "late") else None

        self.release("first")
        # The usual timeout diagnostic reads self.log, which may be a FIFO.
        stdout, stderr = first.communicate(timeout=12)
        self.assertEqual(first.returncode, 0, stdout + stderr)
        self.assertIn("1a2\n> first\n", stdout)
        if baseline and kind == "fifo":
            self.feed_pre30_fifo(data)
        self.wait_for_edit_after_log_error("second")
        self.assertEqual(self.target.read_text(), "original\nfirst\n")
        self.assertIn(f"Finished Process ID : {first.pid}\n", active.read_text())
        self.assertNotIn(data, active.read_bytes())
        if baseline:
            self.assertEqual(backup.read_bytes(), data)
        else:
            self.assertTrue(os.path.samestat(saved_backup, backup.stat()))
            self.assertEqual(backup.read_bytes(), before)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o640)
        if kind == "late":
            self.assertEqual((self.root / "observed-copy").read_bytes(), active.read_bytes())
        if entry is not None:
            self.assertTrue(os.path.samestat(entry, self.log.lstat()))
        if kind == "fifo":
            self.assertTrue(self.log.is_fifo())
        elif kind == "missing":
            self.assertFalse(os.path.lexists(self.log))
        else:
            self.assertEqual(self.log.read_bytes(), data)
            if kind == "link":
                self.assertEqual(self.log.readlink(), unrelated)
        if kind != "missing":
            self.log.unlink()
        self.assertEqual(list(self.log.parent.iterdir()), [backup])

        active.rename(self.log)
        self.check_recovered_backup(second, "second", "original\nfirst\nsecond\n")
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o640)
        records = backup.read_text()
        self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                        records.index(f"Finished Process ID : {second.pid}\n"))

    def test_pre30_backup_reads_replacement_file(self):
        self.check_replaced_log("file", baseline=True)

    def test_pre30_backup_reads_replacement_fifo(self):
        self.check_replaced_log("fifo", baseline=True)

    def test_backup_skips_replaced_log_file(self):
        self.check_replaced_log("file")

    def test_backup_skips_replaced_log_link(self):
        self.check_replaced_log("link")

    def test_backup_skips_replaced_log_fifo(self):
        self.check_replaced_log("fifo")

    def test_backup_skips_missing_log_file(self):
        self.check_replaced_log("missing")

    def test_backup_uses_open_log_after_path_check(self):
        self.check_replaced_log("late")

    def test_backup_default_log_path_tracks_file_identity(self):
        self.start_server("-l")
        (self.root / "other").write_text("keep\n")
        active = self.log.rename(self.root / "active-log")
        self.log.write_bytes(b"unrelated\n")
        first = self.spawn_client("first")
        self.finish(first)
        self.wait_for(lambda: f"Finished Process ID : {first.pid}\n" in active.read_text())
        self.reject_resource_probe()
        self.assertFalse(any(p.name.startswith(("[", ".ssu_log.")) for p in self.root.iterdir()))
        self.assertEqual(self.log.read_bytes(), b"unrelated\n")

        # Another name for the same inode must still be accepted.
        self.log.unlink()
        os.link(active, self.log)
        second = self.spawn_client("second")
        self.finish(second)
        self.wait_for_backup_name()
        backup, = (p for p in self.root.iterdir() if p.name.startswith("["))
        self.assertEqual(backup.read_bytes(), active.read_bytes())
        self.assertIn(f"Finished Process ID : {second.pid}\n", backup.read_text())
        self.assertEqual(self.target.read_text(), "original\nfirst\nsecond\n")

    def test_backup_in_longest_accepted_log_directory(self):
        # 497 directory bytes + './' + '/ssu_log.txt' + NUL fill 512 bytes.
        # The timestamp basename is ten bytes longer than 'ssu_log.txt'.
        directory = "/".join(("a" * 200, "b" * 200, "c" * 95))
        (self.root / directory).mkdir(parents=True)
        self.start_server("-l", "-p", directory)
        result = self.run_client("-w")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.target.read_text(), "original\nedited\n")
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())
        self.wait_for_backup_name()
        backups = [path for path in self.log.parent.iterdir() if path.name != "ssu_log.txt"]
        self.assertEqual(len(backups), 1)
        self.assertRegex(backups[0].name, r"^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]$")
        self.wait_for(lambda: backups[0].read_bytes() == self.log.read_bytes())

    def test_wrong_filename_uses_original_rejection_message(self):
        self.start_server()
        (self.root / "other").write_text("other\n")
        result = self.run_client("-w", target="other")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Can't Manage File(other) : Incorrect ofm filename\n", result.stdout)

    def test_edit_paths_differing_after_256_bytes(self):
        (self.root / "d").mkdir()
        prefix = "d/한 글" + "x" * 247
        self.assertEqual(len(os.fsencode(prefix)), 256)
        name, other = prefix + "a", prefix + "b"
        managed = self.root / name
        managed.write_text("original\n")
        untouched = self.root / other
        untouched.write_text("keep\n")
        self.start_server(target=name)
        for mode, label in (("-w", "first"), ("-rw", "second")):
            with self.subTest(mode=mode):
                refused = self.run_client(mode, target=other, input="yes\n")
                self.assertEqual(refused.returncode, 1, refused.stdout + refused.stderr)
                self.assertIn(f"Can't Manage File({other}) : Incorrect ofm filename\n", refused.stdout)
                self.assertEqual(untouched.read_text(), "keep\n")
                os.utime(managed, (946684800, 946684800))
                edited = self.run_client(mode, "-d", "-s", "-t", target=name, input="yes\n",
                                         env=dict(self.env, CASE_LABEL=label))
                self.assertEqual(edited.returncode, 0, edited.stdout + edited.stderr)
                self.assertIn(f"> {label}\n", edited.stdout)
        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == 2)
        self.assertEqual(self.target.read_text(), "original\n")
        self.assertEqual(managed.read_text(), "original\nfirst\nsecond\n")
        self.assertEqual(self.log.read_text().count(f"Requested Filename : {name}\n"), 2)
        self.assertNotIn(other, self.log.read_text())
        self.assertFalse(list(self.root.glob("temp??????")))

    def test_maximum_fifo_path_does_not_block_next_edit(self):
        self.start_server()
        # Same file, different spelling. The -rw request includes a final NUL.
        alias = sample_path(4095)
        self.assertEqual(len(os.fsencode(alias)), 4095)
        for mode in ("-w", "-rw"):
            with self.subTest(mode=mode):
                result = self.run_client(mode, target=alias, input="yes\n")
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn(f"Can't Manage File({alias}) : Incorrect ofm filename\n", result.stdout)
        self.assertEqual(self.target.read_text(), "original\n")
        self.assertNotIn("Requested Process ID", self.log.read_text())
        self.finish(self.spawn_client("after"))
        self.assertEqual(self.target.read_text(), "original\nafter\n")

    def test_queue_full_waits_and_eventually_progresses(self):
        self.start_server("-n", "1")
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        second = self.spawn_client("second", True)
        self.wait_for(lambda: self.log.read_text().count("Requested Process") >= 2)
        third = self.spawn_client("third")
        time.sleep(1.2)
        self.assertIsNone(third.poll())
        self.release("first")
        self.finish(first)
        self.wait_for(lambda: self.started("second"))
        self.assertFalse(self.started("third"))
        self.release("second")
        self.finish(second)
        self.finish(third)
        self.assertEqual(self.target.read_text(), "original\nfirst\nsecond\nthird\n")

    def check_full_queue_rejects_wrong_filename(self, capacity):
        self.start_server("-n", str(capacity))
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        second = None
        if capacity:
            second = self.spawn_client("second", True)
            self.wait_for(lambda: self.log.read_text().count("Requested Process") == 2)
        (self.root / "other").write_text("other\n")
        for mode in ("-w", "-rw"):
            # Both a different file and another spelling of the same file
            # must keep the original raw-filename rejection behavior.
            for target, content in (("other", "other\n"), ("./sample.txt", "original\n")):
                with self.subTest(capacity=capacity, mode=mode, target=target):
                    result = self.run_client(mode, input="yes\n", target=target)
                    self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                    prefix = ""
                    if mode == "-rw":
                        prefix = content + f"\nWould you like to modify '{target}'? (yes/no) : "
                    self.assertTrue(result.stdout.startswith(prefix))
                    waiting = "Waiting for Token..." + target + ("\n" if mode == "-w" else "")
                    rejected = f"Can't Manage File({target}) : Incorrect ofm filename\n"
                    self.assertRegex(result.stdout[len(prefix):],
                                     "^(?:" + re.escape(waiting) + ")*" + re.escape(rejected) + "$" )
                    self.assertEqual(result.stderr, "")
                    self.assertIsNone(first.poll(), "Rejection must not wait for the editor to finish")
                    self.assertFalse(self.started("second"))
                    self.assertNotIn("Finished Process ID", self.log.read_text())
                    self.assertEqual(self.log.read_text().count("Requested Process"), 1 + capacity)
                    self.assertEqual(self.target.read_text(), "original\n")
                    self.assertEqual((self.root / "other").read_text(), "other\n")
        third = self.spawn_client("third")
        time.sleep(0.2)
        self.assertFalse(self.started("third"))
        self.release("first")
        self.finish(first)
        if second:
            self.wait_for(lambda: self.started("second"))
            self.assertFalse(self.started("third"))
            self.release("second")
            self.finish(second)
        self.finish(third)
        expected = "original\nfirst\n" + ("second\n" if capacity else "") + "third\n"
        self.assertEqual(self.target.read_text(), expected)

    def test_full_queue_rejects_wrong_filename_before_editor_finishes(self):
        self.check_full_queue_rejects_wrong_filename(1)

    def test_zero_queue_rejects_wrong_filename_before_editor_finishes(self):
        self.check_full_queue_rejects_wrong_filename(0)

    def test_zero_wait_queue_still_allows_sequential_edits(self):
        self.start_server("-n", "0")
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        second = self.spawn_client("second")
        time.sleep(0.2)
        self.assertFalse(self.started("second"))
        self.release("first")
        self.finish(first)
        self.finish(second)

    @contextmanager
    def adopted_server(self):
        with self.reap_server():
            self.start_server()
            yield

    @contextmanager
    def reap_server(self):
        """Keep the daemon's PID until we explicitly reap it at context exit."""
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        previous = ctypes.c_int()
        # Linux PR_GET_CHILD_SUBREAPER=37, PR_SET_CHILD_SUBREAPER=36.
        self.assertEqual(libc.prctl(37, ctypes.byref(previous), 0, 0, 0), 0)
        self.assertEqual(libc.prctl(36, ctypes.c_ulong(1), 0, 0, 0), 0)
        try:
            yield
        finally:
            try:
                if self.daemon is not None:
                    try:
                        os.kill(self.daemon, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    os.waitpid(self.daemon, 0)
                    self.daemon = None
            finally:
                self.assertEqual(libc.prctl(36, ctypes.c_ulong(previous.value), 0, 0, 0), 0)

    def test_waiting_client_exits_when_daemon_is_a_zombie(self):
        with self.adopted_server():
            self.spawn_client("first", True)
            self.wait_for(lambda: self.started("first"))
            waiting = self.spawn_client("waiting")
            self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 2)
            self.assertFalse(self.started("waiting"))
            os.kill(self.daemon, signal.SIGTERM)

            def zombie():
                state = Path(f"/proc/{self.daemon}/stat").read_text()
                return state.rsplit(")", 1)[1].split()[0] == "Z"

            self.wait_for(zombie)
            os.kill(self.daemon, 0)  # A PID probe still succeeds for this zombie.
            try:
                stdout, stderr = waiting.communicate(timeout=4)
            except subprocess.TimeoutExpired:
                self.fail("Client kept waiting after its daemon became a zombie")
            self.assertEqual(waiting.returncode, 1, stdout + stderr)
            self.assertEqual(stderr, "")
            self.assertRegex(stdout, r"^(?:Waiting for Token\.\.\.sample\.txt\n)*$")
            self.assertFalse(self.started("waiting"))
            self.assertEqual(self.target.read_text(), "original\n")
            self.assertNotIn("Finished Process ID", self.log.read_text())

    def test_restart_during_edit_keeps_vim_exclusive(self):
        with self.adopted_server():
            old_pid = self.daemon
            first = self.spawn_client("first", True, "-t", "-s", "-d")
            self.wait_for(lambda: self.started("first"))
            waiting = self.spawn_client("waiting")
            self.wait_for(lambda: f"Requested Process ID : {waiting.pid}," in self.log.read_text())
            # Resume the old waiter only once a replacement daemon is live.
            waiting.send_signal(signal.SIGSTOP)
            state = Path(f"/proc/{waiting.pid}/stat")
            self.wait_for(lambda: state.read_text().rsplit(")", 1)[1].split()[0] == "T")
            previous = self.log.read_text()
            os.kill(old_pid, signal.SIGTERM)
            self.wait_for(lambda: not self.process_alive(old_pid))

        self.start_server()
        self.assertNotEqual(self.daemon, old_pid)
        waiting.send_signal(signal.SIGCONT)
        stdout, stderr = waiting.communicate(timeout=4)
        self.assertEqual(waiting.returncode, 1, stdout + stderr)
        self.assertEqual(stderr, "")
        self.assertRegex(stdout, r"^(?:Waiting for Token\.\.\.sample\.txt\n)*$")
        self.assertFalse(self.started("waiting"))

        # The replacement can grant a token but the active Vim still holds
        # the directory lock. Observe the blocked request before saving.
        second = self.spawn_client("second", True, "-t", "-s", "-d")
        blocked = re.compile(rf"->\s+FLOCK\s+ADVISORY\s+WRITE\s+{second.pid}\s")
        self.wait_for(lambda: blocked.search(Path("/proc/locks").read_text()))
        third = self.spawn_client("third")
        self.wait_for(lambda: f"Requested Process ID : {third.pid}," in self.log.read_text())
        self.assertFalse(self.started("second"))
        self.assertFalse(self.started("third"))
        self.assertNotIn("Finished Process ID", self.log.read_text())
        self.assertEqual(self.target.read_text(), "original\n")

        self.release("first")
        first_output = self.finish(first)
        self.assertIn("1a2\n> first\n", first_output)
        self.wait_for(lambda: self.started("second"))
        self.assertFalse(self.started("third"))
        self.assertEqual(self.target.read_text(), "original\nfirst\n")
        self.assertNotIn("Finished Process ID", self.log.read_text())
        self.release("second")
        self.assertIn("2a3\n> second\n", self.finish(second))
        self.finish(third)
        self.wait_for(lambda: f"Finished Process ID : {third.pid}\n" in self.log.read_text())
        self.assertEqual(self.target.read_text(), "original\nfirst\nsecond\nthird\n")
        self.assertFalse(list(self.root.glob("temp??????")))
        records = self.log.read_text()
        self.assertTrue(records.startswith(previous))
        restarted = records[len(previous):]
        self.assertEqual(re.findall(r"Requested Process ID : (\d+),", restarted),
                         [str(second.pid), str(third.pid)])
        self.assertEqual(re.findall(r"Finished Process ID : (\d+)\n", restarted),
                         [str(second.pid), str(third.pid)])

    def test_daemon_exit_does_not_mask_vim_failure(self):
        with self.adopted_server():
            client = self.spawn_client("failed-exit", True, "-t", "-s", "-d")
            self.wait_for(lambda: self.started("failed-exit"))
        self.release("failed-exit")
        stdout, stderr = client.communicate(timeout=8)
        self.assertEqual(client.returncode, 1, stdout + stderr)
        self.assertNotIn("There was", stdout)
        self.assertNotIn("##[File Size]##", stdout)
        self.assertNotIn("##[Compare with Previous File]##", stdout)
        self.assertEqual(self.target.read_text(), "original\n")
        self.assertFalse(list(self.root.glob("temp??????")))

    def test_killed_wrapper_keeps_running_vim_exclusive(self):
        import fcntl
        self.start_server()
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        editor = int((self.root / "started-first").read_text())
        second = self.spawn_client("second")
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 2)

        first.kill()  # Kill only the wrapper, leaving its actual Vim alive.
        first.wait(timeout=3)
        self.assertEqual(first.returncode, -signal.SIGKILL)
        self.assertTrue(self.process_alive(editor))
        descriptor = os.open(self.root / "tmp", os.O_RDONLY | os.O_DIRECTORY)
        try:
            with self.assertRaises(BlockingIOError):
                fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        finally:
            os.close(descriptor)

        # Let the daemon's one-second dead-owner checks run while Vim is gated.
        time.sleep(2.2)
        self.assertTrue(self.process_alive(editor))
        self.assertIsNone(second.poll())
        self.assertFalse(self.started("second"))
        self.assertNotIn("Finished Process ID", self.log.read_text())
        self.assertEqual(self.target.read_text(), "original\n")

        self.release("first")
        first.communicate(timeout=8)
        self.wait_for(lambda: not self.process_alive(editor))
        self.finish(second)
        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == 2)
        self.assertEqual(self.target.read_text(), "original\nfirst\nsecond\n")
        records = self.log.read_text()
        self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                        records.index(f"Finished Process ID : {second.pid}\n"))

    def test_snapshot_after_killing_wrapper(self):
        self.check_snapshot_after_kill("wrapper")

    def test_snapshot_after_killing_editor(self):
        self.check_snapshot_after_kill("editor")

    def test_snapshot_after_killing_edit_group(self):
        self.check_snapshot_after_kill("group")

    def check_snapshot_after_kill(self, victim):
        # A matching name alone is never proof that we own an entry.
        unrelated = self.root / "tempABC123"
        unrelated.write_bytes(b"user file\n")
        original = unrelated.lstat()
        self.start_server()
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        editor = int((self.root / "started-first").read_text())
        self.assertEqual(os.getpgid(editor), first.pid)
        snapshot, = set(self.root.glob("temp??????")) - {unrelated}
        identity = snapshot.lstat()
        self.assertTrue(stat.S_ISREG(identity.st_mode))
        self.assertEqual(snapshot.read_bytes(), b"original\n")
        second = self.spawn_client("second", True)
        self.wait_for(lambda: f"Requested Process ID : {second.pid}," in self.log.read_text())
        self.assertFalse(self.started("second"))

        if victim == "editor":
            os.kill(editor, signal.SIGKILL)
        elif victim == "group":
            # spawn_client starts a separate session for each request.
            os.killpg(first.pid, signal.SIGKILL)
        else:
            first.kill()
            first.wait(timeout=3)
            self.assertTrue(self.process_alive(editor))
            self.release("first")
        first.communicate(timeout=8)
        self.assertEqual(first.returncode, 1 if victim == "editor" else -signal.SIGKILL)
        self.wait_for(lambda: not self.process_alive(editor))
        self.wait_for(lambda: self.started("second"))
        saved = b"original\nfirst\n" if victim == "wrapper" else b"original\n"
        self.assertEqual(self.target.read_bytes(), saved)

        # Observe leftovers without requiring a killed wrapper to leave one.
        remaining = {unrelated}
        if os.path.lexists(snapshot):
            self.assertNotEqual(victim, "editor")
            remaining.add(snapshot)
        successor, = set(self.root.glob("temp??????")) - remaining
        self.assertEqual(successor.read_bytes(), saved)
        self.release("second")
        self.finish(second)
        self.wait_for(lambda: f"Finished Process ID : {second.pid}\n" in self.log.read_text())
        self.assertEqual(self.target.read_bytes(), saved + b"second\n")
        self.assertEqual(set(self.root.glob("temp??????")), remaining)
        self.assertFalse(list(self.root.glob(".ssu-vim-*")))
        self.assertTrue(os.path.samestat(original, unrelated.lstat()))
        self.assertEqual(unrelated.read_bytes(), b"user file\n")
        if snapshot in remaining:
            entry = snapshot.lstat()
            self.assertTrue(os.path.samestat(identity, entry))
            self.assertEqual(entry.st_mode & 0o077, 0)
            self.assertEqual(snapshot.read_bytes(), b"original\n")
        print(f"Snapshot check: killed={victim} remaining={int(snapshot in remaining)}",
              flush=True)

    def test_failed_editor_releases_next_request_without_success_report(self):
        self.start_server()
        for index, failure in enumerate(("exit", "signal")):
            with self.subTest(failure=failure):
                self.target.write_text("original\n")
                os.utime(self.target, (946684800, 946684800))
                label = "failed-" + failure
                successor = "after-" + failure
                first = self.spawn_client(label, True, "-t", "-s", "-d")
                self.wait_for(lambda: self.started(label))
                editor = int((self.root / ("started-" + label)).read_text())
                snapshots = set(self.root.glob("temp??????"))
                self.assertEqual(len(snapshots), 1)
                second = self.spawn_client(successor, True)
                self.wait_for(lambda: self.log.read_text().count("Requested Process ID")
                              == 2 * (index + 1))
                self.assertFalse(self.started(successor))

                if failure == "exit":
                    self.release(label)
                else:
                    os.kill(editor, signal.SIGKILL)
                stdout, stderr = first.communicate(timeout=8)
                self.assertEqual(first.returncode, 1, stdout + stderr)
                self.assertNotIn("There was modification.", stdout)
                self.assertNotIn("There was no modification.", stdout)
                self.assertNotIn("##[File Size]##", stdout)
                self.assertNotIn("##[Compare with Previous File]##", stdout)
                self.wait_for(lambda: not self.process_alive(editor))
                self.wait_for(lambda: self.started(successor))
                self.assertTrue(all(not path.exists() for path in snapshots))
                self.assertEqual(self.target.read_text(), "original\n")
                self.assertEqual(self.log.read_text().count("Finished Process ID"),
                                 2 * index + 1)

                self.release(successor)
                self.finish(second)
                self.wait_for(lambda: self.log.read_text().count("Finished Process ID")
                              == 2 * (index + 1))
                self.assertEqual(self.target.read_text(), "original\n" + successor + "\n")
                self.assertFalse(list(self.root.glob("temp??????")))
                records = self.log.read_text()
                self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                                records.index(f"Finished Process ID : {second.pid}\n"))

    def check_unavailable_queued_target(self, mode, *, replacement):
        self.start_server()
        first = self.spawn_client("noop", True)
        self.wait_for(lambda: self.started("noop"))
        failed = subprocess.Popen([CLIENT, "sample.txt", mode, "-t", "-s", "-d"],
                                  cwd=self.root, env=dict(self.env, CASE_LABEL="unexpected"),
                                  stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, start_new_session=True)
        self.clients.append(failed)
        if mode == "-rw":
            failed.stdin.write("yes\n")
            failed.stdin.flush()
        self.wait_for(lambda: f"Requested Process ID : {failed.pid}," in self.log.read_text())
        successor = self.spawn_client("after")
        self.wait_for(lambda: f"Requested Process ID : {successor.pid}," in self.log.read_text())
        # Keep the successor from inspecting the path until it is restored.
        successor.send_signal(signal.SIGSTOP)
        try:
            state = Path(f"/proc/{successor.pid}/stat")
            self.wait_for(lambda: state.read_text().rsplit(")", 1)[1].split()[0] == "T")
            self.assertIsNone(first.poll())
            self.assertIsNone(failed.poll())
            if replacement == "symlink":
                saved = self.root / "before"
                other = self.root / "other"
                self.target.rename(saved)
                other.write_bytes(b"other\n")
                self.target.symlink_to(other.name)
                link = self.target.lstat()
            else:
                self.target.unlink()
                if replacement == "fifo":
                    os.mkfifo(self.target)
            self.release("noop")
            out, err = first.communicate(timeout=8)
            # The first editor closes without saving. Its final lstat sees
            # the replacement or reports a missing path.
            self.assertEqual(first.returncode, 1 if replacement == "missing" else 0, out + err)
            if replacement == "missing":
                self.assertIn("lstat error\n", out)
            try:
                stdout, stderr = failed.communicate(timeout=6)
            except subprocess.TimeoutExpired:
                self.fail("Queued client did not release the changed target")
            self.assertEqual(failed.returncode, 1, stdout + stderr)
            self.assertEqual(stderr, "")
            if mode == "-rw":
                self.assertTrue(stdout.startswith("original\n"), stdout)
                self.assertIn("\nWould you like to modify 'sample.txt'? (yes/no) : ", stdout)
            self.assertEqual(stdout.count("##[Modification Time]##"), 1)
            self.assertNotIn("##[File Size]##", stdout)
            self.assertNotIn("##[Compare with Previous File]##", stdout)
            self.assertFalse(self.started("unexpected"))
            self.assertFalse(list(self.root.glob("temp??????")))
            self.wait_for(lambda: f"Finished Process ID : {failed.pid}\n" in self.log.read_text())
            if replacement == "fifo":
                self.assertTrue(self.target.is_fifo())
                self.target.unlink()
            elif replacement == "symlink":
                self.assertEqual(saved.read_bytes(), b"original\n")
                self.assertTrue(os.path.samestat(link, self.target.lstat()))
                self.assertEqual(self.target.readlink(), Path(other.name))
                self.assertEqual(other.read_bytes(), b"other\n")
                self.assertNotIn("other\n", stdout)
                self.target.unlink()
            else:
                self.assertFalse(os.path.lexists(self.target))
            self.target.write_text("restored\n")
        finally:
            successor.send_signal(signal.SIGCONT)
        self.finish(successor)
        self.assertEqual(self.target.read_text(), "restored\nafter\n")
        self.wait_for(lambda: f"Finished Process ID : {successor.pid}\n" in self.log.read_text())
        completed = re.findall(r"Finished Process ID : (\d+)", self.log.read_text())
        self.assertEqual(completed, [str(p.pid) for p in (first, failed, successor)])
        self.assertFalse(list(self.root.glob("temp??????")))

    def test_queued_target_deleted_releases_successor(self):
        self.check_unavailable_queued_target("-rw", replacement="missing")

    def test_queued_target_replaced_by_fifo_releases_successor(self):
        self.check_unavailable_queued_target("-w", replacement="fifo")

    def test_queued_symlink_releases_successor(self):
        self.check_unavailable_queued_target("-w", replacement="symlink")

    def test_queued_symlink_after_confirmation_releases_successor(self):
        self.check_unavailable_queued_target("-rw", replacement="symlink")

    def test_snapshot_write_failure_releases_queued_successor(self):
        import resource

        def limit_file_writes():
            # Return EFBIG from the snapshot write instead of killing the
            # client with SIGXFSZ. Only this test child inherits the limit.
            signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
            resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))

        self.start_server()
        first = self.spawn_client("before", True)
        self.wait_for(lambda: self.started("before"))
        marker = self.root / "unexpected-editor"
        # A zero-byte marker can be created even under RLIMIT_FSIZE=0, so
        # this detects accidental Vim startup without needing a file write.
        environment = dict(self.env, VIMINIT=f"call writefile([], '{marker}') | cquit 73")
        failed = subprocess.Popen([CLIENT, "sample.txt", "-w", "-t", "-s", "-d"],
                                  cwd=self.root, env=environment, stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE, text=True, start_new_session=True,
                                  preexec_fn=limit_file_writes)
        self.clients.append(failed)
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 2)
        successor = self.spawn_client("after", True)
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 3)
        self.assertIsNone(failed.poll())
        self.assertFalse(self.started("after"))
        self.release("before")
        self.finish(first)

        stdout, stderr = failed.communicate(timeout=8)
        self.assertEqual(failed.returncode, 1, stdout + stderr)
        self.assertEqual(stderr, "")
        self.assertFalse(marker.exists(), "Vim ran without a complete snapshot")
        self.assertNotIn("There was modification.", stdout)
        self.assertNotIn("There was no modification.", stdout)
        self.assertNotIn("##[File Size]##", stdout)
        self.assertNotIn("##[Compare with Previous File]##", stdout)
        self.wait_for(lambda: self.started("after"))
        self.assertEqual(self.target.read_text(), "original\nbefore\n")
        snapshots = list(self.root.glob("temp??????"))
        self.assertEqual(len(snapshots), 1, "Failed copy left a temporary file")
        self.assertEqual(snapshots[0].read_text(), "original\nbefore\n")
        self.assertEqual(self.log.read_text().count("Finished Process ID"), 2)

        self.release("after")
        self.finish(successor)
        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == 3)
        self.assertEqual(self.target.read_text(), "original\nbefore\nafter\n")
        self.assertFalse(list(self.root.glob("temp??????")))
        records = self.log.read_text()
        for earlier, later in ((first, failed), (failed, successor)):
            self.assertLess(records.index(f"Finished Process ID : {earlier.pid}\n"),
                            records.index(f"Finished Process ID : {later.pid}\n"))

    def test_diff_error_preserves_saved_edit_and_releases_successor(self):
        if os.geteuid() == 0:
            self.skipTest("Root can read a mode 000 snapshot")
        self.start_server()
        env = dict(self.env, LC_ALL="C")
        first = self.spawn_client("diff-error", True, "-t", "-s", "-d", env=env)
        self.wait_for(lambda: self.started("diff-error"))
        snapshots = list(self.root.glob("temp??????"))
        self.assertEqual(len(snapshots), 1)
        snapshot = snapshots[0]
        self.assertEqual(snapshot.read_text(), "original\n")
        # Keep the original inode so the actual diff runs. A replacement
        # must now be rejected before diff, independently of this failure.
        snapshot.chmod(0)
        probe = subprocess.run(["/usr/bin/diff", str(snapshot), str(self.target)],
                               capture_output=True, text=True, timeout=3, env=env)
        self.assertEqual(probe.returncode, 2, probe.stderr)
        self.assertIn("Permission denied", probe.stderr)

        successor = self.spawn_client("after-diff", True)
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") == 2)
        self.assertFalse(self.started("after-diff"))
        self.release("diff-error")
        stdout, stderr = first.communicate(timeout=8)
        self.assertEqual(first.returncode, 1, stdout + stderr)
        self.assertIn("diff: ", stderr)
        self.assertIn("Permission denied", stderr)
        self.assertIn("There was modification.\n", stdout)
        self.assertIn("Before modification : 9(bytes)\n", stdout)
        self.assertIn("After modification : 20(bytes)\n", stdout)
        self.assertIn("##[Compare with Previous File]##\n", stdout)
        self.assertFalse(os.path.lexists(snapshot), "Failed diff left its temporary entry")
        self.wait_for(lambda: self.started("after-diff"))
        self.assertEqual(self.target.read_text(), "original\ndiff-error\n")
        self.assertEqual(self.log.read_text().count("Finished Process ID"), 1)

        self.release("after-diff")
        self.finish(successor)
        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == 2)
        self.assertEqual(self.target.read_text(), "original\ndiff-error\nafter-diff\n")
        self.assertFalse(list(self.root.glob("temp??????")))
        self.assertFalse(list(self.root.glob(".ssu-vim-*")))
        records = self.log.read_text()
        self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                        records.index(f"Finished Process ID : {successor.pid}\n"))

    def test_pre29_snapshot_swap_compares_and_removes_replacement(self):
        # Only the pinned pre-fix client sees this disposable test file.
        source = subprocess.check_output(["git", "show", PRE29 + ":ssu_vim.c"],
                                         cwd=ROOT, timeout=10)
        previous = self.root / "before29"
        subprocess.run(["gcc", "-std=c11", "-O2", "-x", "c", "-", "-o", str(previous)],
                       input=source, check=True, timeout=20)
        self.start_server()
        first = self.spawn_client("before29", True, "-d", executable=str(previous))
        self.wait_for(lambda: self.started("before29"))
        snapshot, = self.root.glob("temp??????")
        self.assertEqual(snapshot.read_bytes(), b"original\n")
        other = self.root / "replacement"
        other.write_bytes(b"unrelated\n")
        other.replace(snapshot)
        self.release("before29")
        stdout = self.finish(first)
        self.assertIn("1c1,2\n< unrelated\n---\n> original\n> before29\n", stdout)
        self.assertFalse(os.path.lexists(snapshot))
        self.assertEqual(self.target.read_bytes(), b"original\nbefore29\n")

    def test_snapshot_swap_preserves_entries_and_releases_successor(self):
        self.start_server()
        other = self.root / "unrelated"
        other.write_text("private content\n")
        for index, kind in enumerate(("file", "link", "dangling", "fifo", "missing", "no-diff")):
            with self.subTest(kind=kind):
                self.target.write_text("original\n")
                os.utime(self.target, (946684800, 946684800))
                after = "after-" + kind
                options = () if kind == "no-diff" else ("-s", "-d")
                first = self.spawn_client(kind, True, *options)
                self.wait_for(lambda: self.started(kind))
                snapshot, = self.root.glob("temp??????")
                self.assertEqual(snapshot.read_bytes(), b"original\n")
                snapshot.unlink()
                if kind in ("file", "no-diff"):
                    snapshot.write_text("private content\n")
                elif kind in ("link", "dangling"):
                    snapshot.symlink_to(other if kind == "link" else self.root / "absent")
                elif kind == "fifo":
                    os.mkfifo(snapshot)
                before = snapshot.lstat() if kind != "missing" else None
                successor = self.spawn_client(after, True)
                self.wait_for(lambda: self.log.read_text().count("Requested Process ID")
                              == 2 * (index + 1))
                self.assertFalse(self.started(after))
                self.release(kind)
                stdout, stderr = first.communicate(timeout=8)
                self.assertEqual(first.returncode, 1, stdout + stderr)
                self.assertNotIn("private content", stdout + stderr)
                if options:
                    self.assertIn("##[File Size]##\n", stdout)
                    self.assertTrue(stdout.endswith("##[Compare with Previous File]##\n"), stdout)
                    self.assertIn("diff: " + snapshot.name + ":", stderr)
                else:
                    self.assertNotIn("##[Compare", stdout)
                self.wait_for(lambda: self.started(after))
                self.assertEqual(self.target.read_text(), f"original\n{kind}\n")
                self.release(after)
                self.finish(successor)
                self.wait_for(lambda: f"Finished Process ID : {successor.pid}\n" in self.log.read_text())
                records = self.log.read_text()
                self.assertLess(records.index(f"Finished Process ID : {first.pid}\n"),
                                records.index(f"Finished Process ID : {successor.pid}\n"))
                self.assertEqual(self.target.read_text(), f"original\n{kind}\n{after}\n")
                if before is not None:
                    self.assertTrue(os.path.samestat(before, snapshot.lstat()))
                    if kind in ("file", "no-diff"):
                        self.assertEqual(snapshot.read_text(), "private content\n")
                    if kind in ("link", "dangling"):
                        self.assertEqual(snapshot.readlink(), other if kind == "link" else self.root / "absent")
                    snapshot.unlink()
                self.assertFalse(os.path.lexists(snapshot))
                self.assertEqual(other.read_text(), "private content\n")
                self.assertFalse(list(self.root.glob("temp??????")))
                self.assertFalse(list(self.root.glob(".ssu-vim-*")))

    def test_snapshot_swap_after_validation(self):
        # Change the public path at two exact boundaries in a test-only build.
        # The product has no test switches, additional source or runtime hook.
        source = self.root / "swap.c"
        source.write_text(r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <unistd.h>
static pid_t scheduled_fork(void);
static int scheduled_move(int, const char *, int, const char *, unsigned int);
#define fork scheduled_fork
#define renameat2 scheduled_move
#include "ssu_vim.c"
#undef renameat2
#undef fork
static pid_t scheduled_fork(void)
{
    static int forks;
    if (++forks == 2 && access("before-diff", F_OK) == 0 &&
        rename("before-diff", tempfile) < 0)
        _exit(90);
    return fork();
}
static int scheduled_move(int from, const char *name, int to, const char *dest,
                          unsigned int flags)
{
    if (from == AT_FDCWD && access("before-move", F_OK) == 0 &&
        rename("before-move", name) < 0)
        _exit(91);
    return renameat2(from, name, to, dest, flags);
}
''')
        binary = self.root / "swap"
        command = [os.environ.get("TEST_CC", "gcc"), "-std=c11", "-Wall", "-Wextra",
                   "-Wpedantic", "-Werror", "-O1", "-g"]
        if os.environ.get("TEST_SANITIZE") == "true":
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                        "-fno-pie", "-no-pie"]
        subprocess.run([*command, "-I", str(ROOT), str(source), "-o", str(binary)],
                       check=True, timeout=20)
        self.start_server()
        for label in ("before-diff", "before-move"):
            with self.subTest(label=label):
                self.target.write_bytes(b"original\n")
                os.utime(self.target, (946684800, 946684800))
                other = self.root / label
                other.write_bytes(b"private content\n")
                expected = other.stat()
                client = self.spawn_client(label, True, "-d", executable=binary)
                self.wait_for(lambda: self.started(label))
                snapshot, = self.root.glob("temp??????")
                self.release(label)
                stdout, stderr = client.communicate(timeout=8)
                self.assertEqual(client.returncode, 1, stdout + stderr)
                self.assertNotIn("private content", stdout + stderr)
                self.assertIn(f"1a2\n> {label}\n", stdout)
                self.assertFalse(other.exists())
                self.assertTrue(os.path.samestat(expected, snapshot.lstat()))
                self.assertEqual(snapshot.read_bytes(), b"private content\n")
                self.assertEqual(self.target.read_text(), f"original\n{label}\n")
                self.wait_for(lambda: f"Finished Process ID : {client.pid}\n" in self.log.read_text())
                self.assertFalse(list(self.root.glob(".ssu-vim-*")))
                snapshot.unlink()

    def test_snapshot_binary_diff_keeps_original_filename(self):
        self.start_server()
        self.target.write_bytes(b"original\x00data\n")
        os.utime(self.target, (946684800, 946684800))
        client = self.spawn_client("binary", True, "-d", env=dict(self.env, LC_ALL="C"))
        self.wait_for(lambda: self.started("binary"))
        snapshot, = self.root.glob("temp??????")
        self.release("binary")
        stdout = self.finish(client)
        self.assertIn(f"Binary files {snapshot.name} and sample.txt differ\n", stdout)
        self.assertNotIn("/proc/self/fd/", stdout)
        self.assertFalse(os.path.lexists(snapshot))
        self.assertFalse(list(self.root.glob(".ssu-vim-*")))

    def test_dead_waiter_does_not_stall_queue(self):
        self.start_server()
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        departed = self.spawn_client("departed")
        self.wait_for(lambda: self.log.read_text().count("Requested Process") >= 2)
        departed.kill()
        departed.wait(timeout=3)
        successor = self.spawn_client("successor")
        self.release("first")
        self.finish(first)
        self.finish(successor)
        self.assertFalse(self.started("departed"))

    def test_dead_sender_notice_cannot_consume_successor_request(self):
        # Compile the actual daemon with two scheduling stops around its first
        # orphan-data cleanup. No product flags, protocol changes or sleeps
        # deciding which request wins are needed to force this interleaving.
        import array
        import fcntl
        import termios

        build = self.root / "schedule-test"
        build.mkdir()
        source = build / "schedule.c"
        executable = build / "ssu_ofm"
        source.write_text(r'''
#define _GNU_SOURCE
#include <sys/file.h>
#include <signal.h>
#include <unistd.h>
static int scheduled_flock(int fd, int operation);
#define flock(fd, operation) scheduled_flock((fd), (operation))
#include "ssu_ofm.c"
#undef flock
static int scheduled_flock(int fd, int operation)
{
    static int stage;
    if (fd == fifofd && operation == (LOCK_EX | LOCK_NB) && stage == 0) {
        stage = 1;
        raise(SIGSTOP);
    }
    int result = flock(fd, operation);
    if (fd == fifofd && operation == LOCK_UN && stage == 1 && result == 0) {
        stage = 2;
        raise(SIGSTOP);
    }
    return result;
}
''')
        command = [os.environ.get("TEST_CC", "gcc"), "-std=c11", "-Wall",
                   "-Wextra", "-Wpedantic", "-Werror", "-O1", "-g"]
        if os.environ.get("TEST_SANITIZE") == "true":
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                        "-fno-pie", "-no-pie"]
        command += ["-I", str(ROOT), str(source), "-o", str(executable)]
        built = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(built.returncode, 0, built.stderr)
        self.start_server(executable=str(executable))

        def stopped():
            value = Path(f"/proc/{self.daemon}/stat").read_text()
            return value.rsplit(")", 1)[1].split()[0] == "T"

        def request_pending():
            status = Path(f"/proc/{self.daemon}/status").read_text()
            masks = re.findall(r"^(?:SigPnd|ShdPnd):\s*([0-9a-f]+)$", status, re.M)
            return any(int(mask, 16) & (1 << (signal.SIGUSR1 - 1)) for mask in masks)

        self.wait_for(stopped)
        departed = self.spawn_client("departed")
        self.wait_for(request_pending)
        departed.kill()
        departed.wait(timeout=3)
        os.kill(self.daemon, signal.SIGCONT)

        # The second stop is after cleanup released its FIFO lock. Observe
        # empty FIFO as well as stopped state to distinguish the first stop.
        fd = os.open(self.root / "tmp" / "fifo", os.O_RDONLY | os.O_NONBLOCK)
        try:
            def drained_and_stopped():
                unread = array.array("i", [0])
                fcntl.ioctl(fd, termios.FIONREAD, unread, True)
                return unread[0] == 0 and stopped()
            self.wait_for(drained_and_stopped)
            successor = self.spawn_client("successor")

            def successor_written():
                unread = array.array("i", [0])
                fcntl.ioctl(fd, termios.FIONREAD, unread, True)
                return unread[0] > 0 and request_pending()
            self.wait_for(successor_written)
            os.kill(self.daemon, signal.SIGCONT)
            self.finish(successor)
        finally:
            os.close(fd)
        self.assertEqual(self.target.read_text(), "original\nsuccessor\n")
        self.assertFalse(self.started("departed"))
        self.wait_for(lambda: "Finished Process ID" in self.log.read_text())
        records = self.log.read_text()
        self.assertEqual(records.count("Requested Process ID"), 1)
        self.assertIn(f"Requested Process ID : {successor.pid}, Requested Filename : sample.txt\n", records)
        self.assertIn(f"Finished Process ID : {successor.pid}\n", records)

    def test_request_burst_keeps_filename_and_pid_paired(self):
        self.start_server()
        clients = [self.spawn_client(str(i)) for i in range(6)]
        for client in clients:
            # The first spawned client can be last in the queue. Allow time
            # for all six real Vim sessions, not just one session.
            self.finish(client, timeout=12 * len(clients))
        lines = self.target.read_text().splitlines()
        self.assertEqual(len(lines), 7)
        self.assertEqual(set(lines), {"original", *(str(i) for i in range(6))})
        self.assertEqual(self.log.read_text().count("Requested Process ID"), 6)

    def check_mixed_burst(self, capacity, *options):
        import errno
        import fcntl
        import pty

        self.start_server(*options)
        other = self.root / "other"
        other.write_text("other\n")
        clients = {}
        terminals = {}
        outputs = {}
        answered = set()

        def drain(client):
            fd = terminals[client]
            while True:
                try:
                    data = os.read(fd, 8192)
                except BlockingIOError:
                    break
                except OSError as error:
                    if error.errno == errno.EIO:  # Linux PTY slave closed
                        break
                    raise
                if not data:
                    break
                outputs[client].extend(data)

        def all_waiting():
            for client, (name, mode, label) in clients.items():
                drain(client)
                self.assertIsNone(client.poll(), f"{label} exited before the burst: {outputs[client]!r}")
                if mode == "-rw" and client not in answered:
                    prompt = f"Would you like to modify '{name}'? (yes/no) : ".encode()
                    if prompt in outputs[client]:
                        os.write(terminals[client], b"yes\n")
                        answered.add(client)
            return all(b"Waiting for Token..." in output for output in outputs.values())

        # Hold the same writer lock as the clients until every process is
        # ready. Each real Vim gets a separate terminal, input and edit label.
        targets = ("sample.txt",) * 12 + ("other", "other", "./sample.txt", "./sample.txt")
        with (self.root / "tmp/fifo").open("rb", buffering=0) as fifo:
            fcntl.flock(fifo, fcntl.LOCK_EX)
            for i, name in enumerate(targets * 4):
                mode = "-rw" if i % 2 else "-w"
                label = f"burst-{i:02d}"
                master, slave = pty.openpty()
                self.addCleanup(os.close, master)
                try:
                    client = subprocess.Popen(
                        [CLIENT, name, mode, "-t"], cwd=self.root, start_new_session=True,
                        env=dict(self.env, CASE_LABEL=label, CASE_GATE="1"),
                        stdin=slave, stdout=slave, stderr=subprocess.PIPE, text=True)
                    self.clients.append(client)
                finally:
                    os.close(slave)
                os.set_blocking(master, False)
                clients[client] = name, mode, label
                terminals[client] = master
                outputs[client] = bytearray()
            self.wait_for(all_waiting, timeout=20)
            self.assertEqual(len(answered), 32)
            self.assertNotIn("Requested Process ID", self.log.read_text())

        valid = {str(p.pid): label for p, (name, _, label) in clients.items()
                 if name == "sample.txt"}
        self.assertEqual(len(valid), 48)
        # Keep the first editor open until the owner and all queue slots
        # are accounted for. Process launch order is not FIFO arrival order.
        self.wait_for(lambda: self.log.read_text().count("Requested Process ID") >= capacity + 1
                      and any(self.started(label) for label in valid.values()), timeout=20)
        records = self.log.read_text()
        initial = re.findall(r"Requested Process ID : (\d+),", records)
        self.assertEqual(len(initial), capacity + 1)
        self.assertNotIn("Finished Process ID", records)
        self.assertEqual([label for label in valid.values() if self.started(label)],
                         [valid[initial[0]]])
        self.assertEqual(self.target.read_text(), "original\n")
        for label in valid.values():
            self.release(label)

        def finished():
            for client in clients:
                drain(client)
            return all(client.poll() is not None for client in clients)

        self.wait_for(finished, timeout=90)
        for client, (name, mode, label) in clients.items():
            drain(client)
            _, stderr = client.communicate(timeout=3)
            output = outputs[client].decode().replace("\r\n", "\n")
            self.assertEqual(stderr, "", label)
            if mode == "-rw":
                content = "other\n" if name == "other" else "original\n"
                self.assertIn(content + f"\nWould you like to modify '{name}'? (yes/no) : ", output)
            if name == "sample.txt":
                self.assertEqual(client.returncode, 0, label + output)
                self.assertTrue(self.started(label))
            else:
                self.assertEqual(client.returncode, 1, label + output)
                self.assertTrue(output.endswith(f"Can't Manage File({name}) : Incorrect ofm filename\n"),
                                output)
                self.assertFalse(self.started(label))

        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") >= len(valid))
        records = self.log.read_text()
        requests = re.findall(r"^Requested Process ID : (\d+), Requested Filename : (.+)$",
                              records, re.MULTILINE)
        self.assertCountEqual(requests, [(pid, "sample.txt") for pid in valid])
        order = [pid for pid, _ in requests]
        self.assertEqual(re.findall(r"^Finished Process ID : (\d+)$", records, re.MULTILINE), order)
        outstanding = 0
        for event in re.findall(r"^(Requested|Finished) Process ID", records, re.MULTILINE):
            outstanding += 1 if event == "Requested" else -1
            self.assertTrue(0 <= outstanding <= capacity + 1, records)
        self.assertEqual(outstanding, 0)
        self.assertEqual(self.target.read_text().splitlines(), ["original"] + [valid[p] for p in order])
        self.assertEqual(other.read_text(), "other\n")
        self.assertFalse(list(self.root.glob("temp??????")))
        self.assertTrue(self.process_alive(self.daemon))

    def test_mixed_burst_default_queue(self):
        self.check_mixed_burst(16)

    def test_mixed_burst_small_queue(self):
        self.check_mixed_burst(2, "-n", "2")

    def test_mixed_burst_zero_queue(self):
        self.check_mixed_burst(0, "-n", "0")

    def reject_resource_probe(self):
        result = self.run_client("-w", target="other")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertTrue(result.stdout.endswith("Can't Manage File(other) : Incorrect ofm filename\n"),
                        result.stdout)

    def start_resource_edit(self, stack, label, mode, hold):
        import pty

        master, slave = pty.openpty()
        stack.callback(os.close, master)
        env = dict(self.env, CASE_LABEL=label, CASE_GATE="1" if hold else "0")
        try:
            client = subprocess.Popen([CLIENT, "sample.txt", mode], cwd=self.root,
                                      env=env, stdin=slave, stdout=slave, stderr=subprocess.PIPE,
                                      text=True, start_new_session=True)
            self.clients.append(client)
        finally:
            os.close(slave)
        return client, master

    def finish_resource_edit(self, client, master, label, mode):
        import errno
        import select

        output = bytearray()
        answered = False
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if not select.select([master], [], [], 0.1)[0]:
                continue
            try:
                chunk = os.read(master, 8192)
            except OSError as error:
                if error.errno == errno.EIO:
                    break
                raise
            if not chunk:
                break
            output.extend(chunk)
            if mode == "-rw" and not answered and b"(yes/no) : " in output:
                os.write(master, b"yes\n")
                answered = True
        _, stderr = client.communicate(timeout=3)
        self.clients.remove(client)
        self.assertEqual(client.returncode, 0, (label, output, stderr))
        self.assertEqual(stderr, "")
        self.assertEqual(answered, mode == "-rw")
        (self.root / ("started-" + label)).unlink()
        return str(client.pid)

    def run_resource_edit(self, label, mode, hold):
        with ExitStack() as stack:
            client, master = self.start_resource_edit(stack, label, mode, hold)
            if hold:
                self.wait_for(lambda: self.started(label))
                # With -n 0 the daemon must open and close its preview pipe
                # for every invalid request while this editor owns the file.
                for _ in range(15):
                    self.reject_resource_probe()
                self.release(label)
            pid = self.finish_resource_edit(client, master, label, mode)
            if hold:
                (self.root / ("gate-" + label)).unlink()
            return pid

    def start_resource_server(self, capacity):
        environment = dict(self.env)
        if os.environ.get("TEST_SANITIZE") == "true":
            # Bound ASan's cache of already freed blocks for this daemon only.
            options = environment.get("ASAN_OPTIONS", "")
            environment["ASAN_OPTIONS"] = (options + ":quarantine_size_mb=1").lstrip(":")
        self.start_server("-n", str(capacity), "-l", "-t", "-id", "-p", "logs", env=environment)
        (self.root / "other").write_text("other\n")
        self.proc = Path(f"/proc/{self.daemon}")
        self.original_fds = self.daemon_descriptors()

    def daemon_descriptors(self):
        return {fd.name: os.readlink(fd) for fd in (self.proc / "fd").iterdir()}

    def sample_idle_daemon(self):
        # A response after the final completion proves cp and waitpid finished.
        self.reject_resource_probe()
        self.assertTrue(self.process_alive(self.daemon))
        children = self.proc / "task" / str(self.daemon) / "children"
        self.assertEqual(children.read_text().strip(), "")
        self.assertEqual(self.daemon_descriptors(), self.original_fds)
        self.assertFalse(list(self.root.glob("temp??????")))
        self.assertFalse(list(self.root.glob(".ssu-vim-*")))
        self.assertFalse(list(self.log.parent.glob(".ssu_log.*")))
        self.assertEqual((self.root / "other").read_text(), "other\n")
        rollup = (self.proc / "smaps_rollup").read_text()
        return int(re.search(r"^Rss:\s+(\d+) kB$", rollup, re.M).group(1))

    def test_repeated_edits_keep_daemon_resources_bounded(self):
        started = time.monotonic()
        sanitized = os.environ.get("TEST_SANITIZE") == "true"
        self.start_resource_server(0)
        samples = []
        pids = []
        expected = ["original"]
        for batch in range(32):
            for index in range(16):
                label = f"r{batch:02d}-{index:02d}"
                mode = "-w" if index % 2 == 0 else "-rw"
                pids.append(self.run_resource_edit(label, mode, hold=index == 0))
                expected.append(label)

            self.wait_for(lambda: f"Finished Process ID : {pids[-1]}\n" in self.log.read_text())
            samples.append(self.sample_idle_daemon())
            records = self.log.read_text()
            self.assertEqual(re.findall(r"Requested Process ID : (\d+),", records), pids)
            self.assertEqual(re.findall(r"Finished Process ID : (\d+)", records), pids)
            self.assertEqual(self.target.read_text().splitlines(), expected)
            self.assertTrue(any(p.name.startswith("[") and p.read_bytes() == self.log.read_bytes()
                                for p in self.log.parent.iterdir()))

        # Allow for initial library and allocator caches. Compare every
        # later checkpoint to the high point of the first four batches.
        warm = max(samples[:4])
        growth = max(samples) - warm
        print(f"\nResource check: edits={len(pids)} rejects={len(pids)} "
              f"checkpoints={len(samples)} fds={len(self.original_fds)} children=0 "
              f"rss_kib={samples} growth_kib={growth} seconds={time.monotonic()-started:.1f}",
              flush=True)
        self.assertLessEqual(growth, 8192 if sanitized else 1024, samples)

    def test_daemon_queue_soak(self):
        # Run a short regression by default. Longer runs exercise the same
        # daemon at roughly one full queue per second, including a final drain.
        duration = int(os.environ.get("TEST_SOAK_SECONDS", "0"))
        self.assertGreaterEqual(duration, 0)
        self.start_resource_server(2)
        started = time.monotonic()
        previous = self.log.read_bytes()
        expected = ["original"]
        samples = []
        for batch in range(max(8, duration + 1)):
            if duration:
                time.sleep(max(0, started + batch - time.monotonic()))
            labels = [f"q{batch}-{i}" for i in range(3)]
            with ExitStack() as stack:
                edits = [self.start_resource_edit(stack, labels[0], "-w", True)]
                self.wait_for(lambda: self.started(labels[0]))
                for label in labels[1:]:
                    client, master = self.start_resource_edit(stack, label, "-w", False)
                    edits.append((client, master))
                    # Wait for actual admission before submitting the next PID.
                    notice = f"Requested Process ID : {client.pid},".encode()
                    self.wait_for(lambda: notice in self.log.read_bytes()[len(previous):])
                self.reject_resource_probe()
                self.assertFalse(any(self.started(label) for label in labels[1:]))
                self.release(labels[0])
                pids = [self.finish_resource_edit(client, master, label, "-w")
                        for (client, master), label in zip(edits, labels)]
            (self.root / ("gate-" + labels[0])).unlink()
            done = f"Finished Process ID : {pids[-1]}\n".encode()
            self.wait_for(lambda: self.log.read_bytes().endswith(done))
            samples.append(self.sample_idle_daemon())

            records = self.log.read_bytes()
            self.assertTrue(records.startswith(previous))
            events = re.findall(rb"(Requested|Finished) Process ID : (\d+)", records[len(previous):])
            self.assertEqual(events, [(event, pid.encode())
                                      for event in (b"Requested", b"Finished") for pid in pids])
            previous = records
            expected.extend(labels)
            self.assertEqual(self.target.read_text().splitlines(), expected)
            latest = max(p for p in self.log.parent.iterdir() if p.name.startswith("["))
            self.assertEqual(latest.read_bytes(), records)

        elapsed = time.monotonic() - started
        self.assertGreaterEqual(elapsed, duration)
        warm = max(samples[:4])
        growth = max(samples) - warm
        count = len(samples)
        print(f"Queue soak: seconds={elapsed:.1f} batches={count} edits={3 * count} "
              f"rejects={2 * count} fds={len(self.original_fds)} children=0 "
              f"warm_kib={warm} peak_kib={max(samples)} final_kib={samples[-1]} "
              f"growth_kib={growth} rss_every_300_batches_kib={samples[::300]}", flush=True)
        self.assertLessEqual(growth, 8192 if os.environ.get("TEST_SANITIZE") == "true" else 1024)

    def test_default_wait_has_no_thirty_second_limit(self):
        self.start_server()
        first = self.spawn_client("first", True)
        self.wait_for(lambda: self.started("first"))
        second = self.spawn_client("second")
        time.sleep(31)
        self.assertIsNone(second.poll())
        self.assertFalse(self.started("second"))
        self.release("first")
        self.finish(first)
        output = self.finish(second)
        self.assertGreaterEqual(output.count("Waiting for Token...sample.txt\n"), 2)

    def test_fifo_replaced_after_path_check_is_rejected(self):
        # Compile the real daemon with a deterministic filesystem swap after
        # lstat succeeds, before setup_fifo opens the path. Product code and
        # runtime options have no test hooks or timing-dependent sleeps.
        build = self.root / "fifo-swap-test"
        build.mkdir()
        source = build / "swap.c"
        executable = build / "ssu_ofm"
        source.write_text(r'''
#define _GNU_SOURCE
#include <sys/stat.h>
static int swapped_lstat(const char *path, struct stat *info);
#define lstat(path, info) swapped_lstat((path), (info))
#include "ssu_ofm.c"
#undef lstat
static int swapped_lstat(const char *path, struct stat *info)
{
    int result = lstat(path, info);
    if (result == 0 && strcmp(path, FIFO) == 0) {
        if (unlink(path) < 0)
            return -1;
        int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
        if (fd < 0)
            return -1;
        ssize_t count = write(fd, "keep\n", 5);
        int closed = close(fd);
        if (count != 5 || closed < 0)
            return -1;
    }
    return result;
}
''')
        command = [os.environ.get("TEST_CC", "gcc"), "-std=c11", "-Wall",
                   "-Wextra", "-Wpedantic", "-Werror", "-O1", "-g"]
        if os.environ.get("TEST_SANITIZE") == "true":
            command += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                        "-fno-pie", "-no-pie"]
        command += ["-I", str(ROOT), str(source), "-o", str(executable)]
        built = subprocess.run(command, capture_output=True, text=True, timeout=20)
        self.assertEqual(built.returncode, 0, built.stderr)
        result = subprocess.run([str(executable), "sample.txt"], cwd=self.root,
                                env=self.env, capture_output=True, text=True, timeout=8)
        # Register the mistakenly started daemon before asserting, so the
        # pre-fix reproduction is cleaned up by tearDown as well.
        self.log = self.root / "ssu_log.txt"
        records = self.log.read_text()
        self.daemon = latest_daemon_pid(records)
        replacement = self.root / "tmp" / "fifo"
        self.assertTrue(stat.S_ISREG(replacement.stat().st_mode))
        self.assertEqual(replacement.read_text(), "keep\n")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertEqual(result.stdout, "Daemon Process Initialization\n")
        self.assertEqual(result.stderr, "ssu_daemon_init failed\n")
        self.assertEqual(records, "")
        self.assertEqual(self.target.read_text(), "original\n")

    def test_existing_non_fifo_is_not_removed(self):
        (self.root / "tmp").mkdir()
        (self.root / "tmp" / "fifo").write_text("keep\n")
        result = subprocess.run([SERVER, "sample.txt"], cwd=self.root,
                                capture_output=True, text=True, timeout=8)
        self.assertEqual(result.returncode, 1)
        self.assertEqual((self.root / "tmp" / "fifo").read_text(), "keep\n")


if __name__ == "__main__":
    unittest.main()
