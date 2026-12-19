"""Compare output and diagnostics with the unmodified, pinned originals."""
from contextlib import contextmanager
import errno
import fcntl
from itertools import combinations
import os
from pathlib import Path
import pty
import re
import select
import subprocess
import tempfile
import time
import unittest

import test_integration as integration

ORIGINAL = "a2dbeb73c1d2b5e7a58cf536b27dd4c40497d3e0"
PRE_CANCEL = "bf45a94670e7f2f8823bd82cf952962e37d0315f"
PRE_OPTIONS = "f463196e25179f98b9a392a7108f8ceb9586ef9d"
PRE_QUEUE_SPACE = "329e3fa8ae84546bb402bf0571744cf8422f502d"
PRE36 = "f0422166b1068b552d112f80ed2cbf722e887b96"


class OutputOrderTests(unittest.TestCase):
    # Reuse only fixture helpers, without inheriting and rerunning its tests.
    setUp = integration.OriginalContractTests.setUp
    tearDown = integration.OriginalContractTests.tearDown
    start_server = integration.OriginalContractTests.start_server
    adopted_server = integration.OriginalContractTests.adopted_server
    reap_server = integration.OriginalContractTests.reap_server
    find_test_daemon = integration.OriginalContractTests.find_test_daemon
    spawn_client = integration.OriginalContractTests.spawn_client
    started = integration.OriginalContractTests.started
    release = integration.OriginalContractTests.release
    finish = integration.OriginalContractTests.finish
    wait_for = integration.OriginalContractTests.wait_for
    process_alive = staticmethod(integration.OriginalContractTests.process_alive)

    def original_client(self):
        return self.historical_client(ORIGINAL)

    def historical_client(self, revision):
        return self.historical_program(revision, "ssu_vim")

    def historical_program(self, revision, program):
        binary = self.root / (program + "-" + revision[:8])
        if not binary.exists():
            source = subprocess.check_output(["git", "show", f"{revision}:{program}.c"],
                                             cwd=integration.ROOT, timeout=10)
            path = binary.with_suffix(".c")
            path.write_bytes(source)
            # The original contains known warnings/unsafe signal code. Build
            # it unchanged as an output oracle, not as the sanitizer target.
            built = subprocess.run(["gcc", "-std=gnu11", "-w", str(path), "-o", str(binary)],
                                   capture_output=True, text=True, timeout=20)
            self.assertEqual(built.returncode, 0, built.stderr)
        return str(binary)

    def option_diagnostic(self, binary, args, env):
        result = subprocess.run([binary, *args], cwd=self.root, env=env,
                                input=b"", capture_output=True, timeout=8)
        self.assertEqual(result.returncode, 1, result)
        self.assertEqual(result.stdout, b"")
        return result.stderr

    def test_client_option_diagnostics_match_original(self):
        original = self.original_client()
        previous = self.historical_client(PRE_OPTIONS)
        self.start_server()
        records = self.log.read_bytes()
        env = dict(self.editing_environment(), LC_ALL="C")
        mode = b"Read / Write option error. Available = < -r | -w | -rw >\n"
        unknown = b"Option error. AVAILABLE = < [-r | -w | -rw] | -t | -s | -d >\n"
        conflict = b"THERE IS MORE THAN 1 READ/WRITE OPTION.\n VALID = ONLY ONE OF < -r | -w | -rw >"
        for has_pid in (True, False):
            if not has_pid:
                # A normal ps header with no matching process, regardless of
                # unrelated processes or zombies on the test machine.
                (self.root / "lookup" / "ps").write_text(
                    "#!/bin/sh\nprintf 'PID TTY TIME CMD\\n'\nexit 1\n")
            for args, prefix in (
                ([], mode), (["sample.txt", "-s"], mode),
                (["sample.txt", "-t", "-r"], mode), (["sample.txt", "-r", "-x"], unknown),
                (["sample.txt", "-rw", "-w", "-x"], unknown),
                (["sample.txt", "-r", "-w"], conflict),
                (["sample.txt", "-w", "-rw"], conflict),
                (["sample.txt", "-rw", "-r"], conflict),
            ):
                with self.subTest(has_pid=has_pid, args=args):
                    expected = self.option_diagnostic(original, args, env)
                    self.assertEqual(expected, prefix + (b": Illegal seek\n" if has_pid else b": Success\n"))
                    self.assertEqual(self.option_diagnostic(previous, args, env),
                                     prefix + b": Invalid argument\n")
                    self.assertEqual(self.option_diagnostic(integration.CLIENT, args, env), expected)
            # A filename alone used to dereference NULL. Do not run the original.
            self.assertEqual(self.option_diagnostic(integration.CLIENT, ["sample.txt"], env),
                             mode + b": Invalid argument\n")
        self.assertEqual(self.target.read_bytes(), b"original\n")
        self.assertEqual(self.log.read_bytes(), records)
        self.assertFalse(self.started("edited"))

    def test_daemon_option_diagnostics_match_original(self):
        original = self.historical_program(ORIGINAL, "ssu_ofm")
        previous = self.historical_program(PRE_OPTIONS, "ssu_ofm")
        env = dict(self.env, LC_ALL="C")
        (self.root / "logs").mkdir()
        prefix = b"Invalid Daemon Option\n: "
        for options in (["-x"], ["-n"], ["-p"], ["-id", "-t", "-n", "2", "-x"],
                        ["-p", "logs", "-x"], ["-p", "logs", "-n", "2", "-p"],
                        ["-p", "logs", "-n"]):
            with self.subTest(options=options):
                args = ["sample.txt", *options]
                expected = self.option_diagnostic(original, args, env)
                self.assertEqual(expected, prefix + (b"File exists\n" if "logs" in options else b"Success\n"))
                self.assertEqual(self.option_diagnostic(previous, args, env), prefix + b"Invalid argument\n")
                self.assertEqual(self.option_diagnostic(integration.SERVER, args, env), expected)
        for args in ([], ["sample.txt", "-p", "logs", "-n", "1x"]):
            self.assertEqual(self.option_diagnostic(integration.SERVER, args, env), prefix + b"Invalid argument\n")
        self.assertFalse((self.root / "tmp").exists())
        self.assertFalse((self.root / "ssu_log.txt").exists())
        self.assertFalse(list((self.root / "logs").iterdir()))

    @contextmanager
    def piped_daemon(self, binary, *options, prepare_tmp=False):
        # Reap even an original daemon that exits before its PID is logged.
        with tempfile.TemporaryDirectory(dir=self.root) as directory, self.reap_server():
            work = Path(directory)
            (work / "sample.txt").write_bytes(b"original\n")
            if prepare_tmp:
                (work / "tmp").mkdir()
            children = Path(f"/proc/self/task/{os.getpid()}/children")
            prior = set(children.read_text().split())
            result = subprocess.run([binary, "sample.txt", *options], cwd=work,
                                    env=dict(self.env, LC_ALL="C"), input=b"",
                                    capture_output=True, timeout=8)
            adopted = set(children.read_text().split()) - prior
            self.assertLessEqual(len(adopted), 1)
            self.daemon = int(adopted.pop()) if adopted else None
            try:
                yield work, (result.returncode, result.stdout, result.stderr)
            finally:
                # The original creates tmp without directory search permission.
                if (work / "tmp").is_dir():
                    (work / "tmp").chmod(0o700)

    def check_failed_daemon(self):
        self.assertIsNotNone(self.daemon)
        self.wait_for(lambda: not self.process_alive(self.daemon))
        status = os.waitid(os.P_PID, self.daemon, os.WEXITED | os.WNOWAIT)
        self.assertEqual((status.si_code, status.si_status), (os.CLD_EXITED, 1))

    def check_open_fifo(self, work):
        self.assertIsNotNone(self.daemon)
        fifo = work / "tmp/fifo"

        def ready():
            try:
                return fifo.is_fifo() and any(os.readlink(fd) == str(fifo)
                                             for fd in Path(f"/proc/{self.daemon}/fd").iterdir())
            except OSError:
                return False

        self.wait_for(ready)

    def test_daemon_launch_without_tmp(self):
        original = self.historical_program(ORIGINAL, "ssu_ofm")
        with self.piped_daemon(original) as (work, expected):
            self.assertEqual(expected, (0, b"Daemon Process Initialization\n", b""))
            tmp = work / "tmp"
            self.wait_for(tmp.exists)
            self.assertEqual(tmp.stat().st_mode & 0o111, 0)
            if os.access(tmp, os.X_OK):  # Privileged processes can bypass mode bits.
                self.check_open_fifo(work)
            else:
                self.check_failed_daemon()
        with self.piped_daemon(integration.SERVER) as (work, actual):
            self.assertEqual(actual, expected)
            self.assertTrue(os.access(work / "tmp", os.X_OK))
            self.check_open_fifo(work)
            self.assertEqual((work / "ssu_log.txt").read_text(),
                             f"<<Daemon Process Initialized with pid : {self.daemon}>>\n"
                             "Initialized with Default Value : 16\n")

    def test_daemon_launch_missing_log_parent(self):
        original = self.historical_program(ORIGINAL, "ssu_ofm")
        for binary in (original, integration.SERVER):
            launch = self.piped_daemon(binary, "-p", "missing/logs")
            with self.subTest(binary=binary), launch as (work, result):
                if binary == original:
                    self.assertEqual(result, (0, b"Daemon Process Initialization\n", b""))
                    self.check_failed_daemon()
                else:
                    self.assertEqual(result, (1, b"", b"mkdir: No such file or directory\n"))
                    self.assertIsNone(self.daemon)
                self.assertEqual(list(work.iterdir()), [work / "sample.txt"])
                self.assertEqual((work / "sample.txt").read_bytes(), b"original\n")

    def test_daemon_launch_first_piped_backup(self):
        original = self.historical_program(ORIGINAL, "ssu_ofm")
        args = ("-l", "-t", "-id", "-n", "2", "-p", "logs")
        for binary in (original, integration.SERVER):
            launch = self.piped_daemon(binary, *args, prepare_tmp=True)
            with self.subTest(binary=binary), launch as (work, result):
                self.assertEqual(result, (0, b"Daemon Process Initialization\n", b""))
                self.check_open_fifo(work)
                # Use the same client for both daemons to isolate log buffering.
                client = subprocess.Popen([integration.CLIENT, "sample.txt", "-w"], cwd=work,
                                          env=self.editing_environment(), start_new_session=True,
                                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                self.clients.append(client)
                self.log = work / "logs/ssu_log.txt"
                self.finish(client)
                self.assertEqual((work / "sample.txt").read_bytes(), b"original\nedited\n")
                children = Path(f"/proc/{self.daemon}/task/{self.daemon}/children")
                self.wait_for(lambda: any(p.name.startswith("[") for p in self.log.parent.iterdir())
                              and not children.read_text().strip())
                copies = [p for p in self.log.parent.iterdir() if p != self.log]
                self.assertEqual(len(copies), 1)
                self.assertEqual(self.normalize_times(copies[0].name), "[TIME]")
                records = self.log.read_bytes()
                self.assertEqual(copies[0].read_bytes(), records)
                if binary == original:
                    self.assertEqual(records, b"")
                else:
                    lines = self.normalize_times(records.decode()).splitlines()
                    self.assertEqual(len(lines), 5)
                    self.assertEqual(lines[0], f"[TIME] <<Daemon Process Initialized with pid : {self.daemon}>>")
                    self.assertEqual(lines[1], "Initialized with Default Value : 2")
                    self.assertEqual(lines[2], f"[TIME] Requested Process ID : {client.pid}, "
                                     "Requested Filename : sample.txt")
                    self.assertRegex(lines[3], r"^User : .+, UID : \d+, GID : \d+$")
                    self.assertEqual(lines[4], f"[TIME] Finished Process ID : {client.pid}")

    def queue_startup(self, binary, args):
        # The original flushes its startup log only for terminal stdout and
        # cannot traverse the tmp directory it would create with mode 0666.
        with tempfile.TemporaryDirectory(dir=self.root) as directory, self.reap_server():
            work = Path(directory)
            (work / "sample.txt").write_bytes(b"original\n")
            (work / "tmp").mkdir()
            log = work / "ssu_log.txt"
            master, slave = pty.openpty()
            try:
                try:
                    result = subprocess.run([binary, "sample.txt", *args], cwd=work,
                                            env=dict(self.env, LC_ALL="C"), stdin=subprocess.DEVNULL,
                                            stdout=slave, stderr=subprocess.PIPE, timeout=8)
                finally:
                    os.close(slave)
                self.daemon = self.find_test_daemon(work=work, executable=binary)
                self.assertEqual((result.returncode, result.stderr), (0, b""))
                self.assertIsNotNone(self.daemon)
                # The original launcher exits before the daemon is ready.
                self.wait_for(lambda: (work / "tmp/fifo").is_fifo() and log.exists()
                              and log.read_bytes().count(b"\n") >= 2)
                self.assertTrue(select.select([master], [], [], 3)[0])
                output = os.read(master, 4096)
            finally:
                os.close(master)
            records = log.read_bytes()
            header = f"<<Daemon Process Initialized with pid : {self.daemon}>>\n".encode()
            self.assertTrue(records.startswith(header), records)
            return output, records[len(header):]

    def test_queue_size_whitespace_matches_original(self):
        original = self.historical_program(ORIGINAL, "ssu_ofm")
        previous = self.historical_program(PRE_QUEUE_SPACE, "ssu_ofm")
        for args, count in ((["-n", "2 "], 2), (["-n", " \t+001\t\r\n\v\f "], 1),
                            (["-n", "2", "-n", "0\t"], 0),
                            (["-n", "2147483647 ", "-n", "1025"], 1025)):
            with self.subTest(args=args):
                expected = self.queue_startup(original, args)
                self.assertEqual(expected, (b"Daemon Process Initialization\r\n",
                                            f"Initialized with Default Value : {count}\n".encode()))
                self.assertEqual(self.option_diagnostic(previous, ["sample.txt", *args],
                                                        dict(self.env, LC_ALL="C")),
                                 b"Invalid Daemon Option\n: Invalid argument\n")
                self.assertEqual(self.queue_startup(integration.SERVER, args), expected)

    @staticmethod
    def normalize_times(output):
        # The original aliases localtime() storage. Compare ordering separately
        # from timestamp values, which have their own integration assertion.
        return re.sub(r"\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\]", "[TIME]", output)

    def captured(self, binary, options, destination, answer="", env=None):
        command = [binary, "sample.txt", *options]
        kwargs = dict(cwd=self.root, env=env or self.env, input=answer,
                      text=True, stderr=subprocess.PIPE, timeout=15)
        if destination == "pipe":
            result = subprocess.run(command, stdout=subprocess.PIPE, **kwargs)
            output = result.stdout
        else:
            path = self.root / "output.txt"
            with path.open("w") as stream:
                result = subprocess.run(command, stdout=stream, **kwargs)
            output = path.read_text()
        self.assertEqual(result.returncode, 0, output + result.stderr)
        self.assertNotIn("ERROR: AddressSanitizer", result.stderr)
        self.assertNotIn("runtime error:", result.stderr)
        return output

    def test_read_order_matches_original_for_pipe_and_file(self):
        for destination in ("pipe", "file"):
            with self.subTest(destination=destination):
                original = self.captured(self.original_client(), ["-r", "-t"], destination)
                current = self.captured(integration.CLIENT, ["-r", "-t"], destination)
                self.assertTrue(original.startswith("original\n"), original)
                self.assertEqual(self.normalize_times(current), self.normalize_times(original))

    def test_read_failures_match_original(self):
        self.start_server()
        env = dict(self.editing_environment(), LC_ALL="C")
        (self.root / "directory").mkdir()
        (self.root / "dangling").symlink_to("absent")
        private = self.root / "private"
        private.write_text("keep\n")
        private.chmod(0)

        def read(binary, name, mode, options):
            result = subprocess.run([binary, name, mode, *options], cwd=self.root,
                                    env=env, input="no\n", text=True, capture_output=True,
                                    timeout=8)
            return result.returncode, self.normalize_times(result.stdout), result.stderr

        for name in ("absent", "directory", "dangling", "private"):
            for mode in ("-r", "-rw"):
                for options in ((), ("-t", "-s", "-d")):
                    with self.subTest(name=name, mode=mode, options=options):
                        if name == "private" and os.access(private, os.R_OK):
                            self.skipTest("Test user can read a mode 000 file")
                        original = read(self.original_client(), name, mode, options)
                        status, output, error = original
                        if name == "absent":
                            # lstat fails before cat or the confirmation prompt.
                            self.assertEqual((status, output), (1, ""))
                            self.assertIn("lstat() error", error)
                        else:
                            self.assertEqual(status, 0)
                            self.assertTrue(error.startswith("cat: "), error)
                            prompt = f"\nWould you like to modify '{name}'? (yes/no) : "
                            if not options:
                                self.assertEqual(output, prompt if mode == "-rw" else "")
                            elif mode == "-rw":
                                footer = "##[Modification Time]##\nThere was no modification.\n"
                                self.assertTrue(output.endswith(prompt + footer), output)
                        self.assertEqual(read(integration.CLIENT, name, mode, options), original)
        private.chmod(0o600)
        self.assertEqual(private.read_text(), "keep\n")
        self.assertEqual(os.readlink(self.root / "dangling"), "absent")
        self.assertFalse((self.root / "absent").exists())
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def test_read_failure_yes_reaches_fifo_open(self):
        self.start_server()
        env = dict(self.editing_environment(), LC_ALL="C")
        # Make the daemon visible but leave ./tmp/fifo absent in this directory.
        # This isolates the user's decision from the later editing protocol.
        work = self.root / "isolated"
        work.mkdir()
        (work / "dangling").symlink_to("absent")
        results = []
        for binary in (self.original_client(), integration.CLIENT):
            result = subprocess.run([binary, "dangling", "-rw"], cwd=work, env=env,
                                    input="yes\n", text=True, capture_output=True, timeout=8)
            results.append((result.returncode, result.stdout, result.stderr))
        self.assertEqual(results[0][:2], (1, "\nWould you like to modify 'dangling'? (yes/no) : "
                                             "error in fifoopen\n"))
        self.assertIn("cat: ", results[0][2])
        self.assertEqual(results[1], results[0])
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def test_cat_output_failure_matches_original(self):
        # GNU cat also returns 1 when it cannot write its output.
        self.start_server()
        env = dict(self.editing_environment(), LC_ALL="C")
        with open("/dev/full", "wb", buffering=0) as full:
            for mode in ("-r", "-rw"):
                with self.subTest(mode=mode):
                    results = []
                    for binary in (self.original_client(), integration.CLIENT):
                        result = subprocess.run([binary, "sample.txt", mode], cwd=self.root,
                                                env=env, input="no\n", text=True, stdout=full,
                                                stderr=subprocess.PIPE, timeout=8)
                        results.append((result.returncode, result.stderr))
                    self.assertEqual(results[0][0], 0)
                    self.assertIn("cat: ", results[0][1])
                    self.assertEqual(results[1], results[0])
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def test_name_path_and_repeated_options_match_original(self):
        self.start_server()
        name = "한 글" + "x" * 248
        self.assertEqual(len(os.fsencode(name)), 255)
        (self.root / name).write_text("original\n")
        cases = ((name, ("-r", "-s", "-r", "-d", "-t", "-t"), 0),
                 (name, ("-rw", "-d", "-rw", "-t", "-s", "-t"), 0),
                 (name + "y", ("-r",), 1),
                 (integration.sample_path(4095), ("-r",), 0),
                 (integration.sample_path(4096), ("-r",), 1))
        for target, options, status in cases:
            with self.subTest(length=len(os.fsencode(target)), options=options):
                outputs = []
                for binary in (self.original_client(), integration.CLIENT):
                    result = subprocess.run([binary, target, *options], cwd=self.root,
                                            env=dict(self.env, LC_ALL="C"), input="no\n",
                                            text=True, capture_output=True, timeout=12)
                    self.assertEqual(result.returncode, status, result.stderr)
                    if status == 0:
                        self.assertTrue(result.stdout.startswith("original\n"))
                        self.assertEqual(result.stderr, "")
                    else:
                        self.assertEqual(result.stdout, "")
                        self.assertIn("lstat() error", result.stderr)
                    outputs.append((self.normalize_times(result.stdout), result.stderr))
                self.assertEqual(outputs[1], outputs[0])
        self.assertEqual((self.root / name).read_text(), "original\n")
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def test_cancel_order_matches_original_for_pipe_and_file(self):
        self.start_server()
        for destination in ("pipe", "file"):
            with self.subTest(destination=destination):
                original = self.captured(self.original_client(), ["-rw", "-t"], destination, "no\n")
                current = self.captured(integration.CLIENT, ["-rw", "-t"], destination, "no\n")
                self.assertTrue(original.startswith("original\n"), original)
                self.assertEqual(self.normalize_times(current), self.normalize_times(original))

    def terminal_output(self, binary, mode, *, options=("-t",), answer=b"no\n",
                        env=None, on_wait=None, expected_stderr="", before_answer=None):
        master, slave = pty.openpty()
        try:
            process = subprocess.Popen([binary, "sample.txt", mode, *options], cwd=self.root,
                                       env=env or self.env, stdin=slave, stdout=slave,
                                       stderr=subprocess.PIPE, text=True, start_new_session=True)
            self.clients.append(process)
        finally:
            os.close(slave)
        output = b""
        answered = False
        deadline = time.monotonic() + (15 if on_wait else 8)
        try:
            while time.monotonic() < deadline:
                ready, _, _ = select.select([master], [], [], 0.1)
                if not ready:
                    if process.poll() is not None:
                        break
                    continue
                try:
                    chunk = os.read(master, 8192)
                except OSError as error:
                    if error.errno == errno.EIO:
                        break
                    raise
                if not chunk:
                    break
                output += chunk
                if mode == "-rw" and not answered and b"(yes/no) : " in output:
                    if before_answer is not None:
                        before_answer()
                    os.write(master, answer)
                    answered = True
                if on_wait and re.search(rb"Waiting for Token\.\.\.sample\.txt\[[^\r\n]+\]\r?\n", output):
                    on_wait(process.pid)
                    on_wait = None
            if mode == "-rw":
                self.assertTrue(answered, "Confirmation must be visible before typing the answer")
            self.assertIsNone(on_wait, "The queued client did not print its wait message")
            _, stderr = process.communicate(timeout=3)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual(stderr, expected_stderr)
        finally:
            os.close(master)
        return output.decode().replace("\r\n", "\n")

    def cancel_after_change(self, binary, options, *, same_second=False, literal=False):
        self.target.write_text("original\n")
        os.utime(self.target, (946684800, 946684800))
        records = self.log.read_bytes()

        def save_elsewhere():
            self.target.write_text("original\nexternal\n")
            seconds = 946684800 if same_second else 978307200
            os.utime(self.target, (seconds, seconds))

        diagnostic = ""
        if "-d" in options and not same_second and not literal:
            diagnostic = "diff: tempXXXXXX: No such file or directory\n"
        output = self.terminal_output(binary, "-rw", options=options,
                                      env=dict(self.editing_environment(), LC_ALL="C"),
                                      before_answer=save_elsewhere, expected_stderr=diagnostic)
        self.assertEqual(self.target.read_text(), "original\nexternal\n")
        self.assertEqual(self.log.read_bytes(), records)
        self.assertFalse(self.started("edited"))
        self.assertNotIn("Waiting for Token...", output)
        return self.normalize_times(output)

    def test_cancel_after_external_change_matches_original(self):
        self.start_server()
        flags = ("-t", "-s", "-d")
        for count in range(len(flags) + 1):
            for options in combinations(flags, count):
                with self.subTest(options=options):
                    original = self.cancel_after_change(self.original_client(), options)
                    current = self.cancel_after_change(integration.CLIENT, options)
                    self.assertEqual(current, original)
                    self.assertEqual(current.endswith("##[Compare with Previous File]##\n"),
                                     "-d" in options)
                    self.assertFalse(list(self.root.glob("temp??????")))
        # The original change test uses whole seconds, even when size differs.
        original = self.cancel_after_change(self.original_client(), flags, same_second=True)
        current = self.cancel_after_change(integration.CLIENT, flags, same_second=True)
        self.assertEqual(current, original)
        self.assertTrue(current.endswith("There was no modification.\n"))
        self.assertNotIn("##[File Size]##", current)
        self.assertNotIn("##[Compare with Previous File]##", current)

    def test_cancel_after_external_change_redirected_order(self):
        self.start_server()
        env = dict(self.editing_environment(), LC_ALL="C")
        records = self.log.read_bytes()

        def redirected(binary):
            self.target.write_bytes(b"original\n")
            os.utime(self.target, (946684800, 946684800))
            with subprocess.Popen([binary, "sample.txt", "-rw", "-d"], cwd=self.root,
                                  env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, start_new_session=True) as proc:
                try:
                    # The prompt stays buffered on a pipe. After cat starts,
                    # replace the path without altering its open descriptor.
                    self.assertTrue(select.select([proc.stdout], [], [], 8)[0])
                    self.assertEqual(proc.stdout.readline(), b"original\n")
                    replacement = self.root / "replacement"
                    replacement.write_bytes(b"original\nexternal\n")
                    os.utime(replacement, (978307200, 978307200))
                    replacement.replace(self.target)
                    tail, _ = proc.communicate(b"no\n", timeout=8)
                finally:
                    if proc.poll() is None:
                        proc.kill()
                self.assertEqual(proc.returncode, 0, tail)
            self.assertEqual(self.target.read_bytes(), b"original\nexternal\n")
            self.assertEqual(self.log.read_bytes(), records)
            return tail

        prompt = b"\nWould you like to modify 'sample.txt'? (yes/no) : "
        original = redirected(self.original_client())
        self.assertEqual(original, b"diff: tempXXXXXX: No such file or directory\n" +
                         prompt + b"##[Compare with Previous File]##\n")
        self.assertEqual(redirected(self.historical_client(PRE_CANCEL)), prompt)
        self.assertEqual(redirected(integration.CLIENT), original)

    def test_cancel_after_external_change_protects_literal_entry(self):
        self.start_server()
        literal = self.root / "tempXXXXXX"
        other = self.root / "other"
        other.write_text("unrelated\n")
        # Never run the original's unconditional unlink on these entries.
        for kind in ("file", "symlink", "fifo"):
            with self.subTest(kind=kind):
                if kind == "file":
                    literal.write_text("unrelated\n")
                elif kind == "symlink":
                    literal.symlink_to(other)
                else:
                    os.mkfifo(literal)
                before = literal.lstat()
                output = self.cancel_after_change(integration.CLIENT, ("-t", "-s", "-d"),
                                                  literal=True)
                self.assertTrue(output.endswith("After modification : 18(bytes)\n"
                                                "##[Compare with Previous File]##\n"), output)
                self.assertNotIn("unrelated", output)
                self.assertTrue(os.path.samestat(before, literal.lstat()))
                if kind == "file":
                    self.assertEqual(literal.read_text(), "unrelated\n")
                elif kind == "symlink":
                    self.assertEqual(os.readlink(literal), str(other))
                self.assertEqual(other.read_text(), "unrelated\n")
                literal.unlink()

    def test_terminal_read_and_confirmation_match_original(self):
        self.start_server()
        for mode in ("-r", "-rw"):
            with self.subTest(mode=mode):
                original = self.terminal_output(self.original_client(), mode)
                current = self.terminal_output(integration.CLIENT, mode)
                self.assertTrue(original.startswith("##[Modification Time]##\n"), original)
                self.assertEqual(self.normalize_times(current), self.normalize_times(original))

    def test_read_failure_prompt_precedes_terminal_input(self):
        self.target.unlink()
        self.target.symlink_to("absent")
        self.start_server()
        env = dict(self.editing_environment(), LC_ALL="C")
        outputs = [self.terminal_output(binary, "-rw", options=(), env=env,
                                        expected_stderr="cat: sample.txt: No such file or directory\n")
                   for binary in (self.original_client(), integration.CLIENT)]
        self.assertIn("\nWould you like to modify 'sample.txt'? (yes/no) : ", outputs[0])
        self.assertEqual(outputs[1], outputs[0])
        self.assertNotIn("Requested Process ID", self.log.read_text())

    def editing_environment(self):
        # Give the original's first-PID-only lookup this test's real daemon,
        # excluding zombies left by earlier tests; the C source is unchanged.
        bindir = self.root / "lookup"
        bindir.mkdir(exist_ok=True)
        lookup = bindir / "ps"
        lookup.write_text(f"#!/bin/sh\nprintf 'PID TTY TIME CMD\\n{self.daemon} ? 00:00:00 ssu_ofm\\n'\n")
        lookup.chmod(0o755)
        return dict(self.env, PATH=str(bindir) + os.pathsep + self.env["PATH"])

    def test_editor_and_diff_order_match_original_for_pipe_and_file(self):
        self.start_server()
        environment = self.editing_environment()
        # Vim's own file message uses the inherited stdout descriptor. Opening
        # /dev/stdout separately would distort offsets when stdout is a file.
        labels = {"editor": '"sample.txt"', "diff": "1a2\n> edited\n",
                  "time": "Last Modification time of 'sample.txt':",
                  "changed": "There was modification.\n", "size": "##[File Size]##\n",
                  "compare": "##[Compare with Previous File]##\n"}
        for mode in ("-w", "-rw"):
            for destination in ("pipe", "file"):
                with self.subTest(mode=mode, destination=destination):
                    orders = []
                    for binary in (self.original_client(), integration.CLIENT):
                        completed = self.log.read_text().count("Finished Process ID")
                        self.target.write_text("original\n")
                        os.utime(self.target, (946684800, 946684800))
                        with self.request_guard(binary):
                            output = self.captured(binary, [mode, "-t", "-s", "-d"],
                                                   destination, "yes\n", environment)
                        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == completed + 1)
                        self.assertEqual(self.target.read_text(), "original\nedited\n")
                        if binary == integration.CLIENT:
                            # Redirected stdout keeps the wait in the parent's
                            # buffer, after diff and before the final report.
                            self.assertIn("Waiting for Token...sample.txt[TIME]\n"
                                          "##[Modification Time]##\nThere was modification.\n",
                                          self.normalize_times(output))
                        for label in labels.values():
                            self.assertIn(label, output)
                        orders.append(sorted(labels, key=lambda key: output.index(labels[key])))
                    self.assertEqual(orders[0], ["editor", "diff", "time", "changed", "size", "compare"])
                    self.assertEqual(orders[1], orders[0])

    @contextmanager
    def request_guard(self, binary):
        if binary == integration.CLIENT:
            yield
            return
        # The original predates the request mutex. Keep the daemon from
        # discarding its bytes between the FIFO write and SIGUSR1.
        with (self.root / "tmp/fifo").open("rb", buffering=0) as fifo:
            fcntl.flock(fifo, fcntl.LOCK_EX)
            yield

    def test_reporting_option_combinations_match_original(self):
        self.start_server()
        env = self.editing_environment()
        original = self.original_client()
        flags = ("-t", "-s", "-d")
        cases = (("-r", b""), ("-rw", b"no\n"), ("-w", b""), ("-rw", b"yes\n"))

        def run(binary, mode, answer, options):
            self.target.write_text("original\n")
            os.utime(self.target, (946684800, 946684800))
            before = self.log.read_text().count("Finished Process ID")
            edit = mode == "-w" or answer == b"yes\n"
            with self.request_guard(binary):
                output = self.terminal_output(binary, mode, options=options,
                                              answer=answer, env=env)
            if not edit:
                self.assertEqual(self.target.read_text(), "original\n")
                self.assertEqual(self.log.read_text().count("Finished Process ID"), before)
                return self.normalize_times(output)

            self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == before + 1)
            self.assertEqual(self.target.read_text(), "original\nedited\n")
            self.assertFalse(list(self.root.glob("temp??????")))
            # Skip Vim's screen controls when checking the report.
            # Each selected report must occur exactly once, in the original order.
            reports = (("-t", "##[Modification Time]##\nThere was modification.\n"),
                       ("-s", "##[File Size]##\nBefore modification : 9(bytes)\n"
                              "After modification : 16(bytes)\n"),
                       ("-d", "##[Compare with Previous File]##\n1a2\n> edited\n"))
            for flag, report in reports:
                header = report.splitlines()[0]
                count = 2 if flag == "-t" else 1
                self.assertEqual(output.count(header), count if flag in options else 0, output)
            expected = "".join(report for flag, report in reports if flag in options)
            if expected:
                self.assertTrue(output.endswith(expected), output)
            # The time preamble takes three lines. The read, blank line and
            # echoed confirmation in -rw take three more for this fixture.
            lines = (3 if "-t" in options else 0) + (3 if mode == "-rw" else 0)
            prefix = self.normalize_times("".join(output.splitlines(True)[:lines]))
            if binary == integration.CLIENT:
                marker = "Waiting for Token...sample.txt"
                if "-t" in options:
                    marker += "[TIME]"
                normalized = self.normalize_times(output)
                if mode == "-w" or "-t" in options:
                    self.assertTrue(normalized.startswith(prefix + marker + "\n"), output)
                else:
                    # Without -t the -rw wait has no newline. It stays in
                    # stdout until the next report or normal process exit.
                    self.assertTrue(normalized.endswith(marker + expected), output)
            return prefix

        for count in range(len(flags) + 1):
            for options in combinations(flags, count):
                for mode, answer in cases:
                    with self.subTest(mode=mode, answer=answer, options=options):
                        reference = run(original, mode, answer, options)
                        self.assertEqual(run(integration.CLIENT, mode, answer, options), reference)

    def test_saved_edit_after_daemon_exit_matches_original(self):
        results = []
        for binary in (self.original_client(), integration.CLIENT):
            for name in ("started-edited", "gate-edited"):
                (self.root / name).unlink(missing_ok=True)
            self.target.write_text("original\n")
            os.utime(self.target, (946684800, 946684800))
            with self.adopted_server():
                with self.request_guard(binary):
                    client = self.spawn_client("edited", True, "-t", "-s", "-d",
                                               executable=binary, env=self.editing_environment())
                    self.wait_for(lambda: self.started("edited"))
            # The daemon has been killed and reaped before Vim saves.
            self.release("edited")
            stdout, stderr = client.communicate(timeout=12)
            self.assertEqual(self.target.read_text(), "original\nedited\n")
            self.assertFalse(list(self.root.glob("temp??????")))
            self.assertIn("1a2\n> edited\n", stdout)
            _, marker, report = stdout.rpartition("##[Modification Time]##\n")
            self.assertTrue(marker, stdout + stderr)
            results.append((client.returncode, report))
        self.assertEqual(results[0], (0, "There was modification.\n##[File Size]##\n"
                                      "Before modification : 9(bytes)\n"
                                      "After modification : 16(bytes)\n"
                                      "##[Compare with Previous File]##\n"))
        self.assertEqual(results[1], results[0])

    def queued_report(self, binary, mode, label, environment, *, replace=False):
        holder = "noop" if replace else "first"
        for name in ("started-" + holder, "gate-" + holder, "started-" + label):
            (self.root / name).unlink(missing_ok=True)
        self.target.write_text("original\n")
        os.utime(self.target, (946684800, 946684800))
        completed = self.log.read_text().count("Finished Process ID")
        first = self.spawn_client(holder, True)
        self.wait_for(lambda: self.started(holder))

        def release_first(pid):
            request = f"Requested Process ID : {pid}, Requested Filename : sample.txt\n"
            self.wait_for(lambda: request in self.log.read_text())
            self.assertIsNone(first.poll())
            self.assertFalse(self.started(label))
            self.assertEqual(self.target.read_text(), "original\n")
            if replace:
                # Keep a name for the old inode to detect writes through a stale fd.
                os.link(self.target, self.root / "old-file")
                new = self.root / "replacement"
                new.write_text("replacement\n")
                new.replace(self.target)
            self.release(holder)

        with self.request_guard(binary):
            output = self.terminal_output(binary, mode, options=("-t", "-s", "-d"),
                                          answer=b"yes\n", env=dict(environment, CASE_LABEL=label),
                                          on_wait=release_first)
        self.finish(first)
        self.wait_for(lambda: self.log.read_text().count("Finished Process ID") == completed + 2)
        self.assertTrue(self.started(label))
        base = "replacement\n" if replace else "original\nfirst\n"
        self.assertEqual(self.target.read_text(), base + ("" if label == "noop" else "second\n"))
        if replace:
            old = self.root / "old-file"
            self.assertEqual(old.read_text(), "original\n")
            old.unlink()
        self.assertFalse(list(self.root.glob("temp??????")))

        # Compare the full prefix and final report, skipping repeated waits
        # and the terminal control sequences from Vim between them.
        prefix, wait, rest = self.normalize_times(output).partition("Waiting for Token...sample.txt[TIME]\n")
        self.assertTrue(wait, output)
        if mode == "-rw":
            self.assertIn("original\n\nWould you like to modify 'sample.txt'? (yes/no) : yes\n", prefix)
        _, heading, report = rest.rpartition("##[Modification Time]##\n")
        self.assertTrue(heading, output)
        return prefix, report

    def test_pre36_queued_symlink_redirects_edit(self):
        previous = self.historical_client(PRE36)
        self.start_server()
        other = self.root / "other"
        saved = self.root / "before"

        def swap_after_admission(pid):
            self.wait_for(lambda: f"Requested Process ID : {pid}," in self.log.read_text())
            self.assertIsNone(first.poll())
            self.assertFalse(self.started(label))
            self.target.rename(saved)
            self.target.symlink_to(other.name)
            self.release("noop")

        for mode in ("-w", "-rw"):
            with self.subTest(mode=mode):
                label = "before36" + mode
                other.write_bytes(b"other\n")
                (self.root / "started-noop").unlink(missing_ok=True)
                (self.root / "gate-noop").unlink(missing_ok=True)
                first = self.spawn_client("noop", True)
                self.wait_for(lambda: self.started("noop"))
                self.terminal_output(previous, mode, answer=b"yes\n",
                                     env=dict(self.env, CASE_LABEL=label),
                                     on_wait=swap_after_admission)
                self.finish(first)
                self.assertTrue(self.started(label))
                self.assertEqual(self.target.readlink(), Path(other.name))
                self.assertEqual(other.read_text(), f"other\n{label}\n")
                self.assertEqual(saved.read_bytes(), b"original\n")
                saved.replace(self.target)

    def test_existing_symlink_matches_original(self):
        self.start_server()
        environment = self.editing_environment()
        real = self.root / "real"
        self.target.rename(real)
        self.target.symlink_to(real.name)
        link = self.target.lstat()
        for mode in ("-w", "-rw"):
            with self.subTest(mode=mode):
                original = self.queued_report(self.original_client(), mode, "second", environment)
                current = self.queued_report(integration.CLIENT, mode, "second", environment)
                self.assertEqual(current, original)
                # lstat reports the unchanged link even though Vim saved its target.
                self.assertEqual(current[1], "There was no modification.\n")
                self.assertTrue(os.path.samestat(link, self.target.lstat()))
                self.assertEqual(real.read_bytes(), b"original\nfirst\nsecond\n")

    def test_queued_replacement_matches_original(self):
        self.start_server()
        environment = self.editing_environment()
        for mode in ("-w", "-rw"):
            with self.subTest(mode=mode):
                original = self.queued_report(self.original_client(), mode, "second",
                                              environment, replace=True)
                current = self.queued_report(integration.CLIENT, mode, "second",
                                             environment, replace=True)
                self.assertEqual(current, original)
                self.assertEqual(current[1], "There was modification.\n##[File Size]##\n"
                                 "Before modification : 9(bytes)\n"
                                 "After modification : 19(bytes)\n"
                                 "##[Compare with Previous File]##\n1a2\n> second\n")

    def test_queued_edit_report_matches_original(self):
        self.start_server()
        environment = self.editing_environment()
        for mode in ("-w", "-rw"):
            for label, size, diff in (("noop", 15, ""), ("second", 22, "2a3\n> second\n")):
                with self.subTest(mode=mode, editor=label):
                    original = self.queued_report(self.original_client(), mode, label, environment)
                    current = self.queued_report(integration.CLIENT, mode, label, environment)
                    self.assertEqual(current, original)
                    # Time and size refer to the file before waiting. Only
                    # diff uses the copy made after receiving permission.
                    self.assertEqual(current[1], "There was modification.\n##[File Size]##\n"
                                     "Before modification : 9(bytes)\n"
                                     f"After modification : {size}(bytes)\n"
                                     "##[Compare with Previous File]##\n" + diff)


if __name__ == "__main__":
    unittest.main()
