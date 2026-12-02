"""POSIX PTY integration checks. Uses synthetic input; never logs secret values."""
import os
import pty
import select
import signal
import subprocess
import sys
import termios
import time
import unittest

PM, PROBE = sys.argv[1:3]
sys.argv[1:] = []


class TerminalSession:
    def __init__(self, mode):
        self.master, self.slave = pty.openpty()
        self.before = termios.tcgetattr(self.slave)
        self.process = subprocess.Popen(
            [PROBE, mode], stdin=self.slave, stdout=self.slave, stderr=self.slave,
            start_new_session=True,
        )
        self.output = bytearray()

    def read_until(self, marker):
        end = time.monotonic() + 5
        while marker not in self.output:
            if time.monotonic() >= end:
                raise AssertionError("Terminal prompt timed out")
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                self.output.extend(os.read(self.master, 8192))
            elif self.process.poll() is not None:
                raise AssertionError("Process exited before expected prompt")

    def send(self, value):
        view = memoryview(value)
        while view:
            written = os.write(self.master, view)
            view = view[written:]

    def finish(self, expected_status, secret=None, expected_length=None):
        self.read_until(b"valid=")
        code = self.process.wait(timeout=5)
        while select.select([self.master], [], [], 0)[0]:
            self.output.extend(os.read(self.master, 8192))
        if code != expected_status:
            raise AssertionError("Unexpected terminal exit status")
        if f"status={expected_status} valid=1".encode() not in self.output:
            raise AssertionError("Input result or failure cleanup was invalid")
        if termios.tcgetattr(self.slave) != self.before:
            raise AssertionError("Terminal attributes were not restored")
        if secret is not None and secret in self.output:
            raise AssertionError("Synthetic secret appeared in terminal output")
        if expected_length is not None:
            marker = f"length={expected_length}\r\n".encode()
            if marker not in self.output:
                raise AssertionError("Input was truncated or edited incorrectly")

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        os.close(self.master)
        os.close(self.slave)


class TerminalTests(unittest.TestCase):
    def session(self, mode):
        session = TerminalSession(mode)
        self.addCleanup(session.close)
        return session

    def prompt(self, mode, value, status, secret=None, expected_length=None):
        session = self.session(mode)
        session.read_until(b": ")
        self.assertFalse(termios.tcgetattr(session.slave)[3] & termios.ECHO)
        session.send(value)
        session.finish(status, secret, expected_length)
        return session

    def test_help_and_invalid_arguments_do_not_prompt(self):
        result = subprocess.run([PM, "help"], input=b"", capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b"Usage:", result.stdout)
        self.assertEqual(result.stderr, b"")
        result = subprocess.run([PM], input=b"", capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertIn(b"Usage:", result.stderr)
        secret = b"argument-secret-marker"
        result = subprocess.run([PM, "init", "--password", secret.decode()],
                                input=b"", capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2)
        self.assertTrue(secret not in result.stdout + result.stderr,
                        "Invalid argument was echoed")

    def test_vault_command_remains_unavailable(self):
        result = subprocess.run([PM, "init"], input=b"", capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"not implemented", result.stderr)

    def test_redirected_secret_input_is_rejected(self):
        result = subprocess.run([PROBE, "master"], input=b"pipe-secret\n",
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"valid=1", result.stdout)
        self.assertTrue(b"pipe-secret" not in result.stdout + result.stderr)

    def test_secret_prompts_never_echo(self):
        for mode in ("master", "password", "notes"):
            with self.subTest(mode=mode):
                secret = b"synthetic-hidden-input"
                self.prompt(mode, secret + b"\n", 0, secret, len(secret))

    def test_new_master_confirmation(self):
        for matching in (True, False):
            with self.subTest(matching=matching):
                session = self.session("new")
                session.read_until(b"New master password (hidden): ")
                secret = b"synthetic-long-passphrase"
                session.send(secret + b"\n")
                session.read_until(b"Confirm master password (hidden): ")
                confirmation = secret if matching else b"different-long-passphrase"
                session.send(confirmation + b"\n")
                session.finish(0 if matching else 2, secret)
                self.assertTrue(confirmation not in session.output)

    def test_creation_minimum_counts_unicode_scalars(self):
        self.prompt("new", b"short\n", 2, b"short")
        self.prompt("new", ("\U0001f510" * 11).encode() + b"\n", 2)
        session = self.session("new")
        session.read_until(b": ")
        secret = ("\U0001f510" * 12).encode()
        session.send(secret + b"\n")
        session.read_until(b"Confirm master password (hidden): ")
        session.send(secret + b"\n")
        session.finish(0, secret, len(secret))

    def test_field_boundaries_and_overflow_cleanup(self):
        for mode, limit in (("label", 256), ("password", 1024), ("notes", 4096)):
            for extra, status in ((0, 0), (1, 2)):
                with self.subTest(mode=mode, extra=extra):
                    self.prompt(mode, b"a" * (limit + extra) + b"\n", status,
                                expected_length=limit if status == 0 else 0)

    def test_empty_required_and_optional_fields(self):
        self.prompt("password", b"\n", 2)
        self.prompt("label", b"\n", 2)
        self.prompt("notes", b"\n", 0)

    def test_invalid_utf8_and_nul_are_rejected(self):
        for value in (b"\xc0\xaf", b"\xed\xa0\x80", b"\xf4\x90\x80\x80",
                      b"\xf0\x9f", b"a\x00b"):
            self.prompt("password", value + b"\n", 2)

    def test_backspace_and_clear_line(self):
        session = self.session("new")
        session.read_until(b": ")
        session.send(b"discard-this\x15synthetic-passphraseX\x7f\n")
        session.read_until(b"Confirm master password (hidden): ")
        session.send(b"synthetic-passphrase\n")
        session.finish(0, b"synthetic-passphrase", len(b"synthetic-passphrase"))
        self.prompt("label", "\u00e4".encode() + b"\x7f\n", 2)

    def test_terminal_controls_are_escaped(self):
        session = self.prompt("label", b"x\x1b[31m\xe2\x80\xae\n", 0)
        self.assertNotIn(b"\x1b", session.output)
        self.assertNotIn(b"\xe2\x80\xae", session.output)
        self.assertIn(b"\\x1B[31m", session.output)

    def test_cancellation_and_eof_restore_terminal_and_clear_input(self):
        for ending, status in ((b"\x03", 130), (b"\x1a", 130), (b"\x04", 2)):
            self.prompt("master", b"partial-secret" + ending, status, b"partial-secret")

    def test_external_signals_restore_terminal_and_clear_input(self):
        for number in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP,
                       signal.SIGQUIT, signal.SIGTSTP):
            with self.subTest(signal=number):
                session = self.session("master")
                session.read_until(b": ")
                session.send(b"partial-secret")
                session.process.send_signal(number)
                session.finish(130, b"partial-secret")


if __name__ == "__main__":
    unittest.main()
