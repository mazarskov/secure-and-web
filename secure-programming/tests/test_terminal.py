"""POSIX PTY integration checks. Uses synthetic input; never logs secret values."""
from datetime import datetime
import json
import os
from pathlib import Path
import pty
import select
import signal
import stat
import subprocess
import sys
import tempfile
import termios
import time
import unittest

PM, PROBE = sys.argv[1:3]
sys.argv[1:] = []


class TerminalSession:
    def __init__(self, mode, *args, program=PROBE, cwd=None, env=None, screen=False):
        self.master, self.slave = pty.openpty()
        self.before = termios.tcgetattr(self.slave)
        self.process = subprocess.Popen(
            [program, mode, *args], stdin=self.slave,
            stdout=self.slave if program == PROBE or screen else subprocess.PIPE, stderr=self.slave,
            start_new_session=True, cwd=cwd, env=env,
        )
        self.output = bytearray()

    def read_until(self, marker, start=0):
        end = time.monotonic() + 5
        while self.output.find(marker, start) < 0:
            if time.monotonic() >= end:
                raise AssertionError("Terminal prompt timed out")
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if ready:
                self.output.extend(os.read(self.master, 8192))
            elif self.process.poll() is not None:
                raise AssertionError("Process exited before expected prompt")
        return self.output.index(marker, start) + len(marker)

    def send(self, value):
        view = memoryview(value)
        while view:
            written = os.write(self.master, view)
            view = view[written:]

    def finish(self, expected_status, secret=None, expected_length=None):
        self.read_until(b"valid=")
        self.finish_command(expected_status, () if secret is None else (secret,))
        if f"status={expected_status} valid=1".encode() not in self.output:
            raise AssertionError("Input result or failure cleanup was invalid")
        if expected_length is not None:
            marker = f"length={expected_length}\r\n".encode()
            if marker not in self.output:
                raise AssertionError("Input was truncated or edited incorrectly")

    def finish_command(self, expected_status, secrets):
        stdout, _ = self.process.communicate(timeout=5)
        stdout = stdout or b""
        while select.select([self.master], [], [], 0)[0]:
            self.output.extend(os.read(self.master, 8192))
        if self.process.returncode != expected_status:
            raise AssertionError("Unexpected terminal exit status")
        if termios.tcgetattr(self.slave) != self.before:
            raise AssertionError("Terminal attributes were not restored")
        for secret in secrets:
            if secret in self.output or secret in stdout:
                raise AssertionError("Synthetic secret appeared in command output")
        return stdout

    def close(self):
        if self.process.poll() is None:
            self.process.kill()
            self.process.wait(timeout=5)
        if self.process.stdout is not None:
            self.process.stdout.close()
        os.close(self.master)
        os.close(self.slave)


class TerminalTests(unittest.TestCase):
    def session(self, mode, *args, program=PROBE, cwd=None, env=None, screen=False):
        session = TerminalSession(mode, *args, program=program, cwd=cwd, env=env, screen=screen)
        self.addCleanup(session.close)
        return session

    def prompt(self, mode, value, status, secret=None, expected_length=None):
        session = self.session(mode)
        session.read_until(b": ")
        self.assertFalse(termios.tcgetattr(session.slave)[3] & termios.ECHO)
        session.send(value)
        session.finish(status, secret, expected_length)
        return session

    def command(self, directory, args, responses, status=0, secrets=(), env=None):
        session = self.session(*args, program=PM, cwd=directory, env=env)
        for marker, response in responses:
            session.read_until(marker)
            self.assertFalse(termios.tcgetattr(session.slave)[3] & termios.ECHO)
            session.send(response)
        stdout = session.finish_command(status, secrets)
        return stdout, session.output

    def exchange(self, session, responses, start=0):
        for marker, response in responses:
            start = session.read_until(marker, start)
            if response is not None:
                self.assertFalse(termios.tcgetattr(session.slave)[3] & termios.ECHO)
                session.send(response + b"\n")
        return start

    def test_session_reuses_login_and_can_log_out(self):
        master = b"synthetic session master"
        wrong = b"different synthetic master"
        password = b"synthetic session credential"
        menu = b"Choose an option: "
        unlock = b"Master password (hidden): "
        with tempfile.TemporaryDirectory() as directory:
            session = self.session("session", "30", "--create", program=PM, cwd=directory, screen=True)
            start = self.exchange(session, [
                (b"New master password (hidden): ", master),
                (b"Confirm master password (hidden): ", master),
                (menu, b"1"), (b"Vault has no entries.", b"0"),
                (menu, b"2"), (b"Label: ", b"Local entry"),
                (b"Username (optional): ", b""), (b"Password (hidden): ", password),
                (b"URL (optional): ", b""), (b"Notes (optional, hidden): ", b""),
            ])
            self.command(directory, ["add"], [(unlock, master + b"\n"),
                         (b"Label: ", b"Other process" + b"\n"), (b"Username (optional): ", b"\n"),
                         (b"Password (hidden): ", password + b"\n"), (b"URL (optional): ", b"\n"),
                         (b"Notes (optional, hidden): ", b"\n")], secrets=(master, password))
            self.exchange(session, [
                (menu, b"1"), (b"Up/Down to select, Enter to view, 0. Back", b""),
                (menu, b"0"), (b"Up/Down to select, Enter to view, 0. Back", b"0"),
                (menu, b"3"), (menu, b"0"),
                (menu, b"4"), (menu, b"1"), (unlock, wrong),
                (menu, b"1"), (unlock, master), (menu, b"0"),
            ], start)
            session.finish_command(0, (master, wrong, password))
            self.assertIn(b"Vault created.", session.output)
            self.assertIn(b"Other process\r\n", session.output)
            self.assertIn(b"Password: [hidden]", session.output)
            self.assertIn(b"Vault locked\r\n", session.output)
            self.assertIn(b"1. Log in        0. Quit", session.output)
            self.assertIn(b'"event":"record_add"', session.output)
            self.assertEqual(bytes(session.output).count(b"\nMaster password (hidden): "), 2)
            log = Path(directory) / ".pm-vault.pmv.audit.jsonl"
            events = [json.loads(line) for line in log.read_bytes().splitlines()]
            self.assertEqual([entry["status"] for entry in events if entry["event"] == "vault_lock"], [0, 0])

    def test_session_expires_during_edit_and_at_idle_menu(self):
        master = b"synthetic master for session timeout"
        password = b"synthetic discarded password"
        menu = b"Choose an option: "
        with tempfile.TemporaryDirectory() as directory:
            session = self.session("session", "2", "--create", program=PM, cwd=directory, screen=True)
            start = self.exchange(session, [
                (b"New master password (hidden): ", master),
                (b"Confirm master password (hidden): ", master),
                (menu, b"2"), (b"Label: ", b"Abandoned edit"),
                (b"Username (optional): ", b""), (b"Password (hidden): ", password),
                (b"URL (optional): ", b""),
            ])
            start = session.read_until(b"Notes (optional, hidden): ", start)
            start = self.exchange(session, [
                (menu, b"1"), (b"Master password (hidden): ", master), (menu, b"1"),
                (b"Vault has no entries.", b"0"),
            ], start)
            start = session.read_until(menu, start)
            self.exchange(session, [(menu, b"0")], start)
            session.finish_command(0, (master, password))
            self.assertEqual(session.output.count(b"Session expired."), 2)
            self.assertIn(b"Vault has no entries.", session.output)
            log = Path(directory) / ".pm-vault.pmv.audit.jsonl"
            events = [json.loads(line) for line in log.read_bytes().splitlines()]
            self.assertEqual([entry["status"] for entry in events if entry["event"] == "record_add"], [8])
            self.assertEqual([entry["status"] for entry in events if entry["event"] == "vault_lock"], [8, 8])

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses a synthetic X11 clipboard helper")
    def test_session_selects_entries_and_runs_detail_actions(self):
        master = b"synthetic menu master"
        password = b"synthetic menu password"
        unsaved = b"synthetic abandoned password"
        menu = b"Choose an option: "
        picker = b"Up/Down to select, Enter to view, 0. Back"
        with tempfile.TemporaryDirectory() as directory:
            helper = Path(directory) / "xclip"
            helper.write_text("#!/bin/sh\ncat > clipboard\n")
            helper.chmod(0o700)
            env = dict(os.environ, PATH=directory + os.pathsep + os.defpath,
                       DISPLAY=":fixture", TERM="xterm")
            session = self.session("session", "30", "--create", program=PM,
                                   cwd=directory, env=env, screen=True)
            start = session.read_until(b"New master password (hidden): ")
            session.send(b"partial setup\x1b")
            start = self.exchange(session, [
                (menu, b"1"), (b"New master password (hidden): ", master),
                (b"Confirm master password (hidden): ", master),
                (menu, b"2"), (b"Label: ", b"Discarded entry"),
                (b"Username (optional): ", b""),
            ], start)
            start = session.read_until(b"Password (hidden): ", start)
            session.send(unsaved + b"\x1b")
            start = self.exchange(session, [
                (menu, b"2"), (b"Label: ", b"Saved entry"),
                (b"Username (optional): ", b""), (b"Password (hidden): ", b"different credential"),
                (b"URL (optional): ", b""), (b"Notes (optional, hidden): ", b""),
                (menu, b"2"), (b"Label: ", b"Second entry"),
                (b"Username (optional): ", b""), (b"Password (hidden): ", password),
                (b"URL (optional): ", b""), (b"Notes (optional, hidden): ", b""),
                (menu, b"1"),
            ], start)
            start = session.read_until(picker, start)
            session.send(b"\x1b[B\n")
            start = session.read_until(b"> Second entry", start)
            start = session.read_until(b"Label: Second entry", start)
            start = session.read_until(b"Password: [hidden]", start)
            start = self.exchange(session, [
                (menu, b"1"),
                (b"Password copied to the clipboard.", None),
                (menu, b"2"), (b"Username (optional): ", b"Updated username"),
                (b"Password (hidden): ", b""), (b"URL (optional): ", b""),
                (b"Notes (optional, hidden): ", b""),
                (b"Username: Updated username", None),
                (menu, b"3"), (menu, b"0"), (menu, b"3"), (menu, b"1"),
                (b"Entry deleted.", None), (b"> Saved entry", None),
                (picker, None),
            ], start)
            session.send(b"\x1b")
            self.exchange(session, [(menu, b"0")], start)
            session.finish_command(0, (master, password, unsaved, b"partial setup"))
            self.assertIn(b"\x1b[?1049h", session.output)
            self.assertIn(b"\x1b[?1049l", session.output)
            self.assertGreaterEqual(session.output.count(b"\x1b[2J\x1b[H"), 8)
            self.assertEqual((Path(directory) / "clipboard").read_bytes(), password)
            self.assertNotIn(b"3. View entry", session.output)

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

    def test_vault_command_rejects_redirected_passwords(self):
        with tempfile.TemporaryDirectory() as directory:
            secret = b"synthetic password from a pipe\n"
            result = subprocess.run([PM, "init"], input=secret * 2, cwd=directory,
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, b"")
            self.assertTrue(secret.rstrip() not in result.stderr)
            self.assertFalse((Path(directory) / "vault.pmv").exists())

    def test_redirected_secret_input_is_rejected(self):
        result = subprocess.run([PROBE, "master"], input=b"pipe-secret\n",
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1)
        self.assertIn(b"valid=1", result.stdout)
        self.assertTrue(b"pipe-secret" not in result.stdout + result.stderr)

    def test_cli_vault_workflow(self):
        master = b"synthetic master for CLI workflow"
        credential = b"synthetic entry password"
        second = b"another synthetic entry password"
        unlock = (b"Master password (hidden): ", master + b"\n")
        with tempfile.TemporaryDirectory() as directory:
            stdout, _ = self.command(directory, ["init"], [
                (b"New master password (hidden): ", master + b"\n"),
                (b"Confirm master password (hidden): ", master + b"\n"),
            ], secrets=(master,))
            self.assertEqual(stdout, b"Vault created.\n")
            path = Path(directory) / "vault.pmv"
            original = path.read_bytes()
            self.assertEqual(len(original), 97)
            stdout, _ = self.command(directory, ["list"], [unlock], secrets=(master,))
            self.assertEqual(stdout, b"Vault has no entries.\n")

            stdout, stderr = self.command(directory, ["add"], [
                unlock, (b"Label: ", b"Account \xc3\xb5\n"),
                (b"Username (optional): ", b"user\x1b[31m\n"),
                (b"Password (hidden): ", credential + b"\n"),
                (b"URL (optional): ", b"https://example.test\n"),
                (b"Notes (optional, hidden): ", b"note \xe2\x80\xae\n"),
            ], secrets=(master, credential, b"note "))
            self.assertEqual(stdout, b"Entry added.\n")
            self.assertNotIn(b"\x1b", stderr)

            stdout, _ = self.command(directory, ["add", "--vault", str(path)], [
                unlock, (b"Label: ", b"-secondary\n"),
                (b"Username (optional): ", b"\n"),
                (b"Password (hidden): ", second + b"\n"),
                (b"URL (optional): ", b"\n"),
                (b"Notes (optional, hidden): ", b"\n"),
            ], secrets=(master, second))
            self.assertEqual(stdout, b"Entry added.\n")
            current = path.read_bytes()
            self.assertTrue(current != original, "Saving did not change the vault")
            self.assertTrue(all(value not in current for value in (master, credential, second)))

            stdout, _ = self.command(directory, ["list"], [unlock], secrets=(master, credential))
            self.assertEqual(stdout, b"Account \\xC3\\xB5\n-secondary\n")
            stdout, _ = self.command(directory, ["get", "Account \u00f5", "--vault", str(path)],
                                     [unlock], secrets=(master, credential, second))
            self.assertEqual(stdout, b"Label: Account \\xC3\\xB5\nUsername: user\\x1B[31m\n"
                             b"Password: [hidden]\nURL: https://example.test\n"
                             b"Notes: note \\xE2\\x80\\xAE\n")
            stdout, _ = self.command(directory, ["get", "--", "-secondary"], [unlock],
                                     secrets=(master, credential, second))
            self.assertEqual(stdout, b"Label: -secondary\nUsername: \nPassword: [hidden]\n"
                             b"URL: \nNotes: \n")

    def test_cli_vault_rejections_preserve_file(self):
        master = b"synthetic master for rejection tests"
        wrong = b"wrong synthetic master"
        credential = b"synthetic password for rejection tests"
        unlock = (b"Master password (hidden): ", master + b"\n")
        init_prompts = [(b"New master password (hidden): ", master + b"\n"),
                        (b"Confirm master password (hidden): ", master + b"\n")]
        rejection = b"Unable to unlock vault: incorrect master password or invalid vault."
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "custom vault.pmv"
            option = ["--vault", str(path)]
            self.command(directory, ["init", *option], init_prompts, secrets=(master,))
            self.command(directory, ["add", *option], [
                unlock, (b"Label: ", b"Existing\n"),
                (b"Username (optional): ", b"\n"),
                (b"Password (hidden): ", credential + b"\n"),
                (b"URL (optional): ", b"\n"),
                (b"Notes (optional, hidden): ", b"\n"),
            ], secrets=(master, credential))
            original = path.read_bytes()

            stdout, stderr = self.command(directory, ["add", *option],
                                          [(unlock[0], wrong + b"\n")],
                                          status=3, secrets=(wrong, credential))
            self.assertEqual(stdout, b"")
            self.assertIn(rejection, stderr)
            self.assertNotIn(b"Label: ", stderr)

            stdout, stderr = self.command(directory, ["list", *option],
                                          [(unlock[0], b"partial-secret\x03")],
                                          status=130, secrets=(b"partial-secret",))
            self.assertEqual(stdout, b"")
            self.assertIn(b"Operation canceled.", stderr)

            stdout, stderr = self.command(directory, ["add", *option],
                                          [unlock, (b"Label: ", b"Existing\n")],
                                          status=4, secrets=(master, credential))
            self.assertEqual(stdout, b"")
            self.assertIn(b"An entry with that label already exists.", stderr)
            self.assertNotIn(b"Password (hidden): ", stderr)

            stdout, stderr = self.command(directory, ["add", *option], [
                unlock, (b"Label: ", b"Canceled entry\n"),
                (b"Username (optional): ", b"\n"),
                (b"Password (hidden): ", credential + b"\n"),
                (b"URL (optional): ", b"\n"),
                (b"Notes (optional, hidden): ", b"partial note\x03"),
            ], status=130, secrets=(master, credential, b"partial note"))
            self.assertEqual(stdout, b"")
            self.assertIn(b"Operation canceled.", stderr)

            stdout, stderr = self.command(directory, ["get", "existing", *option], [unlock],
                                          status=4, secrets=(master, credential))
            self.assertEqual(stdout, b"")
            self.assertIn(b"Entry not found.", stderr)
            stdout, _ = self.command(directory, ["init", *option], init_prompts,
                                     status=1, secrets=(master,))
            self.assertEqual(stdout, b"")
            self.assertTrue(path.read_bytes() == original, "A rejected command changed the vault")

            tampered = bytearray(original)
            tampered[-1] ^= 0x80
            path.write_bytes(tampered)
            stdout, stderr = self.command(directory, ["list", *option], [unlock], status=3,
                                          secrets=(master, credential))
            self.assertEqual(stdout, b"")
            self.assertIn(rejection, stderr)
            self.assertTrue(path.read_bytes() == tampered, "Unlock changed a tampered vault")

            path.write_bytes(original[:4])
            failed = subprocess.run([PM, "list", *option], input=b"", capture_output=True, timeout=5)
            self.assertEqual(failed.returncode, 3)
            self.assertEqual(failed.stdout, b"")
            self.assertEqual(failed.stderr.rstrip(), rejection)

    def test_update_and_delete(self):
        master = b"synthetic master for record changes"
        password = b"synthetic password for record changes"
        replacement = b"synthetic replacement entry password"
        unlock = (b"Master password (hidden): ", master + b"\n")
        username_prompt = b"Username (optional): "
        password_prompt = b"Password (hidden): "
        url_prompt = b"URL (optional): "
        notes_prompt = b"Notes (optional, hidden): "
        secrets = (master, password, replacement)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault.pmv"
            self.command(directory, ["init"], [
                (b"New master password (hidden): ", master + b"\n"),
                (b"Confirm master password (hidden): ", master + b"\n"),
            ], secrets=secrets)
            for label in (b"Target", b"-survivor"):
                self.command(directory, ["add"], [
                    unlock, (b"Label: ", label + b"\n"),
                    (username_prompt, b"old username\n"), (password_prompt, password + b"\n"),
                    (url_prompt, b"https://example.test\n"), (notes_prompt, b"\n"),
                ], secrets=secrets)
            original = path.read_bytes()

            for action in ("update", "delete"):
                with self.subTest(action=action):
                    stdout, stderr = self.command(directory, [action, "Target"],
                        [(unlock[0], b"wrong password\n")], status=3, secrets=secrets)
                    self.assertEqual(stdout, b"")
                    self.assertIn(b"incorrect master password or invalid vault.", stderr)
                    stdout, stderr = self.command(directory, [action, "target"], [unlock],
                                                  status=4, secrets=secrets)
                    self.assertEqual(stdout, b"")
                    self.assertIn(b"Entry not found.", stderr)
                    self.assertNotIn(username_prompt, stderr)
                    self.assertTrue(path.read_bytes() == original, "Rejected edit changed the vault")

            stdout, stderr = self.command(directory, ["update", "Target"], [
                unlock, (username_prompt, b"abandoned\n"),
                (password_prompt, replacement + b"\n"), (url_prompt, b"\x03"),
            ], status=130, secrets=secrets)
            self.assertEqual(stdout, b"")
            self.assertIn(b"Operation canceled.", stderr)
            self.assertTrue(path.read_bytes() == original, "Canceled edit changed the vault")

            stdout, _ = self.command(directory, ["update", "--vault", str(path), "Target"], [
                unlock, (username_prompt, b"new username\n"),
                (password_prompt, b"\n"), (url_prompt, b"\n"), (notes_prompt, b"new notes\n"),
            ], secrets=secrets)
            self.assertEqual(stdout, b"Entry updated.\n")
            stdout, _ = self.command(directory, ["get", "Target"], [unlock], secrets=secrets)
            self.assertEqual(stdout, b"Label: Target\nUsername: new username\n"
                             b"Password: [hidden]\nURL: \nNotes: new notes\n")
            stdout, _ = self.command(directory, ["list"], [unlock], secrets=secrets)
            self.assertEqual(stdout, b"Target\n-survivor\n")

            stdout, _ = self.command(directory, ["delete", "Target"], [unlock], secrets=secrets)
            self.assertEqual(stdout, b"Entry deleted.\n")
            stdout, _ = self.command(directory, ["list"], [unlock], secrets=secrets)
            self.assertEqual(stdout, b"-survivor\n")
            self.command(directory, ["get", "Target"], [unlock], status=4, secrets=secrets)
            self.command(directory, ["delete", "--", "-survivor"], [unlock], secrets=secrets)
            stdout, _ = self.command(directory, ["list"], [unlock], secrets=secrets)
            self.assertEqual(stdout, b"Vault has no entries.\n")

            log = path.with_name(".pm-vault.pmv.audit.jsonl")
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            raw_log = log.read_bytes()
            for value in secrets + (b"Target", b"target", b"-survivor", b"old username",
                                    b"new username", b"https://example.test", b"new notes",
                                    b"abandoned", b"wrong password", os.fsencode(path)):
                self.assertNotIn(value, raw_log)
            events = []
            for line in raw_log.splitlines():
                event = json.loads(line)
                self.assertEqual(set(event), {"timestamp", "event", "outcome", "status"})
                datetime.strptime(event["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
                events.append((event["event"], event["outcome"], event["status"]))
            self.assertCountEqual(events, [
                ("vault_create", "success", 0),
                *[("vault_unlock", "success", 0)] * 13,
                *[("vault_unlock", "failure", 3)] * 2,
                *[("record_add", "success", 0)] * 2,
                ("record_update", "failure", 4),
                ("record_update", "canceled", 130),
                ("record_update", "success", 0),
                ("record_delete", "failure", 4),
                *[("record_delete", "success", 0)] * 2,
            ])

    @unittest.skipUnless(sys.platform.startswith("linux"), "uses a synthetic X11 clipboard helper")
    def test_copy_password_requires_unlock_and_keeps_secret_off_terminal(self):
        master = b"synthetic master for clipboard copy"
        password = b"  synthetic UTF-8 \xc3\xb5 clipboard value  "
        unlock = b"Master password (hidden): "
        with tempfile.TemporaryDirectory() as directory:
            clipboard = Path(directory) / "clipboard"
            helper = Path(directory) / "xclip"
            helper.write_text("#!/bin/sh\ncat > clipboard\ncat clipboard\n")
            helper.chmod(0o700)
            env = dict(os.environ, PATH=directory + os.pathsep + os.defpath, DISPLAY=":fixture")
            self.command(directory, ["init"], [
                (b"New master password (hidden): ", master + b"\n"),
                (b"Confirm master password (hidden): ", master + b"\n"),
            ], secrets=(master,))
            self.command(directory, ["add"], [
                (unlock, master + b"\n"), (b"Label: ", b"Clipboard Label\n"),
                (b"Username (optional): ", b"\n"), (b"Password (hidden): ", password + b"\n"),
                (b"URL (optional): ", b"\n"), (b"Notes (optional, hidden): ", b"\n"),
            ], secrets=(master, password))

            self.command(directory, ["copy", "Clipboard Label"], [(unlock, b"wrong\n")],
                         status=3, env=env)
            self.command(directory, ["copy", "Missing"], [(unlock, master + b"\n")],
                         status=4, secrets=(master, password), env=env)
            self.assertFalse(clipboard.exists())
            stdout, _ = self.command(directory, ["copy", "Clipboard Label"],
                                     [(unlock, master + b"\n")], secrets=(master, password), env=env)
            self.assertEqual(stdout, b"Password copied to the clipboard.\n")
            self.assertEqual(clipboard.read_bytes(), password)

            env.pop("DISPLAY")
            stdout, stderr = self.command(directory, ["copy", "Clipboard Label"],
                                          [(unlock, master + b"\n")], status=7,
                                          secrets=(master, password), env=env)
            self.assertEqual(stdout, b"")
            self.assertIn(b"Unable to copy the password.", stderr)
            log = (Path(directory) / ".pm-vault.pmv.audit.jsonl").read_bytes()
            for value in (master, password, b"Clipboard Label"):
                self.assertNotIn(value, log)
            copies = [event for event in map(json.loads, log.splitlines())
                      if event["event"] == "password_copy"]
            self.assertEqual([(event["outcome"], event["status"]) for event in copies],
                             [("failure", 4), ("success", 0), ("failure", 7)])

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
                session.finish(0 if matching else 6, secret)
                self.assertTrue(confirmation not in session.output)

    def test_creation_minimum_counts_unicode_scalars(self):
        self.prompt("new", b"short\n", 5, b"short")
        self.prompt("new", ("\U0001f510" * 11).encode() + b"\n", 5)
        session = self.session("new")
        session.read_until(b": ")
        secret = ("\U0001f510" * 12).encode()
        session.send(secret + b"\n")
        session.read_until(b"Confirm master password (hidden): ")
        session.send(secret + b"\n")
        session.finish(0, secret, len(secret))

    def test_init_validation_message_and_audit(self):
        master = b"synthetic-long-passphrase"
        short = b"short-only"
        different = b"different-long-passphrase"
        start = b"New master password (hidden): "
        confirm = b"Confirm master password (hidden): "
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "vault.pmv"
            _, stderr = self.command(directory, ["init"], [(start, short + b"\n")],
                                     status=2, secrets=(short,))
            self.assertIn(b"Master password must be at least 12 characters.", stderr)
            self.assertNotIn(confirm, stderr)
            _, stderr = self.command(directory, ["init"],
                                     [(start, master + b"\n"), (confirm, different + b"\n")],
                                     status=2, secrets=(master, different))
            self.assertIn(b"Master password confirmation did not match.", stderr)
            self.assertFalse(path.exists())
            log = path.with_name(".pm-vault.pmv.audit.jsonl")
            data = log.read_bytes()
            for secret in (short, master, different):
                self.assertNotIn(secret, data)
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            events = [json.loads(line) for line in data.splitlines()]
            self.assertEqual([(event["event"], event["outcome"], event["status"])
                              for event in events],
                             [("vault_create", "failure", 5), ("vault_create", "failure", 6)])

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
