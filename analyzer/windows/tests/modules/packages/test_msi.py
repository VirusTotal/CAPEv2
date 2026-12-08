"""Tests for the Windows MSI analysis package and msiserver pre-injection."""

import ctypes
import os
import subprocess
import tempfile
import unittest
from unittest.mock import MagicMock, patch

if not hasattr(ctypes, "WINFUNCTYPE"):
    ctypes.WINFUNCTYPE = ctypes.CFUNCTYPE
if not hasattr(ctypes, "windll"):
    ctypes.windll = MagicMock()
    ctypes.windll.ntdll.NtQueryInformationProcess.return_value = 0
os.environ.setdefault("SystemDrive", "C:")
os.environ.setdefault("TMP", "/tmp")

from lib.common import abstracts as abstracts_mod
from modules.packages import archive as archive_mod
from modules.packages import msi as msi_mod


class TestMsiPackage(unittest.TestCase):
    def test_start_prestarts_injects_msiserver_and_disables_parent_spoofing(self):
        cfg = MagicMock()
        pkg = msi_mod.Msi(options={}, config=cfg)
        servproc = MagicMock()
        servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        servproc.inject.return_value = True
        run_result = subprocess.CompletedProcess(["net", "start", "msiserver"], 0, stdout="", stderr="")

        with (
            patch.object(msi_mod, "check_file_extension", return_value=r"C:\Temp\sample.msi"),
            patch.object(pkg, "get_path", return_value=r"C:\Windows\system32\msiexec.exe"),
            patch.object(pkg, "execute", return_value=1580) as mock_execute,
            patch.object(abstracts_mod.subprocess, "run", return_value=run_result) as mock_run,
            patch.object(abstracts_mod, "pid_from_service_name", return_value=2416) as mock_pid_lookup,
            patch.object(abstracts_mod, "Process", return_value=servproc) as mock_process_cls,
            patch.object(abstracts_mod, "KERNEL32") as mock_k32,
        ):
            pid = pkg.start(r"C:\Temp\sample.msi")

        self.assertEqual(pid, 1580)
        self.assertEqual(pkg.critical_pids, [2416])
        mock_run.assert_called_once()
        self.assertEqual(mock_run.call_args[0][0], ["net", "start", "msiserver"])
        self.assertEqual(mock_run.call_args[1]["timeout"], 30)
        self.assertTrue(mock_run.call_args[1]["capture_output"])
        mock_pid_lookup.assert_called_once_with("msiserver")
        mock_process_cls.assert_called_once_with(options={}, config=cfg, pid=2416)
        servproc.inject.assert_called_once_with(
            interest=r"C:\Windows\System32\msiexec.exe",
            nosleepskip=True,
            count_process=False,
        )
        mock_k32.Sleep.assert_called_once_with(500)
        servproc.close.assert_called_once()
        mock_execute.assert_called_once_with(
            r"C:\Windows\system32\msiexec.exe",
            '/I "C:\\Temp\\sample.msi" /qb ACCEPTEULA=1 LicenseAccepted=1',
            r"C:\Temp\sample.msi",
            spoof_parent=False,
        )

    def test_prepare_msiserver_boolean_and_string_options(self):
        cases = [
            ({"free": True}, True),
            ({"free": "1"}, True),
            ({"free": "true"}, True),
            ({"free": "yes"}, True),
            ({"kernel_analysis": "1"}, True),
            ({"free": "0"}, False),
            ({"free": "false"}, False),
            ({"free": "no"}, False),
            ({"kernel_analysis": "0"}, False),
            ({"free": "0", "kernel_analysis": "false"}, False),
        ]
        for opts, should_skip in cases:
            with self.subTest(options=opts, should_skip=should_skip):
                pkg = msi_mod.Msi(options=opts, config=MagicMock())
                servproc = MagicMock()
                servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
                servproc.inject.return_value = True
                run_result = subprocess.CompletedProcess(["net", "start", "msiserver"], 0, stdout="", stderr="")
                with (
                    patch.object(abstracts_mod.subprocess, "run", return_value=run_result) as mock_run,
                    patch.object(abstracts_mod, "pid_from_service_name", return_value=2416),
                    patch.object(abstracts_mod, "Process", return_value=servproc),
                    patch.object(abstracts_mod, "KERNEL32"),
                ):
                    result = pkg.prepare_msiserver()
                if should_skip:
                    self.assertIsNone(result)
                    mock_run.assert_not_called()
                    servproc.inject.assert_not_called()
                else:
                    self.assertEqual(result, 2416)
                    mock_run.assert_called_once()
                    servproc.inject.assert_called_once()

    def test_prepare_msiserver_already_running_rc2_and_dedup_on_repeat(self):
        pkg = msi_mod.Msi(options={}, config=MagicMock())
        servproc = MagicMock()
        servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
        servproc.inject.return_value = True
        rc2 = subprocess.CompletedProcess(["net", "start", "msiserver"], 2, stdout="", stderr="already started")

        with (
            patch.object(abstracts_mod.subprocess, "run", return_value=rc2),
            patch.object(abstracts_mod, "pid_from_service_name", return_value=2416),
            patch.object(abstracts_mod, "Process", return_value=servproc),
            patch.object(abstracts_mod, "KERNEL32") as mock_k32,
        ):
            self.assertEqual(pkg.prepare_msiserver(), 2416)
            # Second call for the same running PID skips duplicate injection.
            self.assertEqual(pkg.prepare_msiserver(), 2416)

        servproc.inject.assert_called_once()
        mock_k32.Sleep.assert_called_once_with(500)
        self.assertEqual(pkg.critical_pids, [2416])

    def test_prepare_msiserver_fails_open_on_errors_and_closes_handle(self):
        cases = [
            ("start_oserror", OSError("net missing"), 0, None, None),
            ("start_timeout", subprocess.TimeoutExpired(["net", "start", "msiserver"], 30), 0, None, None),
            ("no_pid_rc5", subprocess.CompletedProcess(["net"], 5, "", "Access is denied"), 0, None, None),
            ("lookup_exception", subprocess.CompletedProcess(["net"], 0, "", ""), RuntimeError("scm error"), None, None),
            ("inject_false", subprocess.CompletedProcess(["net"], 0, "", ""), 2416, False, None),
            ("inject_exception", subprocess.CompletedProcess(["net"], 0, "", ""), 2416, None, RuntimeError("inject boom")),
        ]
        for label, run_effect, pid_effect, inject_return, inject_exc in cases:
            with self.subTest(case=label):
                pkg = msi_mod.Msi(options={}, config=MagicMock())
                servproc = MagicMock()
                servproc.get_filepath.return_value = r"C:\Windows\System32\msiexec.exe"
                if inject_exc is not None:
                    servproc.inject.side_effect = inject_exc
                else:
                    servproc.inject.return_value = inject_return

                run_patch = (
                    patch.object(abstracts_mod.subprocess, "run", side_effect=run_effect)
                    if isinstance(run_effect, BaseException)
                    else patch.object(abstracts_mod.subprocess, "run", return_value=run_effect)
                )
                pid_patch = (
                    patch.object(abstracts_mod, "pid_from_service_name", side_effect=pid_effect)
                    if isinstance(pid_effect, BaseException)
                    else patch.object(abstracts_mod, "pid_from_service_name", return_value=pid_effect)
                )
                with (
                    run_patch,
                    pid_patch,
                    patch.object(abstracts_mod, "Process", return_value=servproc),
                    patch.object(abstracts_mod, "KERNEL32") as mock_k32,
                ):
                    self.assertIsNone(pkg.prepare_msiserver())

                self.assertEqual(pkg.critical_pids, [])
                mock_k32.Sleep.assert_not_called()
                if isinstance(pid_effect, int) and pid_effect:
                    servproc.close.assert_called_once()
                else:
                    servproc.close.assert_not_called()

    def test_archive_msi_member_preinjects_msiserver_and_forwards_spoof_parent(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            msi_file = os.path.join(tmpdir, "payload.msi")
            with open(msi_file, "wb") as fh:
                fh.write(b"msi")

            pkg = archive_mod.Archive(options={}, config=MagicMock())
            with (
                patch.object(pkg, "prepare_msiserver", return_value=2416) as mock_prep,
                patch.object(pkg, "get_path", return_value=r"C:\Windows\system32\msiexec.exe"),
                patch.object(abstracts_mod.Package, "execute", return_value=1580) as mock_super_exec,
            ):
                pid = pkg.execute_interesting_file(tmpdir, "payload.msi", msi_file)

            self.assertEqual(pid, 1580)
            mock_prep.assert_called_once()
            mock_super_exec.assert_called_once_with(
                r"C:\Windows\system32\msiexec.exe",
                f'/I "{msi_file}"',
                msi_file,
                spoof_parent=False,
            )
