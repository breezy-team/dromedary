# Copyright (C) 2026 Jelmer Vernooĳ <jelmer@jelmer.uk>
#
# This program is free software; you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation; either version 2 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1301 USA

"""Tests for errors raised by the Rust SSH and SFTP layers."""

import os
import socket
import sys
import tempfile
import unittest
from typing import TYPE_CHECKING
from unittest import mock

from dromedary import ssh
from dromedary import tests as features
from dromedary._transport_rs import sftp as _sftp_rs
from dromedary._transport_rs import ssh as _ssh_rs
from dromedary.errors import SocketConnectionError, TransportError

if TYPE_CHECKING:
    from dromedary.tests import stub_sftp


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class TestConnectionErrors(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "spawn_sftp returns an fd")
    def test_loopback_refused(self) -> None:
        port = closed_port()
        with self.assertRaises(SocketConnectionError) as cm:
            _ssh_rs.LoopbackVendor().spawn_sftp("127.0.0.1", port)
        self.assertEqual(f":{port}", cm.exception.port)

    @unittest.skipIf(sys.platform == "win32", "spawn_sftp returns an fd")
    def test_subprocess_spawn_failure(self) -> None:
        vendor = _ssh_rs.OpenSSHSubprocessVendor()
        with tempfile.TemporaryDirectory() as d:
            vendor.executable_path = os.path.join(d, "no-such-ssh")
            with self.assertRaises(SocketConnectionError) as cm:
                vendor.spawn_sftp(None, "example.com", 2222)
        self.assertEqual(":2222", cm.exception.port)

    @unittest.skipIf(sys.platform == "win32", "spawn_sftp returns an fd")
    def test_subprocess_spawn_failure_without_port(self) -> None:
        vendor = _ssh_rs.OpenSSHSubprocessVendor()
        with tempfile.TemporaryDirectory() as d:
            vendor.executable_path = os.path.join(d, "no-such-ssh")
            with self.assertRaises(SocketConnectionError) as cm:
                vendor.spawn_sftp(None, "example.com")
        self.assertEqual("", cm.exception.port)

    def test_subprocess_connect_ssh_names_command(self) -> None:
        vendor = _ssh_rs.OpenSSHSubprocessVendor()
        with tempfile.TemporaryDirectory() as d:
            vendor.executable_path = os.path.join(d, "no-such-ssh")
            with self.assertRaises(SocketConnectionError) as cm:
                vendor.connect_ssh(None, "example.com", ["my brz", "serve"], 2222)
        self.assertTrue(
            str(cm.exception).startswith(
                "Unable to invoke remote bzr (ran ''my brz' serve') on example.com:2222"
            ),
            str(cm.exception),
        )

    @unittest.skipIf(sys.platform == "win32", "SFTPClient takes an fd")
    def test_sftp_peer_gone(self) -> None:
        ours, theirs = socket.socketpair()
        theirs.close()
        with self.assertRaises(SocketConnectionError) as cm:
            _sftp_rs.SFTPClient(ours.detach(), "example.com", 2222)
        self.assertEqual("example.com", cm.exception.host)
        self.assertEqual(":2222", cm.exception.port)


class TestRusshHostKeys(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = tmp.name
        patcher = mock.patch.dict(
            os.environ,
            {
                "HOME": self.home,
                "XDG_CONFIG_HOME": os.path.join(self.home, ".config"),
                "SSH_AUTH_SOCK": "",
            },
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    @unittest.skipIf(sys.platform == "win32", "known_hosts lives elsewhere")
    def test_unreadable_known_hosts(self) -> None:
        # A directory can't be read as a file.
        os.makedirs(os.path.join(self.home, ".ssh", "known_hosts"))
        with self.assertRaises(TransportError) as cm:
            _ssh_rs.RusshVendor().connect_ssh(
                "alice", None, "127.0.0.1", ["true"], port=closed_port()
            )
        known_hosts = os.path.join(self.home, ".ssh", "known_hosts")
        self.assertEqual("Unable to verify host key for 127.0.0.1", cm.exception.msg)
        self.assertEqual(
            f"unable to read {known_hosts}: Is a directory (os error 21)",
            cm.exception.orig_error,
        )

    def start_sftp_server(self) -> "stub_sftp.SFTPFullAbsoluteServer":
        if not features.paramiko.available():
            self.skipTest("paramiko is not available")
        from dromedary.tests import stub_sftp

        cwd = os.getcwd()
        os.chdir(self.home)
        self.addCleanup(os.chdir, cwd)
        server = stub_sftp.SFTPFullAbsoluteServer()
        server.start_server()
        self.addCleanup(server.stop_server)
        return server

    def test_new_host_key_is_logged(self) -> None:
        server = self.start_sftp_server()
        with self.assertLogs("dromedary.ssh.russh_vendor", "WARNING") as cm:
            client = _ssh_rs.RusshVendor().connect_sftp(
                "foo", "bar", server.host, port=server.port
            )
        client.close()
        host_key = server.get_host_key()
        assert host_key is not None
        fingerprint = host_key.fingerprint
        self.assertEqual(
            [
                "WARNING:dromedary.ssh.russh_vendor:"
                f"Adding ssh-rsa host key for 127.0.0.1: {fingerprint}"
            ],
            cm.output,
        )

    @unittest.skipIf(
        sys.platform == "win32" or os.geteuid() == 0,
        "needs directory permissions to apply",
    )
    def test_unsaved_host_key_is_logged(self) -> None:
        server = self.start_sftp_server()
        config_dir = os.path.join(self.home, ".config", "breezy")
        os.makedirs(config_dir)
        os.chmod(config_dir, 0o500)
        self.addCleanup(os.chmod, config_dir, 0o700)
        host_keys = os.path.join(config_dir, "ssh_host_keys")
        with self.assertLogs("dromedary.ssh.russh_vendor", "WARNING") as cm:
            client = _ssh_rs.RusshVendor().connect_sftp(
                "foo", "bar", server.host, port=server.port
            )
        client.close()
        host_key = server.get_host_key()
        assert host_key is not None
        fingerprint = host_key.fingerprint
        self.assertEqual(
            [
                "WARNING:dromedary.ssh.russh_vendor:"
                f"Adding ssh-rsa host key for 127.0.0.1: {fingerprint}",
                "WARNING:dromedary.ssh.russh_vendor:"
                f"Unable to save host key for 127.0.0.1 to {host_keys}: "
                "Permission denied (os error 13)",
            ],
            cm.output,
        )


class TestAuthenticationFailureHints(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        # Isolate the hook callback list for the duration of the test.
        self._saved = list(ssh.hooks["authentication_failure_hint"]._callbacks)
        ssh.hooks["authentication_failure_hint"]._callbacks = []
        self.addCleanup(self._restore)

    def _restore(self) -> None:
        ssh.hooks["authentication_failure_hint"]._callbacks = self._saved

    def test_no_hooks(self) -> None:
        self.assertEqual("", ssh._authentication_failure_hints("example.com"))

    def test_combines_hints_for_host(self) -> None:
        for callback, name in [
            (lambda host: "First hint for " + host, "first"),
            (lambda host: None, "skip"),
            (lambda host: "Second hint for " + host, "second"),
        ]:
            ssh.hooks.install_named_hook("authentication_failure_hint", callback, name)
        self.assertEqual(
            "\nFirst hint for example.com\nSecond hint for example.com",
            ssh._authentication_failure_hints("example.com"),
        )
