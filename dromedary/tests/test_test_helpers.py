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

"""Tests for the helpers and servers used by the test suite itself."""

import os
import socket
from http.client import HTTPConnection

from dromedary import tests
from dromedary.webdav.tests import dav_server


class TestAssertListRaises(tests.TestCase):
    def test_not_raised_with_tuple(self) -> None:
        with self.assertRaises(AssertionError) as cm:
            self.assertListRaises((KeyError, ValueError), list)
        self.assertEqual(f"{(KeyError, ValueError)!r} not raised", str(cm.exception))


class TestStubSFTP(tests.TestCaseInTempDir):
    def setUp(self) -> None:
        super().setUp()
        self.requireFeature(tests.paramiko)

    def test_handle_chattr(self) -> None:
        import paramiko

        from dromedary.tests import stub_sftp

        self.build_tree(["a"])
        handle = stub_sftp.StubSFTPHandle()
        handle.filename = "a"
        attr = paramiko.SFTPAttributes()
        attr.st_size = 3
        attr._flags = attr.FLAG_SIZE  # type: ignore[attr-defined]
        self.assertEqual(0, handle.chattr(attr))
        self.assertEqual(3, os.path.getsize("a"))

    def test_socket_delay_dup(self) -> None:
        from dromedary.tests import stub_sftp

        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.addCleanup(right.close)
        delay = stub_sftp.SocketDelay(left, 0.5, bandwidth=2.0, really_sleep=False)
        dup = delay.dup()
        self.addCleanup(dup.sock.close)
        self.assertEqual(0.5, dup.latency)
        self.assertEqual(delay.time_per_byte, dup.time_per_byte)
        self.assertIs(False, dup.really_sleep)


class TestDAVServer(tests.TestCaseInTempDir):
    def test_put_chunked(self) -> None:
        server = dav_server.DAVServer()
        self.start_server(server)
        conn = HTTPConnection(server.host, server.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("PUT", "/a", body=iter([b"foo", b"bar"]), encode_chunked=True)
        self.assertEqual(201, conn.getresponse().status)
        with open("a", "rb") as f:
            self.assertEqual(b"foobar", f.read())
