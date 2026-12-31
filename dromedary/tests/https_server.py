# Copyright (C) 2007-2011 Canonical Ltd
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

"""HTTPS test server, available when ssl python module is available."""

import errno
import socket
import socketserver
import ssl
import sys
from http.server import BaseHTTPRequestHandler
from typing import TYPE_CHECKING, Any, cast

from . import http_server, ssl_certs, test_server

# Errors seen when the client has already disconnected by the time the server
# wraps or handshakes the socket.
_PEER_GONE_ERRNOS = (errno.ENOTCONN, errno.ECONNRESET)


if TYPE_CHECKING:
    _TCPServerMixinBase = test_server.TestingTCPServerMixin
else:
    _TCPServerMixinBase = object


def _wrap_socket_peer_gone_errnos() -> tuple[int, ...]:
    # macOS reports EINVAL rather than ENOTCONN from getpeername() on a reset
    # connection, which ssl.SSLSocket._create() does not tolerate
    # (https://bugs.python.org/issue13721).
    if sys.platform == "darwin":
        return (*_PEER_GONE_ERRNOS, errno.EINVAL)
    return _PEER_GONE_ERRNOS


class TestingHTTPSServerMixin(_TCPServerMixinBase):
    def __init__(self, key_file: str, cert_file: str) -> None:
        self.key_file = key_file
        self.cert_file = cert_file

    def _create_ssl_context(self) -> ssl.SSLContext:
        ssl_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        if self.cert_file:
            ssl_context.load_cert_chain(self.cert_file, self.key_file)
        return ssl_context

    def _get_ssl_request(
        self, sock: socket.socket, addr: object
    ) -> tuple[ssl.SSLSocket, Any]:
        """Wrap the socket with SSL."""
        ssl_context = self._create_ssl_context()
        ssl_sock = ssl_context.wrap_socket(
            sock=sock, server_side=True, do_handshake_on_connect=False
        )
        return ssl_sock, addr

    def get_request(self) -> tuple[ssl.SSLSocket, Any]:
        wrap_errnos = _wrap_socket_peer_gone_errnos()
        ssl_context = self._create_ssl_context()
        while True:
            sock, addr = super().get_request()
            try:
                ssl_sock = ssl_context.wrap_socket(
                    sock=sock, server_side=True, do_handshake_on_connect=False
                )
            except OSError as e:
                if e.errno not in wrap_errnos:
                    raise
            else:
                return ssl_sock, addr
            if self.clients and self.clients[-1][0] is sock:
                self.clients.pop()
            sock.close()

    def verify_request(
        self, request: test_server._Request, client_address: object
    ) -> bool:
        """Verify the request.

        Return True if we should proceed with this request, False if we should
        not even touch a single byte in the socket !
        """
        serving = test_server.TestingTCPServerMixin.verify_request(
            self, request, client_address
        )
        if serving:
            try:
                cast("ssl.SSLSocket", request).do_handshake()
            except ssl.SSLError:
                # FIXME: We proabaly want more tests to capture which ssl
                # errors are worth reporting but mostly our tests want an https
                # server that works -- vila 2012-01-19
                return False
            except OSError as e:
                if e.errno not in _PEER_GONE_ERRNOS:
                    raise
                return False
        return serving

    def ignored_exceptions_during_shutdown(self, e: BaseException) -> bool:
        base = test_server.TestingTCPServerMixin
        return base.ignored_exceptions_during_shutdown(self, e)


class TestingHTTPSServer(TestingHTTPSServerMixin, http_server.TestingHTTPServer):
    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[socketserver.BaseRequestHandler],
        test_case_server: http_server.HttpServer,
        key_file: str,
        cert_file: str,
    ) -> None:
        TestingHTTPSServerMixin.__init__(self, key_file, cert_file)
        http_server.TestingHTTPServer.__init__(
            self, server_address, request_handler_class, test_case_server
        )


class TestingThreadingHTTPSServer(
    TestingHTTPSServerMixin, http_server.TestingThreadingHTTPServer
):
    def __init__(
        self,
        server_address: tuple[str, int],
        request_handler_class: type[socketserver.BaseRequestHandler],
        test_case_server: http_server.HttpServer,
        key_file: str,
        cert_file: str,
    ) -> None:
        TestingHTTPSServerMixin.__init__(self, key_file, cert_file)
        http_server.TestingThreadingHTTPServer.__init__(
            self, server_address, request_handler_class, test_case_server
        )


class HTTPSServer(http_server.HttpServer):
    _url_protocol = "https"

    # The real servers depending on the protocol
    http_server_class = {
        "HTTP/1.0": TestingHTTPSServer,
        "HTTP/1.1": TestingThreadingHTTPSServer,
    }

    # Provides usable defaults since an https server requires both a
    # private key and a certificate to work.
    def __init__(
        self,
        request_handler: type[
            BaseHTTPRequestHandler
        ] = http_server.TestingHTTPRequestHandler,
        protocol_version: str | None = None,
        key_file: str = ssl_certs.build_path("server_without_pass.key"),
        cert_file: str = ssl_certs.build_path("server.crt"),
    ) -> None:
        http_server.HttpServer.__init__(
            self, request_handler=request_handler, protocol_version=protocol_version
        )
        self.key_file = key_file
        self.cert_file = cert_file
        self.temp_files: list[str] = []

    def create_server(self) -> test_server.TestingTCPServerMixin:
        return self.server_class(
            (self.host, self.port),
            self.request_handler_class,
            self,
            self.key_file,
            self.cert_file,
        )


class HTTPSServer_urllib(HTTPSServer):
    """Subclass of HTTPSServer that gives https+urllib urls.

    This is for use in testing: connections to this server will always go
    through urllib where possible.
    """

    # urls returned by this server should require the urllib client impl
    _url_protocol = "https+urllib"
