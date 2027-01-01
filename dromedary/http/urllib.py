# Copyright (C) 2005-2010 Canonical Ltd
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

"""HTTP transport: thin Python subclass over the Rust HttpTransport.

The Rust class (``dromedary._transport_rs.http.HttpTransport``)
implements the whole Transport protocol including ``readv``,
``_post``, ``_head``, ``_options``, the range-hint degradation loop,
and redirect handling. This module subclasses it and layers:

* breezy's ``_medium`` slot (populated by ``get_smart_medium``)
* resolution of ``ssl_ca_certs`` / ``ssl_cert_reqs`` from the
  dromedary module-level hooks before calling the Rust constructor
* ``_redirected_to`` URL surgery for cross-transport redirects
* a ``urlencode``-style ``request`` wrapper that accepts the
  ``fields`` / ``retries`` kwargs the pre-Rust API exposed
* the ``get_test_permutations`` entry point used by
  ``dromedary/tests/per_transport.py``
"""

from io import BytesIO
from typing import IO, TYPE_CHECKING, Literal, Self
from urllib.parse import urlencode

import dromedary as _mod_dromedary
from dromedary import urlutils
from dromedary._transport_rs import http as _http_rs
from dromedary.errors import RedirectRequested, UnusableRedirect

if TYPE_CHECKING:
    from collections.abc import Callable

# Re-export for backwards compatibility with code that imports the
# HttpClient pyclass from dromedary.http.urllib.
HttpClient = _http_rs.HttpClient


class HttpTransport(_http_rs.HttpTransport):
    """HTTP(S) transport.

    The ``+impl`` suffix in URLs like ``http+urllib://host/`` is
    accepted and dropped — there is only one implementation now.
    """

    def __new__(
        cls,
        base: str,
        _from_transport: "HttpTransport | None" = None,
        ca_certs: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> Self:
        """Build the Rust transport.

        We defer TLS-related knobs (``ca_certs``) to ``__init__``
        because breezy test subclasses add the ``ca_certs`` argument
        in their own ``__init__`` and call ``super().__init__(...,
        ca_certs=...)`` — which only sees the argument after
        ``__new__`` has already run. Keep ``__new__`` doing the
        bare-minimum base-URL setup; ``__init__`` rebuilds the
        underlying client when ``ca_certs`` finally arrives.

        When ``_from_transport`` is supplied we construct a fresh
        Rust instance at ``base`` and then graft the source's
        HttpClient / auth cache / range hint onto it via
        ``_clone_from`` — so clones share all the
        per-client state without losing the Python subclass identity.
        """
        self = super().__new__(
            cls,
            base,
            ca_certs=None,
            disable_verification=False,
            user_agent=_default_user_agent(),
        )
        if _from_transport is not None:
            # Compute the offset so the grafted state targets the
            # right base URL, then swap in the shared state.
            offset, parameters = _clone_target(_from_transport.base, self.base)
            self._clone_from(_from_transport, offset)
            for name, value in parameters.items():
                self.set_segment_parameter(name, value)
        return self

    def __init__(
        self,
        base: str,
        _from_transport: "HttpTransport | None" = None,
        ca_certs: str | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        """Initialise Python-side state and TLS-configured inner client.

        Rust ``__new__`` populates the base-URL state with a minimal
        default client. TLS knobs take effect here so subclasses that
        override ``__init__`` and call ``super().__init__(..., ca_certs=...)``
        pick up correctly — otherwise the certs would arrive after the
        underlying client was built with the wrong ones. We rebuild the
        whole inner state (fresh HttpClient with the right TLS config)
        and graft it in.

        ``headers`` are sent with every request of this transport and
        its clones, e.g. a ``traceparent`` for distributed tracing.
        """
        self._medium = None
        if _from_transport is None:
            import ssl as _ssl

            import dromedary.http as _mod_http

            if ca_certs is None:
                configured = _mod_http.ssl_ca_certs()
                if configured:
                    ca_certs = configured
            disable_verification = _mod_http.ssl_cert_reqs() == _ssl.CERT_NONE
            if disable_verification:
                ca_certs = None
            # Build a fresh Rust transport with the right TLS
            # config, then swap our inner state with it. Creating
            # a new HttpTransport via the pyclass constructor is
            # the simplest way to get the config plumbed all the
            # way down to the reqwest Client — there's no single
            # setter that re-derives everything.
            from dromedary._transport_rs.http import (
                HttpTransport as _RsHttpTransport,
            )

            fresh = _RsHttpTransport(
                base,
                ca_certs=ca_certs,
                disable_verification=disable_verification,
                user_agent=_default_user_agent(),
                headers=headers,
            )
            # ``offset=None`` lets ``_clone_from``
            # share ``fresh``'s inner directly, preserving raw_base
            # (empty-password URL shape) and segment parameters that
            # ``clone_concrete(None)`` would otherwise strip.
            self._clone_from(fresh, None)
        # Wire an activity callback into the Rust transport so
        # internal get/has/post/readv calls feed breezy's progress
        # UI too, not just the explicit ``.request()`` path. We use
        # a lambda that re-looks-up ``_report_activity`` on each
        # invocation rather than a bound method so tests that
        # override ``_report_activity`` at class level (notably
        # ``TestActivity``) still see the replacement.
        import weakref

        wself = weakref.ref(self)

        def _forward(byte_count: int, direction: Literal["read", "write"]) -> None:
            t = wself()
            if t is None:
                return
            t._report_activity(byte_count, direction)

        self._set_activity_callback(_forward)

    def clone(self, offset: str | None = None) -> "HttpTransport":
        """Return a new transport sharing this transport's HttpClient.

        Uses ``urlutils.URL.clone`` path-combine semantics rather
        than ``abspath`` URL-join semantics — an absolute-URL
        ``offset`` is treated as a path fragment appended to the
        current base, not as a wholesale base replacement. Breezy's
        ``do_catching_redirections`` test relies on this quirk: the
        redirect callback clones at ``exception.target`` to trigger
        a controlled loop, which only loops if the host stays put.
        """
        if offset is None:
            new_base = self.base
        else:
            from dromedary._transport_rs.urlutils import URL

            new_base = str(URL.from_string(self.base).clone(offset))
        return type(self)(new_base, _from_transport=self)

    def _report_activity(
        self, byte_count: int, direction: Literal["read", "write"]
    ) -> None:
        """Report byte-count progress to the dromedary UI hook.

        Called back from the Rust client during ``request()``; feeds
        into breezy's transport-activity progress bar.
        """
        from dromedary import _ui

        _ui.report_transport_activity(self, byte_count, direction)

    # ------------------------------------------------------------------
    # Request wrapper — accepts the legacy ``fields`` / ``retries`` args.
    # The Rust ``request`` uses ``follow_redirects`` (bool) and no
    # fields encoding.

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        follow_redirects: bool = False,
        report_activity: "Callable[[int, Literal['read', 'write']], None] | None" = None,
        fields: dict[str, str] | None = None,
        retries: int = 0,
        **urlopen_kw: object,
    ) -> _http_rs.HttpResponse:
        """Issue a single HTTP request.

        ``body`` and ``fields`` are mutually exclusive; ``retries > 0``
        enables redirect following for this call (matching the
        pre-Rust API shape). Any remaining keyword arguments raise
        ``NotImplementedError`` to catch typos early.
        """
        if fields is not None:
            if body is not None:
                raise ValueError("body and fields are mutually exclusive")
            body = urlencode(fields).encode()
        if headers is None:
            headers = {}
        if retries > 0:
            follow_redirects = True
        if urlopen_kw:
            raise NotImplementedError(f"unknown arguments: {list(urlopen_kw.keys())!r}")

        response = super().request(
            method,
            url,
            headers=headers,
            body=body,
            follow_redirects=follow_redirects,
            report_activity=report_activity or self._report_activity,
        )

        code = response.status
        if not follow_redirects and code in (301, 302, 303, 307, 308):
            redirected_to = response.redirected_to or url
            raise RedirectRequested(
                url,
                redirected_to,
                is_permanent=(code in (301, 308)),
            )
        return response

    # ------------------------------------------------------------------
    # has() / _post() — breezy-shape convenience wrappers.
    # `has` uses HEAD so the Rust Transport::has (which does GET) is
    # overridden to avoid pulling a response body just to check
    # existence.

    def has(self, relpath: str) -> bool:
        """Does the target location exist?"""
        response = self._head(relpath)
        return response.status == 200

    def _post(self, relpath: str, body: bytes) -> tuple[int, bytes]:
        """POST `body` to `relpath` on this transport."""
        return super()._post(relpath, body)

    # ------------------------------------------------------------------
    # Historical breezy-facing helpers. These were public-ish API on
    # the pre-Rust urllib transport; breezy's own tests and a handful
    # of production code paths reach into them, so we keep them as
    # thin shims over the Rust readv / range-header logic.

    def _get(
        self, relpath: str, offsets: list | None, tail_amount: int = 0
    ) -> tuple[int, IO[bytes]]:
        """Range-GET ``relpath`` returning ``(code, seekable_bytes)``.

        `offsets` is either `None` (fetch the whole file) or a list of
        `_CoalescedOffset` objects from `_coalesce_offsets`. The second
        element of the returned tuple is a `BytesIO` big enough that
        `.seek(abs_offset, SEEK_SET)` followed by `.read(length)`
        produces the bytes that were originally requested — i.e. a
        sparse file-in-memory.

        The Python urllib transport used to return a live HTTP body
        that handled the sparseness via content-range parsing. With
        the Rust readv machinery doing that work for us, we
        reconstitute the same sparse-file shape by dropping each
        range's data at its absolute offset in a BytesIO.
        """
        if not offsets and not tail_amount:
            # Whole-file fetch.
            data = self._get_bytes_inner(relpath)
            return 200, BytesIO(data)

        # Expand the coalesced-offset structs into the (start, length)
        # pairs readv wants. _CoalescedOffset carries a `ranges` list
        # of (sub_offset, sub_length) pairs relative to `start`.
        pairs = []
        if offsets:
            for coal in offsets:
                for sub_off, sub_len in coal.ranges:
                    pairs.append((coal.start + sub_off, sub_len))
        from dromedary.errors import (
            InvalidHttpRange as _InvalidHttpRange,
        )
        from dromedary.errors import (
            ShortReadvError as _ShortReadvError,
        )

        # Reject zero-length ranges as syntactically invalid — the
        # server-side form `bytes=start-end` with start > end is
        # rejected by any conforming HTTP server, and breezy's
        # test_syntactically_invalid_range_header counts on us
        # raising InvalidHttpRange locally rather than either
        # silently succeeding or letting the server surface the
        # failure with its own error shape.
        if any(length <= 0 for _, length in pairs):
            abspath = self._remote_path(relpath)
            raise _InvalidHttpRange(
                abspath,
                ",".join(f"{s}-{s + l - 1}" for s, l in pairs),
                "zero-length byte range",
            )
        if tail_amount:
            # Need the total file length to compute absolute tail
            # offset; use the Rust stat / HEAD helper.
            resp = self._head(relpath)
            length = int(resp.getheader("content-length") or 0)
            pairs.append((max(length - tail_amount, 0), tail_amount))

        # Compute an upper bound so the BytesIO is large enough to
        # seek into for each returned range. We size it to the
        # highest (offset + length) any caller will seek+read.
        highest = max(start + length for start, length in pairs)
        out = BytesIO(b"\0" * highest)
        try:
            for offset, chunk in self.readv(relpath, pairs):
                out.seek(offset)
                out.write(chunk)
        except _ShortReadvError as e:
            # Readv ran past the end of the file. At the `_get` API
            # layer this means the caller asked for an out-of-range
            # byte range — Python urllib raised InvalidHttpRange
            # here, matching what breezy's TestRanges expect.
            # Preserve the original ShortReadv context so callers
            # debugging a live failure still see where it came from.
            raise _InvalidHttpRange(
                self._remote_path(relpath),
                "bytes=%d-%d" % pairs[0] if pairs else "",
                str(e),
            ) from e
        out.seek(0)
        return 206, out

    def _get_bytes_inner(self, relpath: str) -> bytes:
        """Fetch the entire body of `relpath` as bytes.

        Separate helper so ``_get`` can call it without going through
        the Python ``get()`` wrapper that returns a file-like object.
        """
        f = self.get(relpath)
        try:
            return f.read()
        finally:
            if hasattr(f, "close"):
                f.close()

    @staticmethod
    def _range_header(ranges: list, tail_amount: int) -> str:
        """Build an HTTP Range header value from coalesced offsets.

        Historical public-ish API — breezy's TestRangeHeader unit
        tests call this directly to verify the byte-range encoding.
        The Rust side does the same formatting internally inside
        `HttpTransport::attempted_range_header`; this Python staticmethod
        reimplements the simple case the tests need without going
        through a full HTTP round-trip.
        """
        strings = [
            "%d-%d" % (offset.start, offset.start + offset.length - 1)
            for offset in ranges
        ]
        if tail_amount:
            strings.append("-%d" % tail_amount)
        return ",".join(strings)

    # ------------------------------------------------------------------
    # Breezy-facing redirect fix-up. The Rust side surfaces a 3xx as
    # RedirectRequested(source, target); breezy then calls this to
    # build a transport to retry the request against.

    def _redirected_to(self, source: str, target: str) -> "_mod_dromedary.AnyTransport":
        """Return a transport suitable to re-issue a redirected request.

        The redirect is only handled when the relpath involved wasn't
        renamed. Otherwise raises UnusableRedirect and the caller
        decides what to do.
        """
        from dromedary import urlutils

        parsed_source = urlutils.URL.from_string(source)
        parsed_target = urlutils.URL.from_string(target)
        self_url = urlutils.URL.from_string(self.base)
        pl = len(self_url.path)
        excess_tail = parsed_source.path[pl:].strip("/")
        if not parsed_target.path.endswith(excess_tail):
            raise UnusableRedirect(source, target, "final part of the url was renamed")

        target_path = parsed_target.path
        if excess_tail:
            target_path = target_path[: -len(excess_tail)]

        unqualified_scheme = self._unqualified_scheme
        if parsed_target.scheme in ("http", "https"):
            if (
                parsed_target.scheme == unqualified_scheme
                and parsed_target.host == self_url.host
                and parsed_target.port == self_url.port
                and (parsed_target.user is None or parsed_target.user == self_url.user)
            ):
                return self.clone(target_path)
            redir_scheme = parsed_target.scheme
            new_url = _unsplit_url(
                redir_scheme,
                self_url.user,
                self_url.password,
                parsed_target.host,
                parsed_target.port,
                target_path,
            )
        else:
            new_url = _unsplit_url(
                parsed_target.scheme,
                parsed_target.user,
                parsed_target.password,
                parsed_target.host,
                parsed_target.port,
                target_path,
            )
        return _mod_dromedary.get_transport_from_url(new_url)


def _default_user_agent() -> str:
    """Return the current User-Agent the client should use."""
    from dromedary.http import default_user_agent

    return default_user_agent()


def _clone_target(
    parent_base: str, child_base: str
) -> tuple[str | None, dict[str, str]]:
    """Work out how to clone the transport at ``parent_base`` for ``child_base``.

    Used when ``_from_transport`` is supplied -- breezy passes the
    absolute ``child_base``, but the Rust ``clone(offset)`` expects an
    offset, and drops segment parameters. Returns the offset, which is
    ``None`` if the two are identical, and the segment parameters to set.
    """
    if parent_base == child_base:
        return None, {}
    parent_url = urlutils.strip_segment_parameters(parent_base)
    child_url, parameters = urlutils.split_segment_parameters(child_base)
    return child_url.removeprefix(parent_url) or ".", parameters


def _unsplit_url(
    scheme: str,
    user: str | None,
    password: str | None,
    host: str,
    port: int | None,
    path: str,
) -> str:
    """Build a URL from its components. Used by ``_redirected_to``."""
    from urllib.parse import quote

    auth = ""
    if user:
        auth = quote(user, safe="")
        if password:
            auth += ":" + quote(password, safe="")
        auth += "@"
    netloc = auth + (host or "")
    if port is not None:
        netloc += f":{port}"
    return f"{scheme}://{netloc}{path}"


def get_test_permutations() -> list[tuple[type, type]]:
    """Return the permutations used by the per-transport test scenarios."""
    from dromedary.tests import http_server

    permutations: list[tuple[type, type]] = [(HttpTransport, http_server.HttpServer)]
    import importlib.util

    if importlib.util.find_spec("ssl") is not None:
        from dromedary.tests import https_server, ssl_certs

        _ca_path = ssl_certs.build_path("ca.crt")

        class HTTPS_transport(HttpTransport):
            def __new__(
                cls, base: str, _from_transport: "HttpTransport | None" = None
            ) -> Self:
                return super().__new__(
                    cls,
                    base,
                    _from_transport=_from_transport,
                    ca_certs=_ca_path,
                )

            def __init__(
                self, base: str, _from_transport: "HttpTransport | None" = None
            ) -> None:
                super().__init__(
                    base,
                    _from_transport=_from_transport,
                    ca_certs=_ca_path,
                )

        permutations.append((HTTPS_transport, https_server.HTTPSServer))
    return permutations
