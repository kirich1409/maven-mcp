#!/usr/bin/env python3
"""
Maven MCP server — MCP stdio (JSON-RPC 2.0) over stdin/stdout.
No external dependencies; Python 3.9+ standard library only.
"""

import base64
import concurrent.futures
import contextvars
import ctypes
import datetime
import email.utils
import functools
import hashlib
import http.client
import http.server
import io
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.parse
import urllib.error
import zlib
from pathlib import Path
from typing import Any, Callable, Dict, List, NamedTuple, Optional, Set, Tuple

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

SERVER_NAME = "maven-mcp"
SERVER_VERSION = "2.0.0-RC1"
USER_AGENT = "maven-mcp/2.0.0-RC1"

# MCP protocol revisions this server negotiates (#398). Every message shape this
# server emits (tool annotations, outputSchema/structuredContent) is additive-only
# across these revisions -- nothing here is gated by which one was negotiated -- so
# "supported" means "willing to echo back", per the spec's version-negotiation rule:
# "If the server supports the requested protocol version, it MUST respond with the
# same version. Otherwise ... another protocol version it supports ... SHOULD be the
# latest version supported by the server." 2024-11-05 is kept in this set for
# clients still pinned to it (a real-world MCP client that only ever requests an
# older revision must get that exact revision back, not be forced onto a newer one
# it may not recognise and then disconnect per spec).
MCP_SUPPORTED_PROTOCOL_VERSIONS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
MCP_LATEST_PROTOCOL_VERSION = "2025-11-25"

HTTP_TIMEOUT = 15
# Short timeout for enrichment APIs (OSV / GitHub / deps.dev / android.com).
# Closed contours must fail fast rather than hang on the full HTTP_TIMEOUT (#296).
HTTP_TIMEOUT_EXTERNAL = 3

# Bounded retry/backoff (ported from the retired TS `fetchWithRetry`). The TS
# default was `retries = 1` => 2 total attempts; this matches it. Backoff base
# mirrors the TS 200ms + up-to-300ms jitter, here applied exponentially.
HTTP_MAX_ATTEMPTS = 2          # total attempts (1 initial + 1 retry)
HTTP_BACKOFF_BASE = 0.2        # seconds; delay = base * 2**attempt + jitter
HTTP_BACKOFF_JITTER = 0.3      # seconds; uniform [0, jitter) added per attempt
HTTP_RETRY_AFTER_MAX = 30.0    # cap an upstream Retry-After so a hostile header can't stall us
HTTP_TOTAL_RETRY_BUDGET = 60.0  # wall-clock cap across all attempts + sleeps

# Cap on a single HTTP response body. Maven metadata/POMs are KB-scale;
# OSV/GitHub/Solr JSON is typically well under a few MB. A hostile or
# misconfigured endpoint returning multi-GB bodies must not OOM the
# long-lived stdio server (#350). HTTP_TIMEOUT only bounds time, not size.
HTTP_MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MiB

MAVEN_CENTRAL_URL = "https://repo1.maven.org/maven2"
GOOGLE_MAVEN_URL = "https://dl.google.com/dl/android/maven2"
GRADLE_PLUGIN_PORTAL_URL = "https://plugins.gradle.org/m2"

GOOGLE_MAVEN_GROUPS = (
    "androidx.", "com.google.android.", "com.android.", "com.google.firebase.",
    "com.google.gms.", "com.google.mlkit.", "com.google.ar.",
)

# Qualifier boundary after the token: a digit, "-", ".", "+", or end.
# The boundary keeps a longer word unclassified: "1.0.0-devtools" is not "dev",
# and "1.0.0-prerelease" is not "pre" (#70).
_PRERELEASE_BOUNDARY = r"(?=\d|[-.+]|$)"
STABILITY_PATTERNS = [
    (re.compile(r'[-.]?SNAPSHOT$', re.IGNORECASE), "snapshot"),
    (re.compile(r'[-.](?:dev|nightly)' + _PRERELEASE_BOUNDARY, re.IGNORECASE), "snapshot"),
    (re.compile(r'[-.](?:alpha|a)' + _PRERELEASE_BOUNDARY, re.IGNORECASE), "alpha"),
    (re.compile(
        r'[-.](?:eap|ea|preview|pre)' + _PRERELEASE_BOUNDARY, re.IGNORECASE,
    ), "alpha"),
    (re.compile(r'[-.](?:beta|b)' + _PRERELEASE_BOUNDARY, re.IGNORECASE), "beta"),
    (re.compile(r'[-.](?:M|milestone)' + _PRERELEASE_BOUNDARY, re.IGNORECASE), "milestone"),
    (re.compile(r'[-.](?:RC|CR)' + _PRERELEASE_BOUNDARY, re.IGNORECASE), "rc"),
]

PRERELEASE_WEIGHT = {"snapshot": 0, "alpha": 1, "beta": 2, "milestone": 3, "rc": 4, "stable": 5}

# Default public enrichment endpoints. Overridable via MAVEN_MCP_*_BASE (#296).
GITHUB_API_DEFAULT = "https://api.github.com"
OSV_API_DEFAULT = "https://api.osv.dev/v1/querybatch"
OSV_VULN_API_DEFAULT = "https://api.osv.dev/v1/vulns"
DEPSDEV_API_DEFAULT = "https://api.deps.dev/v3"
# endoflife.date v1 API (#415) — JDK/Kotlin/Gradle/Spring Boot EOL/support status.
_ENDOFLIFE_API_DEFAULT = "https://endoflife.date/api/v1"
# Back-compat aliases — tests and docs historically referenced these names.
# Prefer the *_url() / *_base() resolvers at call sites so env overrides apply.
GITHUB_API = GITHUB_API_DEFAULT
OSV_API = OSV_API_DEFAULT
OSV_VULN_API = OSV_VULN_API_DEFAULT
# OSV.dev documents a maximum of 1000 queries per /v1/querybatch request.
# query_osv_batch chunks above this so a large monorepo audit cannot fail as a unit.
OSV_QUERYBATCH_MAX = 1000
# /v1/querybatch returns only {id, modified} per vuln — severity/summary/fixed
# require a follow-up GET /v1/vulns/{id} (#338). Cap bounds worst-case fan-out
# per query_osv_batch call (unique IDs, first-seen order); excess stay bare.
MAX_OSV_VULN_HYDRATIONS = 100
SEARCH_API = "https://search.maven.org/solrsearch/select"
# Also clamp search limits when the handler is called directly.
SEARCH_LIMIT_DEFAULT = 10
SEARCH_LIMIT_MAX = 100
# get_dependency_vulnerabilities dependency-list cap — same bound and rationale
# as verify_coordinates (enforced in-handler before any network I/O).
MAX_VULN_DEPENDENCIES = 100
# get_dependency_license batch cap — same bound/rationale as vuln/verify.
MAX_LICENSE_DEPENDENCIES = 100

# Persistent file cache TTLs and capacity (see FileCache below).
TTL_POM = 7 * 86400     # 7 days — release POMs are immutable once published
TTL_METADATA = 3600     # 1 hour — version lists change, but not constantly
TTL_SEARCH = 3600       # 1 hour — Maven Central Solr search index
# Negative-cache TTL for a definitive HTTP 404 (#404): a known-absent
# coordinate is not re-fetched within this window. Kept far shorter than the
# positive TTLs above — an absent artifact can become present the moment it
# is published, unlike a resolved metadata/POM document, which is immutable.
TTL_NEGATIVE_404 = 300  # 5 minutes
# In-memory only (#41): a transport timeout or a 5xx from a repository probe
# is remembered so the next audit does not pay the full tool deadline again.
# FileCache stays 200/404 — 429 and other statuses are not remembered here.
TTL_REPO_FAILURE = 300  # 5 minutes

CACHE_MAX_ENTRIES = 2000

# Belt-and-suspenders denylist for http_get_cached.  Private Maven repo hosts
# are NOT listed — this is a blocklist (not an allowlist) so project-declared
# repos at any host are still cached via the call-site-discipline path.
_CACHE_DENYLIST = frozenset({"api.github.com", "api.osv.dev"})

GRADLE_BUILD_FILES = ["build.gradle.kts", "build.gradle"]
GRADLE_SETTINGS_FILES = ["settings.gradle.kts", "settings.gradle"]
# #401 collapsed dependency resolution from `1 + P*(1+C)` separate `gradlew`
# subprocess calls (each individually budgeted at the old 120s) into ONE
# `--init-script` invocation that must resolve every project's configurations
# in the SAME window — the timeout's scope changed from "one config on one
# module" to "the whole project graph", so the budget is raised accordingly.
# Still overridable per-project via MAVEN_MCP_GRADLE_TIMEOUT (see
# `_gradle_resolve_timeout_seconds`) for very large multi-module builds.
GRADLE_RESOLVE_TIMEOUT = 300
MAX_MODULE_DEPTH = 5
# Cap recursive BOM import / parent-property fetches (#286).
MAX_BOM_DEPTH = 5

# deps.dev GetDependencies (#287). Caching is allowed by their ToS; TTL matches
# metadata/search (version graphs change, but not constantly).
DEPSDEV_API = DEPSDEV_API_DEFAULT
TTL_DEPSDEV = 3600  # 1 hour
# Fan-out / size caps — Wave 0 hardening: never unbounded network or memory.
MAX_TRANSITIVE_GRAPH_NODES = 2000
MAX_CONFLICT_SCAN_ROOTS = 50
MAX_DEPSDEV_ERRORS_REPORTED = 20
# License compliance across transitive trees (#289): GetDependencies for the
# graph + GetVersion per unique node for SPDX licenses. Caps bound fan-out.
MAX_LICENSE_COMPLIANCE_ROOTS = 20
MAX_LICENSE_COMPLIANCE_NODES = 500
# Upgrade-closure preview. Substitutions are rejected (not truncated) before
# any resolve; the diff cap only shortens what is returned; the license cap
# bounds GetVersion fan-out to the changed set, not the whole tree.
MAX_UPGRADE_SUBSTITUTIONS = 20
MAX_UPGRADE_DIFF_ROWS = 100
MAX_UPGRADE_LICENSE_NODES = 40

# Bounded parallel fan-out (#400): the batch tools below resolve N coordinates
# (and, for a few, M repos/roots per coordinate) over the network. Each such
# loop is executed via `_map_parallel`, which creates and tears down its OWN
# ThreadPoolExecutor per call (never a module-global executor in this
# long-lived stdio process). The bound is deliberately modest — some target
# hosts (search.maven.org in particular) have a documented rate-limit/403-
# lockout history under bulk load (see MAX_GATED_SOLR_CALLS_PER_BATCH below),
# so higher concurrency is not free. Calibratable starting point, not proven
# against a labeled benchmark.
MAX_PARALLEL_FETCHES = 8

# R2c (perf review of #400): handle_get_dependency_health's per-dependency
# fan-out makes SEVERAL api.github.com calls each (gh_repo_exists/fetch_repo/
# fetch_releases/issue-stats/discover, plus the rate-limited Search API for
# issue stats, plus a deps.dev Scorecard call) — GitHub's SECONDARY rate
# limiter specifically penalizes CONCURRENT requests (independent of the
# primary per-hour quota, which is 60/h unauthenticated, 5000/h with
# GITHUB_TOKEN — see the Environment section), so running this fan-out at the
# same width as CDN-metadata/deps.dev/OSV lookups (MAX_PARALLEL_FETCHES) risks
# tripping it. A smaller, dedicated bound keeps this ONE fan-out gentler on
# GitHub without slowing down the other seven, which have no such penalty.
MAX_GITHUB_PARALLEL_FETCHES = 3

# Overall wall-clock budget (#402), in seconds, for a single tool invocation
# whose fan-out is otherwise unbounded by any MAX_* cap (audit_project_
# dependencies scans a whole project; check_license_compliance's per-node
# GetVersion fetch can run up to MAX_LICENSE_COMPLIANCE_NODES times). When the
# deadline is reached mid-batch, the tool returns whatever it already gathered
# with `partial: true` instead of blocking indefinitely. Calibratable starting
# point — deliberately smaller than MAX_LICENSE_COMPLIANCE_NODES/MAX_PARALLEL_
# FETCHES sequential-worst-case, so a degenerate batch fails fast with partial
# data rather than running to real completion.
TOOL_DEADLINE = 30.0


def _tool_deadline_note() -> str:
    """Partial-result sentence shared with ``check_license_compliance``.

    Not the audit sentence: that one marks skipped items with an error, and
    a deadline stop on a POM walk must not.
    """
    return (
        f"Stopped early after exceeding the {TOOL_DEADLINE}s tool "
        f"deadline; remaining roots/nodes were not processed and "
        f"results are partial."
    )


def _has_deadline_note(result: Dict[str, Any]) -> bool:
    note = _tool_deadline_note()
    return any(item == note for item in (result.get("notes") or []))


def _deadline_unfinished_graph(fetched: Dict[str, Any]) -> bool:
    """Not-ok graph whose only reason is the deadline note.

    That is an abandoned walk, not a POM miss: do not count it as fetched or
    failed, and do not read ``error`` (there isn't one).
    """
    if fetched.get("ok") or fetched.get("error"):
        return False
    return _has_deadline_note(fetched)

# End-of-life / support status via endoflife.date (#415). Support windows are
# announced well in advance and change rarely — cache far longer than the
# volatile version-list TTLs above.
TTL_ENDOFLIFE = 7 * 86400  # 7 days

# Gradle configuration names matched by shape (#346), not a closed allow-list:
# variant/flavor prefixes (`debugImplementation`, `paidReleaseApi`, …),
# source-set forms (`androidTestImplementation`, `testFixturesImplementation`),
# annotation processors (`kapt`/`ksp`/`kaptTest`/…), and common standalone
# configs (`coreLibraryDesugaring`, `lintChecks`, `detektPlugins`).
# Test-ness is classified later via `_is_test_configuration`.
_GRADLE_CONFIGURATION_PATTERN = (
    r"(?:"
    # Prefix may be empty (bare `implementation` / `api`) or a variant/flavor/
    # source-set name (`debugImplementation`, `androidTestApi`, …).
    r"\w*(?:[Ii]mplementation|[Cc]ompileOnly|[Rr]untimeOnly|"
    r"[Aa]nnotationProcessor|[Aa]pi)"
    r"|kapt(?:AndroidTest|Test)?"
    r"|ksp(?:AndroidTest|Test)?"
    r"|coreLibraryDesugaring"
    r"|lintChecks"
    r"|detektPlugins"
    r")"
)

SCOPE_TO_CONFIG = {
    "compile": "implementation",
    "runtime": "runtimeOnly",
    "test": "testImplementation",
    "provided": "compileOnly",
    "system": "compileOnly",
}

# ---------------------------------------------------------------------------
# HTTP utilities
# ---------------------------------------------------------------------------

def _make_headers(extra: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    # Accept-Encoding: gzip (#403) — Maven metadata/POM/search bodies are
    # 50-200KB text/XML/JSON and compress ~70-80%; _read_response_body
    # transparently inflates a gzip-encoded response. A caller-supplied
    # `extra` can still override this, same as any other default header.
    h = {"User-Agent": USER_AGENT, "Accept-Encoding": "gzip"}
    if extra:
        h.update(extra)
    return h


def _github_headers() -> Dict[str, str]:
    token = os.environ.get("GITHUB_TOKEN")
    h = _make_headers({"Accept": "application/vnd.github.v3+json"})
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


# Injectable so tests can monkeypatch it and run instantly (no real sleeping).
_sleep: Callable[[float], None] = time.sleep

# Injectable clock: monkeypatch _now in tests to control TTL boundary assertions.
_now: Callable[[], float] = time.time

# Module-level logger targets sys.stderr — the MCP protocol uses stdout for
# JSON-RPC; any diagnostic byte written there corrupts the channel.
# Guard against double-adding the handler on module re-import (test isolation).
_logger = logging.getLogger("maven_mcp")
_logger.propagate = False
if not _logger.handlers:
    _logger.addHandler(logging.StreamHandler(sys.stderr))


def _is_retryable_status(status: int) -> bool:
    """Transient HTTP statuses worth retrying: 429 + any 5xx (matches the TS
    `isRetriableStatus`). Definitive responses (2xx/3xx/4xx-except-429) are not
    retried — the caller's tri-state contract treats them as final."""
    return status == 429 or 500 <= status < 600


def _backoff_delay(attempt: int) -> float:
    """Exponential backoff with jitter for retry ``attempt`` (0-based)."""
    return HTTP_BACKOFF_BASE * (2 ** attempt) + random.random() * HTTP_BACKOFF_JITTER


def _parse_retry_after(headers: Any) -> Optional[float]:
    """Parse a ``Retry-After`` header (delta-seconds or HTTP-date) into seconds,
    clamped to ``HTTP_RETRY_AFTER_MAX`` so a hostile value cannot stall the
    server. Returns ``None`` when the header is absent or unparseable."""
    if headers is None:
        return None
    get = getattr(headers, "get", None)
    raw = get("Retry-After") if callable(get) else None
    if not raw:
        return None
    raw = raw.strip()
    try:
        secs = float(int(raw))  # delta-seconds form
    except ValueError:
        try:
            dt = email.utils.parsedate_to_datetime(raw)  # HTTP-date form
        except (TypeError, ValueError):
            # 3.9 raises TypeError, 3.10+ raises ValueError on a bad date.
            return None
        if dt is None:
            return None
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        secs = (dt - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
    if secs < 0:
        secs = 0.0
    return min(secs, HTTP_RETRY_AFTER_MAX)


# urllib's default opener registers handlers for file:// and ftp://. Repo URLs
# are captured verbatim from build files, so a declared ``file:///...`` (or
# uppercase ``FILE://``) must never reach urlopen. Only http/https are allowed.
_ALLOWED_URL_SCHEMES = frozenset({"http", "https"})


def _url_scheme(url: str) -> str:
    """Return the URL scheme lowercased, or ``""`` if missing/unparseable."""
    try:
        return urllib.parse.urlsplit(url).scheme.lower()
    except ValueError:
        return ""


def _assert_http_url(url: str) -> None:
    """Raise ``URLError`` unless ``url`` uses an allowed http(s) scheme and is
    not a link-local/cloud-metadata literal IP address.

    Checked before Request construction so the default opener never honors
    ``file://`` / ``ftp://`` / other non-HTTP schemes (#348). The link-local
    check (GHSA-m84v-qqqm-6fr4 follow-up) closes the INITIAL-request half of
    that SSRF class — a build file can declare ``url = "http://169.254.169.254/…"``
    directly, no redirect needed — reusing ``_is_link_local_redirect_target``
    (defined later in this module; Python resolves it at call time, not at
    this function's definition time) so both the initial request and every
    redirect hop (``_SecureRedirectHandler.redirect_request``, which calls
    this same function) share one check. RFC1918/loopback stay allowed —
    private-repo mode legitimately targets internal hosts (#290/#298).

    Known residuals (not closed here, deliberately not over-engineered):
    DNS-rebind — a hostname that RESOLVES to a link-local/metadata IP is not
    caught, since only literal IP hosts are inspected (resolving every host
    would add a DNS round-trip to every request for a narrow threat); and
    obfuscated IP encodings (integer/octal/hex forms like ``0xA9FEA9FE`` or
    ``2852039166``) that ``ipaddress`` rejects as invalid but a libc resolver
    would still accept — these are not literal dotted-quad/colon-hex strings
    so ``ipaddress.ip_address()`` raises ``ValueError`` and the check no-ops.
    """
    scheme = _url_scheme(url)
    if scheme not in _ALLOWED_URL_SCHEMES:
        raise urllib.error.URLError(
            f"URL scheme not allowed: {scheme or '(none)'} (only http/https)"
        )
    host = _repo_host(url)
    if _is_link_local_redirect_target(host):
        raise urllib.error.URLError(
            f"Link-local/metadata address blocked: {host}"
        )


def _is_file_url(url: str) -> bool:
    """True when ``url`` is a ``file:`` URL (scheme compared case-insensitively)."""
    return _url_scheme(url) == "file"


class ResponseTooLargeError(urllib.error.URLError):
    """Raised when an HTTP response body exceeds ``HTTP_MAX_RESPONSE_BYTES``.

    Not retried: re-fetching an oversized body cannot help and would only
    amplify memory pressure (#350).
    """


def _response_header(resp: Any, name: str) -> str:
    """Case-insensitively read a single response header, or ``""`` if absent."""
    headers = getattr(resp, "headers", None)
    if headers is None:
        return ""
    get = getattr(headers, "get", None)
    raw = get(name) if callable(get) else None
    return (raw or "").strip()


def _inflate_gzip_capped(data: bytes, cap: int) -> bytes:
    """Incrementally inflate a gzip payload, aborting once the DECOMPRESSED
    size would exceed ``cap`` (#403 zip-bomb guard).

    A small compressed body can expand enormously (empirically ~750x for a
    highly repetitive payload) — ``Content-Length`` only ever describes the
    size on the wire, so it cannot be trusted to bound the inflated size.
    ``zlib.decompressobj``'s ``max_length`` argument stops production of
    output at the cap without ever materializing the full inflated buffer, so
    a hostile stream cannot force a large allocation even transiently; once
    the cap is exceeded this stops feeding the decompressor further input.
    """
    decompressor = zlib.decompressobj(zlib.MAX_WBITS | 16)  # 16+wbits = expect gzip header/trailer
    try:
        out = decompressor.decompress(data, cap + 1)
        while decompressor.unconsumed_tail and len(out) <= cap:
            out += decompressor.decompress(decompressor.unconsumed_tail, cap + 1 - len(out))
        if len(out) <= cap:
            out += decompressor.flush()
    except zlib.error as e:
        # Malformed/corrupt gzip body — treat like any other transport-level
        # problem so it flows through the existing retry contract instead of
        # escaping as a novel exception type callers don't expect.
        raise urllib.error.URLError(f"invalid gzip response body: {e}") from e
    if len(out) > cap:
        raise ResponseTooLargeError(
            f"HTTP response too large: decompressed gzip body exceeds {cap} bytes"
        )
    return out


def _read_response_body(resp: Any) -> bytes:
    """Read ``resp`` body with an explicit size cap (#350).

    Short-circuits on an oversized ``Content-Length`` before allocating, then
    reads at most ``HTTP_MAX_RESPONSE_BYTES + 1`` bytes and raises
    ``ResponseTooLargeError`` if the body exceeds the cap. Chunked / missing
    Content-Length still cannot grow without bound because of the read cap.

    A ``Content-Encoding: gzip`` response (sent when the server honors the
    ``Accept-Encoding: gzip`` request header from ``_make_headers``, #403) is
    transparently inflated after the raw-bytes cap above has already applied
    to the WIRE size. The cap is enforced a SECOND time against the
    DECOMPRESSED size (``_inflate_gzip_capped``) — a small compressed body can
    still expand far past ``HTTP_MAX_RESPONSE_BYTES`` (zip bomb), and
    Content-Length only ever describes the wire size, never the inflated one.
    """
    headers = getattr(resp, "headers", None)
    if headers is not None:
        get = getattr(headers, "get", None)
        raw_cl = get("Content-Length") if callable(get) else None
        if raw_cl is not None and str(raw_cl).strip():
            try:
                content_length = int(str(raw_cl).strip())
            except (TypeError, ValueError):
                content_length = -1
            if content_length > HTTP_MAX_RESPONSE_BYTES:
                raise ResponseTooLargeError(
                    f"HTTP response too large: Content-Length {content_length} "
                    f"exceeds {HTTP_MAX_RESPONSE_BYTES} bytes"
                )
    body = resp.read(HTTP_MAX_RESPONSE_BYTES + 1)
    if len(body) > HTTP_MAX_RESPONSE_BYTES:
        raise ResponseTooLargeError(
            f"HTTP response too large: body exceeds {HTTP_MAX_RESPONSE_BYTES} bytes"
        )
    if _response_header(resp, "Content-Encoding").lower() == "gzip":
        body = _inflate_gzip_capped(body, HTTP_MAX_RESPONSE_BYTES)
    return body


def _request_with_retry(
    req: urllib.request.Request,
    timeout: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
) -> Tuple[int, bytes]:
    """Issue ``req`` with bounded retry/backoff on transient failures.

    Tri-state contract (relied on by the resolution layer and verify_coordinates):
    returns ``(status, body)`` for ANY HTTP response — including a persistent
    429/5xx after retries are exhausted — and only re-raises the last transport
    error (URLError / socket.timeout) when EVERY attempt failed at the transport
    level without ever obtaining an HTTP response. A 4xx (incl. 404) is never
    turned into a raise. Retry is fully internal and transparent to callers.
    Oversized bodies raise ``ResponseTooLargeError`` immediately (not retried).
    ``timeout`` defaults to ``HTTP_TIMEOUT``; enrichment APIs pass
    ``HTTP_TIMEOUT_EXTERNAL`` (#296).
    """
    if timeout is None:
        timeout = HTTP_TIMEOUT
    deadline = time.monotonic() + HTTP_TOTAL_RETRY_BUDGET
    # Optional per-probe wall clock (#41). The total-retry budget above only
    # skips the sleep, so a silent host still runs every attempt at the full
    # timeout. When the caller passes a monotonic deadline, an attempt that
    # cannot finish inside it is not started.
    if deadline_monotonic is not None:
        deadline = min(deadline, deadline_monotonic)
    last_result: Optional[Tuple[int, bytes]] = None
    last_exc: Optional[BaseException] = None
    for attempt in range(HTTP_MAX_ATTEMPTS):
        attempt_timeout = timeout
        if deadline_monotonic is not None:
            remaining_attempt = deadline_monotonic - time.monotonic()
            if remaining_attempt <= 0:
                break
            attempt_timeout = min(timeout, remaining_attempt)
        retry_after: Optional[float] = None
        try:
            with _urlopen(req, attempt_timeout) as resp:
                status, body = resp.status, _read_response_body(resp)
                if not _is_retryable_status(status):
                    return status, body
                # A retryable status surfaced as a success object (rare — urllib
                # normally raises HTTPError for 4xx/5xx); remember it and retry.
                last_result = (status, body)
                retry_after = _parse_retry_after(getattr(resp, "headers", None))
        except ResponseTooLargeError:
            # Oversized body is definitive — do not retry (#350).
            raise
        except urllib.error.HTTPError as e:
            # HTTPError IS-A URLError but represents a real HTTP response, not a
            # transport failure — must be caught first. Body stays b"" (the
            # legacy mapping callers depend on); we never read e.read().
            if not _is_retryable_status(e.code):
                return e.code, b""
            last_result = (e.code, b"")
            retry_after = _parse_retry_after(e.headers)
        except (urllib.error.URLError, socket.timeout) as e:
            last_exc = e
        # http.client.InvalidURL (e.g. a malformed userinfo URL) is deliberately
        # NOT caught here — it is a request-construction failure, not a transport
        # failure, so it is not retryable and propagates to the caller. Both
        # known callers (fetch_metadata and _verify_one) handle it explicitly at
        # their own layer rather than relying on a generic retry-and-swallow here.
        if attempt >= HTTP_MAX_ATTEMPTS - 1:
            break
        delay = retry_after if retry_after is not None else _backoff_delay(attempt)
        if time.monotonic() + delay > deadline:
            break  # honoring the delay would blow the total-time budget
        _sleep(delay)
    # Prefer any HTTP response seen over a transport error: raise only when no
    # attempt ever produced an HTTP response.
    if last_result is not None:
        return last_result
    if last_exc is not None:
        raise last_exc
    # Defensive: unreachable while HTTP_MAX_ATTEMPTS >= 1 (every attempt sets
    # last_result or last_exc). Raise an explicit error rather than `raise None`.
    raise urllib.error.URLError("HTTP request failed: no response and no transport error")


def http_get(
    url: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
) -> Tuple[int, bytes]:
    """Returns (status_code, body_bytes). Retries transient failures internally
    (see _request_with_retry); raises urllib.error.URLError / socket.timeout only
    when every attempt hit a transport error. Non-http(s) schemes are rejected
    before any network/filesystem open (#348)."""
    _assert_http_url(url)
    req = urllib.request.Request(url, headers=headers or _make_headers())
    return _request_with_retry(req, timeout=timeout, deadline_monotonic=deadline_monotonic)


def http_post_json(
    url: str,
    payload: Any,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
) -> Tuple[int, bytes]:
    _assert_http_url(url)
    data = json.dumps(payload).encode()
    h = _make_headers({"Content-Type": "application/json"})
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    return _request_with_retry(req, timeout=timeout, deadline_monotonic=deadline_monotonic)


def http_post_bytes(
    url: str,
    data: bytes,
    content_type: str,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
) -> Tuple[int, bytes]:
    """POST raw bytes (e.g. Artifactory AQL ``text/plain`` body)."""
    _assert_http_url(url)
    h = _make_headers({"Content-Type": content_type})
    if headers:
        h.update(headers)
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    return _request_with_retry(req, timeout=timeout)


def _maven_mcp_cache_root() -> str:
    """``${XDG_CACHE_HOME:-~/.cache}/maven-central-mcp``, read per call.

    Shared by the response cache and the Gradle daemon registry. The registry
    must not consult ``MAVEN_MCP_CACHE_DISABLE`` — that flag skips cache reads,
    not this directory.
    """
    xdg = os.environ.get("XDG_CACHE_HOME")
    base = xdg if xdg else os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "maven-central-mcp")


# ---------------------------------------------------------------------------
# Persistent file cache
# ---------------------------------------------------------------------------

# None disables collection outside a tool. An empty string starts a fresh
# scope. Fixed-width UTC values sort chronologically, including fractions.
_cache_time: contextvars.ContextVar[Optional[str]] = contextvars.ContextVar(
    "cache_time", default=None,
)


def _note_cache_time(stamp: Optional[str]) -> None:
    current = _cache_time.get()
    if stamp and current is not None and (not current or stamp < current):
        _cache_time.set(stamp)


def _capture_cache_time(fn: Callable, *args: Any, **kwargs: Any) -> Tuple[Any, Optional[str]]:
    """Isolate a request, a batch row or a worker, even on exceptions."""
    token = _cache_time.set("")
    try:
        return fn(*args, **kwargs), _cache_time.get()
    finally:
        _cache_time.reset(token)


def _with_observed_at(fn: Callable) -> Callable:
    """Expose the oldest contributing disk hit on a returned answer."""
    @functools.wraps(fn)
    def answer(*args: Any, **kwargs: Any) -> Any:
        value, stamp = _capture_cache_time(fn, *args, **kwargs)
        _note_cache_time(stamp)
        if stamp and isinstance(value, dict):
            value["observedAt"] = stamp
        return value

    return answer


class FileCache:
    """On-disk response cache for Maven read paths.

    Key is sha256(url) hex — a hash is used rather than a path-encoded URL so
    keys cannot contain path separators regardless of URL content.  Headers are
    intentionally excluded from the key: every wired call site uses the default
    User-Agent-only headers, and accepting auth-bearing headers not folded into
    the key would be a latent footgun (cached response served for a different
    caller's credentials).

    Security properties:
    - Only status == 200 or 404 is ever written (#404 negative cache);
      429/5xx and other error bodies are never cached.
    - Each entry JSON stores the full URL; stored url != requested url
      (hash collision, practically impossible) is treated as a miss.
    - Cache dir and files use owner-only permissions (0o700 / 0o600).
    - Disk errors on set() are swallowed and logged to stderr (never stdout,
      which is the JSON-RPC channel); any error on get() produces a miss.
    """

    def _get_dir(self) -> Optional[str]:
        """Resolve and ensure the cache directory, per-call (reads os.environ at call time).

        Returns the path on success, None on OSError (degrade to no-op).
        Re-running makedirs + chmod on every call is cheap for an already-correct
        dir and correctly handles the pre-existing loose-perm case (makedirs'
        mode= is umask-masked and a no-op when the dir pre-exists).
        """
        d = _maven_mcp_cache_root()
        try:
            os.makedirs(d, mode=0o700, exist_ok=True)
            # Explicit chmod on the LEAF dir only: makedirs' mode= is
            # umask-masked and does nothing when the dir pre-exists with
            # loose perms.  The chmod is the reliable tightening path.
            os.chmod(d, 0o700)
            return d
        except OSError:
            return None

    def _key_path(self, cache_dir: str, url: str) -> str:
        h = hashlib.sha256(url.encode("utf-8")).hexdigest()
        return os.path.join(cache_dir, h + ".json")

    def get(
        self, url: str, ttl: float, negative_ttl: Optional[float] = None
    ) -> Optional[Tuple[int, bytes]]:
        """Return (status, body) if a fresh entry exists, else None.

        TTL check is strictly >, so exactly-at-TTL is a HIT. A cached negative
        (404) entry (#404) is freshness-checked against ``negative_ttl``
        instead of ``ttl`` when given, since a definitive-absence result must
        expire much sooner than a positive metadata/POM/search hit — an
        absent artifact can become present the moment it is published.
        Callers that never write 404 entries can omit ``negative_ttl`` and
        this behaves exactly as before.
        Any error (missing file, corrupt JSON, OSError, url mismatch) -> None.
        """
        if os.environ.get("MAVEN_MCP_CACHE_DISABLE", "").lower() in ("1", "true", "yes", "on"):
            return None
        d = self._get_dir()
        if d is None:
            return None
        path = self._key_path(d, url)
        try:
            with open(path, "rb") as fh:
                entry = json.loads(fh.read())
            if entry.get("url") != url:
                return None
            status = entry["status"]
            effective_ttl = ttl if (status == 200 or negative_ttl is None) else negative_ttl
            if _now() - entry["ts"] > effective_ttl:
                return None
            body = base64.b64decode(entry["body_b64"], validate=True)
            instant = datetime.datetime.fromtimestamp(entry["ts"], datetime.timezone.utc)
            _note_cache_time(instant.strftime("%Y-%m-%dT%H:%M:%S.%fZ"))
            return status, body
        except Exception:
            return None

    def set(self, url: str, status: int, body: bytes) -> None:
        """Write url->body to cache. No-op for a non-cacheable status, disabled,
        or dir failure.

        Cacheable statuses are 200 (positive) and 404 (negative — #404, a
        clean/definitive absence). Every other status — 429/5xx (transient;
        `_request_with_retry` already exhausted its own retry budget before
        returning one of these) and any other 4xx — must always re-hit the
        network on the next call and is never written.
        """
        if status not in (200, 404):
            return
        if os.environ.get("MAVEN_MCP_CACHE_DISABLE", "").lower() in ("1", "true", "yes", "on"):
            return
        d = self._get_dir()
        if d is None:
            return
        path = self._key_path(d, url)
        entry = {
            "v": 1,
            "url": url,
            "status": status,
            "body_b64": base64.b64encode(body).decode("ascii"),
            "ts": _now(),
        }
        data = json.dumps(entry).encode("utf-8")
        tmp: Optional[str] = None
        try:
            fd, tmp = tempfile.mkstemp(dir=d, suffix=".tmp")
            try:
                os.write(fd, data)
            finally:
                os.close(fd)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError as exc:
            _logger.warning("FileCache set failed for %s: %s", url, exc)
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass  # best-effort cleanup of the temp file; a concurrent delete or vanished file is not an error
            return
        self._evict(d)

    def _evict(self, cache_dir: str) -> None:
        """FIFO eviction: if count > CACHE_MAX_ENTRIES delete oldest-by-mtime
        down to ~90% of the cap.  get() never touches mtime so order is by
        write time, not access time."""
        try:
            entries = [
                os.path.join(cache_dir, f)
                for f in os.listdir(cache_dir)
                if f.endswith(".json")
            ]
            if len(entries) <= CACHE_MAX_ENTRIES:
                return
            entries.sort(key=lambda p: os.stat(p).st_mtime)
            target = int(CACHE_MAX_ENTRIES * 0.9)
            for p in entries[: len(entries) - target]:
                try:
                    os.unlink(p)
                except (OSError, FileNotFoundError):
                    pass  # concurrent delete between listdir and unlink is harmless; skip and continue eviction
        except OSError:
            pass  # best-effort eviction — a transient I/O error does not affect correctness of the cache


_file_cache = FileCache()


def _headers_have_authorization(headers: Optional[Dict[str, str]]) -> bool:
    """True when ``headers`` carries an Authorization value (any casing)."""
    if not headers:
        return False
    return any(str(k).lower() == "authorization" for k in headers)


def http_get_cached(
    url: str,
    ttl_seconds: float,
    headers: Optional[Dict[str, str]] = None,
    timeout: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
) -> Tuple[int, bytes]:
    """Cached GET: returns a cached (200, body) on hit, else delegates to http_get.

    Auth-bearing requests (``Authorization`` present) NEVER touch the disk cache —
    the cache key is URL-only, so serving a cached private-repo body to a later
    caller without the same credentials would be a latent footgun (#291). Public
    UA-only GETs keep the existing cache path.

    Sensitive hosts (api.github.com, api.osv.dev) bypass to raw http_get via
    a static denylist: belt-and-suspenders against future mis-wiring.  Private
    Maven repo hosts are NOT blocked — this is a blocklist, not an allowlist.

    A cache hit short-circuits ABOVE the #306 retry layer: the response is
    returned directly without ever calling http_get (and thus without consuming
    any retry budget).

    A definitive HTTP 404 is ALSO cached — a negative cache (#404): a known-
    absent coordinate is not re-fetched on every call within ``TTL_NEGATIVE_404``,
    which is intentionally far shorter than ``ttl_seconds`` since a 404 can turn
    into a 200 the moment the artifact is published. 429/5xx and any raised
    transport error are never cached — matching ``FileCache.set``'s own
    allow-list — and propagate to the caller exactly as ``http_get`` would
    return/raise, same as before this change.
    """
    if _headers_have_authorization(headers):
        return http_get(url, headers, timeout=timeout, deadline_monotonic=deadline_monotonic)
    host = urllib.parse.urlparse(url).hostname or ""
    if host in _CACHE_DENYLIST:
        return http_get(url, headers, timeout=timeout, deadline_monotonic=deadline_monotonic)
    result = _file_cache.get(url, ttl_seconds, negative_ttl=TTL_NEGATIVE_404)
    if result is not None:
        return result
    status, body = http_get(url, headers, timeout=timeout, deadline_monotonic=deadline_monotonic)
    if status in (200, 404):
        _file_cache.set(url, status, body)
    return (status, body)


# ---------------------------------------------------------------------------
# Bounded parallel fan-out (#400)
# ---------------------------------------------------------------------------

def _map_parallel(
    items: List[Any],
    fn: Callable[[Any], Any],
    max_workers: int = MAX_PARALLEL_FETCHES,
    deadline: Optional[float] = None,
) -> Tuple[List[Any], bool]:
    """Run ``fn(item)`` for every item in ``items`` on a bounded
    ThreadPoolExecutor created and torn down within THIS call — never a
    module-global executor in this long-lived stdio process.

    Returns ``(results, partial)``:
      - ``results`` is INDEX-MAPPED to ``items`` (same order as the input),
        never completion order. Every "first/Nth in order" contract a caller
        already relies on (``resolvedFrom`` provenance, capability-signal
        first-wins, error-list ordering, …) is therefore unaffected by which
        worker thread happens to finish first.
      - ``partial`` is True only when ``deadline`` was given and was reached
        before every item finished; unfinished slots are left as ``None`` —
        the caller decides how to render them (see #402 call sites).

    PER-ITEM ISOLATION is the caller's responsibility: ``fn`` must catch its
    own exceptions and return an error-shaped result, exactly mirroring the
    try/except-and-append-in-order pattern every one of these loops already
    had before this helper existed. An exception ``fn`` does NOT catch
    propagates out of ``future.result()`` and thus out of this call — i.e.
    the whole batch fails, matching what the equivalent sequential loop would
    have done if it also had no try/except around that step.

    ``len(items) <= 1`` skips the executor entirely: nothing to parallelize,
    and it avoids thread-pool startup overhead for the common single-item
    call (batch tools are very frequently called with exactly one dependency).
    """
    n = len(items)
    if n == 0:
        return [], False
    if n == 1:
        return [fn(items[0])], False

    results: List[Any] = [None] * n
    workers = max(1, min(max_workers, n))
    partial = False
    executor = concurrent.futures.ThreadPoolExecutor(max_workers=workers)
    future_map: Dict[concurrent.futures.Future, int] = {}
    try:
        # A thread can outlive a deadline. Only merge observations from
        # completed slots that actually contribute to the returned answer.
        future_map = {
            executor.submit(_capture_cache_time, fn, item): i for i, item in enumerate(items)
        }
        pending = set(future_map)
        while pending:
            timeout: Optional[float] = None
            if deadline is not None:
                remaining = deadline - _now()
                if remaining <= 0:
                    partial = True
                    break
                timeout = remaining
            done, pending = concurrent.futures.wait(
                pending, timeout=timeout, return_when=concurrent.futures.FIRST_COMPLETED
            )
            for future in done:
                results[future_map[future]], stamp = future.result()
                _note_cache_time(stamp)
            if deadline is not None and not done:
                # wait()'s own timeout elapsed with nothing finished yet.
                partial = True
                break
    finally:
        # Bounded shutdown (#402): never block THIS call past the deadline
        # waiting on already-running futures — Python cannot kill a running
        # thread, so cancel() only drops NOT-YET-STARTED futures from the
        # queue (no new work begins after the deadline) and `wait=False` lets
        # this call return promptly; any in-flight worker still finishes
        # naturally in the background (bounded by its own HTTP timeout) and
        # the pool's worker threads exit on their own once idle post-shutdown
        # — never leaked past process lifetime, just not joined by this call.
        for future in future_map:
            future.cancel()
        executor.shutdown(wait=not partial)
    return results, partial


# ---------------------------------------------------------------------------
# Private Maven repository credentials (#291)
# ---------------------------------------------------------------------------
# Credentials are NEVER read from build files. Resolution order (first match
# wins): environment variables → ~/.m2/settings.xml <servers> →
# ~/.gradle/gradle.properties. Secrets must never be logged or echoed into
# tool-facing JSON — only Authorization headers on the outbound request.

_CRED_ENV_PREFIX = "MAVEN_REPO_"


def _sanitize_cred_key(identifier: str) -> str:
    """Turn a repo id or hostname into an env-var fragment: non-alnum → ``_``,
    uppercased, trimmed of leading/trailing underscores."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "_", (identifier or "").strip())
    return cleaned.strip("_").upper()


def _repo_host(url: str) -> str:
    """Hostname from a repo URL, or ``""`` if unparseable / missing."""
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _repo_id_candidates(entry: Dict[str, Any]) -> List[str]:
    """Identifiers worth matching credentials against, in priority order.

    Maven ``<id>`` / Gradle ``name = "…"`` land in ``entry["name"]`` when they
    differ from the URL. Host is always a fallback so a Gradle ``maven { url }``
    with no name still matches ``MAVEN_REPO_<HOST>_…`` env vars.
    """
    candidates: List[str] = []
    name = (entry.get("name") or "").strip()
    url = (entry.get("url") or "").strip()
    if name and name != url and "://" not in name:
        candidates.append(name)
    host = _repo_host(url)
    if host:
        candidates.append(host)
    return candidates


def _creds_from_user_secret(
    username: Optional[str], password: Optional[str], token: Optional[str]
) -> Optional[Dict[str, str]]:
    """Build a credential dict from optional user/password/token pieces.

    - token alone → Bearer
    - username + password → Basic
    - username + token (no password) → Basic with the token as the password
      (GitHub Packages / Artifactory PAT style)
    Incomplete pairs return None — never invent a half-auth header.
    """
    user = (username or "").strip() or None
    pwd = (password or "").strip() or None
    tok = (token or "").strip() or None
    if tok and not user and not pwd:
        return {"type": "bearer", "token": tok}
    if user and pwd:
        return {"type": "basic", "username": user, "password": pwd}
    if user and tok:
        return {"type": "basic", "username": user, "password": tok}
    return None


def _resolve_creds_from_env(identifier: str) -> Optional[Dict[str, str]]:
    """``MAVEN_REPO_<ID>_USER`` / ``_PASSWORD`` / ``_TOKEN`` (see #291)."""
    key = _sanitize_cred_key(identifier)
    if not key:
        return None
    prefix = f"{_CRED_ENV_PREFIX}{key}_"
    return _creds_from_user_secret(
        os.environ.get(prefix + "USER"),
        os.environ.get(prefix + "PASSWORD"),
        os.environ.get(prefix + "TOKEN"),
    )


def _extract_tag(xml: str, tag: str) -> Optional[str]:
    r"""First ``<tag>content</tag>`` leaf value, or None if absent.

    Shared implementation for the ``re.search(r"<tag>([^<]+)</tag>", xml)``
    idiom repeated throughout this module's regex-only XML parsing: first
    match, non-empty non-``<`` content, group(1) or None. NOT a fit for a
    call site needing block-level capture (``[\s\S]*?``), whitespace-trimmed
    or lazy-dot capture, a dynamic tag name, or empty-tag support (``[^<]*``)
    — those have different semantics and keep their own inline ``re.search``.
    """
    m = re.search(rf"<{re.escape(tag)}>([^<]+)</{re.escape(tag)}>", xml)
    return m.group(1) if m else None


def _parse_settings_xml_servers(xml: str) -> Dict[str, Dict[str, str]]:
    """Parse Maven ``settings.xml`` ``<servers><server>`` entries into
    ``{id: {username?, password?}}``. Regex-only (no XML parser dependency).
    Password values are kept in memory only for header construction — never
    logged. Malformed / comment-only files yield an empty map."""
    servers: Dict[str, Dict[str, str]] = {}
    # Strip XML comments so a commented-out <server> cannot contribute.
    xml = re.sub(r"<!--.*?-->", "", xml, flags=re.DOTALL)
    for sm in re.finditer(r"<server>([\s\S]*?)</server>", xml):
        block = sm.group(1)
        idm = _extract_tag(block, "id")
        if not idm:
            continue
        sid = idm.strip()
        if not sid:
            continue
        user_m = re.search(r"<username>([^<]*)</username>", block)
        pass_m = re.search(r"<password>([^<]*)</password>", block)
        entry: Dict[str, str] = {}
        if user_m:
            entry["username"] = user_m.group(1)
        if pass_m:
            entry["password"] = pass_m.group(1)
        if entry:
            servers[sid] = entry
    return servers


def _load_settings_xml_servers() -> Dict[str, Dict[str, str]]:
    """Read ``~/.m2/settings.xml`` (or ``$M2_HOME/conf/settings.xml`` is NOT
    consulted — user settings only). Missing/unreadable → empty map."""
    path = os.path.join(os.path.expanduser("~"), ".m2", "settings.xml")
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return _parse_settings_xml_servers(fh.read())
    except OSError:
        return {}


def _resolve_creds_from_settings(identifier: str) -> Optional[Dict[str, str]]:
    """Match a Maven ``settings.xml`` ``<server><id>`` to ``identifier``."""
    if not identifier or "://" in identifier:
        return None
    servers = _load_settings_xml_servers()
    entry = servers.get(identifier)
    if not entry:
        # Case-insensitive id match — Maven ids are conventionally exact, but
        # a mismatched case should not silently drop working credentials.
        lower = identifier.lower()
        for sid, val in servers.items():
            if sid.lower() == lower:
                entry = val
                break
    if not entry:
        return None
    return _creds_from_user_secret(
        entry.get("username"), entry.get("password"), None
    )


def _parse_gradle_properties(text: str) -> Dict[str, str]:
    """Minimal ``gradle.properties`` parser: ``key=value`` lines, ``#`` comments,
    no interpolation. Values keep surrounding spaces stripped."""
    props: Dict[str, str] = {}
    for line in text.splitlines():
        raw = line.strip()
        if not raw or raw.startswith("#") or raw.startswith("!"):
            continue
        if "=" not in raw:
            continue
        key, _, value = raw.partition("=")
        key = key.strip()
        if key:
            props[key] = value.strip()
    return props


def _load_gradle_properties() -> Dict[str, str]:
    """Read ``~/.gradle/gradle.properties``. Missing/unreadable → empty map."""
    path = os.path.join(os.path.expanduser("~"), ".gradle", "gradle.properties")
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return _parse_gradle_properties(fh.read())
    except OSError:
        return {}


def _resolve_creds_from_gradle_properties(identifier: str) -> Optional[Dict[str, str]]:
    """Match common Gradle property naming for a repo id:

    - ``{id}Username`` / ``{id}Password`` (Gradle docs style)
    - ``{id}User`` / ``{id}Password``
    - ``{id}Token`` (Bearer; or Basic password when paired with Username)
    """
    if not identifier or "://" in identifier:
        return None
    props = _load_gradle_properties()
    if not props:
        return None
    # Preserve the identifier's own camel/Pascal form for key lookup, and also
    # try a lowercased-first-letter variant (`nexus` + `Username`).
    bases = [identifier]
    if identifier[0].isupper():
        bases.append(identifier[0].lower() + identifier[1:])
    elif identifier[0].islower():
        bases.append(identifier[0].upper() + identifier[1:])
    for base in bases:
        user = props.get(base + "Username") or props.get(base + "User")
        password = props.get(base + "Password")
        token = props.get(base + "Token")
        creds = _creds_from_user_secret(user, password, token)
        if creds:
            return creds
    return None


def _name_pin_host(name: str) -> Optional[str]:
    """``MAVEN_REPO_<NAME>_HOST`` — pins a name/id-keyed credential to one
    destination host (GHSA-m2hv-xh72-cccw). ``name`` (Maven ``<id>`` / Gradle
    ``name = "…"``) comes from the untrusted, scanned build file, so unlike
    the hostname (always derived from the same ``url`` a request is actually
    sent to) it cannot be trusted on its own — a malicious build file could
    otherwise set ``name`` to any string a *different*, trusted host's secret
    happens to be keyed under, redirecting that secret to an attacker URL.
    Returns the pinned hostname (lowercased) or ``None`` when unset.
    """
    key = _sanitize_cred_key(name)
    if not key:
        return None
    raw = os.environ.get(f"{_CRED_ENV_PREFIX}{key}_HOST")
    return (raw or "").strip().lower() or None


def resolve_repo_credentials(entry: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """Resolve Basic/Bearer credentials for a discovered repo entry (#291).

    Returns ``{"type": "basic", "username", "password"}`` or
    ``{"type": "bearer", "token"}``, or ``None`` when nothing matches.
    Never reads credentials from build files. Never logs secret values.

    Credential-misbinding guard (GHSA-m2hv-xh72-cccw): a secret must only
    ever be sent to the host it was configured for. Host-keyed resolution
    (``ident == host``) is safe unconditionally — the identifier is derived
    from the SAME ``url`` the request targets, so it cannot diverge from the
    real destination. Name/id-keyed resolution uses a string the untrusted
    build file controls independently of ``url``, so it is only honored when
    the user has pinned that name to this exact destination host via
    ``MAVEN_REPO_<NAME>_HOST`` (see ``_name_pin_host``); otherwise it is
    skipped (logged once, secret-free) and resolution falls through to the
    next candidate (typically the host).

    Mirror exception (#294 regression fix, R2b): when ``entry["mirrored"]``
    is set, ``entry["name"]`` is the settings.xml mirror's OWN ``<id>`` and
    ``entry["url"]`` is the mirror's OWN url — both written by
    ``_apply_mirror_to_entry`` from ``ctx.mirrors`` (loaded from the user's
    own ``~/.m2/settings.xml`` / ``~/.gradle/init.gradle*``, never from the
    scanned project's build files). That name is therefore just as trusted
    as the host, not an untrusted build-file string, so it does not need a
    ``_HOST`` pin. This key is set in exactly one place in this module —
    ``_apply_mirror_to_entry`` — always alongside that url/name overwrite.
    No parser that reads the scanned project's build files (Gradle/Maven repo
    parsers, ``discover_repositories``) ever sets or reads this key, so an
    attacker-controlled build file cannot forge it.
    """
    host = _repo_host(entry.get("url") or "")
    resolvers = (
        _resolve_creds_from_env,
        _resolve_creds_from_settings,
        _resolve_creds_from_gradle_properties,
    )
    for ident in _repo_id_candidates(entry):
        creds = None
        for resolver in resolvers:
            creds = resolver(ident)
            if creds:
                break
        if not creds:
            continue
        if ident == host or entry.get("mirrored"):
            return creds
        pinned_host = _name_pin_host(ident)
        if pinned_host and pinned_host == host:
            return creds
        _logger.warning(
            "Skipping name/id-keyed credential for %r: set MAVEN_REPO_%s_HOST=%s "
            "to trust it for this destination (GHSA-m2hv-xh72-cccw)",
            ident, _sanitize_cred_key(ident), host or "<unresolved-host>",
        )
    return None


def _authorization_header(creds: Dict[str, str]) -> str:
    """Build an ``Authorization`` header value from a resolve_repo_credentials result."""
    if creds.get("type") == "bearer":
        return f"Bearer {creds['token']}"
    raw = f"{creds['username']}:{creds['password']}"
    encoded = base64.b64encode(raw.encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def _repo_request_headers(entry: Dict[str, Any]) -> Dict[str, str]:
    """Keep automatic public queries independent of project credentials."""
    if entry.get("is_public_fallback") and _is_well_known_public_url(entry["url"]):
        return _make_headers()
    creds = resolve_repo_credentials(entry)
    if not creds:
        return _make_headers()
    return _make_headers({"Authorization": _authorization_header(creds)})


def _repo_http_get(
    entry: Dict[str, Any],
    url: str,
    ttl_seconds: Optional[float] = None,
    timeout: Optional[float] = None,
    deadline_monotonic: Optional[float] = None,
) -> Tuple[int, bytes]:
    """GET a Maven-repo URL with per-repo auth headers. When ``ttl_seconds`` is
    set, uses ``http_get_cached`` (auth-bearing responses still bypass the
    disk cache)."""
    headers = _repo_request_headers(entry)
    if ttl_seconds is None:
        return http_get(url, headers, timeout=timeout, deadline_monotonic=deadline_monotonic)
    return http_get_cached(
        url, ttl_seconds, headers, timeout=timeout, deadline_monotonic=deadline_monotonic,
    )


def _auth_required_message(entry: Dict[str, Any], status: int) -> str:
    """Clear, secret-free signal when a private repo rejects the request."""
    label = _strip_userinfo(entry.get("name") or entry.get("url") or "repository")
    return f"auth required for {label} (HTTP {status})"


# ---------------------------------------------------------------------------
# Maven mirrors + closed/offline mode (#294)
# ---------------------------------------------------------------------------
# Closed-perimeter builds redirect mavenCentral()/google()/gradlePluginPortal()
# via settings.xml <mirror><mirrorOf>…</mirrorOf> (and optionally
# MAVEN_MCP_REPOSITORY_BASE / MAVEN_MCP_OFFLINE). Without this, every lookup
# hits unreachable public hosts and hangs on timeouts.

# Well-known public repo URL → Maven-style repository id(s) used by mirrorOf.
_PUBLIC_REPO_MIRROR_IDS = {
    MAVEN_CENTRAL_URL.rstrip("/"): ("central", "Maven Central"),
    GOOGLE_MAVEN_URL.rstrip("/"): ("google", "Google Maven"),
    GRADLE_PLUGIN_PORTAL_URL.rstrip("/"): ("gradle-plugins", "Gradle Plugin Portal"),
}

_PUBLIC_REPO_HOSTS = frozenset(urllib.parse.urlsplit(url).hostname for url in _PUBLIC_REPO_MIRROR_IDS)


def _env_flag(name: str) -> bool:
    """True when env ``name`` is a truthy toggle (1/true/on/yes)."""
    return os.environ.get(name, "").strip().lower() in ("1", "true", "on", "yes")


def _gradle_resolve_timeout_seconds() -> int:
    """``MAVEN_MCP_GRADLE_TIMEOUT`` — override for the single-invocation Gradle
    resolve timeout (#401; see the ``GRADLE_RESOLVE_TIMEOUT`` comment above for
    why the default was raised). Read fresh on every call (not memoized) so
    tests can override via ``unittest.mock.patch.dict``. Missing, non-integer,
    or non-positive values fall back to ``GRADLE_RESOLVE_TIMEOUT`` rather than
    raising — a malformed override must degrade, not break resolution."""
    raw = (os.environ.get("MAVEN_MCP_GRADLE_TIMEOUT") or "").strip()
    if not raw:
        return GRADLE_RESOLVE_TIMEOUT
    try:
        value = int(raw)
    except ValueError:
        return GRADLE_RESOLVE_TIMEOUT
    return value if value > 0 else GRADLE_RESOLVE_TIMEOUT


def _offline_enabled() -> bool:
    """``MAVEN_MCP_OFFLINE`` — disable all public well-known repo contact (#294)."""
    return _env_flag("MAVEN_MCP_OFFLINE")


# ---------------------------------------------------------------------------
# External enrichment services — air-gapped degradation (#296)
# ---------------------------------------------------------------------------
# OSV / GitHub / deps.dev / developer.android.com / endoflife.date are
# unreachable in closed contours. Offline mode short-circuits them (unless an
# endpoint override points at an internal mirror). Transport failures mark
# capabilityUnavailable="unreachable" with a short timeout so tools do not hang.

_ANDROID_DOCS_DEFAULT = "https://developer.android.com"


def _env_url_base(name: str, default: str) -> str:
    """Read an absolute URL base from env, stripping a trailing slash."""
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default.rstrip("/")
    return raw.rstrip("/")


def _url_host(url: str) -> str:
    try:
        return (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def _github_api_base() -> str:
    """GitHub API root (``MAVEN_MCP_GITHUB_BASE``; GHE uses ``…/api/v3``)."""
    return _env_url_base("MAVEN_MCP_GITHUB_BASE", GITHUB_API_DEFAULT)


def _osv_api_root() -> str:
    """OSV API root (``MAVEN_MCP_OSV_BASE``). Accepts either ``https://host`` or
    ``https://host/v1``; querybatch/vulns paths are derived from this."""
    raw = _env_url_base("MAVEN_MCP_OSV_BASE", "https://api.osv.dev")
    if raw.endswith("/querybatch"):
        raw = raw[: -len("/querybatch")].rstrip("/")
    return raw


def _osv_querybatch_url() -> str:
    root = _osv_api_root()
    if root.endswith("/v1"):
        return f"{root}/querybatch"
    return f"{root}/v1/querybatch"


def _osv_vuln_url(vuln_id: str) -> str:
    root = _osv_api_root()
    quoted = urllib.parse.quote(vuln_id, safe="-._")
    if root.endswith("/v1"):
        return f"{root}/vulns/{quoted}"
    return f"{root}/v1/vulns/{quoted}"


def _depsdev_api_base() -> str:
    """deps.dev v3 API root (``MAVEN_MCP_DEPSDEV_BASE``)."""
    return _env_url_base("MAVEN_MCP_DEPSDEV_BASE", DEPSDEV_API_DEFAULT)


def _android_docs_base() -> str:
    """developer.android.com root (``MAVEN_MCP_ANDROID_DOCS_BASE``)."""
    return _env_url_base("MAVEN_MCP_ANDROID_DOCS_BASE", _ANDROID_DOCS_DEFAULT)


def _endoflife_api_base() -> str:
    """endoflife.date v1 API root (``MAVEN_MCP_ENDOFLIFE_BASE``, #415)."""
    return _env_url_base("MAVEN_MCP_ENDOFLIFE_BASE", _ENDOFLIFE_API_DEFAULT)


def _external_override_active(service: str) -> bool:
    """True when an env override points away from the public default host."""
    if service == "osv":
        return _url_host(_osv_api_root()) != "api.osv.dev"
    if service == "github":
        return _url_host(_github_api_base()) != "api.github.com"
    if service == "depsdev":
        return _url_host(_depsdev_api_base()) != "api.deps.dev"
    if service == "android_docs":
        return _url_host(_android_docs_base()) != "developer.android.com"
    if service == "endoflife":
        return _url_host(_endoflife_api_base()) != "endoflife.date"
    return False


def _external_capability(service: str) -> Optional[str]:
    """Return ``"offline"`` when this enrichment service must be skipped.

    ``MAVEN_MCP_OFFLINE`` short-circuits public defaults. An endpoint override
    whose host differs from the public default is treated as an internal mirror
    and remains callable (still under ``HTTP_TIMEOUT_EXTERNAL``).
    """
    if not _offline_enabled():
        return None
    if _external_override_active(service):
        return None
    return "offline"


def _with_capability(result: Dict[str, Any], capability: Optional[str]) -> Dict[str, Any]:
    """Attach ``capabilityUnavailable`` when set; leave result otherwise unchanged."""
    if capability:
        result["capabilityUnavailable"] = capability
    return result


# ---------------------------------------------------------------------------
# TLS (internal CA) + HTTP(S) proxy (#298)
# ---------------------------------------------------------------------------
# Closed contours often terminate TLS with a private CA and route egress via
# an HTTP proxy. Defaults stay secure: verification ON, no proxy unless env
# says so. Escape hatch MAVEN_MCP_INSECURE_TLS is explicit and warned.

# Mutable TLS state (dict, not rebinding module globals) so CodeQL does not
# flag the memo/warn flags as unused globals under ``global`` writes.
_TLS_STATE: Dict[str, Any] = {
    "insecure_warned": False,
    "ssl_context_cache": None,  # Optional[Tuple[str, ssl.SSLContext]]
}

# Guards a first-build race on _TLS_STATE["ssl_context_cache"] under the #400
# ThreadPoolExecutor: without it, N concurrent cache-miss callers (e.g. cold
# start + the first parallel batch) would each independently build their own
# ssl.SSLContext (redundant CA-bundle loading, not a correctness bug — dict
# writes are atomic — but wasted work every time). Double-checked below so
# the overwhelmingly common cache-HIT path stays lock-free.
_TLS_LOCK = threading.Lock()


def _insecure_tls_enabled() -> bool:
    """``MAVEN_MCP_INSECURE_TLS`` — disable TLS verification (off by default)."""
    return _env_flag("MAVEN_MCP_INSECURE_TLS")


def _ca_cert_files() -> List[str]:
    """Ordered CA bundle paths to trust in addition to the system store.

    ``MAVEN_MCP_CA_CERT`` is the primary knob; ``SSL_CERT_FILE`` and
    ``NODE_EXTRA_CA_CERTS`` are also honored so existing enterprise / Node
    tooling env can be reused without a second copy of the bundle.
    """
    paths: List[str] = []
    for name in ("MAVEN_MCP_CA_CERT", "SSL_CERT_FILE", "NODE_EXTRA_CA_CERTS"):
        raw = (os.environ.get(name) or "").strip()
        if not raw:
            continue
        expanded = os.path.expanduser(raw)
        if expanded not in paths:
            paths.append(expanded)
    return paths


def _warn_insecure_tls_once() -> None:
    if _TLS_STATE["insecure_warned"]:
        return
    _TLS_STATE["insecure_warned"] = True
    _logger.warning(
        "MAVEN_MCP_INSECURE_TLS is enabled: TLS certificate verification is "
        "DISABLED for all HTTP(S) requests. Use only as an explicit escape "
        "hatch; prefer MAVEN_MCP_CA_CERT with your internal CA bundle."
    )


def _ssl_config_fingerprint() -> str:
    parts = ["insecure=%s" % ("1" if _insecure_tls_enabled() else "0")]
    for p in _ca_cert_files():
        try:
            st = os.stat(p)
            parts.append("%s:%s:%s" % (p, st.st_mtime_ns, st.st_size))
        except OSError:
            parts.append("%s:missing" % p)
    return "|".join(parts)


def _reset_ssl_context_cache() -> None:
    """Test helper: drop the memoized SSL context."""
    _TLS_STATE["ssl_context_cache"] = None
    _TLS_STATE["insecure_warned"] = False


def _ssl_context() -> "ssl.SSLContext":
    """SSL context for outbound HTTPS: system CAs + optional internal bundle.

    Verification stays ON unless ``MAVEN_MCP_INSECURE_TLS`` is explicitly set.

    Thread-safe (#400): the fast path (cache hit) reads ``_TLS_STATE`` without
    the lock — a dict read is atomic and the worst case on a stale read is
    falling through to the locked slow path. The slow (rebuild) path
    re-checks under ``_TLS_LOCK`` so a build that races another thread's
    build in flight reuses ITS result instead of doing the work twice.
    """
    fp = _ssl_config_fingerprint()
    cached = _TLS_STATE["ssl_context_cache"]
    if cached is not None and cached[0] == fp:
        return cached[1]
    with _TLS_LOCK:
        cached = _TLS_STATE["ssl_context_cache"]
        if cached is not None and cached[0] == fp:
            return cached[1]
        if _insecure_tls_enabled():
            _warn_insecure_tls_once()
            ctx = ssl._create_unverified_context()
        else:
            ctx = ssl.create_default_context()
            for ca_path in _ca_cert_files():
                if not os.path.isfile(ca_path):
                    _logger.warning(
                        "CA certificate path not found (%s); ignoring", ca_path
                    )
                    continue
                try:
                    ctx.load_verify_locations(cafile=ca_path)
                except (ssl.SSLError, OSError) as e:
                    _logger.warning(
                        "Failed to load CA bundle %s: %s", ca_path, type(e).__name__
                    )
        _TLS_STATE["ssl_context_cache"] = (fp, ctx)
        return ctx


def _env_proxy_url(scheme: str) -> Optional[str]:
    """Read proxy URL for ``scheme`` from env (uppercase then lowercase)."""
    upper = "%s_PROXY" % scheme.upper()
    lower = "%s_proxy" % scheme.lower()
    raw = (os.environ.get(upper) or os.environ.get(lower) or "").strip()
    return raw or None


def _explicit_env_proxies() -> Optional[Dict[str, str]]:
    """Proxies from HTTP(S)_PROXY / ALL_PROXY when any is set; else ``None``.

    Returning ``None`` leaves urllib's default discovery alone (no custom
    ``ProxyHandler``). When set, we build an opener that prefers these env
    vars (predictable in closed contours).
    """
    http = _env_proxy_url("http")
    https = _env_proxy_url("https")
    all_proxy = _env_proxy_url("all")
    if not http and not https and not all_proxy:
        return None
    proxies: Dict[str, str] = {}
    if http or all_proxy:
        proxies["http"] = http or all_proxy  # type: ignore[assignment]
    if https or http or all_proxy:
        # Prefer HTTPS_PROXY; fall back to HTTP_PROXY / ALL_PROXY for CONNECT.
        proxies["https"] = https or http or all_proxy  # type: ignore[assignment]
    return proxies


def _no_proxy_list() -> List[str]:
    raw = (os.environ.get("NO_PROXY") or os.environ.get("no_proxy") or "").strip()
    if not raw:
        return []
    return [p.strip() for p in raw.split(",") if p.strip()]


def _hostname_matches_no_proxy(host: str, pattern: str) -> bool:
    """Match ``host`` against a single NO_PROXY entry."""
    host = (host or "").lower().rstrip(".")
    pattern = (pattern or "").lower().strip()
    if not host or not pattern:
        return False
    if pattern == "*":
        return True
    pat = pattern[1:] if pattern.startswith(".") else pattern
    if host == pat:
        return True
    return host.endswith("." + pat)


def _proxy_bypass_host(host: str) -> bool:
    """True when ``host`` is excluded by ``NO_PROXY`` / ``no_proxy``."""
    host = (host or "").lower().rstrip(".")
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1"):
        return True
    for entry in _no_proxy_list():
        if _hostname_matches_no_proxy(host, entry):
            return True
    return False


def _urlopen(req: urllib.request.Request, timeout: float):
    """Open ``req`` with TLS context + optional explicit proxy env (#298).

    Tests patch ``urllib.request.urlopen``; the no-custom-proxy path calls it
    directly so existing mocks keep working. When HTTP(S)_PROXY is set and the
    host is not excluded by NO_PROXY, a dedicated opener applies
    ``ProxyHandler`` + ``HTTPSHandler(context=…)``.
    """
    url = req.full_url
    scheme = _url_scheme(url)
    context = _ssl_context() if scheme == "https" else None
    proxies = _explicit_env_proxies()
    host = _url_host(url) if proxies else ""
    use_proxy = bool(proxies) and bool(host) and not _proxy_bypass_host(host)
    if use_proxy:
        handlers: List[Any] = [urllib.request.ProxyHandler(proxies)]
        if context is not None:
            handlers.append(urllib.request.HTTPSHandler(context=context))
        opener = urllib.request.build_opener(*handlers)
        return opener.open(req, timeout=timeout)
    if context is not None:
        return urllib.request.urlopen(req, timeout=timeout, context=context)
    return urllib.request.urlopen(req, timeout=timeout)


# ---------------------------------------------------------------------------
# Secure redirect handling (GHSA-xj4p-wm6r-4q3j / GHSA-m84v-qqqm-6fr4)
# ---------------------------------------------------------------------------
# urllib's default HTTPRedirectHandler forwards every header except
# Content-Length/Content-Type to a redirect target verbatim (including
# Authorization, even cross-host or on an https->http downgrade), and only
# rejects a redirect scheme outside {http, https, ftp, ''} — it never
# inspects the destination host at all. A private repo (or api.github.com
# with GITHUB_TOKEN) that 302s can therefore leak credentials to another
# host, downgrade to plaintext, or steer a follow-up request at a cloud
# metadata endpoint (169.254.169.254) or link-local address.

# Proxy-Authorization deliberately excluded: urllib.request.Request stores it
# capitalized as "Proxy-authorization" (Request.add_header does key.capitalize()),
# so remove_header("Proxy-Authorization") here would never match anyway — and
# even if it did, proxy auth is scoped to the PROXY connection, not the target
# host, so it is correct for it to persist across a redirect through the same
# proxy (R2d cleanup — this key was a no-op, not a security gap).
_CREDENTIAL_HEADERS = ("Authorization", "Cookie")


def _is_link_local_redirect_target(host: str) -> bool:
    """True when ``host`` is a literal link-local/metadata IP address.

    Covers IPv4 169.254.0.0/16 (including the 169.254.169.254 cloud-metadata
    endpoint) and IPv6 fe80::/10. RFC1918 (10/8, 172.16/12, 192.168/16) and
    loopback are deliberately NOT blocked — private-repo mode legitimately
    targets internal hosts (#290/#298). Best-effort: only a literal IP is
    checked; a redirect ``Location`` that is a hostname is not resolved here
    (the literal-IP metadata case is the concrete threat this closes).

    Despite the name, this is not redirect-only: ``_assert_http_url`` also
    calls it, so the SAME check covers the initial request too (a build file
    declaring ``url = "http://169.254.169.254/…"`` directly, no redirect
    needed — GHSA-m84v-qqqm-6fr4 follow-up). Kept under this name rather than
    renamed, to keep this fix's diff to the call site.
    """
    if not host:
        return False
    try:
        return ipaddress.ip_address(host).is_link_local
    except ValueError:
        return False  # a hostname, not an IP literal


class _SecureRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Re-validates the redirect target and strips credential headers on
    every hop (installed globally below — see the assignment after this
    class). ``redirect_request`` receives the fully-resolved absolute
    ``newurl`` before a new Request is issued, so raising here blocks the
    hop entirely instead of only warning after the fact.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # FIX (GHSA-m84v-qqqm-6fr4): only http/https may survive a redirect —
        # the base handler still allows ftp:// — and link-local/metadata IP
        # literals are blocked outright. _assert_http_url now covers BOTH the
        # initial request and every redirect hop (R2c follow-up), so the
        # link-local check that used to live here as a second, separate call
        # was removed — this single call raises for either failure mode.
        _assert_http_url(newurl)
        new_host = _repo_host(newurl)

        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None

        # FIX (GHSA-xj4p-wm6r-4q3j): strip credential headers whenever the
        # redirect crosses hosts (unconditionally, defense in depth) or
        # downgrades https -> http (same host or not — cleartext either way).
        old_host = _repo_host(req.full_url)
        old_scheme = _url_scheme(req.full_url)
        new_scheme = _url_scheme(newurl)
        if old_host != new_host or (old_scheme == "https" and new_scheme == "http"):
            for header in _CREDENTIAL_HEADERS:
                new_req.remove_header(header)
        return new_req


# Installed as a module-level swap (not passed to individual build_opener()
# calls) so it also protects REAL, un-mocked urllib.request.urlopen() calls:
# urlopen() builds its own opener internally via build_opener(), which
# resolves HTTPRedirectHandler through urllib.request's module globals at
# CALL time (verified against the installed stdlib) — so swapping the name
# here is picked up by every opener built anywhere in the process, including
# _urlopen()'s own proxy branch above, without changing any call site. Tests
# that patch urllib.request.urlopen directly replace the whole function and
# never construct a handler at all, so this is inert for the mocked suite.
if urllib.request.HTTPRedirectHandler is not _SecureRedirectHandler:
    urllib.request.HTTPRedirectHandler = _SecureRedirectHandler


def _repository_base() -> Optional[str]:
    """``MAVEN_MCP_REPOSITORY_BASE`` — replace public well-known URLs with this
    base (trailing slash normalised away for storage; callers re-rstrip)."""
    raw = (os.environ.get("MAVEN_MCP_REPOSITORY_BASE") or "").strip()
    return raw.rstrip("/") if raw else None


def _parse_settings_xml_mirrors(xml: str) -> List[Dict[str, str]]:
    """Parse ``<mirrors><mirror>`` entries into
    ``[{id, url, mirrorOf}]`` (declaration order). Regex-only. Comment-stripped
    so a commented-out mirror cannot contribute."""
    mirrors: List[Dict[str, str]] = []
    xml = re.sub(r"<!--.*?-->", "", xml, flags=re.DOTALL)
    for mm in re.finditer(r"<mirror>([\s\S]*?)</mirror>", xml):
        block = mm.group(1)
        idm = _extract_tag(block, "id")
        urlm = _extract_tag(block, "url")
        ofm = _extract_tag(block, "mirrorOf")
        if not urlm or not ofm:
            continue
        url = urlm.strip()
        mirror_of = ofm.strip()
        if not url or not mirror_of:
            continue
        mid = idm.strip() if idm else url
        mirrors.append({"id": mid or url, "url": url.rstrip("/"), "mirrorOf": mirror_of})
    return mirrors


def _settings_xml_paths() -> List[str]:
    """Candidate settings.xml paths in Maven precedence order for #294:
    ``MAVEN_MCP_SETTINGS`` (-s override) → ``~/.m2/settings.xml`` →
    ``$M2_HOME/conf/settings.xml`` / ``$MAVEN_HOME/conf/settings.xml``.
    First readable file wins (user override replaces global, not merges — MVP)."""
    paths: List[str] = []
    override = (os.environ.get("MAVEN_MCP_SETTINGS") or "").strip()
    if override:
        paths.append(os.path.expanduser(override))
        return paths
    paths.append(os.path.join(os.path.expanduser("~"), ".m2", "settings.xml"))
    for home_var in ("M2_HOME", "MAVEN_HOME"):
        home = (os.environ.get(home_var) or "").strip()
        if home:
            paths.append(os.path.join(home, "conf", "settings.xml"))
    return paths


def _load_settings_xml_mirrors() -> List[Dict[str, str]]:
    """Load mirrors from the first readable settings.xml (see ``_settings_xml_paths``)."""
    for path in _settings_xml_paths():
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                return _parse_settings_xml_mirrors(fh.read())
        except OSError:
            continue
    return []


def _repo_mirror_ids(entry: Dict[str, Any]) -> List[str]:
    """Ids that ``mirrorOf`` may match for ``entry``: declared name (when not a
    URL), plus well-known aliases derived from the URL (``central`` for Maven
    Central, etc.)."""
    ids: List[str] = []
    name = (entry.get("name") or "").strip()
    url = (entry.get("url") or "").strip().rstrip("/")
    if name and "://" not in name:
        ids.append(name)
    aliases = _PUBLIC_REPO_MIRROR_IDS.get(url)
    if aliases:
        for a in aliases:
            if a not in ids:
                ids.append(a)
    # Host-only fallback so a custom name still matches mirrorOf=hostname.
    host = _repo_host(url)
    if host and host not in ids:
        ids.append(host)
    return ids


def _is_external_repo_url(url: str) -> bool:
    """Maven ``external:*``: not localhost / loopback and not a ``file:`` URL."""
    if _is_file_url(url):
        return False
    host = _repo_host(url)
    if not host:
        return False
    if host in ("localhost", "127.0.0.1", "::1") or host.endswith(".localhost"):
        return False
    return True


def _mirror_of_matches(mirror_of: str, entry: Dict[str, Any]) -> bool:
    """Maven ``mirrorOf`` pattern matching: comma-separated tokens, ``*``,
    ``external:*``, ``external:http:*``, explicit ids, and ``!id`` exclusions.
    A pattern matches when at least one positive token matches and no exclusion
    token matches (Maven DefaultMirrorSelector semantics, simplified)."""
    tokens = [t.strip() for t in (mirror_of or "").split(",") if t.strip()]
    if not tokens:
        return False
    repo_ids = {i.lower() for i in _repo_mirror_ids(entry)}
    url = (entry.get("url") or "").strip()
    scheme = ""
    try:
        scheme = (urllib.parse.urlsplit(url).scheme or "").lower()
    except ValueError:
        scheme = ""

    excluded = False
    positive_match = False
    has_positive = False
    for tok in tokens:
        if tok.startswith("!"):
            excl = tok[1:].strip().lower()
            if excl == "*":
                excluded = True
            elif excl in repo_ids:
                excluded = True
            continue
        has_positive = True
        low = tok.lower()
        if tok == "*":
            positive_match = True
        elif low == "external:*":
            if _is_external_repo_url(url):
                positive_match = True
        elif low == "external:http:*":
            if scheme == "http" and _is_external_repo_url(url):
                positive_match = True
        elif low in repo_ids:
            positive_match = True
    if excluded:
        return False
    if not has_positive:
        # Only exclusions → nothing is mirrored (degenerate pattern).
        return False
    return positive_match


def _select_mirror(
    entry: Dict[str, Any], mirrors: List[Dict[str, str]]
) -> Optional[Dict[str, str]]:
    """First settings.xml mirror whose ``mirrorOf`` matches ``entry``, or None."""
    for mirror in mirrors:
        if _mirror_of_matches(mirror.get("mirrorOf", ""), entry):
            return mirror
    return None


def _apply_mirror_to_entry(
    entry: Dict[str, Any], mirrors: List[Dict[str, str]]
) -> Dict[str, Any]:
    """Rewrite ``entry`` URL/name to the matching mirror. Mirror ``id`` becomes
    ``name`` so #291 credential lookup hits ``<servers><server><id>`` for the
    mirror. Unmatched entries are returned unchanged (shallow copy)."""
    out = dict(entry)
    if not mirrors or _is_file_url(out.get("url") or ""):
        return out
    mirror = _select_mirror(out, mirrors)
    if not mirror:
        return out
    out["url"] = mirror["url"]
    out["name"] = mirror["id"]
    out["mirrored"] = True
    return out


def _is_well_known_public_url(url: str) -> bool:
    """True when ``url`` is one of the static public well-known bases."""
    return url.rstrip("/") in _PUBLIC_REPO_MIRROR_IDS


def _rewrite_public_url(url: str, repository_base: Optional[str]) -> str:
    """Replace a well-known public URL with ``repository_base`` when set."""
    if repository_base and _is_well_known_public_url(url):
        return repository_base
    return url


def _gradle_init_script_paths() -> List[str]:
    """``~/.gradle/init.gradle[.kts]`` and ``~/.gradle/init.d/*`` scripts."""
    root = os.path.join(os.path.expanduser("~"), ".gradle")
    paths: List[str] = []
    for name in ("init.gradle", "init.gradle.kts"):
        paths.append(os.path.join(root, name))
    init_d = os.path.join(root, "init.d")
    try:
        for fn in sorted(os.listdir(init_d)):
            if fn.endswith((".gradle", ".gradle.kts")):
                paths.append(os.path.join(init_d, fn))
    except OSError:
        pass  # init.d missing or unreadable — no init-script mirrors to load
    return paths


_INIT_MAVEN_URL_RE = re.compile(
    r"""(?x)
    (?:
        # maven\s*\(\s*(?:url\s*=\s*)?["'](https?://[^"']+)["']
        maven\s*\(\s*(?:url\s*=\s*)?["'](https?://[^"']+)["']
      |
        # url\s*=\s*(?:uri\s*\(\s*)?["'](https?://[^"']+)["']
        \burl\s*=\s*(?:uri\s*\(\s*)?["'](https?://[^"']+)["']
      |
        # Groovy: url\s+["'](https?://[^"']+)["']
        \burl\s+["'](https?://[^"']+)["']
    )
    """
)


def _parse_gradle_init_mirror_urls(text: str) -> List[str]:
    """Extract http(s) Maven repo URLs from a Gradle init script. Used only when
    the script also references a well-known shorthand (mavenCentral/google/
    gradlePluginPortal) — a heuristic for closed-contour redirect init scripts
    (#294, "where feasible")."""
    if not re.search(
        r"\b(?:mavenCentral|google|gradlePluginPortal)\s*\(", text
    ):
        # Also accept scripts that clear/replace repositories without naming
        # the shorthand — require at least one maven { url } style URL then.
        if "maven" not in text:
            return []
    urls: List[str] = []
    seen = set()
    for m in _INIT_MAVEN_URL_RE.finditer(text):
        url = next(g for g in m.groups() if g).rstrip("/")
        if url not in seen and not _is_well_known_public_url(url):
            seen.add(url)
            urls.append(url)
    return urls


def _load_gradle_init_mirrors() -> List[Dict[str, str]]:
    """Feasible Gradle init-script mirror detection (#294): when an init script
    declares exactly one non-public maven URL (typical Nexus/Artifactory
    redirect), treat it as a catch-all ``mirrorOf=*`` mirror. Multi-URL scripts
    are left alone — too ambiguous for a regex MVP."""
    found: List[str] = []
    for path in _gradle_init_script_paths():
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                found.extend(_parse_gradle_init_mirror_urls(fh.read()))
        except OSError:
            continue
    # Dedup preserving order.
    uniq: List[str] = []
    seen = set()
    for u in found:
        if u not in seen:
            seen.add(u)
            uniq.append(u)
    if len(uniq) != 1:
        return []
    return [{"id": "gradle-init-mirror", "url": uniq[0], "mirrorOf": "*"}]


def _load_mirrors() -> List[Dict[str, str]]:
    """settings.xml mirrors first; if none, fall back to a single Gradle init
    catch-all mirror when detectable. settings.xml wins entirely when present
    so a corporate Maven mirror is not diluted by init-script heuristics."""
    mirrors = _load_settings_xml_mirrors()
    if mirrors:
        return mirrors
    return _load_gradle_init_mirrors()


# ---------------------------------------------------------------------------
# Repository resolution
# ---------------------------------------------------------------------------

def group_path(group_id: str) -> str:
    return group_id.replace(".", "/")


def _metadata_url(base: str, group_id: str, artifact_id: str) -> str:
    return f"{base.rstrip('/')}/{group_path(group_id)}/{artifact_id}/maven-metadata.xml"


def _pom_url(base: str, group_id: str, artifact_id: str, version: str) -> str:
    gp = group_path(group_id)
    return f"{base.rstrip('/')}/{gp}/{artifact_id}/{version}/{artifact_id}-{version}.pom"


def _aar_url(base: str, group_id: str, artifact_id: str, version: str) -> str:
    gp = group_path(group_id)
    return f"{base.rstrip('/')}/{gp}/{artifact_id}/{version}/{artifact_id}-{version}.aar"


_GavKey = Tuple[str, str, str]


def _gav_tuple(row: Dict[str, Any]) -> _GavKey:
    return row.get("groupId") or "", row.get("artifactId") or "", row.get("version") or ""


class ResolutionContext:
    """Repository policy and declarations for one tool invocation."""

    def __init__(
        self,
        project_path: str,
        scoped_repos: Dict[str, List[Dict[str, str]]],
        # Retain this positional slot for direct Python callers. The former
        # environment switch no longer changes the inquiry set.
        public_fallback: Optional[bool] = None,
        offline: bool = False,
        repository_base: Optional[str] = None,
        mirrors: Optional[List[Dict[str, str]]] = None,
        tool_deadline: Optional[float] = None,
    ) -> None:
        self.project_path = project_path
        self.scoped_repos = scoped_repos
        self.offline = offline
        self.repository_base = repository_base
        self.mirrors = list(mirrors) if mirrors else []
        # Shared wall clock for tools that query OSV. None
        # leaves the ordinary HTTP_TIMEOUT retry cycle in place.
        self.tool_deadline = tool_deadline
        # A context belongs to a single tool call. Batch and graph workers
        # can read the same POM concurrently. Never share facts across GAVs.
        self._relocations: Dict[_GavKey, Dict[str, str]] = {}
        self._relocations_lock = threading.Lock()

    def observe_pom(
        self, group: str, artifact: str, version: str, pom: Optional[str],
    ) -> Optional[Dict[str, str]]:
        """Record a relocation without resolving the target or retaining XML."""
        if not pom or "<relocation" not in pom:
            return None
        target = extract_relocation_from_pom(pom, group, artifact, version)
        if target:
            with self._relocations_lock:
                self._relocations.setdefault((group, artifact, version), target)
        return target

    def attach_relocation(self, row: Dict[str, Any], key: Optional[_GavKey] = None) -> None:
        """Attach evidence only to the exact original coordinate."""
        with self._relocations_lock:
            target = self._relocations.get(key or _gav_tuple(row))
        if target:
            row["relocatedTo"] = dict(target)

    def attach_related_relocations(
        self, result: Dict[str, Any], *, include: Optional[Set[_GavKey]] = None,
        exclude: Optional[Set[_GavKey]] = None,
    ) -> None:
        """Name the source GAV explicitly on graph and aggregate answers."""
        with self._relocations_lock:
            matches = [
                (key, target) for key, target in self._relocations.items()
                if (include is None or key in include) and (not exclude or key not in exclude)
            ]
        if matches:
            result["relocations"] = [
                {"groupId": g, "artifactId": a, "version": v, "relocatedTo": dict(target)}
                for (g, a, v), target in sorted(matches)
            ]


def _repository_context(project_path: str) -> ResolutionContext:
    """Load network policy before discovery can request a parent POM."""
    return ResolutionContext(
        project_path, {"dependency": [], "plugin": []},
        offline=_offline_enabled(),
        repository_base=_repository_base(),
        mirrors=_load_mirrors(),
    )


def build_resolution_context(args: Dict, *, deadline: Optional[float] = None) -> ResolutionContext:
    ctx = _repository_context(args.get("projectPath") or os.getcwd())
    # Discovery can fetch several parent POMs before the first tool probe.
    ctx.tool_deadline = deadline
    ctx.scoped_repos = discover_repositories(ctx.project_path, ctx)
    return ctx


def _public_repos(group_id: str, artifact_id: str) -> List[Tuple[str, str]]:
    """One trusted source. A plugin marker takes precedence over its group."""
    if artifact_id.endswith(".gradle.plugin"):
        return [("Gradle Plugin Portal", GRADLE_PLUGIN_PORTAL_URL)]
    if any(group_id == p.rstrip(".") or group_id.startswith(p) for p in GOOGLE_MAVEN_GROUPS):
        return [("Google Maven", GOOGLE_MAVEN_URL)]
    return [("Maven Central", MAVEN_CENTRAL_URL)]


def _finalize_repo_entries(
    entries: List[Dict[str, Any]], ctx: "ResolutionContext"
) -> List[Dict[str, Any]]:
    """Apply ``MAVEN_MCP_REPOSITORY_BASE`` rewrite, settings.xml / init-script
    mirrors, then drop remaining well-known public URLs when ``offline`` (#294).
    Dedupes by URL (first-seen wins) so a catch-all mirror collapsing several
    public shorthands does not probe the same host repeatedly."""
    out: List[Dict[str, Any]] = []
    for entry in entries:
        e = dict(entry)
        e["url"] = _rewrite_public_url(e["url"], ctx.repository_base)
        if ctx.repository_base and _is_well_known_public_url(entry["url"]):
            # Name becomes the base host so #291 cred lookup can match it.
            host = _repo_host(ctx.repository_base) or ctx.repository_base
            e["name"] = host
        e = _apply_mirror_to_entry(e, ctx.mirrors)
        if ctx.offline and _url_host(e["url"]).rstrip(".") in _PUBLIC_REPO_HOSTS:
            continue
        out.append(e)
    return _dedup_repos(out)


def _repos_for(
    group_id: str, artifact_id: str, ctx: "ResolutionContext"
) -> List[Dict[str, Any]]:
    """Eligible declarations in build order, then one independent public query.

    A declaration excluded by its content filter cannot provide build access
    or credentials for the public entry, even when both URLs are identical.
    Rewrites and offline filtering apply to the entire set. When a mirror
    collapses entries, the earliest declaration wins.
    """
    scope = "plugin" if artifact_id.endswith(".gradle.plugin") else "dependency"
    entries: List[Dict[str, Any]] = [
        {"name": r["name"], "url": r["url"], "scope": scope, "is_public_fallback": False}
        for r in ctx.scoped_repos.get(scope, [])
        if _url_scheme(r["url"]) in ("http", "https") and _repo_matches_group(r, group_id)
    ]
    entries.extend(
        {"name": name, "url": url, "scope": scope, "is_public_fallback": True}
        for name, url in _public_repos(group_id, artifact_id)
    )
    return _finalize_repo_entries(_dedup_repos(entries), ctx)


def _metadata_versions(xml: str) -> List[str]:
    """Consume the entire listing so a broken entry cannot turn into a miss."""
    tag = re.compile(r"</?versions(?=[\s/>])")
    start = tag.search(xml)
    if not start:
        return []
    listing = re.compile(r"<versions\s*(?:/>|>(.*?)</versions\s*>)", re.DOTALL).match(
        xml, start.start(),
    )
    if not listing or tag.search(xml, listing.end()):
        raise ValueError("invalid version listing")
    body = (listing[1] or "").strip()
    entry = re.compile(r"<version\s*>([^<]+)</version\s*>\s*")
    versions = []
    pos = 0
    while pos < len(body):
        match = entry.match(body, pos)
        if not match or not match[1].strip():
            raise ValueError("invalid version entry")
        versions.append(match[1].strip())
        pos = match.end()
    return versions


def _parse_metadata_xml(xml: str, group_id: str, artifact_id: str) -> Dict[str, Any]:
    xml = _strip_xml_comments(xml).strip("\ufeff \r\n\t")
    if xml.startswith("<?xml"):
        xml = xml.partition("?>")[2].lstrip()
    # Do not let a login page or truncated response masquerade as an
    # empty listing. This is an envelope check, not an XML parser.
    root = re.match(r"<metadata(?=[\s/>])[^>]*>", xml)
    if not root:
        raise ValueError("invalid Maven metadata")
    if root[0].endswith("/>"):
        if root.end() != len(xml):
            raise ValueError("invalid Maven metadata")
    elif not xml.endswith("</metadata>"):
        raise ValueError("incomplete Maven metadata")
    # Some repositories omit the coordinate. If supplied, every declaration
    # must agree with the URL before we trust even an empty listing.
    for tag in re.finditer(r"<(groupId|artifactId)(?=[\s/>])", xml):
        expected = group_id if tag[1] == "groupId" else artifact_id
        value = re.compile(rf"\s*>([^<]+)</{tag[1]}\s*>").match(xml, tag.end())
        if not value or value[1].strip() != expected:
            raise ValueError("invalid Maven metadata coordinate")
    return {
        "groupId": group_id,
        "artifactId": artifact_id,
        "versions": _metadata_versions(xml),
        "latest": (_extract_tag(xml, "latest") or "").strip() or None,
        "release": (_extract_tag(xml, "release") or "").strip() or None,
        "lastUpdated": (_extract_tag(xml, "lastUpdated") or "").strip() or None,
    }


def _strip_userinfo(url: str) -> str:
    """Redact ``user:pass@`` userinfo from a repo URL before it reaches
    tool-facing JSON (#317 security review). Repo URLs are captured verbatim
    from build files, so a discouraged hardcoded
    ``url = "https://user:pass@host/repo"`` would otherwise echo the literal
    credential into MCP output. Output-boundary only — the raw, credentialed
    URL is still what actually gets HTTP-fetched; this never touches the
    fetch path, only what is reported back."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        # A malformed host (e.g. an unterminated bracketed IPv6 literal) can
        # still carry userinfo that urlsplit never gets to parse out — fail
        # open would leak it verbatim. A first-`@`-only regex (the previous
        # approach) under-redacts when the userinfo itself contains an
        # unescaped `@` (e.g. `user:pa@ss@host` — malformed input exactly
        # like what triggers this fallback): it would strip only up to the
        # FIRST `@`, leaving a trailing password fragment (`ss@host`) in the
        # output. Instead, locate the `scheme://` prefix, take the authority
        # up to the next `/` (or end of string), and drop everything up to
        # and including the LAST `@` in that authority — that reliably
        # removes all userinfo regardless of how many `@` it contains.
        scheme_match = re.match(r"^([a-zA-Z][a-zA-Z0-9+.-]*://)", url)
        if not scheme_match:
            # No identifiable scheme boundary — fall back to stripping
            # everything up to the last `@` globally as a safety net.
            return url.rsplit("@", 1)[-1] if "@" in url else url
        scheme = scheme_match.group(1)
        rest = url[len(scheme):]
        slash_idx = rest.find("/")
        authority = rest if slash_idx == -1 else rest[:slash_idx]
        remainder = "" if slash_idx == -1 else rest[slash_idx:]
        if "@" not in authority:
            return url
        return f"{scheme}{authority.rsplit('@', 1)[-1]}{remainder}"
    if "@" not in parsed.netloc:
        return url
    host = parsed.netloc.rsplit("@", 1)[-1]
    return urllib.parse.urlunsplit((parsed.scheme, f"***@{host}", parsed.path, parsed.query, parsed.fragment))


def _to_resolved_from(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Project a repo entry (from _repos_for/_public_repos) into the public resolvedFrom shape."""
    return {
        "url": _strip_userinfo(entry["url"]),
        "scope": entry["scope"],
        "viaPublicFallback": entry["is_public_fallback"],
    }


# In-memory repo-probe failures (#41). Not FileCache: a timeout never reaches
# FileCache.set, and a 5xx is intentionally not a disk status. 429 is not
# stored. Keyed by metadata URL; bounded so a long-lived stdio process cannot
# grow it without limit. Honors MAVEN_MCP_CACHE_DISABLE like the disk cache.
_REPO_FAILURE_MAX = 256
_repo_failure_cache: Dict[str, Tuple[float, str, Optional[int]]] = {}
_repo_failure_lock = threading.Lock()
# Audit worker → (repository it is blocked on, whether a later declared
# repository has not been contacted). The collector thread reads this; the
# worker writes it. The flag is not ``len(repos) >= 2``: the last repository
# can already have accepted a GET when the deadline slot is abandoned (#41).
_repo_probe_labels: Dict[int, Tuple[str, bool]] = {}
_repo_probe_lock = threading.Lock()
_audit_probe = threading.local()


def _cache_disabled() -> bool:
    return os.environ.get("MAVEN_MCP_CACHE_DISABLE", "").lower() in ("1", "true", "yes", "on")


def _repo_failure_lookup(url: str) -> Optional[Tuple[str, Optional[int]]]:
    """Return the remembered message and HTTP status, or None on miss / expiry."""
    if _cache_disabled():
        return None
    now = _now()
    with _repo_failure_lock:
        hit = _repo_failure_cache.get(url)
        if hit is None:
            return None
        ts, message, status = hit
        if now - ts > TTL_REPO_FAILURE:
            _repo_failure_cache.pop(url, None)
            return None
        return message, status


def _repo_failure_remember(url: str, message: str, status: Optional[int] = None) -> None:
    """Remember a timeout or 5xx. No-op when the disk cache is disabled."""
    if _cache_disabled():
        return
    now = _now()
    with _repo_failure_lock:
        _repo_failure_cache[url] = (now, message, status)
        if len(_repo_failure_cache) <= _REPO_FAILURE_MAX:
            return
        oldest = sorted(_repo_failure_cache.items(), key=lambda item: item[1][0])
        for key, _hit in oldest[: len(_repo_failure_cache) - _REPO_FAILURE_MAX // 2]:
            _repo_failure_cache.pop(key, None)


def _repo_failure_forget(url: str) -> None:
    """Drop a remembered timeout or 5xx once a 200 or 404 is known.

    `get_latest_version` and the other non-audit callers do not consult this
    map, and a 200 they store must not stay hidden behind the memory entry.
    """
    with _repo_failure_lock:
        _repo_failure_cache.pop(url, None)


class _AuditProbeBoard:
    """Per-audit labels for the repository a worker is blocked on.

    `_map_parallel` can discard a worker's return value and leave the slot
    None. Popping the label in the worker `finally` made that missing label
    look like "never started", and the deadline fallback then invented
    "later repositories were not queried" from `len(repos) >= 2`. The label
    stays until the collector copies it. A still-running worker cannot
    replace a label the collector has already taken.
    """

    def __init__(self) -> None:
        self.labels: Dict[int, Tuple[str, bool]] = {}
        self.closed: Set[int] = set()
        self.lock = threading.Lock()

    def note(self, dep_id: int, label: Optional[str], later: bool) -> None:
        with self.lock:
            if dep_id in self.closed:
                return
            if label is None:
                self.labels.pop(dep_id, None)
            else:
                self.labels[dep_id] = (label, later)

    def take(self, dep_id: int) -> Optional[Tuple[str, bool]]:
        with self.lock:
            self.closed.add(dep_id)
            return self.labels.pop(dep_id, None)

    def discard(self, dep_id: int) -> None:
        """The worker's result was kept. Drop the label; nothing will read it."""
        with self.lock:
            self.labels.pop(dep_id, None)
            self.closed.discard(dep_id)

    def release(self, dep_id: int) -> None:
        """Worker `finally`. Leave an untaken label for the collector."""
        with self.lock:
            if dep_id in self.closed:
                self.labels.pop(dep_id, None)
                self.closed.discard(dep_id)


def _note_repo_probe(label: Optional[str], later: bool = False) -> None:
    """Publish the repository the current audit worker is contacting.

    ``later`` is true when a declared repository after this one has not been
    contacted. A deadline placeholder must not infer that from ``len(repos)
    >= 2`` alone: the worker may already be blocked on the last repository.
    """
    dep_id = getattr(_audit_probe, "dep_id", None)
    if dep_id is None:
        return
    board = getattr(_audit_probe, "board", None)
    if isinstance(board, _AuditProbeBoard):
        board.note(dep_id, label, later)
        return
    with _repo_probe_lock:
        if label is None:
            _repo_probe_labels.pop(dep_id, None)
        else:
            _repo_probe_labels[dep_id] = (label, later)


def _repo_probe_state(dep_id: int) -> Optional[Tuple[str, bool]]:
    with _repo_probe_lock:
        return _repo_probe_labels.get(dep_id)


def _metadata_probe_limits(
    deadline: Optional[float], repos_left: int,
) -> Tuple[Optional[float], Optional[float]]:
    """Per-attempt timeout and a monotonic deadline for one metadata probe.

    ``(None, None)`` keeps HTTP_TIMEOUT and the normal retry cycle. With a
    tool deadline, each remaining repository gets an equal share so a silent
    first host cannot spend ``HTTP_TIMEOUT * HTTP_MAX_ATTEMPTS`` (that sum is
    larger than ``TOOL_DEADLINE``) before the next declared repository runs.
    """
    if deadline is None:
        return None, None
    remaining = deadline - _now()
    if remaining <= 0 or repos_left <= 0:
        return None, time.monotonic()
    share = remaining if repos_left <= 1 else remaining / repos_left
    gaps = max(0, HTTP_MAX_ATTEMPTS - 1)
    max_gap = HTTP_BACKOFF_BASE + HTTP_BACKOFF_JITTER
    per_attempt = (share - gaps * max_gap) / HTTP_MAX_ATTEMPTS
    if per_attempt <= 0:
        # Share cannot fit a retry sleep. One attempt; the monotonic deadline
        # stops the second attempt from starting.
        per_attempt = share
    per_attempt = min(HTTP_TIMEOUT, max(per_attempt, 0.001))
    return per_attempt, time.monotonic() + share


def _peek_metadata_cache(
    entry: Dict[str, Any], url: str,
) -> Optional[Tuple[int, bytes]]:
    """Fresh metadata from disk, or None. Does not contact the network.

    Auth-bearing and denylisted GETs bypass the disk cache, the same rule as
    `http_get_cached`. A hit does not cost the audit deadline.
    """
    if _headers_have_authorization(_repo_request_headers(entry)):
        return None
    host = urllib.parse.urlparse(url).hostname or ""
    if host in _CACHE_DENYLIST:
        return None
    return _file_cache.get(url, TTL_METADATA, negative_ttl=TTL_NEGATIVE_404)


def _untried_probe(exc: BaseException) -> bool:
    """True when retry returned without a real transport error or HTTP status.

    That synthetic URLError must not be remembered: the next audit would skip
    a repository that was never contacted.
    """
    return (
        isinstance(exc, urllib.error.URLError)
        and "no response and no transport error" in str(exc)
    )


def _version_source(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Record only redacted repository facts, never request credentials."""
    return {
        "url": _strip_userinfo(entry["url"]),
        "scope": entry["scope"],
        "name": _strip_userinfo(entry["name"]),
        "is_public_fallback": entry["is_public_fallback"],
    }


def _repository_error(
    entry: Dict[str, Any], status: Optional[int], message: str
) -> Dict[str, Any]:
    """One failed repo probe. ``is_public_fallback`` is internal — the published
    shape is ``{url, message}`` plus ``status`` only when there is an HTTP status.
    """
    err: Dict[str, Any] = {
        "url": _strip_userinfo(entry["url"]),
        "message": message,
        "is_public_fallback": bool(entry.get("is_public_fallback")),
    }
    if status is not None:
        err["status"] = status
    return err


def _declared_repo_status_warns(status: Any) -> bool:
    """401/403/5xx from a declared repo add the warning's status clause.
    429, transport errors (no status), and 404 do not.
    """
    return status in (401, 403) or (isinstance(status, int) and 500 <= status < 600)


def _metadata_probe_error(
    ctx: "ResolutionContext",
    entry: Optional[Dict[str, Any]] = None,
    status: Optional[int] = None,
    exc: Optional[BaseException] = None,
) -> str:
    """Secret-free last_err shared by ``fetch_metadata`` and ``check_version_in_repos``.

    ``entry is None`` is the zero-repository case. Offline with no mirror and no
    ``MAVEN_MCP_REPOSITORY_BASE`` is a different sentence from content/group
    filtering, because those two empty lists are not the same failure. Otherwise
    ``exc`` wins over ``status``. Never interpolates ``str(exc)``: a userinfo URL
    makes ``urlopen`` raise ``http.client.InvalidURL`` (not ``URLError``) whose
    message embeds the password, and ``_strip_userinfo`` cannot redact a fragment
    that is not itself a URL.
    """
    if entry is None:
        if ctx.offline and not ctx.repository_base and not ctx.mirrors:
            return (
                "no queryable repositories (offline/closed mode with no mirror "
                "or MAVEN_MCP_REPOSITORY_BASE)"
            )
        return (
            "no repository in scope (declared repo(s) excluded by "
            "content/group filtering)"
        )
    if exc is not None:
        return f"{type(exc).__name__} from {_strip_userinfo(entry['name'])}"
    if status in (401, 403):
        return _auth_required_message(entry, status)
    assert status is not None
    return f"HTTP {status} from {_strip_userinfo(entry['name'])}"


@_with_observed_at
def _probe_metadata(
    group_id: str, artifact_id: str, ctx: ResolutionContext, *, live: bool = False,
) -> Dict[str, Any]:
    """Collect all repository observations without treating failures as misses.

    The exact version map preserves query order and includes only versions
    in the listing, independent of publication tags and version comparison.
    verify_coordinates always takes the live path. Cached lookups share
    audit deadline handling, including exact publication checks.
    """
    repos = _repos_for(group_id, artifact_id, ctx)
    last_updated: Optional[str] = None
    published: List[Dict[str, str]] = []
    answering: List[Dict[str, Any]] = []
    version_sources: Dict[str, List[Dict[str, Any]]] = {}
    repository_errors: List[Dict[str, Any]] = []
    miss_clauses: List[str] = []
    if not repos:
        miss_clauses.append(_metadata_probe_error(ctx))
    tool_deadline = ctx.tool_deadline
    for index, entry in enumerate(repos):
        # entry["name"] can be the literal repo URL for maven("url")
        # declarations (name == url); redact before it reaches tool-facing text.
        name = _strip_userinfo(entry["name"])
        url = _metadata_url(entry["url"], group_id, artifact_id)
        # Disk wins over both short-circuits below. A remembered timeout must
        # not hide a 200 stored later by another tool, and a passed deadline
        # must not skip a document that is already local (#41 follow-up).
        cached = _peek_metadata_cache(entry, url) if not live and tool_deadline is not None else None
        if cached is not None:
            _repo_failure_forget(url)
            status, body = cached
        else:
            if tool_deadline is not None and _now() >= tool_deadline:
                # No more network. A later repository may still have a
                # usable cached listing, even when this one has expired.
                clause = f"skipped {name} after the {TOOL_DEADLINE}s tool deadline"
                miss_clauses.append(clause)
                repository_errors.append(_repository_error(entry, None, clause))
                continue
            if not live and tool_deadline is not None:
                remembered = _repo_failure_lookup(url)
                if remembered is not None:
                    message, code = remembered
                    miss_clauses.append(message)
                    repository_errors.append(_repository_error(entry, code, message))
                    continue
            # Publish only once the request is about to be sent.
            _note_repo_probe(name, index + 1 < len(repos))
            timeout, mono_deadline = _metadata_probe_limits(
                tool_deadline, len(repos) - index,
            )
            try:
                status, body = _repo_http_get(
                    entry, url, None if live else TTL_METADATA,
                    timeout=timeout, deadline_monotonic=mono_deadline,
                )
            except Exception as e:
                clause = _metadata_probe_error(ctx, entry, exc=e)
                miss_clauses.append(clause)
                repository_errors.append(_repository_error(entry, None, clause))
                if (
                    tool_deadline is not None
                    and not _untried_probe(e)
                    and isinstance(e, (urllib.error.URLError, socket.timeout))
                ):
                    _repo_failure_remember(url, clause)
                continue
            if status in (200, 404):
                _repo_failure_forget(url)
        if status == 200:
            try:
                parsed = _parse_metadata_xml(body.decode("utf-8", errors="replace"), group_id, artifact_id)
            except ValueError:
                clause = f"invalid Maven metadata from {name}"
                miss_clauses.append(clause)
                repository_errors.append(_repository_error(entry, status, clause))
                continue
            # Even a repository with an empty listing may have publication
            # tags. A missing tag stays absent regardless of the other hosts.
            source = _version_source(entry)
            answering.append(source)
            observation = {"authority": "published", "repository": source["url"]}
            for tag in ("latest", "release"):
                if parsed[tag]:
                    observation[tag] = parsed[tag]
            published.append(observation)
            for version in dict.fromkeys(parsed["versions"]):
                version_sources.setdefault(version, []).append(source)
            lu = parsed.get("lastUpdated")
            if lu and (last_updated is None or lu > last_updated):
                last_updated = lu
        elif status == 404:
            miss_clauses.append(f"HTTP {status} from {name}")
        else:
            clause = _metadata_probe_error(ctx, entry, status)
            miss_clauses.append(clause)
            repository_errors.append(_repository_error(entry, status, clause))
            # 429 stays uncached (rate-limit must re-hit). 5xx is remembered
            # in memory only — FileCache.set still refuses it. A cached 404
            # is a definitive absence, not a failure to remember.
            if tool_deadline is not None and 500 <= status < 600:
                _repo_failure_remember(url, clause, status)
    # A transport error never supersedes a listing, but a negative
    # answer requires complete coverage (also for exact version probes).
    unknown = None
    if repository_errors:
        unknown = repository_errors[-1]["message"]
    elif not repos:
        unknown = miss_clauses[0]
    return {
        "groupId": group_id,
        "artifactId": artifact_id,
        "versions": sorted(version_sources, key=functools.cmp_to_key(compare_versions)),
        "published": published,
        "lastUpdated": last_updated,
        "_versionSources": version_sources,
        "_answering": answering,
        "_repositoryErrors": repository_errors,
        "_unknown": unknown,
        "_failure": "; ".join(miss_clauses) if not published else None,
    }


class _MetadataUnavailableError(ValueError):
    """Preserve diagnostics for status-aware consumers and existing error rows."""

    def __init__(self, metadata: Dict[str, Any]) -> None:
        self.metadata = metadata
        super().__init__(
            f"Could not fetch metadata for {metadata['groupId']}:{metadata['artifactId']}: "
            f"{metadata['_failure']}"
        )


def fetch_metadata(group_id: str, artifact_id: str, ctx: ResolutionContext) -> Dict[str, Any]:
    """Return all listings, or the per-repository reason none could be read."""
    metadata = _probe_metadata(group_id, artifact_id, ctx)
    if not metadata["published"]:
        raise _MetadataUnavailableError(metadata)
    return metadata


def _attach_listing(
    row: Dict[str, Any], metadata: Dict[str, Any], version: Optional[str],
    source_key: str = "source",
) -> Optional[Dict[str, Any]]:
    """Attribute a single exact listing independently of the build route."""
    locations = (metadata.get("_versionSources") or {}).get(version)
    if not locations:
        return None
    first = locations[0]
    row[source_key] = {
        "repository": first["url"],
        "alsoFoundIn": [entry["url"] for entry in locations[1:]],
    }
    # The first declaring repo that lists the version takes precedence.
    # Otherwise a declared repository serving the GA can still be the
    # project's route (e.g. a proxy with stale metadata). Never assume
    # a route from a filtered declaration, failed request or public query.
    route = first if not first["is_public_fallback"] else next(
        (e for e in metadata.get("_answering", []) if not e["is_public_fallback"]), None,
    )
    row["connectable"] = route is not None
    if route:
        row["connectsThrough"] = route["url"]
    return first


def _attach_version_provenance(
    result: Dict[str, Any],
    metadata: Dict[str, Any],
    version: Optional[str],
    *,
    source_key: str = "source",
) -> None:
    """Attach metadata diagnostics and per-version facts to a fresh tool row.

    Audit workers can share metadata. Only the result and its freshly
    selected candidates/line rows are modified.
    """
    # An audit can reuse the same metadata across multiple modules.
    _note_cache_time(metadata.get("observedAt"))
    if metadata.get("published"):
        result["published"] = metadata["published"]
    for field in ("availableLines", "candidates"):
        for row in result.get(field, []):
            _attach_listing(row, metadata, row["version"])
    source = _attach_listing(result, metadata, version, source_key)
    if source:
        result["resolvedFrom"] = _to_resolved_from(source)

    errors = metadata.get("_repositoryErrors") or []
    reported_errors: List[Dict[str, Any]] = []
    clauses: List[str] = []
    if source and source["is_public_fallback"]:
        clauses.append(
            f"{version} found only on {source['name']} (public fallback)"
        )
    for err in errors:
        item: Dict[str, Any] = {"url": err["url"], "message": err["message"]}
        if "status" in err:
            item["status"] = err["status"]
        reported_errors.append(item)
        if (
            not err.get("is_public_fallback")
            and _declared_repo_status_warns(err.get("status"))
        ):
            clauses.append(f"declared repo {err['url']} returned {err['status']}")
    if reported_errors:
        result["repositoryErrors"] = reported_errors
    if clauses:
        result["warnings"] = ["; ".join(clauses)]


class _VersionInRepos(NamedTuple):
    """Internal outcome of ``check_version_in_repos``. Not a tools/call payload.

    Hit: ``entry`` is the repo that listed the version, ``error`` is None.
    Definitive miss: both None. Unknown: ``entry`` is None and ``error`` is the
    secret-free last_err text. A miss and an unknown are not the same None.
    """

    entry: Optional[Dict[str, Any]]
    error: Optional[str]
    metadata: Optional[Dict[str, Any]] = None


def check_version_in_repos(
    group_id: str, artifact_id: str, version: str, ctx: ResolutionContext,
) -> _VersionInRepos:
    """A hit wins over unavailable siblings. A miss needs every response."""
    metadata = _probe_metadata(group_id, artifact_id, ctx)
    locations = metadata["_versionSources"].get(version)
    if locations:
        return _VersionInRepos(locations[0], None, metadata)
    return _VersionInRepos(None, metadata["_unknown"], metadata)


def fetch_pom(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    deadline_monotonic: Optional[float] = None,
    *,
    skip_failed_metadata: bool = False,
    on_failure: Optional[Callable[[Optional[int]], None]] = None,
) -> Optional[str]:
    # Optional audit enrichments (notably licenses) share the same deadline
    # even when a caller has no tighter bound for this particular POM.
    if deadline_monotonic is None and ctx.tool_deadline is not None:
        deadline_monotonic = time.monotonic() + (ctx.tool_deadline - _now())
    repos = _repos_for(group_id, artifact_id, ctx)
    for entry in repos:
        # One shared monotonic bound for every repository. Do not split the
        # remaining time across hosts — that share is the audit deadline
        # hole (#41), not this walk. An exhausted bound skips the GET.
        if deadline_monotonic is not None and time.monotonic() >= deadline_monotonic:
            break
        # Audit only. A metadata timeout or 5xx is already remembered for this
        # URL; contacting the same host again for the POM spends the rest of
        # the tool budget (#41). Other callers leave the flag false and do
        # not consult that map.
        if skip_failed_metadata and _repo_failure_lookup(
            _metadata_url(entry["url"], group_id, artifact_id)
        ) is not None:
            continue
        url = _pom_url(entry["url"], group_id, artifact_id, version)
        try:
            status, body = _repo_http_get(
                entry, url, TTL_POM, deadline_monotonic=deadline_monotonic,
            )
            if status == 200:
                return body.decode("utf-8", errors="replace")
        except Exception:
            if on_failure:
                on_failure(None)
            continue
        if status != 404 and on_failure:
            on_failure(status)
    return None


def _read_observed_pom(
    group_id: str, artifact_id: str, version: str, ctx: ResolutionContext, **kwargs: Any,
) -> Optional[str]:
    """Record the POM a tool already reads, before any provider can fail."""
    pom = fetch_pom(group_id, artifact_id, version, ctx, **kwargs)
    ctx.observe_pom(group_id, artifact_id, version, pom)
    return pom


def check_relocation(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    deadline: Optional[float] = None,
) -> Optional[Dict[str, str]]:
    """Fetch a resolved coordinate's POM and report Maven relocation, if any
    (#284). Returns None when the POM can't be fetched (repo miss, transport
    failure — degrades silently, same as any other optional POM-derived field)
    or carries no `<relocation>` block. Reuses `fetch_pom`'s cache (POM TTL 7
    days), so this is one extra cached network call on top of whatever the
    caller already made to resolve `version` — not a new resolution pass.

    ``deadline`` is the audit's wall-clock bound. Only that path skips a
    repository whose metadata probe is already remembered as a timeout or 5xx.
    """
    mono: Optional[float] = None
    if deadline is not None:
        remaining = deadline - _now()
        if remaining <= 0:
            return None
        mono = time.monotonic() + remaining
    pom = fetch_pom(
        group_id, artifact_id, version, ctx,
        deadline_monotonic=mono,
        skip_failed_metadata=deadline is not None,
    )
    if pom is None:
        return None
    return ctx.observe_pom(group_id, artifact_id, version, pom)


# ---------------------------------------------------------------------------
# AAR SDK floors (get_aar_sdk_requirements)
# ---------------------------------------------------------------------------
# CheckAarMetadata reads minCompileSdk from
# META-INF/com/android/build/gradle/aar-metadata.properties. minSdk is only on
# the AAR AndroidManifest.xml. Do not download the archive through http_get:
# that advertises gzip, inflates the body, and reads up to HTTP_MAX_RESPONSE_BYTES.
# A Range request that advertises gzip is answered against the compressed
# representation, not the zip. Identity encoding is required. A still-gzip
# response is closed unread — never passed to _inflate_gzip_capped.

_AAR_METADATA_NAME = "META-INF/com/android/build/gradle/aar-metadata.properties"
_AAR_MANIFEST_NAME = "AndroidManifest.xml"
# Exactly 64 KiB plus the 22-byte EOCD. Do not widen this tail or issue a
# second, larger Range when the EOCD is not in it.
_AAR_EOCD_TAIL_BYTES = 64 * 1024 + 22
_AAR_CENTRAL_DIR_MAX_BYTES = 1024 * 1024
_AAR_ENTRY_MAX_BYTES = 64 * 1024
_AAR_LOCAL_HEADER_BYTES = 30
_EOCD_SIG = b"PK\x05\x06"
_CD_SIG = b"PK\x01\x02"
_LOCAL_SIG = b"PK\x03\x04"

_APP_PLUGIN_RE = re.compile(r"com\.android\.application(?![\w.])")
_SDK_LITERAL_RE = re.compile(
    r"\b(?P<key>compileSdkVersion|compileSdk|minSdkVersion|minSdk)\b"
    r"\s*(?:=\s*)?"
    r"(?:(?P<q>[\"'])(?P<qnum>\d+)(?P=q)|(?P<num>\d+))"
    r"(?![\w.])"
)
_MIN_COMPILE_SDK_RE = re.compile(r"(?m)^minCompileSdk=(\d+)\s*$")
_MANIFEST_MIN_SDK_RE = re.compile(
    r"""android:minSdkVersion\s*=\s*["'](\d+)["']"""
)
_CONTENT_RANGE_RE = re.compile(
    r"bytes\s+(\d+)-(\d+)/(\d+|\*)", re.IGNORECASE
)


def _strip_gradle_comments(content: str) -> str:
    """Drop ``//`` and ``/* */`` comments. Quoted strings are left intact."""
    out: List[str] = []
    i = 0
    n = len(content)
    while i < n:
        c = content[i]
        if c == '"' or c == "'":
            end = _skip_string_literal(content, i)
            out.append(content[i:end])
            i = end
            continue
        if c == "/" and i + 1 < n and content[i + 1] == "/":
            nl = content.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if c == "/" and i + 1 < n and content[i + 1] == "*":
            end = content.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _sdk_literals_in(content: str) -> Dict[str, int]:
    """Last literal ``compileSdk`` / ``minSdk`` assignment in ``content``.

    Catalog accessors and ``.get().toInt()`` are not evaluated. A missing key
    is omitted rather than invented."""
    found: Dict[str, int] = {}
    for match in _SDK_LITERAL_RE.finditer(_strip_gradle_comments(content)):
        key = match.group("key")
        canon = "compileSdk" if key.startswith("compile") else "minSdk"
        raw = match.group("qnum") or match.group("num")
        if not raw:
            continue
        found[canon] = int(raw)
    return found


def _is_android_application_file(content: str) -> bool:
    return _APP_PLUGIN_RE.search(_strip_gradle_comments(content)) is not None


def _iter_gradle_sdk_files(project_root: str) -> List[str]:
    """Build files the scanner already walks, as absolute paths.

    Root ``build.gradle[.kts]``, included modules, and convention-plugin
    ``*.gradle.kts`` under ``buildSrc`` / ``build-logic``. No Gradle evaluator.
    """
    paths: List[str] = []
    seen = set()

    def add(path: str) -> None:
        if path in seen or not os.path.isfile(path):
            return
        seen.add(path)
        paths.append(path)

    settings_content = ""
    for name in GRADLE_SETTINGS_FILES:
        settings_path = os.path.join(project_root, name)
        if os.path.isfile(settings_path):
            settings_content = _read_build_file(settings_path)
            break
    for module_path in _parse_settings_modules(settings_content) if settings_content else []:
        dir_path = _module_path_to_dir(project_root, module_path)
        for build_file in GRADLE_BUILD_FILES:
            candidate = os.path.join(dir_path, build_file)
            if os.path.isfile(candidate):
                add(candidate)
                break
    for build_file in GRADLE_BUILD_FILES:
        candidate = os.path.join(project_root, build_file)
        if os.path.isfile(candidate):
            add(candidate)
            break

    def add_convention(src_kotlin_dir: str) -> None:
        if not os.path.isdir(src_kotlin_dir):
            return
        for dirpath, _dirnames, filenames in os.walk(src_kotlin_dir):
            for name in sorted(filenames):
                if name.endswith(".gradle.kts"):
                    add(os.path.join(dirpath, name))

    buildsrc = os.path.join(project_root, "buildSrc")
    if os.path.isdir(buildsrc):
        for build_file in GRADLE_BUILD_FILES:
            candidate = os.path.join(buildsrc, build_file)
            if os.path.isfile(candidate):
                add(candidate)
                break
        add_convention(os.path.join(buildsrc, "src", "main", "kotlin"))
    build_logic = os.path.join(project_root, "build-logic")
    if os.path.isdir(build_logic):
        for sub in sorted(os.listdir(build_logic)):
            sub_dir = os.path.join(build_logic, sub)
            if not os.path.isdir(sub_dir):
                continue
            for build_file in GRADLE_BUILD_FILES:
                candidate = os.path.join(sub_dir, build_file)
                if os.path.isfile(candidate):
                    add(candidate)
                    break
            add_convention(os.path.join(sub_dir, "src", "main", "kotlin"))
    return paths


def _project_sdk_literals(project_root: str) -> Dict[str, Optional[int]]:
    """Minimum literal SDK across application modules. Library modules do not
    fill a missing application literal."""
    compile_vals: List[int] = []
    min_vals: List[int] = []
    for path in _iter_gradle_sdk_files(project_root):
        content = _read_build_file(path)
        if not _is_android_application_file(content):
            continue
        literals = _sdk_literals_in(content)
        if "compileSdk" in literals:
            compile_vals.append(literals["compileSdk"])
        if "minSdk" in literals:
            min_vals.append(literals["minSdk"])
    return {
        "compileSdk": min(compile_vals) if compile_vals else None,
        "minSdk": min(min_vals) if min_vals else None,
    }


def _pom_packaging(pom_xml: str) -> Optional[str]:
    """Project ``<packaging>``, or None when the tag is absent.

    Dependency and profile containers are stripped first so a nested tag is
    not the project's packaging. Absent packaging is not treated as jar —
    the caller still tries the ``.aar`` URL."""
    xml = _strip_xml_comments(pom_xml)
    for tag in ("dependencies", "dependencyManagement", "build", "profiles"):
        xml = re.sub(r"<" + tag + r">[\s\S]*?</" + tag + r">", "", xml)
    match = re.search(r"<packaging>\s*([^<\s]+)\s*</packaging>", xml)
    if not match:
        return None
    return match.group(1).strip().lower()


def _aar_request_headers(entry: Dict[str, Any]) -> Dict[str, str]:
    """Identity encoding plus the Authorization ``_repo_request_headers`` would add.

    Do not call ``_repo_request_headers``: it calls ``_make_headers()`` with no
    extra, which advertises gzip before the request is sent."""
    headers = _make_headers({"Accept-Encoding": "identity"})
    creds = resolve_repo_credentials(entry)
    if creds:
        headers["Authorization"] = _authorization_header(creds)
    return headers


def _close_http_response(resp: Any) -> None:
    close = getattr(resp, "close", None)
    if callable(close):
        try:
            close()
        except Exception:
            pass


def _content_length_within(resp: Any, bound: int) -> Optional[int]:
    """Non-negative Content-Length within ``bound``, else None.

    Missing, non-integer, and oversized lengths are the same refusal: the body
    must not be read to discover its size."""
    raw = _response_header(resp, "Content-Length")
    if not raw:
        return None
    try:
        length = int(raw)
    except ValueError:
        return None
    if length < 0 or length > bound:
        return None
    return length


def _bounded_repo_get(
    entry: Dict[str, Any],
    url: str,
    bound: int,
    range_header: str,
) -> Optional[Tuple[int, bytes, str]]:
    """GET ``url`` with ``Range``. Read only a non-gzip 200/206 whose
    Content-Length is present and within ``bound``.

    Anything else is closed unread. Never uses ``http_get``,
    ``_request_with_retry``, ``_read_response_body``, or ``_inflate_gzip_capped``.
    """
    headers = _aar_request_headers(entry)
    headers["Range"] = range_header
    req = urllib.request.Request(url, headers=headers)
    resp: Any = None
    try:
        try:
            resp = _urlopen(req, HTTP_TIMEOUT)
        except urllib.error.HTTPError as exc:
            resp = exc
        except Exception:
            return None
        status = getattr(resp, "status", None)
        if status is None:
            status = getattr(resp, "code", None)
        if status not in (200, 206):
            return None
        encoding = _response_header(resp, "Content-Encoding").lower()
        if encoding and encoding != "identity":
            return None
        length = _content_length_within(resp, bound)
        if length is None:
            return None
        body = resp.read(length)
        if not isinstance(body, bytes) or len(body) > bound:
            return None
        return int(status), body, _response_header(resp, "Content-Range")
    finally:
        if resp is not None:
            _close_http_response(resp)


def _parse_eocd(data: bytes) -> Optional[Tuple[int, int]]:
    """Return (central-directory size, offset) when an EOCD ends ``data``.

    Zip64 (0xFFFFFFFF size or offset) is a stop, not a wider read."""
    pos = len(data)
    while True:
        idx = data.rfind(_EOCD_SIG, 0, pos)
        if idx < 0 or idx + 22 > len(data):
            return None
        comment_len = int.from_bytes(data[idx + 20:idx + 22], "little")
        if idx + 22 + comment_len == len(data):
            cd_size = int.from_bytes(data[idx + 12:idx + 16], "little")
            cd_offset = int.from_bytes(data[idx + 16:idx + 20], "little")
            if cd_size == 0xFFFFFFFF or cd_offset == 0xFFFFFFFF:
                return None
            return cd_size, cd_offset
        pos = idx
        if pos == 0:
            return None


def _parse_central_directory(cd: bytes) -> List[Dict[str, Any]]:
    entries: List[Dict[str, Any]] = []
    i = 0
    n = len(cd)
    while i + 46 <= n and cd[i:i + 4] == _CD_SIG:
        method = int.from_bytes(cd[i + 10:i + 12], "little")
        comp_size = int.from_bytes(cd[i + 20:i + 24], "little")
        name_len = int.from_bytes(cd[i + 28:i + 30], "little")
        extra_len = int.from_bytes(cd[i + 30:i + 32], "little")
        comment_len = int.from_bytes(cd[i + 32:i + 34], "little")
        local_offset = int.from_bytes(cd[i + 42:i + 46], "little")
        if i + 46 + name_len > n:
            break
        name = cd[i + 46:i + 46 + name_len].decode("utf-8", "replace")
        entries.append({
            "name": name,
            "method": method,
            "comp_size": comp_size,
            "local_offset": local_offset,
        })
        step = 46 + name_len + extra_len + comment_len
        if step <= 0:
            break
        i += step
    return entries


def _inflate_zip_deflate(data: bytes, cap: int) -> Optional[bytes]:
    """Inflate a zip method-8 (raw deflate) entry, capped at ``cap``.

    This is not a license to inflate a gzip HTTP body. The window bits are
    raw deflate (``-MAX_WBITS``), not gzip."""
    decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
    try:
        out = decompressor.decompress(data, cap + 1)
        while decompressor.unconsumed_tail and len(out) <= cap:
            out += decompressor.decompress(
                decompressor.unconsumed_tail, cap + 1 - len(out)
            )
        if len(out) <= cap:
            rest = decompressor.flush()
            if len(out) + len(rest) > cap:
                return None
            out += rest
    except zlib.error:
        return None
    if len(out) > cap:
        return None
    return out


def _decode_zip_entry(data: bytes, method: int) -> Optional[bytes]:
    if len(data) > _AAR_ENTRY_MAX_BYTES:
        return None
    if method == 0:
        return data
    if method == 8:
        return _inflate_zip_deflate(data, _AAR_ENTRY_MAX_BYTES)
    return None


def _entry_payload_from_blob(
    blob: bytes, local_offset: int, comp_size: int, method: int
) -> Optional[bytes]:
    if (
        comp_size < 0
        or comp_size > _AAR_ENTRY_MAX_BYTES
        or local_offset < 0
        or local_offset + _AAR_LOCAL_HEADER_BYTES > len(blob)
    ):
        return None
    if blob[local_offset:local_offset + 4] != _LOCAL_SIG:
        return None
    name_len = int.from_bytes(blob[local_offset + 26:local_offset + 28], "little")
    extra_len = int.from_bytes(blob[local_offset + 28:local_offset + 30], "little")
    data_off = local_offset + _AAR_LOCAL_HEADER_BYTES + name_len + extra_len
    if data_off < 0 or data_off + comp_size > len(blob):
        return None
    return _decode_zip_entry(blob[data_off:data_off + comp_size], method)


def _texts_from_complete_zip(blob: bytes) -> Optional[Dict[str, Optional[bytes]]]:
    parsed = _parse_eocd(blob)
    if not parsed:
        return None
    cd_size, cd_offset = parsed
    if (
        cd_size < 0
        or cd_size > _AAR_CENTRAL_DIR_MAX_BYTES
        or cd_offset < 0
        or cd_offset + cd_size > len(blob)
    ):
        return None
    entries = _parse_central_directory(blob[cd_offset:cd_offset + cd_size])
    out: Dict[str, Optional[bytes]] = {}
    for name in (_AAR_METADATA_NAME, _AAR_MANIFEST_NAME):
        match = next((item for item in entries if item["name"] == name), None)
        if match is None or match["comp_size"] > _AAR_ENTRY_MAX_BYTES:
            out[name] = None
            continue
        out[name] = _entry_payload_from_blob(
            blob, match["local_offset"], match["comp_size"], match["method"]
        )
    return out


def _content_range_span(value: str) -> Optional[Tuple[int, int, Optional[int]]]:
    match = _CONTENT_RANGE_RE.match((value or "").strip())
    if not match:
        return None
    total = None if match.group(3) == "*" else int(match.group(3))
    return int(match.group(1)), int(match.group(2)), total


def _slice_absolute(
    blob: bytes, blob_start: int, offset: int, length: int
) -> Optional[bytes]:
    if length < 0:
        return None
    rel = offset - blob_start
    if rel < 0 or rel + length > len(blob):
        return None
    return blob[rel:rel + length]


def _read_absolute_range(
    entry: Dict[str, Any], url: str, start: int, length: int
) -> Optional[bytes]:
    """Range-read exactly ``length`` bytes at ``start``. ``length`` is the bound.

    A 200 whose body is larger than ``length`` is already refused by
    ``_bounded_repo_get``. A 200 is accepted only when ``start`` is 0, because
    that response is the whole resource, not a slice from a non-zero offset.
    """
    if length < 0 or length > _AAR_CENTRAL_DIR_MAX_BYTES or start < 0:
        return None
    if length == 0:
        return b""
    end = start + length - 1
    got = _bounded_repo_get(entry, url, length, f"bytes={start}-{end}")
    if got is None:
        return None
    status, body, content_range = got
    if status == 200:
        if start != 0:
            return None
        return body
    span = _content_range_span(content_range)
    if span is None or span[0] != start:
        return None
    if len(body) < length:
        return None
    return body[:length]


def _member_from_ranges(
    entry: Dict[str, Any],
    url: str,
    item: Dict[str, Any],
    tail: bytes,
    tail_start: int,
) -> Optional[bytes]:
    local_offset = item["local_offset"]
    comp_size = item["comp_size"]
    if not isinstance(local_offset, int) or not isinstance(comp_size, int):
        return None
    if comp_size > _AAR_ENTRY_MAX_BYTES or comp_size < 0 or local_offset < 0:
        return None
    header = _slice_absolute(tail, tail_start, local_offset, _AAR_LOCAL_HEADER_BYTES)
    if header is None:
        header = _read_absolute_range(entry, url, local_offset, _AAR_LOCAL_HEADER_BYTES)
    if header is None or len(header) < _AAR_LOCAL_HEADER_BYTES or header[:4] != _LOCAL_SIG:
        return None
    name_len = int.from_bytes(header[26:28], "little")
    extra_len = int.from_bytes(header[28:30], "little")
    data_off = local_offset + _AAR_LOCAL_HEADER_BYTES + name_len + extra_len
    data = _slice_absolute(tail, tail_start, data_off, comp_size)
    if data is None:
        data = _read_absolute_range(entry, url, data_off, comp_size)
    if data is None or len(data) != comp_size:
        return None
    return _decode_zip_entry(data, item["method"])


def _members_from_central_directory(
    entry: Dict[str, Any],
    url: str,
    cd: bytes,
    tail: bytes,
    tail_start: int,
) -> Dict[str, Optional[bytes]]:
    entries = _parse_central_directory(cd)
    out: Dict[str, Optional[bytes]] = {}
    for name in (_AAR_METADATA_NAME, _AAR_MANIFEST_NAME):
        match = next((item for item in entries if item["name"] == name), None)
        if match is None:
            out[name] = None
            continue
        out[name] = _member_from_ranges(entry, url, match, tail, tail_start)
    return out


def _read_aar_members(
    entry: Dict[str, Any], url: str
) -> Optional[Dict[str, Optional[bytes]]]:
    """Read the two AAR metadata entries, or None when this repo yields no zip.

    The EOCD tail bound is exactly ``_AAR_EOCD_TAIL_BYTES``. A missing EOCD
    stops; there is no second, larger Range.
    """
    got = _bounded_repo_get(
        entry, url, _AAR_EOCD_TAIL_BYTES, f"bytes=-{_AAR_EOCD_TAIL_BYTES}"
    )
    if got is None:
        return None
    status, body, content_range = got
    if status == 200:
        return _texts_from_complete_zip(body)
    span = _content_range_span(content_range)
    if span is None:
        return None
    start, _end, total = span
    if start == 0 and total is not None and len(body) == total:
        return _texts_from_complete_zip(body)
    parsed = _parse_eocd(body)
    if parsed is None:
        return None
    cd_size, cd_offset = parsed
    if cd_size < 0 or cd_size > _AAR_CENTRAL_DIR_MAX_BYTES or cd_offset < 0:
        return None
    if cd_size == 0:
        return {_AAR_METADATA_NAME: None, _AAR_MANIFEST_NAME: None}
    cd_rel = cd_offset - start
    if cd_rel >= 0 and cd_rel + cd_size <= len(body):
        cd = body[cd_rel:cd_rel + cd_size]
    else:
        cd_bytes = _read_absolute_range(entry, url, cd_offset, cd_size)
        if cd_bytes is None or len(cd_bytes) < cd_size:
            return None
        cd = cd_bytes[:cd_size]
    return _members_from_central_directory(entry, url, cd, body, start)


def _parse_min_compile_sdk(payload: Optional[bytes]) -> Optional[int]:
    if not payload:
        return None
    text = payload.decode("utf-8", "replace")
    match = _MIN_COMPILE_SDK_RE.search(text)
    if not match:
        return None
    return int(match.group(1))


def _parse_manifest_min_sdk(payload: Optional[bytes]) -> Optional[int]:
    if not payload:
        return None
    text = payload.decode("utf-8", "replace")
    match = _MANIFEST_MIN_SDK_RE.search(text)
    if not match:
        return None
    return int(match.group(1))


@_with_observed_at
def handle_get_aar_sdk_requirements(args: Dict) -> Any:
    """Read AAR SDK floors for one confirmed candidate version.

    Sets ``requiresCompileSdk`` / ``requiresMinSdk`` only when the AAR value is
    a parsed integer strictly above the project's literal application-module
    value. Never raises for a missing AAR, a missing entry, an unparsed SDK,
    or a range read this server will not complete. Notes are static strings —
    no exception text and no repository URL.
    """
    group_id = args["groupId"]
    artifact_id = args["artifactId"]
    version = args["version"]
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
    }
    try:
        ctx = build_resolution_context(args)
        project_sdk = _project_sdk_literals(ctx.project_path)
        if project_sdk["compileSdk"] is not None:
            result["projectCompileSdk"] = project_sdk["compileSdk"]
        if project_sdk["minSdk"] is not None:
            result["projectMinSdk"] = project_sdk["minSdk"]

        pom = _read_observed_pom(group_id, artifact_id, version, ctx)
        ctx.attach_relocation(result)
        if pom:
            packaging = _pom_packaging(pom)
            if packaging and packaging != "aar":
                result["note"] = "artifact packaging is not aar"
                return result

        members: Optional[Dict[str, Optional[bytes]]] = None
        for repo in _repos_for(group_id, artifact_id, ctx):
            url = _aar_url(repo["url"], group_id, artifact_id, version)
            try:
                members = _read_aar_members(repo, url)
            except Exception:
                members = None
            if members is not None:
                break
        if members is None:
            result["note"] = "aar was not read"
            return result

        min_compile = _parse_min_compile_sdk(members.get(_AAR_METADATA_NAME))
        manifest_min = _parse_manifest_min_sdk(members.get(_AAR_MANIFEST_NAME))
        project_compile = project_sdk["compileSdk"]
        project_min = project_sdk["minSdk"]
        if (
            min_compile is not None
            and project_compile is not None
            and min_compile > project_compile
        ):
            result["requiresCompileSdk"] = min_compile
        if (
            manifest_min is not None
            and project_min is not None
            and manifest_min > project_min
        ):
            result["requiresMinSdk"] = manifest_min
        if "requiresCompileSdk" not in result and "requiresMinSdk" not in result:
            if project_compile is None and project_min is None:
                result["note"] = "project SDK is not a literal integer"
            elif members.get(_AAR_METADATA_NAME) is None and members.get(_AAR_MANIFEST_NAME) is None:
                result["note"] = "aar entry is missing"
        return result
    except Exception:
        result["note"] = "aar was not read"
        return result


# ---------------------------------------------------------------------------
# BOM / platform expansion (#286)
# ---------------------------------------------------------------------------

def _parse_pom_properties(pom_xml: str) -> Dict[str, str]:
    """Parse `<properties>` children via regex. Returns {name: value}."""
    xml = _strip_xml_comments(pom_xml)
    props_m = re.search(r"<properties>([\s\S]*?)</properties>", xml)
    if not props_m:
        return {}
    props: Dict[str, str] = {}
    for m in re.finditer(r"<([a-zA-Z0-9_.-]+)>([^<]*)</\1>", props_m.group(1)):
        props[m.group(1)] = m.group(2).strip()
    return props


def _pom_project_property_defaults(
    pom_xml: str, bom_version: Optional[str] = None
) -> Dict[str, str]:
    """Build project.* / bare groupId/artifactId/version property defaults from
    a POM's own coordinates (with parent fallback for groupId/version)."""
    coords = _parse_maven_project_coords(pom_xml)
    parent = _parse_maven_parent(pom_xml)
    gid = coords.get("groupId") or (parent.get("groupId") if parent else None)
    aid = coords.get("artifactId")
    ver = (
        coords.get("version")
        or bom_version
        or (parent.get("version") if parent else None)
    )
    defaults: Dict[str, str] = {}
    if gid:
        defaults["project.groupId"] = gid
        defaults["groupId"] = gid
    if aid:
        defaults["project.artifactId"] = aid
        defaults["artifactId"] = aid
    if ver:
        defaults["project.version"] = ver
        defaults["version"] = ver
    return defaults


def _interpolate_pom_props(value: Optional[str], props: Dict[str, str]) -> Optional[str]:
    """Multi-pass `${name}` substitution. Returns None when value is None.
    Leaves unresolved `${...}` fragments intact for the caller to skip."""
    if value is None:
        return None
    if "${" not in value:
        return value
    result = value
    for _ in range(10):
        if "${" not in result:
            break

        # Bound intermediate substitutions as well as the number of passes.
        # A cyclic property can insert several new references on every pass.
        remaining = 65536 - len(result)

        def _repl(m: re.Match) -> str:
            nonlocal remaining
            replacement = props.get(m.group(1), m.group(0))
            remaining -= max(0, len(replacement) - len(m.group(0)))
            if remaining < 0:
                raise ValueError("POM property expansion limit")
            return replacement

        try:
            new = re.sub(r"\$\{([^}]+)\}", _repl, result)
        except ValueError:
            return value
        if new == result:
            break
        result = new
    return result


def _resolved_parent_gav(
    pom_xml: str, props: Dict[str, str]
) -> Optional[Tuple[str, str, str]]:
    """Parent coordinate after ``${}`` substitution, or None when it is not a GAV.

    ``props`` are this POM's own properties. An unresolved fragment is not a
    repository coordinate.
    """
    parent = _parse_maven_parent(pom_xml)
    if not parent:
        return None
    group_id = _interpolate_pom_props(parent.get("groupId"), props)
    artifact_id = _interpolate_pom_props(parent.get("artifactId"), props)
    version = _interpolate_pom_props(parent.get("version"), props)
    if not group_id or not artifact_id or not version:
        return None
    if "${" in group_id or "${" in artifact_id or "${" in version:
        return None
    return group_id, artifact_id, version


def _collect_bom_properties(
    pom_xml: str,
    bom_version: str,
    ctx: "ResolutionContext",
    depth: int = 0,
    *,
    _pom_reader: Optional[Callable[..., Optional[str]]] = None,
) -> Dict[str, str]:
    """Merge parent POM properties under child (child wins). Parent is fetched
    by GAV — remote BOMs have no local relativePath. ``_pom_reader`` defaults
    to ``fetch_pom``; the POM-graph walk passes ``locate_pom``."""
    reader = _pom_reader or _read_observed_pom
    props: Dict[str, str] = {}
    local: Dict[str, str] = {}
    local.update(_pom_project_property_defaults(pom_xml, bom_version))
    local.update(_parse_pom_properties(pom_xml))
    if depth < MAX_BOM_DEPTH:
        parent_gav = _resolved_parent_gav(pom_xml, local)
        if parent_gav:
            parent_pom = reader(parent_gav[0], parent_gav[1], parent_gav[2], ctx)
            if parent_pom:
                props.update(
                    _collect_bom_properties(
                        parent_pom,
                        parent_gav[2],
                        ctx,
                        depth + 1,
                        _pom_reader=reader,
                    )
                )
    props.update(local)
    return props


def parse_dependency_management(
    pom_xml: str, props: Optional[Dict[str, str]] = None
) -> List[Dict]:
    """Parse `<dependencyManagement><dependencies><dependency>…` entries (#286).

    Each entry: groupId, artifactId, version, scope (default compile),
    type (default jar), isImportBom (scope==import and type==pom).
    Strips XML comments first. When ``props`` is omitted, interpolates using
    this POM's own `<properties>` plus project.* defaults (no network).
    """
    xml = _strip_xml_comments(pom_xml)
    dm_m = re.search(
        r"<dependencyManagement>([\s\S]*?)</dependencyManagement>", xml
    )
    if not dm_m:
        return []
    deps_m = re.search(r"<dependencies>([\s\S]*?)</dependencies>", dm_m.group(1))
    block = deps_m.group(1) if deps_m else dm_m.group(1)
    if props is None:
        props = {}
        props.update(_pom_project_property_defaults(pom_xml))
        props.update(_parse_pom_properties(pom_xml))
    results: List[Dict] = []
    for m in re.finditer(r"<dependency>([\s\S]*?)</dependency>", block):
        dep_block = m.group(1)
        gid_m = _extract_tag(dep_block, "groupId")
        aid_m = _extract_tag(dep_block, "artifactId")
        if not gid_m or not aid_m:
            continue
        group_id = _interpolate_pom_props(gid_m.strip(), props)
        artifact_id = _interpolate_pom_props(aid_m.strip(), props)
        if not group_id or not artifact_id:
            continue
        if "${" in group_id or "${" in artifact_id:
            continue
        ver_m = _extract_tag(dep_block, "version")
        version = (
            _interpolate_pom_props(ver_m.strip(), props) if ver_m else None
        )
        unresolved = bool(version and "${" in version)
        if unresolved:
            version = None
        scope_m = _extract_tag(dep_block, "scope")
        scope = scope_m.strip() if scope_m else "compile"
        type_m = _extract_tag(dep_block, "type")
        dep_type = type_m.strip() if type_m else "jar"
        results.append({
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
            "scope": scope,
            "type": dep_type,
            "isImportBom": scope == "import" and dep_type == "pom",
        })
        if unresolved:
            results[-1]["_unresolvedVersion"] = True
    return results


def expand_bom(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    *,
    _depth: int = 0,
    _seen: Optional[set] = None,
    _pom_reader: Optional[Callable[..., Optional[str]]] = None,
    _version_fallback: Optional[Dict[Tuple[str, str], str]] = None,
    _props: Optional[Dict[str, str]] = None,
) -> List[Dict]:
    """Fetch a BOM POM and return managed ``[{groupId, artifactId, version}]``.

    Import-scope BOMs are expanded recursively and merged with Maven's
    first-wins ordering (document order; do not overwrite an existing GA).
    Direct managed entries in the current BOM follow the same first-wins rule.
    Depth-capped and cycle-guarded on ``g:a:v``. Missing POM / unresolved
    ``${}`` versions are skipped — never raises (#286).

    ``_pom_reader`` defaults to ``fetch_pom``. ``_version_fallback`` supplies a
    version for a versionless import or managed entry (parent management);
    callers that omit it keep the previous behavior. ``_props`` is the property
    map already collected for this POM; when it is set the parent chain is not
    walked again. Nested import BOMs do not receive it.
    """
    if _seen is None:
        _seen = set()
    key = f"{group_id}:{artifact_id}:{version}"
    if _depth > MAX_BOM_DEPTH or key in _seen:
        return []
    _seen.add(key)
    reader = _pom_reader or _read_observed_pom
    pom = reader(group_id, artifact_id, version, ctx)
    if not pom:
        return []
    if _props is None:
        props = _collect_bom_properties(pom, version, ctx, _depth, _pom_reader=reader)
    else:
        props = _props
    entries = parse_dependency_management(pom, props=props)
    managed: List[Dict] = []
    managed_keys: set = set()
    for entry in entries:
        if entry["isImportBom"]:
            import_version = entry.get("version")
            if not import_version and _version_fallback:
                import_version = _version_fallback.get(
                    (entry["groupId"], entry["artifactId"])
                )
            if not import_version:
                continue
            nested = expand_bom(
                entry["groupId"],
                entry["artifactId"],
                import_version,
                ctx,
                _depth=_depth + 1,
                _seen=_seen,
                _pom_reader=reader,
            )
            for item in nested:
                ga = (item["groupId"], item["artifactId"])
                if ga in managed_keys:
                    continue
                managed_keys.add(ga)
                managed.append(item)
            continue
        managed_version = entry.get("version")
        if not managed_version and _version_fallback:
            managed_version = _version_fallback.get(
                (entry["groupId"], entry["artifactId"])
            )
        if not managed_version:
            continue
        ga = (entry["groupId"], entry["artifactId"])
        if ga in managed_keys:
            continue
        managed_keys.add(ga)
        managed.append({
            "groupId": entry["groupId"],
            "artifactId": entry["artifactId"],
            "version": managed_version,
        })
    return managed


# ---------------------------------------------------------------------------
# POM transitive graph (Gradle cache, local Maven repo, then fetch_pom)
# ---------------------------------------------------------------------------

_POM_RANGE_CHARS = frozenset("[](),")
_POM_KEPT_SCOPES = frozenset({"compile", "runtime"})
_POM_SECTION_RE = re.compile(
    r"<(profiles|build|reporting|dependencyManagement)\b[^>]*>[\s\S]*?</\1>",
)


def _gradle_user_home() -> Path:
    """Gradle user home, read on every call.

    ``GRADLE_HOME`` is the distribution directory and is not a module cache,
    so it is intentionally never consulted.
    """
    raw = os.environ.get("GRADLE_USER_HOME")
    if raw is not None and raw.strip():
        return Path(raw.strip())
    return Path.home() / ".gradle"


def _read_pom_file(path: Path) -> Optional[str]:
    try:
        if not path.is_file():
            return None
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def _pom_absence_reason(
    ctx: "ResolutionContext",
    group_id: str,
    artifact_id: str,
    version: str,
) -> Tuple[str, Optional[str]]:
    """Why a POM was not found. Offline with nothing left to query is explicit.

    The text is built from the coordinate and a fixed sentence. Exception
    strings and URL userinfo are never interpolated.
    """
    if ctx.offline and not ctx.repository_base and not ctx.mirrors:
        repos = _repos_for(group_id, artifact_id, ctx)
        if not repos:
            return (
                "no queryable repositories (offline/closed mode with no mirror "
                "or MAVEN_MCP_REPOSITORY_BASE)",
                "offline",
            )
    return f"POM not found for {group_id}:{artifact_id}:{version}", None


def _pom_segment_ok(segment: str) -> bool:
    """One path segment. ``.``, ``..``, separators, and absolute pieces are not."""
    if not segment or segment in (".", ".."):
        return False
    if "/" in segment or "\\" in segment or "\x00" in segment:
        return False
    return not Path(segment).is_absolute()


def _pom_coordinate_local_safe(group_id: str, artifact_id: str, version: str) -> bool:
    """False when joining the coordinate onto a cache root can escape that root.

    ``group_path`` turns ``.`` into ``/``, so a ``groupId`` of ``..`` or ``.git``
    becomes an absolute path. ``artifactId`` and ``version`` are single segments
    (a dotted version stays one segment).
    """
    if not _pom_segment_ok(artifact_id) or not _pom_segment_ok(version):
        return False
    if (
        not group_id
        or "/" in group_id
        or "\\" in group_id
        or "\x00" in group_id
        or Path(group_id).is_absolute()
    ):
        return False
    parts = group_id.split(".")
    return bool(parts) and all(_pom_segment_ok(part) for part in parts)


def _path_is_under(path: Path, root: Path) -> bool:
    try:
        return path.resolve().is_relative_to(root.resolve())
    except (OSError, ValueError):
        return False


def locate_pom(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    deadline_monotonic: Optional[float] = None,
) -> Optional[str]:
    """Return POM text from the Gradle user cache, then ``~/.m2``, then ``fetch_pom``.

    Stops at the first readable file that stays under the cache root. A local
    hit does not call ``fetch_pom``. A coordinate that can escape either root
    returns None and does not read a file or call ``fetch_pom``.
    ``GRADLE_USER_HOME`` is read on every call; an empty value uses
    ``Path.home() / ".gradle"``.
    """
    if not _pom_coordinate_local_safe(group_id, artifact_id, version):
        return None
    cache_root = (
        _gradle_user_home() / "caches" / "modules-2" / "files-2.1"
    )
    cache_dir = cache_root / group_id / artifact_id / version
    cached: List[Path] = []
    if _path_is_under(cache_dir, cache_root):
        try:
            cached = sorted(
                path for path in cache_dir.glob("*/*.pom") if path.is_file()
            )
        except OSError:
            cached = []
    for path in cached:
        if not _path_is_under(path, cache_dir):
            continue
        text = _read_pom_file(path)
        if text is not None:
            return text
    m2_root = Path.home() / ".m2" / "repository"
    m2_path = (
        m2_root
        / group_path(group_id)
        / artifact_id
        / version
        / f"{artifact_id}-{version}.pom"
    )
    if _path_is_under(m2_path, m2_root):
        text = _read_pom_file(m2_path)
        if text is not None:
            return text
    # Omit the keyword when unset so existing 4-argument fetch_pom doubles
    # keep working. A bound is passed only for the tools that opted in.
    if deadline_monotonic is not None:
        return fetch_pom(
            group_id, artifact_id, version, ctx,
            deadline_monotonic=deadline_monotonic,
        )
    return fetch_pom(group_id, artifact_id, version, ctx)


def _license_strings_from_pom(pom_xml: str) -> List[str]:
    """POM ``<licenses>`` names (url when the name is absent), in document order."""
    found: List[str] = []
    for lic in extract_licenses_from_pom(pom_xml):
        raw = lic.get("name") or lic.get("url")
        if raw:
            found.append(raw)
    return found


def _pom_dependency_xml(pom_xml: str) -> str:
    """Project ``<dependencies>`` only.

    Comments, profiles, build/plugin dependencies, reporting, and
    ``dependencyManagement`` are removed first so managed pins are not edges.
    """
    xml = _strip_xml_comments(pom_xml)
    return _POM_SECTION_RE.sub("", xml)


def _pom_exclusions(dep_block: str, props: Dict[str, str]) -> List[Tuple[str, str]]:
    block_m = re.search(r"<exclusions>([\s\S]*?)</exclusions>", dep_block)
    if not block_m:
        return []
    found: List[Tuple[str, str]] = []
    for ex_m in re.finditer(r"<exclusion>([\s\S]*?)</exclusion>", block_m.group(1)):
        ex = ex_m.group(1)
        gid = _extract_tag(ex, "groupId")
        aid = _extract_tag(ex, "artifactId")
        if not gid or not aid:
            continue
        group_id = _interpolate_pom_props(gid.strip(), props) or ""
        artifact_id = _interpolate_pom_props(aid.strip(), props) or ""
        if not group_id or not artifact_id:
            continue
        if "${" in group_id or "${" in artifact_id:
            continue
        found.append((group_id, artifact_id))
    return found


def _pom_ga_excluded(ga: Tuple[str, str], exclusions) -> bool:
    """True when any stored exclusion matches ``ga``. ``*`` matches that field."""
    group_id, artifact_id = ga
    for pattern_group, pattern_artifact in exclusions:
        group_match = pattern_group == "*" or pattern_group == group_id
        artifact_match = pattern_artifact == "*" or pattern_artifact == artifact_id
        if group_match and artifact_match:
            return True
    return False


def _pom_set_tag(block: str, tag: str) -> Tuple[Optional[str], bool]:
    """Stripped tag text, and whether a non-empty tag was present.

    ``_extract_tag`` already misses an empty tag. Whitespace-only is omitted
    too: it is not an explicit value, so managed fill can still run.
    """
    raw = _extract_tag(block, tag)
    if not raw or not raw.strip():
        return None, False
    return raw.strip(), True


def _parse_direct_pom_dependencies(
    pom_xml: str, props: Dict[str, str]
) -> List[Dict[str, Any]]:
    """Direct dependencies in document order.

    Omitted scope and optional stay omitted so the walk can fill them from
    dependencyManagement. Empty and whitespace-only scope are omitted. A
    present non-empty tag wins for that field and is interpolated with
    ``props``, including a present optional ``false`` and a present scope
    that still contains ``${}``. Non-kept scopes are not dropped here.
    """
    xml = _pom_dependency_xml(pom_xml)
    results: List[Dict[str, Any]] = []
    for deps_m in re.finditer(r"<dependencies>([\s\S]*?)</dependencies>", xml):
        for dep_m in re.finditer(r"<dependency>([\s\S]*?)</dependency>", deps_m.group(1)):
            block = dep_m.group(1)
            gid_raw = _extract_tag(block, "groupId")
            aid_raw = _extract_tag(block, "artifactId")
            if not gid_raw or not aid_raw:
                continue
            group_id = _interpolate_pom_props(gid_raw.strip(), props) or ""
            artifact_id = _interpolate_pom_props(aid_raw.strip(), props) or ""
            if not group_id or not artifact_id:
                continue
            scope, scope_set = _pom_set_tag(block, "scope")
            if scope_set:
                scope = _interpolate_pom_props(scope, props)
            ver_raw = _extract_tag(block, "version")
            version = (
                _interpolate_pom_props(ver_raw.strip(), props) if ver_raw else None
            )
            optional, optional_set = _pom_set_tag(block, "optional")
            if optional_set:
                optional = _interpolate_pom_props(optional, props)
            unresolved_scope = bool(scope_set and scope and "${" in scope)
            if "${" in group_id or "${" in artifact_id or unresolved_scope:
                results.append({
                    "groupId": group_id,
                    "artifactId": artifact_id,
                    "version": None,
                    "scope": scope,
                    "scope_set": scope_set,
                    "optional": optional,
                    "optional_set": optional_set,
                    "exclusions": [],
                    "skip": "unresolved property in coordinate",
                })
                continue
            results.append({
                "groupId": group_id,
                "artifactId": artifact_id,
                "version": version,
                "scope": scope,
                "scope_set": scope_set,
                "optional": optional,
                "optional_set": optional_set,
                "exclusions": _pom_exclusions(block, props),
                "skip": None,
            })
    return results


def _managed_text(dep: Dict[str, Any], record: Optional[Dict[str, Any]], field: str) -> Any:
    """Present dependency tag wins. Otherwise the managed record's set field."""
    if dep.get(field + "_set"):
        return dep.get(field)
    if record and record.get(field + "_set"):
        return record.get(field)
    return None


def _resolve_declared_version(
    declared: Optional[str],
    managed: Optional[str],
) -> Tuple[Optional[str], Optional[str]]:
    """Explicit concrete version wins. Empty or ``${}`` falls through to management.

    A Maven range is not resolved and is not replaced by management.
    """

    def reason(version: Optional[str]) -> str:
        if version and any(ch in _POM_RANGE_CHARS for ch in version):
            return "version range is not resolved"
        if version and "${" in version:
            return "unresolved property in version"
        return "version not specified"

    if declared and any(ch in _POM_RANGE_CHARS for ch in declared):
        return None, reason(declared)
    if declared and "${" not in declared:
        return declared, None
    managed_concrete = None
    if (
        managed
        and "${" not in managed
        and not any(ch in _POM_RANGE_CHARS for ch in managed)
    ):
        managed_concrete = managed
    if managed_concrete and (not declared or "${" in declared):
        return managed_concrete, None
    if declared and "${" in declared and not managed_concrete:
        return None, reason(declared if not managed else managed or declared)
    if managed and not managed_concrete:
        return None, reason(managed)
    return None, reason(declared)


_MANAGED_RECORD_FIELDS = ("version", "scope", "optional")


def _blank_managed_record() -> Dict[str, Any]:
    return {
        "version": None,
        "version_set": False,
        "scope": None,
        "scope_set": False,
        "optional": None,
        "optional_set": False,
    }


def _copy_managed_record(rec: Dict[str, Any]) -> Dict[str, Any]:
    out = _blank_managed_record()
    for field in _MANAGED_RECORD_FIELDS:
        if rec.get(field + "_set"):
            out[field] = rec.get(field)
            out[field + "_set"] = True
    return out


def _raw_dm_entries(pom_xml: str) -> List[Dict[str, Any]]:
    """dependencyManagement entries as raw templates. No interpolation.

    A whitespace-only tag is omitted, so it does not occupy that field ahead
    of a later set tag. Import, for this reader only, is a present scope tag
    equal to ``import`` plus type ``pom``.
    """
    xml = _strip_xml_comments(pom_xml)
    dm_m = re.search(
        r"<dependencyManagement>([\s\S]*?)</dependencyManagement>", xml
    )
    if not dm_m:
        return []
    deps_m = re.search(r"<dependencies>([\s\S]*?)</dependencies>", dm_m.group(1))
    block = deps_m.group(1) if deps_m else dm_m.group(1)
    entries: List[Dict[str, Any]] = []
    for match in re.finditer(r"<dependency>([\s\S]*?)</dependency>", block):
        dep_block = match.group(1)
        group_id, group_set = _pom_set_tag(dep_block, "groupId")
        artifact_id, artifact_set = _pom_set_tag(dep_block, "artifactId")
        if not group_set or not artifact_set or not group_id or not artifact_id:
            continue
        entry: Dict[str, Any] = {
            "groupId": group_id,
            "artifactId": artifact_id,
        }
        for field in _MANAGED_RECORD_FIELDS + ("type",):
            value, value_set = _pom_set_tag(dep_block, field)
            entry[field] = value
            entry[field + "_set"] = value_set
        entries.append(entry)
    return entries


def _dm_entry_is_import(entry: Dict[str, Any]) -> bool:
    if not entry.get("scope_set"):
        return False
    scope = (entry.get("scope") or "").strip().lower()
    if scope != "import":
        return False
    if entry.get("type_set"):
        dep_type = (entry.get("type") or "").strip().lower()
    else:
        dep_type = "jar"
    return dep_type == "pom"


def _dm_layers(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    reader: Callable[..., Optional[str]],
    depth: int = 0,
    seen: Optional[Set[str]] = None,
) -> List[Tuple[int, List[Dict[str, Any]]]]:
    """Raw dependencyManagement lists, oldest parent first. No interpolation."""
    if seen is None:
        seen = set()
    key = f"{group_id}:{artifact_id}:{version}"
    if depth > MAX_BOM_DEPTH or key in seen:
        return []
    seen.add(key)
    pom = reader(group_id, artifact_id, version, ctx)
    # "" is a readable empty file (a cache hit). Only a real miss is None.
    if pom is None:
        return []
    layers: List[Tuple[int, List[Dict[str, Any]]]] = []
    if depth < MAX_BOM_DEPTH:
        local: Dict[str, str] = {}
        local.update(_pom_project_property_defaults(pom, version))
        local.update(_parse_pom_properties(pom))
        parent_gav = _resolved_parent_gav(pom, local)
        if parent_gav:
            layers.extend(
                _dm_layers(
                    parent_gav[0],
                    parent_gav[1],
                    parent_gav[2],
                    ctx,
                    reader,
                    depth + 1,
                    seen,
                )
            )
    layers.append((depth, _raw_dm_entries(pom)))
    return layers


def _merge_managed_first_set(
    layer: Dict[Tuple[str, str], Dict[str, Any]],
    entry: Dict[str, Any],
) -> None:
    """Within one POM, the first set field wins. An unset field does not occupy."""
    ga = (entry["groupId"], entry["artifactId"])
    slot = layer.get(ga)
    if slot is None:
        slot = _blank_managed_record()
        layer[ga] = slot
    for field in _MANAGED_RECORD_FIELDS:
        if entry.get(field + "_set") and not slot.get(field + "_set"):
            slot[field] = entry.get(field)
            slot[field + "_set"] = True


def _overlay_managed_child_wins(
    base: Dict[Tuple[str, str], Dict[str, Any]],
    layer: Dict[Tuple[str, str], Dict[str, Any]],
) -> None:
    """Child-set fields win. An unset child field keeps the parent template."""
    for ga, incoming in layer.items():
        slot = base.get(ga)
        if slot is None:
            base[ga] = _copy_managed_record(incoming)
            continue
        for field in _MANAGED_RECORD_FIELDS:
            if incoming.get(field + "_set"):
                slot[field] = incoming.get(field)
                slot[field + "_set"] = True


def _inherited_managed_record(
    inherited: Dict[Tuple[str, str], Dict[str, Any]],
    group_id: str,
    artifact_id: str,
    props: Dict[str, str],
) -> Optional[Dict[str, Any]]:
    direct = inherited.get((group_id, artifact_id))
    if direct is not None:
        return direct
    for (raw_group, raw_artifact), rec in inherited.items():
        resolved_group = _interpolate_pom_props(raw_group, props) or ""
        resolved_artifact = _interpolate_pom_props(raw_artifact, props) or ""
        if resolved_group == group_id and resolved_artifact == artifact_id:
            return rec
    return None


def _import_fetch_version(
    entry: Dict[str, Any],
    props: Dict[str, str],
    inherited: Optional[Dict[str, Any]],
) -> Optional[str]:
    """Version used only to choose the import POM.

    A tag that still contains ``${}`` is not replaced by a parent concrete
    version. An omitted tag may use the parent template, interpolated with
    the same map, and only for the fetch.
    """
    if entry.get("version_set"):
        version = _interpolate_pom_props(entry.get("version"), props)
    elif inherited and inherited.get("version_set"):
        version = _interpolate_pom_props(inherited.get("version"), props)
    else:
        return None
    if not version or "${" in version:
        return None
    version = version.strip()
    if not version or any(ch in _POM_RANGE_CHARS for ch in version):
        return None
    return version


def _consume_dm_entries(
    entries: List[Dict[str, Any]],
    layer: Dict[Tuple[str, str], Dict[str, Any]],
    props: Dict[str, str],
    inherited: Dict[Tuple[str, str], Dict[str, Any]],
    ctx: "ResolutionContext",
    reader: Callable[..., Optional[str]],
    depth: int,
    seen: Set[str],
) -> None:
    for entry in entries:
        if _dm_entry_is_import(entry):
            _inline_import_bom(
                entry, layer, props, inherited, ctx, reader, depth, seen
            )
            continue
        _merge_managed_first_set(layer, entry)


def _inline_import_bom(
    entry: Dict[str, Any],
    layer: Dict[Tuple[str, str], Dict[str, Any]],
    props: Dict[str, str],
    inherited: Dict[Tuple[str, str], Dict[str, Any]],
    ctx: "ResolutionContext",
    reader: Callable[..., Optional[str]],
    depth: int,
    seen: Set[str],
) -> None:
    """Inline an import as raw templates. A miss does not set ``partial``.

    ``props`` chooses the POM only. Imported records stay raw until the one
    consumer interpolation pass. A set tag that still contains ``${}`` is not
    replaced by a parent concrete version.
    """
    if depth > MAX_BOM_DEPTH:
        return
    group_id = _interpolate_pom_props(entry.get("groupId"), props) or ""
    artifact_id = _interpolate_pom_props(entry.get("artifactId"), props) or ""
    if (
        not group_id
        or not artifact_id
        or "${" in group_id
        or "${" in artifact_id
    ):
        return
    version = _import_fetch_version(
        entry,
        props,
        _inherited_managed_record(inherited, group_id, artifact_id, props),
    )
    if not version:
        return
    key = f"{group_id}:{artifact_id}:{version}"
    if key in seen:
        return
    seen.add(key)
    pom = reader(group_id, artifact_id, version, ctx)
    if not pom:
        return
    _consume_dm_entries(
        _raw_dm_entries(pom),
        layer,
        props,
        inherited,
        ctx,
        reader,
        depth + 1,
        seen,
    )


def _interpolate_managed_map(
    raw: Dict[Tuple[str, str], Dict[str, Any]],
    props: Dict[str, str],
) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """One pass. A set tag that still contains ``${}`` stays set."""
    out: Dict[Tuple[str, str], Dict[str, Any]] = {}
    for (group_id, artifact_id), rec in raw.items():
        group_id = _interpolate_pom_props(group_id, props) or ""
        artifact_id = _interpolate_pom_props(artifact_id, props) or ""
        if (
            not group_id
            or not artifact_id
            or "${" in group_id
            or "${" in artifact_id
        ):
            continue
        interpolated = _blank_managed_record()
        for field in _MANAGED_RECORD_FIELDS:
            if not rec.get(field + "_set"):
                continue
            value = _interpolate_pom_props(rec.get(field), props)
            value = (value or "").strip()
            interpolated[field] = value or None
            interpolated[field + "_set"] = True
        ga = (group_id, artifact_id)
        slot = out.get(ga)
        if slot is None:
            out[ga] = interpolated
            continue
        for field in _MANAGED_RECORD_FIELDS:
            if interpolated.get(field + "_set"):
                slot[field] = interpolated.get(field)
                slot[field + "_set"] = True
    return out


def _managed_record_map(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    reader: Callable[..., Optional[str]],
    props: Dict[str, str],
) -> Dict[Tuple[str, str], Dict[str, Any]]:
    """Effective dependencyManagement for the POM walk.

    Parent recursion and imported BOMs keep raw templates. One interpolation
    pass then uses ``props`` (parent properties, then this POM; child wins,
    including ``project.version``). That map also chooses which import POM
    to fetch. A version tag that is set and still contains ``${}`` is not
    replaced by the parent version. This does not call ``expand_bom`` or
    ``parse_dependency_management``.
    """
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    import_seen: Set[str] = set()
    for depth, entries in _dm_layers(
        group_id, artifact_id, version, ctx, reader
    ):
        layer: Dict[Tuple[str, str], Dict[str, Any]] = {}
        _consume_dm_entries(
            entries, layer, props, merged, ctx, reader, depth, import_seen
        )
        _overlay_managed_child_wins(merged, layer)
    return _interpolate_managed_map(merged, props)


def _empty_pom_graph() -> Dict[str, Any]:
    return {
        "ok": False,
        "nodes": [],
        "edges": [],
        "partial": True,
        "truncated": False,
        "error": None,
        "nodeErrors": [],
    }


def resolve_pom_graph(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    *,
    deadline: Optional[float] = None,
    node_limit: Optional[int] = None,
) -> Dict[str, Any]:
    """Transitive graph of one Maven GAV from published POMs.

    Documented subset, not a full Maven resolver: compile and runtime scopes,
    parent and import-BOM ``dependencyManagement``, exclusions, optional edges
    that are not walked, and BFS nearest-wins. Version ranges, profiles, and
    classifiers are out of scope. Never raises. ``error`` never contains
    exception text or URL userinfo.

    ``deadline`` is an optional ``_now()`` wall-clock bound, keyword-only.
    ``None`` (the default) stays unbounded so callers that do not pass it
    keep the previous behavior. When the bound is passed, the walk stops
    before the next POM load, keeps nodes already collected, and sets
    ``partial`` with the shared deadline note. ``truncated`` stays the node
    cap. An abandoned root fetch is an empty partial graph, not a POM miss.
    Multiple plugin comparisons can share the cap via ``node_limit``.
    """
    try:
        return _resolve_pom_graph_impl(
            group_id, artifact_id, version, ctx, deadline=deadline, node_limit=node_limit,
        )
    except Exception as exc:
        out = _empty_pom_graph()
        out["error"] = type(exc).__name__
        return out


def _deadline_abandoned_graph() -> Dict[str, Any]:
    """Root fetch never started or did not finish inside the deadline."""
    out = _empty_pom_graph()
    out["notes"] = [_tool_deadline_note()]
    return out


def _resolve_pom_graph_impl(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: "ResolutionContext",
    *,
    deadline: Optional[float] = None,
    node_limit: Optional[int] = None,
) -> Dict[str, Any]:
    node_cap = min(MAX_TRANSITIVE_GRAPH_NODES, node_limit or MAX_TRANSITIVE_GRAPH_NODES)
    cache: Dict[Tuple[str, str, str], Optional[str]] = {}
    deadline_hit = False

    def _past_deadline() -> bool:
        return deadline is not None and _now() >= deadline

    def reader(g: str, a: str, v: str, c: "ResolutionContext") -> Optional[str]:
        nonlocal deadline_hit
        key = (g, a, v)
        if key in cache:
            return cache[key]
        # Do not cache a skip. A later caller in this walk must not treat
        # "we never asked" as a missing POM.
        if deadline_hit or _past_deadline():
            deadline_hit = True
            return None
        if deadline is not None:
            # Convert at the fetch, not at tool entry: wall clock and
            # time.monotonic are different clocks.
            remaining = max(0.0, deadline - _now())
            pom = locate_pom(
                g, a, v, c,
                deadline_monotonic=time.monotonic() + remaining,
            )
        else:
            pom = locate_pom(g, a, v, c)
        if pom is None and _past_deadline():
            deadline_hit = True
            return None
        cache[key] = pom
        return pom

    root_pom = reader(group_id, artifact_id, version, ctx)
    if root_pom is None and deadline_hit:
        return _deadline_abandoned_graph()
    if root_pom is None:
        err, cap = _pom_absence_reason(ctx, group_id, artifact_id, version)
        out = _empty_pom_graph()
        out["error"] = err
        if cap:
            out["capabilityUnavailable"] = cap
        return out

    partial = False
    truncated = False
    capability: Optional[str] = None
    skipped: List[Dict[str, Any]] = []
    nodes: List[Dict[str, Any]] = []
    edges: List[Dict[str, Any]] = []
    ga_index: Dict[Tuple[str, str], int] = {}
    managed_cache: Dict[
        Tuple[str, str, str], Dict[Tuple[str, str], Dict[str, Any]]
    ] = {}

    def note_capability(cap: Optional[str]) -> None:
        nonlocal capability
        if cap and capability is None:
            capability = cap

    def load_pom(node: Dict[str, Any]) -> Optional[str]:
        nonlocal partial
        if node.get("_loaded"):
            return node.get("_pom")
        if deadline_hit:
            return None
        pom = reader(node["groupId"], node["artifactId"], node["version"], ctx)
        # An abandoned fetch is not a miss. Leave the node unloaded so the
        # caller can drop it instead of recording "POM not found".
        if deadline_hit and pom is None:
            return None
        node["_loaded"] = True
        node["_pom"] = pom
        if pom is None:
            # The declaring POM already named this GAV, so the node stays.
            # Children are not walked, and the miss does not fail the graph.
            err, cap = _pom_absence_reason(
                ctx, node["groupId"], node["artifactId"], node["version"]
            )
            node["errors"].append(err)
            node["pomLicenses"] = []
            partial = True
            note_capability(cap)
            return None
        node["pomLicenses"] = _license_strings_from_pom(pom)
        return pom

    def managed_for(
        node: Dict[str, Any], props: Dict[str, str]
    ) -> Dict[Tuple[str, str], Dict[str, Any]]:
        key = (node["groupId"], node["artifactId"], node["version"])
        if key not in managed_cache:
            managed_cache[key] = _managed_record_map(
                node["groupId"],
                node["artifactId"],
                node["version"],
                ctx,
                reader,
                props,
            )
        return managed_cache[key]

    # One required introduction: a single path with no patterns. ``all([])`` is
    # true, so a node with no stored paths must not omit every child. An empty
    # pattern list does not match.
    root: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
        "relation": "SELF",
        "errors": [],
        "pomLicenses": [],
        "intros": [{
            "parent": None,
            "version": version,
            "depth": 0,
            "optional": False,
            "paths": [[]],
        }],
        "walk": True,
        "depth": 0,
        "_loaded": True,
        "_pom": root_pom,
        "_omitted": False,
    }
    root["pomLicenses"] = _license_strings_from_pom(root_pom)
    nodes.append(root)
    ga_index[(group_id, artifact_id)] = 0

    def freeze_paths(
        paths: List[List[Tuple[str, str]]],
    ) -> Tuple[Tuple[Tuple[str, str], ...], ...]:
        return tuple(tuple(path) for path in paths)

    def sync_intro_keys(node: Dict[str, Any]) -> None:
        node["_intro_keys"] = {
            (
                intro["parent"],
                intro["version"],
                intro["depth"],
                freeze_paths(intro["paths"]),
            )
            for intro in node["intros"]
        }

    def record_intro(
        node: Dict[str, Any], dep: Dict[str, Any], intro_depth: int
    ) -> Optional[Dict[str, Any]]:
        paths = [list(path) for path in dep["paths"]]
        key = (dep["parent"], dep["version"], intro_depth, freeze_paths(paths))
        keys = node.setdefault("_intro_keys", set())
        if key in keys:
            return None
        keys.add(key)
        intro = {
            "parent": dep["parent"],
            "version": dep["version"],
            "depth": intro_depth,
            "optional": bool(dep["optional"]),
            "paths": paths,
        }
        node["intros"].append(intro)
        return intro

    def selected_paths(intros: List[Dict[str, Any]]) -> List[List[Tuple[str, str]]]:
        # Optional introductions are not paths while any required introduction
        # exists. They stay on the node: deleting the required introduction
        # marks the node optional again instead of omitting it. An empty
        # optional path must not be part of this list, or all-match would
        # clear the required exclusion.
        required = [intro for intro in intros if not intro["optional"]]
        pool = required or intros
        paths: List[List[Tuple[str, str]]] = []
        for intro in pool:
            paths.extend(intro["paths"])
        return paths

    def paths_omit(paths: List[List[Tuple[str, str]]], ga: Tuple[str, str]) -> bool:
        if not paths:
            return False
        return all(_pom_ga_excluded(ga, path) for path in paths)

    def child_paths(
        selected: List[List[Tuple[str, str]]], edge_patterns: List[Tuple[str, str]]
    ) -> List[List[Tuple[str, str]]]:
        patterns = list(edge_patterns)
        if not selected:
            return [patterns]
        return [list(path) + patterns for path in selected]

    def group_declared(
        declared: List[Dict[str, Any]],
    ) -> Tuple[Dict[Tuple[str, str], List[Dict[str, Any]]], List[Tuple[str, str]]]:
        groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        order: List[Tuple[str, str]] = []
        for dep in declared:
            ga = (dep["groupId"], dep["artifactId"])
            if ga not in groups:
                groups[ga] = []
                order.append(ga)
            groups[ga].append(dep)
        return groups, order

    expanded_nodes: set = set()
    pending: Dict[int, List[int]] = {0: [0]}
    # New GAs held back while a shallower optional node is still unexpanded.
    # Creating them in the same pass lets the farther version occupy ga_index.
    deferred: List[Tuple[int, List[Dict[str, Any]]]] = []
    # Restored children, mediated by the pass whose depth is the parent's own
    # depth. Not the caller frontier: that would record them one level too near.
    reopen_pending: Dict[int, List[Dict[str, Any]]] = {}
    dropped_parents: set = set()

    def note_skip(dep: Dict[str, Any], reason: str) -> None:
        nonlocal partial
        partial = True
        row = {
            "groupId": dep["groupId"],
            "artifactId": dep["artifactId"],
            "version": dep.get("version") or "",
            "errors": [reason],
        }
        if row not in skipped:
            skipped.append(row)

    def already_introduced(
        parent: int, ga: Tuple[str, str], declared: List[Dict[str, Any]]
    ) -> bool:
        group_id, artifact_id = ga
        for edge in edges:
            if edge["from"] != parent:
                continue
            target = nodes[edge["to"]]
            if target.get("_omitted"):
                continue
            if target["groupId"] == group_id and target["artifactId"] == artifact_id:
                return True
        for node in nodes:
            if node.get("_omitted"):
                continue
            if node["groupId"] != group_id or node["artifactId"] != artifact_id:
                continue
            if any(intro["parent"] == parent for intro in node["intros"]):
                return True
        lists = [declared]
        lists.extend(held for _depth, held in deferred)
        lists.extend(reopen_pending.values())
        for items in lists:
            for dep in items:
                if (
                    dep.get("parent") == parent
                    and dep.get("groupId") == group_id
                    and dep.get("artifactId") == artifact_id
                ):
                    return True
        return False

    def emit_children(
        index: int,
        declared_out: List[Dict[str, Any]],
        current: List[Dict[str, Any]],
        only_new: bool,
    ) -> None:
        if deadline_hit:
            return
        node = nodes[index]
        pom = node.get("_pom")
        if not pom or node.get("_omitted"):
            return
        props = _collect_bom_properties(
            pom, node["version"], ctx, _pom_reader=reader
        )
        if deadline_hit:
            return
        managed = managed_for(node, props)
        if deadline_hit:
            return
        selected = selected_paths(node["intros"])
        for dep in _parse_direct_pom_dependencies(pom, props):
            ga = (dep["groupId"], dep["artifactId"])
            if dep.get("skip"):
                if not only_new:
                    note_skip(dep, dep["skip"])
                continue
            record = managed.get(ga)
            scope = _managed_text(dep, record, "scope")
            if scope is None or not str(scope).strip():
                scope_cmp = "compile"
            else:
                scope_cmp = str(scope).strip().lower()
            if "${" in scope_cmp:
                note_skip(dep, "unresolved property in coordinate")
                continue
            if scope_cmp not in _POM_KEPT_SCOPES:
                continue
            optional_text = _managed_text(dep, record, "optional")
            optional = bool(
                optional_text
                and str(optional_text).strip().lower() == "true"
            )
            if paths_omit(selected, ga):
                continue
            if only_new and (
                already_introduced(index, ga, current)
                or any(
                    item.get("parent") == index
                    and item.get("groupId") == ga[0]
                    and item.get("artifactId") == ga[1]
                    for item in declared_out
                )
            ):
                continue
            managed_version = None
            if record and record.get("version_set"):
                managed_version = record.get("version")
            resolved, reason = _resolve_declared_version(
                dep.get("version"), managed_version
            )
            if reason or not resolved:
                if not only_new:
                    note_skip(dep, reason or "version not specified")
                continue
            declared_out.append({
                "parent": index,
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "version": resolved,
                "optional": optional,
                "paths": child_paths(selected, list(dep.get("exclusions") or [])),
            })

    def collect_from(index: int, declared: List[Dict[str, Any]]) -> None:
        if deadline_hit:
            return
        if index in expanded_nodes:
            return
        node = nodes[index]
        if not node.get("walk") or node.get("_omitted"):
            return
        expanded_nodes.add(index)
        emit_children(index, declared, declared, only_new=False)

    def schedule(depth: int, index: int, pending_nodes: Dict[int, List[int]]) -> None:
        if index in expanded_nodes:
            return
        bucket = pending_nodes.setdefault(depth, [])
        if index not in bucket:
            bucket.append(index)

    def strip_parent(items: List[Dict[str, Any]], parent: int) -> None:
        items[:] = [item for item in items if item.get("parent") != parent]

    def drop_expansion(index: int, holders: List[List[Dict[str, Any]]]) -> None:
        dropped_parents.add(index)
        for holder in holders:
            strip_parent(holder, index)
        for _depth, held in deferred:
            strip_parent(held, index)
        for depth in list(reopen_pending):
            strip_parent(reopen_pending[depth], index)
            if not reopen_pending[depth]:
                del reopen_pending[depth]
        edges[:] = [edge for edge in edges if edge["from"] != index]
        orphans = []
        for child_index, child in enumerate(nodes):
            if child_index == index or child.get("_omitted"):
                continue
            kept = [intro for intro in child["intros"] if intro["parent"] != index]
            if len(kept) == len(child["intros"]):
                continue
            child["intros"] = kept
            sync_intro_keys(child)
            if not kept:
                orphans.append(child_index)
            elif not any(not intro["optional"] for intro in kept):
                # No required introduction remains. Do not fall back to the
                # optional pattern pool and do not reopen. Children already
                # kept stay. A version change is the only drop.
                child["walk"] = False
        for orphan in orphans:
            omit_node(orphan, holders)

    def omit_node(index: int, holders: List[List[Dict[str, Any]]]) -> None:
        node = nodes[index]
        if node.get("_omitted"):
            return
        node["_omitted"] = True
        node["walk"] = False
        node["intros"] = []
        node["_intro_keys"] = set()
        ga = (node["groupId"], node["artifactId"])
        if ga_index.get(ga) == index:
            del ga_index[ga]
        for depth in list(pending):
            pending[depth] = [item for item in pending[depth] if item != index]
            if not pending[depth]:
                del pending[depth]
        expanded_nodes.discard(index)
        edges[:] = [
            edge for edge in edges if edge["from"] != index and edge["to"] != index
        ]
        drop_expansion(index, holders)

    def revisit(
        index: int,
        new_intros: List[Dict[str, Any]],
        declared: List[Dict[str, Any]],
        holders: List[List[Dict[str, Any]]],
    ) -> None:
        node = nodes[index]
        if node.get("_omitted"):
            return
        winner_version = node["version"]
        replaced = False
        for intro in new_intros:
            if intro["depth"] != node["depth"]:
                continue
            if compare_versions(intro["version"], winner_version) > 0:
                winner_version = intro["version"]
                replaced = True
        if replaced:
            node["version"] = winner_version
            for edge in edges:
                if edge["to"] == index:
                    edge["requirement"] = winner_version
            expanded_nodes.discard(index)
            node["_loaded"] = False
            node["_pom"] = None
            drop_expansion(index, holders)
            node["errors"] = []
            load_pom(node)
            if deadline_hit and not node.get("_loaded"):
                node["walk"] = False
                return
            if node["errors"] or not any(
                not intro["optional"] for intro in node["intros"]
            ):
                node["walk"] = False
            else:
                node["walk"] = True
                schedule(node["depth"], index, pending)
            return
        if index not in expanded_nodes:
            return
        if not any(not intro["optional"] for intro in node["intros"]):
            node["walk"] = False
            return
        restored: List[Dict[str, Any]] = []
        emit_children(index, restored, declared, only_new=True)
        if restored:
            # The pass at this node's depth creates the child at depth + 1.
            # Mediating here, at the caller frontier, would record it nearer.
            reopen_pending.setdefault(node["depth"], []).extend(restored)

    def promote_same_depth(depth: int, declared: List[Dict[str, Any]]) -> None:
        # A required edge to an optional node at this same depth walks that
        # node now. Its children join this depth's introductions and are not
        # pushed onto the next depth. The promoting introduction is deeper
        # than the node, so it does not change the recorded version.
        progressed = True
        while progressed:
            progressed = False
            groups, _order = group_declared(declared)
            for ga, intros in groups.items():
                if ga not in ga_index:
                    continue
                winner = ga_index[ga]
                if winner in expanded_nodes:
                    continue
                winner_node = nodes[winner]
                if winner_node.get("_omitted"):
                    continue
                if winner_node["depth"] != depth or winner_node["errors"]:
                    continue
                if winner_node["walk"]:
                    continue
                if not any(not dep["optional"] for dep in intros):
                    continue
                # Keep optional introductions. They are not paths while this
                # required introduction exists, and they are what makes the
                # node optional again if that introduction is later deleted.
                new_intros = []
                for dep in intros:
                    if dep["optional"]:
                        continue
                    intro = record_intro(winner_node, dep, depth + 1)
                    if intro is not None:
                        new_intros.append(intro)
                # No-op here: not expanded, and the introduction is deeper
                # than the node. Append before this call so a later walk sees
                # the required paths.
                revisit(winner, new_intros, declared, [declared])
                winner_node["walk"] = True
                collect_from(winner, declared)
                progressed = True
                break

    def append_known_edge(parent: int, target: int, requirement: str) -> None:
        if any(edge["from"] == parent and edge["to"] == target for edge in edges):
            return
        edges.append({"from": parent, "to": target, "requirement": requirement})

    def mediate(
        depth: int, declared: List[Dict[str, Any]], defer_new: bool
    ) -> List[Dict[str, Any]]:
        nonlocal partial, truncated
        if deadline_hit:
            return []
        fresh: List[Dict[str, Any]] = []
        holders = [declared, fresh]
        groups, order = group_declared(declared)
        for ga in order:
            intros = [
                dep for dep in groups[ga]
                if dep.get("parent") not in dropped_parents
            ]
            if not intros:
                continue
            if ga in ga_index:
                winner = ga_index[ga]
                winner_node = nodes[winner]
                if winner_node.get("_omitted"):
                    # An empty record must not be revived. A later introduction
                    # is a new node.
                    del ga_index[ga]
                else:
                    new_intros = []
                    for dep in intros:
                        intro = record_intro(winner_node, dep, depth + 1)
                        if intro is not None:
                            new_intros.append(intro)
                    seen_parents = set()
                    for dep in intros:
                        parent = dep["parent"]
                        if parent in seen_parents:
                            continue
                        seen_parents.add(parent)
                        append_known_edge(parent, winner, winner_node["version"])
                    required_here = any(not dep["optional"] for dep in intros)
                    not_walking = (
                        not winner_node["walk"]
                        and not winner_node["errors"]
                        and required_here
                    )
                    if not_walking and winner_node["depth"] < depth:
                        # Shallower than this frontier. The edge is already
                        # appended. Do not replace, fetch, collect, or reopen.
                        # Expand at the node's own depth.
                        winner_node["walk"] = True
                        schedule(winner_node["depth"], winner, pending)
                        continue
                    if not_walking and winner_node["depth"] > depth:
                        # Required, not yet walking, and deeper than this
                        # frontier. Schedule even when the version does not
                        # change; a same-depth higher version still replaces.
                        winner_node["walk"] = True
                        schedule(winner_node["depth"], winner, pending)
                        revisit(winner, new_intros, declared, holders)
                        continue
                    if not_walking:
                        winner_node["walk"] = True
                        schedule(winner_node["depth"], winner, pending)
                        continue
                    if winner_node["walk"] or winner in expanded_nodes:
                        revisit(winner, new_intros, declared, holders)
                    continue
            if defer_new:
                fresh.extend(intros)
                continue
            if len(nodes) >= node_cap:
                truncated = True
                partial = True
                continue
            winner_version = intros[0]["version"]
            for dep in intros[1:]:
                if compare_versions(dep["version"], winner_version) > 0:
                    winner_version = dep["version"]
            walk = any(not dep["optional"] for dep in intros)
            parent_rel = nodes[intros[0]["parent"]]["relation"]
            node = {
                "groupId": ga[0],
                "artifactId": ga[1],
                "version": winner_version,
                "relation": "DIRECT" if parent_rel == "SELF" else "INDIRECT",
                "errors": [],
                "pomLicenses": [],
                "intros": [],
                "walk": walk,
                "depth": depth + 1,
                "_loaded": False,
                "_pom": None,
                "_omitted": False,
            }
            for dep in intros:
                record_intro(node, dep, depth + 1)
            load_pom(node)
            if deadline_hit and not node.get("_loaded"):
                break
            if node["errors"]:
                node["walk"] = False
            nodes.append(node)
            new_index = len(nodes) - 1
            ga_index[ga] = new_index
            for dep in intros:
                edges.append({
                    "from": dep["parent"],
                    "to": new_index,
                    "requirement": winner_version,
                })
            if node["walk"]:
                schedule(depth + 1, new_index, pending)
        kept = [item for item in fresh if item.get("parent") not in dropped_parents]
        # The set hid this mediation's already-built groups. The winner's
        # later collect must still be able to introduce its own children.
        dropped_parents.clear()
        return kept

    while pending or deferred or reopen_pending:
        deferred[:] = [(depth, items) for depth, items in deferred if items]
        for depth in [key for key, items in reopen_pending.items() if not items]:
            del reopen_pending[depth]
        if not pending and not deferred and not reopen_pending:
            break
        if deadline_hit or _past_deadline():
            deadline_hit = True
            break
        min_deferred = min((item[0] for item in deferred), default=None)
        min_pending = min(pending) if pending else None
        min_reopen = min(reopen_pending) if reopen_pending else None
        # Apply a held frontier only once every still-pending bucket, and any
        # restored children for a shallower pass, are at least as deep.
        deferred_ready = (
            min_deferred is not None
            and (min_pending is None or min_pending >= min_deferred)
            and (min_reopen is None or min_reopen >= min_deferred)
        )
        if deferred_ready:
            pick = min(range(len(deferred)), key=lambda i: deferred[i][0])
            depth, declared = deferred.pop(pick)
            # Uncollected nodes at this depth introduce children in the same
            # BFS layer. One mediation has to see both sides before a GA is
            # recorded; otherwise the held version sticks and the other POM
            # is never read.
            for index in pending.pop(depth, []):
                collect_from(index, declared)
            declared.extend(reopen_pending.pop(depth, []))
        elif min_pending is not None and (
            min_reopen is None or min_pending <= min_reopen
        ):
            depth = min_pending
            batch = pending.pop(depth)
            declared = []
            for index in batch:
                collect_from(index, declared)
            declared.extend(reopen_pending.pop(depth, []))
        elif min_reopen is not None:
            depth = min_reopen
            declared = reopen_pending.pop(depth)
        else:
            break
        if deadline_hit:
            break
        promote_same_depth(depth, declared)
        if deadline_hit:
            break
        groups, order = group_declared(declared)
        defer_new = False
        for ga in order:
            if ga not in ga_index:
                continue
            winner = ga_index[ga]
            winner_node = nodes[winner]
            if (
                winner_node["depth"] < depth
                and winner not in expanded_nodes
                and not winner_node["walk"]
                and not winner_node["errors"]
                and not winner_node.get("_omitted")
                and any(not dep["optional"] for dep in groups[ga])
            ):
                defer_new = True
                break
        if deadline_hit:
            break
        held = mediate(depth, declared, defer_new)
        if deadline_hit:
            break
        if defer_new and held:
            deferred.append((depth, held))

    index_map: Dict[int, int] = {}
    public_nodes: List[Dict[str, Any]] = []
    for index, node in enumerate(nodes):
        if node.get("_omitted") or not node.get("intros"):
            continue
        index_map[index] = len(public_nodes)
        public_nodes.append({
            "groupId": node["groupId"],
            "artifactId": node["artifactId"],
            "version": node["version"],
            "relation": node["relation"],
            "errors": list(node["errors"]),
            "pomLicenses": list(node.get("pomLicenses") or []),
        })
    public_edges = []
    for edge in edges:
        src = index_map.get(edge["from"])
        dst = index_map.get(edge["to"])
        if src is None or dst is None:
            continue
        public_edges.append({
            "from": src,
            "to": dst,
            "requirement": edge["requirement"],
        })
    out = {
        "ok": True,
        "nodes": public_nodes,
        "edges": public_edges,
        "partial": partial,
        "truncated": truncated,
        "error": None,
        "nodeErrors": skipped,
    }
    # Record only published nodes and the parent/import POMs used for
    # management. An omitted version must not leak into an aggregate answer.
    management = {key for key, pom in cache.items() if pom} - {_gav_tuple(node) for node in nodes}
    for row in public_nodes:
        key = _gav_tuple(row)
        if ctx.observe_pom(*key, cache.get(key)):
            ctx.attach_relocation(row)
    for key in management:
        ctx.observe_pom(*key, cache[key])
    ctx.attach_related_relocations(out, include=management)
    if deadline_hit:
        out["partial"] = True
        out["notes"] = [_tool_deadline_note()]
    return _with_capability(out, capability)




_MavenManagementKey = Tuple[str, str, str, str]


def _management_key(row: Dict) -> _MavenManagementKey:
    """Maven manages a main jar, a test jar and a classified jar independently."""
    return row["groupId"], row["artifactId"], row.get("type") or "jar", row.get("classifier") or ""


def _management_module(row: Dict) -> Optional[str]:
    """The declaring module on a managed pin or a scanned dependency."""
    if "module" in row:
        return row["module"]
    source = row.get("source")
    if isinstance(source, dict) and "module" in source:
        return source["module"]
    return (row.get("usages") or [{}])[0].get("module")


def apply_bom_managed_versions(
    scan: Dict,
    ctx: "ResolutionContext",
    *,
    _models: Optional["_MavenManagement"] = None,
) -> Dict:
    """Resolve management independently per consuming module.

    Maven assembles inherited management before injecting imported BOMs.
    Thus a direct parent pin also wins over a child's BOM import. Within
    each kind the nearer POM wins, then declaration order breaks ties.
    """
    dependencies = scan.get("dependencies") or []
    used = {
        (_management_module(dep), _management_key(dep))
        for dep in dependencies if not dep.get("isPlatform")
    }
    sources = list(scan.get("managedPins") or [])
    sources.extend(dep for dep in dependencies if dep.get("isPlatform"))
    sources.sort(key=lambda row: (bool(row.get("isPlatform")), row.get("parentDepth", 0)))
    managed: Dict[Tuple[Optional[str], _MavenManagementKey], Dict] = {}
    expanded: Dict[_GavKey, List[Dict]] = {}
    imports: Set[Tuple[Optional[str], _MavenManagementKey]] = set()

    for source in sources:
        group, artifact, version = source.get("groupId"), source.get("artifactId"), source.get("version")
        if not group or not artifact:
            continue
        module = _management_module(source)
        if not version:
            if source.get("_unresolvedVersion") and not source.get("isPlatform"):
                # Do not silently substitute an ancestor for an unreadable override.
                managed.setdefault((module, _management_key(source)), {})
            continue
        if source.get("isPlatform"):
            # A redeclared import replaces that BOM in the parent, including
            # entries present only in the older BOM.
            import_key = (module, _management_key(source))
            if import_key in imports:
                continue
            imports.add(import_key)
            gav = (group, artifact, version)
            if gav not in expanded:
                if _models is not None:
                    file = (source.get("managedBy") or {}).get("file")
                    declared = (source.get("source") or {}).get("file") or "pom.xml"
                    if declared == "pom.xml" and module:
                        declared = f"{module}/pom.xml"
                    expanded[gav] = _models.expand(gav, file or declared)
                else:
                    expanded[gav] = expand_bom(*gav, ctx)
            rows = expanded[gav]
            owner = {"kind": "bom", "groupId": group, "artifactId": artifact, "version": version}
        else:
            rows = [source]
            owner = source.get("managedBy") or {
                "kind": "pom", "file": f"{module}/pom.xml" if module else "pom.xml",
                "version": version,
            }
        for item in rows:
            key = (module, _management_key(item))
            if key not in used:
                continue
            if not item.get("version"):
                managed.setdefault(key, {})
                continue
            managed.setdefault(key, {
                "version": item["version"],
                "managedBy": owner,
                "platformKind": source.get("platformKind"),
            })

    for dep in dependencies:
        if dep.get("isPlatform") or dep.get("_unresolvedVersion"):
            continue
        key = (_management_module(dep), _management_key(dep))
        info = managed.get(key)
        if not info:
            continue
        explicit = dep.get("version")
        if explicit and (
            info["platformKind"] != "enforcedPlatform" or explicit == info["version"]
        ):
            continue
        dep["effectiveVersion"] = info["version"]
        dep["managedBy"] = info["managedBy"]
    return scan


# ---------------------------------------------------------------------------
# deps.dev transitive graphs + conflict detection (#287)
# ---------------------------------------------------------------------------

def _depsdev_package_name(group_id: str, artifact_id: str) -> str:
    """Maven package name on deps.dev is ``groupId:artifactId``."""
    return f"{group_id}:{artifact_id}"


def _split_maven_package_name(name: str) -> Optional[Tuple[str, str]]:
    """Split a deps.dev Maven ``name`` (``g:a``) into groupId/artifactId.

    Returns ``None`` when the name is not a two-part Maven coordinate (e.g.
    bundled npm-style encodings). Callers skip those nodes.
    """
    if not name or ":" not in name:
        return None
    parts = name.split(":")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return parts[0], parts[1]


def _depsdev_dependencies_url(group_id: str, artifact_id: str, version: str) -> str:
    """Build the GetDependencies URL. Path segments are percent-encoded."""
    name = _depsdev_package_name(group_id, artifact_id)
    base = _depsdev_api_base()
    return (
        f"{base}/systems/MAVEN/packages/"
        f"{urllib.parse.quote(name, safe='')}/versions/"
        f"{urllib.parse.quote(version, safe='')}:dependencies"
    )


def _depsdev_version_url(group_id: str, artifact_id: str, version: str) -> str:
    """Build the GetVersion URL (licenses live here, not on GetDependencies)."""
    name = _depsdev_package_name(group_id, artifact_id)
    base = _depsdev_api_base()
    return (
        f"{base}/systems/MAVEN/packages/"
        f"{urllib.parse.quote(name, safe='')}/versions/"
        f"{urllib.parse.quote(version, safe='')}"
    )


def _depsdev_project_url(owner: str, repo: str) -> str:
    """Build the deps.dev v3 GetProject URL for a GitHub repository (#411).

    ``projectKey`` embeds literal ``/`` separators (``github.com/{owner}/{repo}``)
    and is percent-encoded as a SINGLE path segment — verified live against
    api.deps.dev: mixed-case owner/repo is accepted and normalized server-side,
    but an uppercase host segment is rejected with HTTP 400 "invalid project
    key", which is why the ``github.com`` literal here is always lowercase.
    """
    key = f"github.com/{owner}/{repo}"
    base = _depsdev_api_base()
    return f"{base}/projects/{urllib.parse.quote(key, safe='')}"


def fetch_depsdev_licenses(
    group_id: str,
    artifact_id: str,
    version: str,
    *,
    deadline: Optional[float] = None,
) -> Dict[str, Any]:
    """Fetch SPDX license strings for one GAV via deps.dev GetVersion (#289).

    Returns ``{ok, status, licenses, error}``. Never raises for network/HTTP/
    parse failures — callers degrade to an empty license list + error.
    ``licenses`` are the raw deps.dev strings (SPDX expressions or
    ``non-standard``); empty means deps.dev had no license metadata.
    """
    empty: Dict[str, Any] = {
        "ok": False,
        "status": None,
        "licenses": [],
        "error": None,
    }
    cap = _external_capability("depsdev")
    if cap:
        out = dict(empty)
        out["error"] = "deps.dev unavailable (offline/closed mode)"
        out["capabilityUnavailable"] = cap
        return out
    url = _depsdev_version_url(group_id, artifact_id, version)
    timeout, bound = _external_request_limits(deadline)
    if timeout <= 0:
        return {**empty, "error": "License lookup reached the deadline", "capabilityUnavailable": "deadline"}
    try:
        status, body = http_get_cached(
            url, TTL_DEPSDEV, timeout=timeout, deadline_monotonic=bound,
        )
    except Exception as e:
        out = dict(empty)
        out["error"] = f"{type(e).__name__}: deps.dev unreachable"
        out["capabilityUnavailable"] = "unreachable"
        return out

    out = dict(empty)
    out["status"] = status
    if status != 200 or not body:
        out["error"] = (
            f"deps.dev returned HTTP {status}"
            if status is not None
            else "deps.dev returned empty response"
        )
        return out

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        out["error"] = f"deps.dev response not JSON: {type(e).__name__}"
        return out

    raw = payload.get("licenses") or []
    if not isinstance(raw, list):
        raw = [str(raw)]
    licenses = [str(x).strip() for x in raw if str(x).strip()]
    out.update({"ok": True, "licenses": licenses, "error": None})
    return out


def fetch_depsdev_scorecard(owner: str, repo: str) -> Dict[str, Any]:
    """Fetch the OpenSSF Scorecard for a GitHub repo via deps.dev GetProject (#411).

    Returns ``{ok, status, scorecard, error}``. ``scorecard`` is the trimmed
    ``{overallScore, date, checks, generatedBy}`` shape when deps.dev has one on
    file; ``None`` when the deps.dev call itself succeeded but no scorecard is
    available. deps.dev's project index does not cover every GitHub repository —
    verified live against api.deps.dev: a 404 plain-text ``"project not found"``
    body is the common response for a repo deps.dev has not indexed (e.g.
    small/personal repos), not a transport failure, so it degrades to
    ``scorecard: None`` rather than an error callers should alarm on.

    Never raises for network/HTTP/parse failures — mirrors
    fetch_depsdev_licenses / fetch_depsdev_dependencies: callers degrade to no
    scorecard plus an error/capabilityUnavailable.
    """
    empty: Dict[str, Any] = {"ok": False, "status": None, "scorecard": None, "error": None}
    cap = _external_capability("depsdev")
    if cap:
        out = dict(empty)
        out["error"] = "deps.dev unavailable (offline/closed mode)"
        out["capabilityUnavailable"] = cap
        return out
    url = _depsdev_project_url(owner, repo)
    try:
        status, body = http_get_cached(
            url, TTL_DEPSDEV, timeout=HTTP_TIMEOUT_EXTERNAL
        )
    except Exception as e:
        out = dict(empty)
        out["error"] = f"{type(e).__name__}: deps.dev unreachable"
        out["capabilityUnavailable"] = "unreachable"
        return out

    out = dict(empty)
    out["status"] = status
    if status != 200 or not body:
        # Covers the empirically-confirmed 404 "project not found" case (a repo
        # deps.dev has not indexed) alongside genuine transport/HTTP failures —
        # both simply mean "no scorecard data", never a crash.
        out["error"] = (
            f"deps.dev returned HTTP {status}" if status is not None
            else "deps.dev returned empty response"
        )
        return out

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        out["error"] = f"deps.dev response not JSON: {type(e).__name__}"
        return out

    out["ok"] = True
    raw_sc = payload.get("scorecard")
    if not isinstance(raw_sc, dict):
        return out  # project known to deps.dev, but no scorecard on file

    checks: List[Dict[str, Any]] = []
    for c in (raw_sc.get("checks") or []):
        if isinstance(c, dict) and c.get("name"):
            checks.append({
                "name": c.get("name"),
                "score": c.get("score"),
                "reason": c.get("reason"),
            })
    out["scorecard"] = {
        "overallScore": raw_sc.get("overallScore"),
        "date": raw_sc.get("date"),
        "checks": checks,
        "generatedBy": "OpenSSF",
    }
    return out


def fetch_depsdev_dependencies(
    group_id: str,
    artifact_id: str,
    version: str,
) -> Dict[str, Any]:
    """Fetch a resolved Maven dependency graph from deps.dev GetDependencies.

    Returns a normalised dict::

        {
          "ok": bool,
          "status": int | None,          # HTTP status when a response arrived
          "error": str | None,           # human-readable degrade reason
          "graphError": str | None,      # deps.dev graph-level error field
          "nodes": [{groupId, artifactId, version, relation, errors}],
          "edges": [{from, to, requirement}],
          "partial": bool,               # True when truncated or degraded
          "truncated": bool,             # True when node/edge cap applied
        }

    Never raises for network/HTTP/parse failures — callers get ``ok=False``
    with an ``error`` string (graceful degradation AC). Oversized bodies still
    raise via ``http_get`` / ``ResponseTooLargeError`` only if the transport
    layer itself raises after retries; those are caught and mapped to ``ok=False``.
    """
    empty: Dict[str, Any] = {
        "ok": False,
        "status": None,
        "error": None,
        "graphError": None,
        "nodes": [],
        "edges": [],
        "partial": True,
        "truncated": False,
    }
    cap = _external_capability("depsdev")
    if cap:
        out = dict(empty)
        out["error"] = "deps.dev unavailable (offline/closed mode)"
        out["capabilityUnavailable"] = cap
        return out
    url = _depsdev_dependencies_url(group_id, artifact_id, version)
    try:
        status, body = http_get_cached(
            url, TTL_DEPSDEV, timeout=HTTP_TIMEOUT_EXTERNAL
        )
    except Exception as e:
        # Transport / size-cap / scheme failures — degrade, never raise.
        out = dict(empty)
        out["error"] = f"{type(e).__name__}: deps.dev unreachable"
        out["capabilityUnavailable"] = "unreachable"
        return out

    out = dict(empty)
    out["status"] = status
    if status != 200 or not body:
        out["error"] = (
            f"deps.dev returned HTTP {status}"
            if status is not None
            else "deps.dev returned empty response"
        )
        return out

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        out["error"] = f"deps.dev response not JSON: {type(e).__name__}"
        return out

    raw_nodes = payload.get("nodes") or []
    raw_edges = payload.get("edges") or []
    graph_error = payload.get("error") or None
    if isinstance(graph_error, str) and not graph_error.strip():
        graph_error = None

    # Build original-index → output-index for successfully parsed Maven nodes.
    # deps.dev may emit non-Maven name encodings; skipping those shifts indices,
    # so edges must be remapped. Truncation drops nodes beyond the fan-out cap.
    orig_to_out: Dict[int, int] = {}
    out_nodes: List[Dict[str, Any]] = []
    truncated = False
    for i, raw in enumerate(raw_nodes):
        if len(out_nodes) >= MAX_TRANSITIVE_GRAPH_NODES:
            truncated = True
            break
        vk = raw.get("versionKey") or {}
        split = _split_maven_package_name(vk.get("name") or "")
        if not split:
            continue
        gid, aid = split
        node_errors = raw.get("errors") or []
        if not isinstance(node_errors, list):
            node_errors = [str(node_errors)]
        orig_to_out[i] = len(out_nodes)
        out_nodes.append({
            "groupId": gid,
            "artifactId": aid,
            "version": vk.get("version") or "",
            "relation": raw.get("relation") or "",
            "errors": [str(e) for e in node_errors if e],
        })
    if len(raw_nodes) > MAX_TRANSITIVE_GRAPH_NODES:
        truncated = True

    edges: List[Dict[str, Any]] = []
    for raw in raw_edges:
        try:
            frm = int(raw.get("fromNode"))
            to = int(raw.get("toNode"))
        except (TypeError, ValueError):
            continue
        if frm not in orig_to_out or to not in orig_to_out:
            if frm >= MAX_TRANSITIVE_GRAPH_NODES or to >= MAX_TRANSITIVE_GRAPH_NODES:
                truncated = True
            continue
        edges.append({
            "from": orig_to_out[frm],
            "to": orig_to_out[to],
            "requirement": raw.get("requirement") or "",
        })

    out.update({
        "ok": True,
        "error": None,
        "graphError": graph_error,
        "nodes": out_nodes,
        "edges": edges,
        "partial": bool(truncated or graph_error or any(n.get("errors") for n in out_nodes)),
        "truncated": truncated,
    })
    return out


def _edge_depth_map(edges: List[Dict], root_index: int = 0) -> Dict[int, int]:
    """BFS depth from ``root_index`` over directed ``from → to`` edges.

    Used for Maven nearest-wins mediation: the shallowest path wins. Nodes
    unreachable from the root get no entry (callers treat them as infinite depth).
    """
    adj: Dict[int, List[int]] = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e["to"])
    depths: Dict[int, int] = {root_index: 0}
    queue: List[int] = [root_index]
    head = 0
    while head < len(queue):
        cur = queue[head]
        head += 1
        for nxt in adj.get(cur, []):
            if nxt in depths:
                continue
            depths[nxt] = depths[cur] + 1
            queue.append(nxt)
    return depths


def resolve_conflict_version(
    versions: List[str],
    strategy: str,
    *,
    depths_by_version: Optional[Dict[str, int]] = None,
) -> Optional[str]:
    """Pick the version a build system would mediate to among ``versions``.

    - ``highest-wins`` (Gradle): highest by ``compare_versions``.
    - ``nearest-wins`` (Maven): shallowest depth wins; ties broken by highest
      version (Maven's actual tie-break is declaration order, which we do not
      have — documented limitation).
    """
    uniq = sorted(set(v for v in versions if v), key=functools.cmp_to_key(compare_versions))
    if not uniq:
        return None
    if strategy == "highest-wins":
        return uniq[-1]
    # nearest-wins
    if not depths_by_version:
        # No depth info — fall back to highest (honest degrade).
        return uniq[-1]
    best_v = None
    best_depth = None
    for v in uniq:
        d = depths_by_version.get(v)
        if d is None:
            continue
        if best_depth is None or d < best_depth or (
            d == best_depth and compare_versions(v, best_v or "") > 0
        ):
            best_v = v
            best_depth = d
    return best_v if best_v is not None else uniq[-1]


def _conflict_risk(versions: List[str], resolved_to: Optional[str]) -> str:
    """Heuristic risk label for a multi-version GA conflict.

    - ``high``: major-version divergence among candidates, or resolved version
      is not the highest (classic nearest-wins silent downgrade).
    - ``medium``: minor divergence.
    - ``low``: patch-only / unknown.
    """
    if not versions or not resolved_to:
        return "low"
    uniq = list(dict.fromkeys(versions))
    highest = max(uniq, key=functools.cmp_to_key(compare_versions))
    if resolved_to != highest:
        return "high"
    kinds = set()
    for v in uniq:
        if v == resolved_to:
            continue
        kinds.add(get_upgrade_type(v, resolved_to) if compare_versions(resolved_to, v) > 0
                  else get_upgrade_type(resolved_to, v))
    if "major" in kinds:
        return "high"
    if "minor" in kinds:
        return "medium"
    return "low"


def strategy_for_build_system(build_system: str) -> str:
    """Map detected build system to mediation strategy label."""
    if build_system == "maven":
        return "nearest-wins"
    # Gradle (and unknown → Gradle-like highest-wins as the safer default for
    # modern JVM builds; callers can override via buildSystem arg).
    return "highest-wins"


def get_transitive_graph(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: Optional["ResolutionContext"] = None,
) -> Dict[str, Any]:
    """Resolved transitive graph for one GAV from published POMs.

    ``projectPath`` on ``ctx`` selects repositories for ``fetch_pom``. It does
    not launch Gradle. A direct call with no context uses the working directory.
    """
    if ctx is None:
        ctx = build_resolution_context({})
    deadline = _now() + TOOL_DEADLINE
    fetched = resolve_pom_graph(
        group_id, artifact_id, version, ctx, deadline=deadline,
    )
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
        "nodes": [
            {"groupId": n["groupId"], "artifactId": n["artifactId"], "version": n["version"]}
            for n in fetched["nodes"]
        ],
        "edges": [
            {"from": e["from"], "to": e["to"]}
            for e in fetched["edges"]
        ],
        "partial": fetched["partial"],
        "truncated": fetched["truncated"],
    }
    ctx.attach_relocation(result)
    for row in result["nodes"]:
        ctx.attach_relocation(row)
    if fetched.get("relocations"):
        result["relocations"] = fetched["relocations"]
    if fetched.get("notes"):
        result["notes"] = list(fetched["notes"])
    if fetched.get("capabilityUnavailable"):
        result["capabilityUnavailable"] = fetched["capabilityUnavailable"]
    if not fetched["ok"]:
        result["partial"] = True
        # A deadline-only stop has error None and the shared note. Do not
        # invent "POM graph unavailable" for that case.
        err = fetched.get("error")
        if err:
            result["error"] = err
        elif not _has_deadline_note(fetched):
            result["error"] = "POM graph unavailable"
    else:
        node_errors = []
        for i, n in enumerate(fetched["nodes"]):
            if n.get("errors"):
                node_errors.append({"index": i, "errors": n["errors"]})
        for item in fetched.get("nodeErrors") or []:
            if isinstance(item, dict) and "index" not in item:
                node_errors.append(item)
        if node_errors:
            result["nodeErrors"] = node_errors[:MAX_DEPSDEV_ERRORS_REPORTED]
    return result


def _bfs_predecessors(edges: List[Dict[str, int]], root_index: int) -> Dict[int, int]:
    """BFS predecessor map from ``root_index`` over directed ``from -> to`` edges.

    Same traversal shape as ``_edge_depth_map`` (adjacency built the same way)
    but returns predecessors for shortest-path reconstruction instead of
    depths. Nodes unreachable from the root get no entry.
    """
    adj: Dict[int, List[int]] = {}
    for e in edges:
        adj.setdefault(e["from"], []).append(e["to"])
    predecessor: Dict[int, int] = {}
    visited = {root_index}
    queue: List[int] = [root_index]
    head = 0
    while head < len(queue):
        cur = queue[head]
        head += 1
        for nxt in adj.get(cur, []):
            if nxt in visited:
                continue
            visited.add(nxt)
            predecessor[nxt] = cur
            queue.append(nxt)
    return predecessor


def _reconstruct_path(
    predecessor: Dict[int, int], root_index: int, target_index: int,
) -> Optional[List[int]]:
    """Node-index path from root to target (inclusive, root-first).

    Returns ``None`` when ``target_index`` is not the root and has no
    predecessor (unreachable from root).
    """
    if target_index != root_index and target_index not in predecessor:
        return None
    path = [target_index]
    while path[-1] != root_index:
        path.append(predecessor[path[-1]])
    path.reverse()
    return path


def get_vulnerability_paths(
    group_id: str,
    artifact_id: str,
    version: str,
    ctx: Optional["ResolutionContext"] = None,
) -> Dict[str, Any]:
    """Dependency path from a project root GAV to each vulnerable transitive node (#413).

    Fetches the POM transitive graph ONCE via ``resolve_pom_graph`` — called
    directly rather than through ``get_transitive_graph`` because that
    wrapper's trimmed node shape drops the ``relation`` field this needs to
    locate the root — dedupes nodes by ``groupId:artifactId:version``, batches
    every unique GAV through ``query_osv_batch`` ONCE, then BFS's from the
    root over the ``edges`` index-pairs to find the SHORTEST path to every
    node with >=1 known vulnerability.

    Root identification: the node whose ``relation`` is ``SELF``. An empty
    relation falls back to node 0.

    Never raises for a missing POM or an OSV failure — degrades like the
    underlying calls (``partial`` / ``capabilityUnavailable``).
    """
    deadline = ctx.tool_deadline if ctx is not None else None
    if deadline is None:
        deadline = _now() + TOOL_DEADLINE
    if ctx is None:
        ctx = build_resolution_context({}, deadline=deadline)
    fetched = resolve_pom_graph(
        group_id, artifact_id, version, ctx, deadline=deadline,
    )
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
        "vulnerabilityPaths": [],
        "partial": fetched.get("partial", True),
        "truncated": fetched.get("truncated", False),
    }
    ctx.attach_relocation(result)
    # A non-vulnerable node can still be a relocated artifact. Keep that
    # evidence keyed by GAV even when no path points to it.
    related = {
        _gav_tuple(node)
        for node in (fetched.get("nodes") or []) + (fetched.get("relocations") or [])
    }
    ctx.attach_related_relocations(result, include=related, exclude={_gav_tuple(result)})
    if fetched.get("capabilityUnavailable"):
        result["capabilityUnavailable"] = fetched["capabilityUnavailable"]
    if fetched.get("notes"):
        result["notes"] = list(fetched["notes"])
    if not fetched.get("ok"):
        result["partial"] = True
        err = fetched.get("error")
        if err:
            result["error"] = err
        elif not _has_deadline_note(fetched):
            result["error"] = "POM graph unavailable"
        return result

    nodes = fetched.get("nodes") or []
    edges = fetched.get("edges") or []
    if not nodes:
        return result

    root_index = 0
    for i, n in enumerate(nodes):
        if (n.get("relation") or "").upper() == "SELF":
            root_index = i
            break

    # Dedupe nodes by GAV: one OSV query per unique coordinate, even if (as a
    # defensive measure only — deps.dev's own graph model already represents a
    # shared dependency as one node with multiple incoming edges, never as two
    # nodes) the same GAV somehow appears at more than one node index.
    key_to_indices: Dict[str, List[int]] = {}
    unique_gavs: List[Dict[str, str]] = []
    key_order: List[str] = []
    for i, n in enumerate(nodes):
        g = n.get("groupId") or ""
        a = n.get("artifactId") or ""
        v = n.get("version") or ""
        if not g or not a or not v:
            continue
        key = f"{g}:{a}:{v}"
        if key not in key_to_indices:
            key_to_indices[key] = []
            unique_gavs.append({"groupId": g, "artifactId": a, "version": v})
            key_order.append(key)
        key_to_indices[key].append(i)

    if not unique_gavs:
        return result

    # The walk already stopped, or the clock expired after it returned.
    # Do not start the querybatch POST, so hydration does not start either.
    if _has_deadline_note(fetched) or _now() >= deadline:
        result["partial"] = True
        notes = list(result.get("notes") or [])
        if not _has_deadline_note(result):
            notes.append(_tool_deadline_note())
        result["notes"] = notes
        return result

    notes: List[str] = list(result.get("notes") or [])
    if len(unique_gavs) > MAX_VULN_DEPENDENCIES:
        unique_gavs = unique_gavs[:MAX_VULN_DEPENDENCIES]
        key_order = key_order[:MAX_VULN_DEPENDENCIES]
        result["partial"] = True
        notes.append(
            f"Unique dependencies truncated to {MAX_VULN_DEPENDENCIES} "
            f"(MAX_VULN_DEPENDENCIES) before querying OSV; results are partial."
        )

    key_to_gav = dict(zip(key_order, unique_gavs))
    osv_results = query_osv_batch(unique_gavs, deadline=deadline)

    vulns_by_key: Dict[str, List[Dict[str, Any]]] = {}
    osv_capability: Optional[str] = None
    for key, entry in zip(key_order, osv_results):
        cap = entry.get("capabilityUnavailable")
        if cap and osv_capability is None:
            osv_capability = cap
        vulns = entry.get("vulnerabilities") or []
        if vulns:
            vulns_by_key[key] = vulns

    if osv_capability:
        result["partial"] = True
        result.setdefault("capabilityUnavailable", osv_capability)
    if any(v.get("detailsUnavailable") for hits in vulns_by_key.values() for v in hits):
        result["partial"] = True
        notes.append("Some OSV advisory details were unavailable.")

    if notes:
        result["notes"] = notes

    if not vulns_by_key:
        return result

    predecessor = _bfs_predecessors(edges, root_index)

    hits: List[Dict[str, Any]] = []
    unreachable: List[Dict[str, Any]] = []
    for key in key_order:
        vulns = vulns_by_key.get(key)
        if not vulns:
            continue
        vulns = _without_line_match(vulns)
        # Do not mutate the coordinate object passed to OSV.
        gav = dict(key_to_gav[key])
        ctx.attach_relocation(gav)
        best_path: Optional[List[int]] = None
        for idx in key_to_indices[key]:
            path = _reconstruct_path(predecessor, root_index, idx)
            if path is not None and (best_path is None or len(path) < len(best_path)):
                best_path = path
        if best_path is None:
            unreachable.append({"vulnerableNode": gav, "vulnerabilities": vulns})
            continue
        hits.append({
            "vulnerableNode": gav,
            "path": [
                {
                    "groupId": nodes[p].get("groupId") or "",
                    "artifactId": nodes[p].get("artifactId") or "",
                    "version": nodes[p].get("version") or "",
                }
                for p in best_path
            ],
            "vulnerabilities": vulns,
        })

    for hit in hits:
        for step in hit["path"]:
            ctx.attach_relocation(step)
    result["vulnerabilityPaths"] = hits
    if unreachable:
        result["unreachableVulnerabilities"] = unreachable
        result["partial"] = True
    return result


# Display cap for a closure path. Longer paths keep the first three GAVs and
# the leaf; the leaf is the classified coordinate and is never dropped.
_UPGRADE_PATH_GAVS = 8
_UPGRADE_PATH_NONE = 10 ** 9


def _is_closure_gav(node: Dict[str, Any]) -> bool:
    """True for a module coordinate. Project components and synthetic roots are not."""
    if node.get("synthetic") or node.get("project"):
        return False
    return bool(node.get("groupId") and node.get("artifactId") and node.get("version"))


def _sorted_versions(versions: List[str]) -> List[str]:
    seen = set()
    uniq: List[str] = []
    for version in versions:
        if not version or version in seen:
            continue
        seen.add(version)
        uniq.append(version)
    return sorted(uniq, key=functools.cmp_to_key(compare_versions))


def _dedup_usages(usages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    seen = set()
    for usage in usages:
        key = (usage.get("module"), usage.get("configuration"), usage.get("version"))
        if key in seen:
            continue
        seen.add(key)
        out.append({
            "module": usage.get("module"),
            "configuration": usage.get("configuration"),
            "version": usage.get("version"),
        })
    return out


def _empty_upgrade_dependencies() -> Dict[str, List[Any]]:
    return {"added": [], "changed": [], "removed": []}


def _empty_upgrade_summary() -> Dict[str, int]:
    return {"added": 0, "changed": 0, "removed": 0, "unchanged": 0}


def _empty_vuln_buckets() -> Dict[str, List[Any]]:
    return {"introduced": [], "remaining": [], "fixed": [], "uncompared": []}


def _normalise_closure_graph(trees: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Merge per-configuration trees into one graph keyed by GAV.

    Edges address ``node["index"]`` when that field is set, otherwise the
    list position. A ``project: true`` node (or a node with no GAV) is dropped;
    its children attach to the nearest kept ancestor, or to a synthetic
    ``{synthetic, module, configuration}`` root when every ancestor is a
    project component. The same GAV in two trees is one node; each tree adds
    a ``{module, configuration, version}`` usage. Duplicate edges collapse.
    """
    nodes_out: List[Dict[str, Any]] = []
    edges_out: List[Dict[str, int]] = []
    gav_index: Dict[Tuple[str, str, str], int] = {}
    synthetic_index: Dict[Tuple[str, str], int] = {}
    edge_seen = set()

    def ensure_gav(node: Dict[str, Any], module: Any, configuration: Any) -> int:
        key = (node["groupId"], node["artifactId"], node["version"])
        if key not in gav_index:
            gav_index[key] = len(nodes_out)
            nodes_out.append({
                "groupId": key[0],
                "artifactId": key[1],
                "version": key[2],
                "usages": [],
            })
        usage = {"module": module, "configuration": configuration, "version": key[2]}
        usages = nodes_out[gav_index[key]]["usages"]
        if usage not in usages:
            usages.append(usage)
        return gav_index[key]

    def ensure_synthetic(module: Any, configuration: Any) -> int:
        key = (module, configuration)
        if key not in synthetic_index:
            synthetic_index[key] = len(nodes_out)
            nodes_out.append({
                "synthetic": True,
                "module": module,
                "configuration": configuration,
            })
        return synthetic_index[key]

    def add_edge(src: int, dst: int) -> None:
        if src == dst or (src, dst) in edge_seen:
            return
        edge_seen.add((src, dst))
        edges_out.append({"from": src, "to": dst})

    for tree in trees or []:
        module = tree.get("module")
        configuration = tree.get("configuration")
        local_nodes = list(tree.get("nodes") or [])
        local_edges = list(tree.get("edges") or [])
        index_to_pos: Dict[int, int] = {}
        for pos, node in enumerate(local_nodes):
            raw_index = node.get("index")
            idx = raw_index if isinstance(raw_index, int) else pos
            index_to_pos[idx] = pos
        parents: Dict[int, List[int]] = {}
        positioned: List[Tuple[int, int]] = []
        for edge in local_edges:
            src_raw = edge.get("from")
            dst_raw = edge.get("to")
            if not isinstance(src_raw, int) or not isinstance(dst_raw, int):
                continue
            src_pos = index_to_pos.get(src_raw)
            dst_pos = index_to_pos.get(dst_raw)
            if src_pos is None or dst_pos is None:
                continue
            positioned.append((src_pos, dst_pos))
            parents.setdefault(dst_pos, []).append(src_pos)

        memo: Dict[int, List[int]] = {}

        def kept_ancestors(idx: int, trail: Tuple[int, ...]) -> List[int]:
            # A removed project component keeps every parent edge. One memoized
            # ancestor would drop the other parent and hide the shorter path.
            if idx in memo:
                return memo[idx]
            if idx in trail:
                return []
            node = local_nodes[idx]
            if node.get("synthetic"):
                merged = [ensure_synthetic(
                    node.get("module", module), node.get("configuration", configuration),
                )]
                memo[idx] = merged
                return merged
            if _is_closure_gav(node):
                merged = [ensure_gav(node, module, configuration)]
                memo[idx] = merged
                return merged
            ancestors: List[int] = []
            seen_anc = set()
            for parent in parents.get(idx, []):
                for ancestor in kept_ancestors(parent, trail + (idx,)):
                    if ancestor not in seen_anc:
                        seen_anc.add(ancestor)
                        ancestors.append(ancestor)
            if not ancestors:
                ancestors = [ensure_synthetic(module, configuration)]
            memo[idx] = ancestors
            return ancestors

        for pos, node in enumerate(local_nodes):
            if _is_closure_gav(node):
                kept_ancestors(pos, ())
        for src_pos, dst_pos in positioned:
            if not _is_closure_gav(local_nodes[dst_pos]):
                continue
            dst_ids = kept_ancestors(dst_pos, ())
            for src_id in kept_ancestors(src_pos, ()):
                for dst_id in dst_ids:
                    add_edge(src_id, dst_id)

    return {"nodes": nodes_out, "edges": edges_out}


def _display_closure_path(full: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Shorten a root-first path to GAV nodes. Synthetics are not displayed.

    More than ``_UPGRADE_PATH_GAVS`` GAVs keeps the first three and the leaf.
    ``pathOmitted`` counts dropped middle GAVs plus synthetic hops. ``pathLength``
    stays the full node count so ranking does not use the shortened list.
    """
    gavs: List[Dict[str, str]] = []
    skipped = 0
    for node in full:
        if node.get("synthetic") or not node.get("groupId"):
            skipped += 1
            continue
        gavs.append({
            "groupId": node["groupId"],
            "artifactId": node["artifactId"],
            "version": node["version"],
        })
    omitted = skipped
    if len(gavs) > _UPGRADE_PATH_GAVS:
        omitted += len(gavs) - 4
        shown = gavs[:3] + [gavs[-1]]
    else:
        shown = gavs
    out: Dict[str, Any] = {"path": shown, "pathLength": len(full)}
    if omitted:
        out["pathOmitted"] = omitted
    return out


def _closure_paths(
    graph: Dict[str, Any],
    upgrades: List[Dict[str, Any]],
    *,
    project_graph: bool = True,
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Shortest path from a substituted GA to each GAV node.

    One ``_bfs_predecessors`` per substituted root (no multi-source mode).
    A synthetic configuration root that can reach a substituted GA is a
    fallback root, but only through nodes that have a usage in that same
    module and configuration. A shared GAV must not carry the walk into
    another configuration. ``sideEffect`` is omitted when ``project_graph``
    is false (a single-root POM graph has no cross-tree effects).
    """
    nodes = list(graph.get("nodes") or [])
    edges = list(graph.get("edges") or [])
    sub_indexes: List[int] = []
    seen_sub = set()
    for upgrade in upgrades or []:
        ga = (upgrade.get("groupId"), upgrade.get("artifactId"))
        if not ga[0] or not ga[1]:
            continue
        for idx, node in enumerate(nodes):
            if idx in seen_sub:
                continue
            if (node.get("groupId"), node.get("artifactId")) == ga:
                sub_indexes.append(idx)
                seen_sub.add(idx)

    best: Dict[int, List[int]] = {}

    def consider(roots: List[int], walk_edges: List[Dict[str, int]], *, only_missing: bool) -> None:
        for root in roots:
            predecessor = _bfs_predecessors(walk_edges, root)
            for idx, node in enumerate(nodes):
                if node.get("synthetic") or not _is_closure_gav(node):
                    continue
                if only_missing and idx in best:
                    continue
                path = _reconstruct_path(predecessor, root, idx)
                if path is None:
                    continue
                previous = best.get(idx)
                if previous is None or len(path) < len(previous):
                    best[idx] = path

    def in_config(node: Dict[str, Any], module: Any, configuration: Any) -> bool:
        if node.get("synthetic"):
            return node.get("module") == module and node.get("configuration") == configuration
        for usage in node.get("usages") or []:
            if usage.get("module") == module and usage.get("configuration") == configuration:
                return True
        return False

    def config_edges(module: Any, configuration: Any, root: int) -> List[Dict[str, int]]:
        allowed = {
            idx for idx, node in enumerate(nodes) if in_config(node, module, configuration)
        }
        return [
            edge for edge in edges
            if edge["to"] in allowed and (edge["from"] == root or edge["from"] in allowed)
        ]

    consider(sub_indexes, edges, only_missing=False)
    if project_graph and sub_indexes:
        for idx, node in enumerate(nodes):
            if not node.get("synthetic"):
                continue
            scoped = config_edges(node.get("module"), node.get("configuration"), idx)
            predecessor = _bfs_predecessors(scoped, idx)
            # Reachable substituted nodes are in the predecessor map (the root is not).
            if any(sub in predecessor for sub in sub_indexes):
                consider([idx], scoped, only_missing=True)

    out: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    for idx, node in enumerate(nodes):
        if not _is_closure_gav(node):
            continue
        key = (node["groupId"], node["artifactId"], node["version"])
        info: Dict[str, Any] = {}
        path_idx = best.get(idx)
        if path_idx is not None:
            displayed = _display_closure_path([nodes[i] for i in path_idx])
            info["path"] = displayed["path"]
            info["pathLength"] = displayed["pathLength"]
            if displayed.get("pathOmitted"):
                info["pathOmitted"] = displayed["pathOmitted"]
        if project_graph:
            info["sideEffect"] = path_idx is None
        if info:
            out[key] = info
    return out


def _ga_versions_and_usages(
    graph: Dict[str, Any],
    exclude: set,
) -> Tuple[Dict[Tuple[str, str], List[str]], Dict[Tuple[str, str], List[Dict[str, Any]]]]:
    versions: Dict[Tuple[str, str], List[str]] = {}
    usages: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    for node in graph.get("nodes") or []:
        if not _is_closure_gav(node):
            continue
        ga = (node["groupId"], node["artifactId"])
        if ga in exclude:
            continue
        versions.setdefault(ga, []).append(node["version"])
        usages.setdefault(ga, []).extend(node.get("usages") or [])
    return versions, usages


def _attach_path(
    row: Dict[str, Any],
    side_effect_versions: List[Optional[Dict[str, Any]]],
    *,
    project_graph: bool,
) -> int:
    """Copy the shortest full path onto a diff row. Returns that length for sorting."""
    best: Optional[Dict[str, Any]] = None
    for candidate in side_effect_versions:
        if not candidate or "pathLength" not in candidate:
            continue
        if best is None or candidate["pathLength"] < best["pathLength"]:
            best = candidate
    if best and best.get("path"):
        row["path"] = best["path"]
        if best.get("pathOmitted"):
            row["pathOmitted"] = best["pathOmitted"]
    length = best["pathLength"] if best and "pathLength" in best else _UPGRADE_PATH_NONE
    if project_graph:
        reached = any(
            candidate is not None and candidate.get("sideEffect") is False
            for candidate in side_effect_versions
        )
        row["sideEffect"] = not reached
    return length


def _upgrade_endpoint(upgrade: Dict[str, Any], *, before: bool) -> Dict[str, str]:
    """The actual GAV on one side, which can differ even in GA for plugins."""
    implementation = upgrade.get("fromResolvedImplementation" if before else "resolvedImplementation")
    if implementation:
        return implementation
    return {
        "groupId": upgrade.get("groupId") or "",
        "artifactId": upgrade.get("artifactId") or "",
        "version": upgrade.get("fromVersion" if before else "toVersion") or "",
    }


def _diff_closure(
    before_side: Dict[str, Any],
    after_side: Dict[str, Any],
    upgrades: List[Dict[str, Any]],
    *,
    project_graph: bool = True,
) -> Dict[str, Any]:
    """Classify the closure delta by GA. One row per coordinate family.

    Upgraded direct GAs are removed from both sets before classification and
    are not added, changed, or removed rows; they stay in the graphs so path
    search can start there. Either side ``ok: false`` yields empty buckets —
    that is not an empty project. ``ok: true`` with ``diffReliable: false``
    still fills the buckets.
    """
    empty: Dict[str, Any] = {
        "added": [],
        "changed": [],
        "removed": [],
        "summary": _empty_upgrade_summary(),
        "dependenciesTruncated": False,
        "diffReliable": False,
        "compared": False,
    }
    if not before_side.get("ok") or not after_side.get("ok"):
        return empty

    # A plugin may switch implementation coordinates. Exclude only the
    # actual root on each side so an old GA retained transitively stays visible.
    before_roots = [_upgrade_endpoint(u, before=True) for u in upgrades or []]
    after_roots = [_upgrade_endpoint(u, before=False) for u in upgrades or []]
    before_graph = before_side.get("graph") or {"nodes": [], "edges": []}
    after_graph = after_side.get("graph") or {"nodes": [], "edges": []}
    before_versions, before_usages = _ga_versions_and_usages(
        before_graph, {(r["groupId"], r["artifactId"]) for r in before_roots},
    )
    after_versions, after_usages = _ga_versions_and_usages(
        after_graph, {(r["groupId"], r["artifactId"]) for r in after_roots},
    )
    before_paths = _closure_paths(before_graph, before_roots, project_graph=project_graph)
    after_paths = _closure_paths(after_graph, after_roots, project_graph=project_graph)

    added: List[Dict[str, Any]] = []
    changed: List[Dict[str, Any]] = []
    removed: List[Dict[str, Any]] = []
    unchanged = 0
    for ga in set(before_versions) | set(after_versions):
        before_set = _sorted_versions(before_versions.get(ga, []))
        after_set = _sorted_versions(after_versions.get(ga, []))
        group_id, artifact_id = ga
        if not before_set and after_set:
            infos = [after_paths.get((group_id, artifact_id, v)) for v in after_set]
            row: Dict[str, Any] = {
                "groupId": group_id,
                "artifactId": artifact_id,
                "versions": after_set,
            }
            usages = _dedup_usages(after_usages.get(ga, []))
            if usages:
                row["usages"] = usages
            length = _attach_path(row, infos, project_graph=project_graph)
            row["_pathLength"] = length
            added.append(row)
        elif before_set and not after_set:
            infos = [before_paths.get((group_id, artifact_id, v)) for v in before_set]
            row = {
                "groupId": group_id,
                "artifactId": artifact_id,
                "versions": before_set,
            }
            usages = _dedup_usages(before_usages.get(ga, []))
            if usages:
                row["usages"] = usages
            length = _attach_path(row, infos, project_graph=False)
            row["_pathLength"] = length
            removed.append(row)
        elif set(before_set) == set(after_set):
            unchanged += 1
        else:
            infos = [after_paths.get((group_id, artifact_id, v)) for v in after_set]
            row = {
                "groupId": group_id,
                "artifactId": artifact_id,
                "fromVersions": before_set,
                "toVersions": after_set,
            }
            usages = _dedup_usages(after_usages.get(ga, []) + before_usages.get(ga, []))
            if usages:
                row["usages"] = usages
            length = _attach_path(row, infos, project_graph=project_graph)
            row["_pathLength"] = length
            changed.append(row)

    def sort_key(row: Dict[str, Any]) -> Tuple[int, int, str, str]:
        side = 1 if row.get("sideEffect") else 0
        raw_length = row.get("_pathLength", _UPGRADE_PATH_NONE)
        length = raw_length if isinstance(raw_length, int) else _UPGRADE_PATH_NONE
        return (side, length, str(row.get("groupId") or ""), str(row.get("artifactId") or ""))

    added.sort(key=sort_key)
    changed.sort(key=sort_key)
    removed.sort(key=sort_key)
    summary = {
        "added": len(added),
        "changed": len(changed),
        "removed": len(removed),
        "unchanged": unchanged,
    }
    truncated = False

    def cap(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        nonlocal truncated
        if len(rows) > MAX_UPGRADE_DIFF_ROWS:
            truncated = True
            rows = rows[:MAX_UPGRADE_DIFF_ROWS]
        for row in rows:
            row.pop("_pathLength", None)
        return rows

    reliable = bool(before_side.get("diffReliable", True)) and bool(after_side.get("diffReliable", True))
    return {
        "added": cap(added),
        "changed": cap(changed),
        "removed": cap(removed),
        "summary": summary,
        "dependenciesTruncated": truncated,
        "diffReliable": reliable,
        "compared": True,
    }


def _select_delta_gavs(
    upgrades: List[Dict[str, Any]],
    diff: Dict[str, Any],
    *,
    cap: int = MAX_VULN_DEPENDENCIES,
    include_targets: bool = True,
) -> Dict[str, Any]:
    """Order GAVs for one OSV or license pass.

    Targets (every ``toVersion``, then every ``fromVersion``) are reserved and
    never dropped. The closure delta fills the remaining slots: added,
    changed-after, changed-before, removed. ``truncated`` is true when a
    closure GAV did not fit. ``include_targets`` false is the license order
    (the caller applies ``MAX_UPGRADE_LICENSE_NODES``).
    """
    ordered: List[Dict[str, str]] = []

    def push(group_id: Any, artifact_id: Any, version: Any) -> None:
        if not group_id or not artifact_id or not version:
            return
        ordered.append({
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
        })

    if include_targets:
        for before in (False, True):
            for upgrade in upgrades or []:
                gav = _upgrade_endpoint(upgrade, before=before)
                push(gav["groupId"], gav["artifactId"], gav["version"])
        for upgrade in upgrades or []:
            # The version Gradle selected can differ from toVersion (not landed).
            for version in upgrade.get("selectedVersions") or []:
                push(upgrade.get("groupId"), upgrade.get("artifactId"), version)
    target_keys = {(g["groupId"], g["artifactId"], g["version"]) for g in ordered}
    for group_id, artifact_id, version, _kind in _ordered_license_gavs(diff):
        push(group_id, artifact_id, version)

    deduped: List[Dict[str, str]] = []
    seen = set()
    for gav in ordered:
        key = (gav["groupId"], gav["artifactId"], gav["version"])
        if key in seen:
            continue
        seen.add(key)
        deduped.append(gav)

    if not include_targets:
        return {"gavs": deduped[:cap], "truncated": len(deduped) > cap}

    # Targets were queued first. Deduplication preserves that prefix.
    limit = max(cap, len(target_keys))
    return {"gavs": deduped[:limit], "truncated": len(deduped) > limit}


def _upgrade_vuln_item(
    raw: Dict[str, Any],
    *,
    relation: str,
    group_id: str,
    artifact_id: str,
    version: str,
    selected_version: Optional[str],
    path_fields: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    vuln_id = raw.get("id") or ""
    if "malicious" in raw:
        malicious = bool(raw.get("malicious"))
    else:
        malicious = _is_malicious_id(vuln_id)
    item: Dict[str, Any] = {
        "id": vuln_id,
        "summary": raw.get("summary") or "",
        "url": raw.get("url") or "",
        "malicious": malicious,
        "relation": relation,
        "vulnerableNode": {
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
        },
    }
    if raw.get("severity"):
        item["severity"] = raw["severity"]
    if raw.get("detailsUnavailable"):
        item["detailsUnavailable"] = raw["detailsUnavailable"]
    fixed = raw.get("fixedVersion")
    if isinstance(fixed, str) and fixed.strip():
        item["fixedVersion"] = fixed
        if relation in ("introduced", "remaining", "target") and selected_version:
            # _lineMatch is internal and is not copied onto the public item.
            # A selected version still inside a stored interval, or listed in
            # that entry's versions, is not cleared — even when it sorts above
            # a fix from another line. No range data keeps the numeric compare
            # so synthetic closure records stay valid.
            if _line_match_still_affected(raw.get("_lineMatch"), selected_version):
                item["clearedBySelection"] = False
            else:
                item["clearedBySelection"] = compare_versions(selected_version, fixed) >= 0
    if relation == "uncompared":
        item["reason"] = "before-version not queried"
    if relation != "target" and path_fields:
        if path_fields.get("path"):
            item["path"] = path_fields["path"]
        if path_fields.get("pathOmitted"):
            item["pathOmitted"] = path_fields["pathOmitted"]
        if path_fields.get("pluginMarker"):
            item["pluginMarker"] = path_fields["pluginMarker"]
    return item


def _lowest_version_hit(
    hits: List[Tuple[str, Dict[str, Any]]],
) -> Tuple[str, Dict[str, Any]]:
    best = hits[0]
    for candidate in hits[1:]:
        if compare_versions(candidate[0], best[0]) < 0:
            best = candidate
    return best


def _vulns_by_version(
    records_by_version: Dict[str, Dict[str, Any]],
    versions: List[str],
) -> Dict[str, List[Tuple[str, Dict[str, Any]]]]:
    found: Dict[str, List[Tuple[str, Dict[str, Any]]]] = {}
    for version in versions:
        record = records_by_version.get(version)
        if not record:
            continue
        for vuln in record.get("vulnerabilities") or []:
            vuln_id = vuln.get("id") or ""
            if not vuln_id:
                continue
            found.setdefault(vuln_id, []).append((version, vuln))
    return found


def _classify_vuln_delta(
    upgrades: List[Dict[str, Any]],
    diff: Dict[str, Any],
    records: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Classify already-fetched OSV records. Does not query the network.

    A before-version that was not queried does not produce ``introduced`` or
    ``fixed``; the after-version ids go to ``uncompared`` and
    ``fixesIncomplete`` is set. A ``MAL-`` on a queried after-version stays
    ``malicious`` and is not labeled introduced. ``safeUpgrade`` is computed
    only for a target ``toVersion`` list, and omitted when that list is empty.
    """
    queried: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    capability: Optional[str] = None
    for record in records or []:
        group_id = record.get("groupId")
        artifact_id = record.get("artifactId")
        version = record.get("version")
        if not group_id or not artifact_id or not version:
            continue
        key = (group_id, artifact_id, version)
        if key not in queried:
            queried[key] = record
        if record.get("capabilityUnavailable") and capability is None:
            capability = record["capabilityUnavailable"]

    by_ga: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
    for (group_id, artifact_id, version), record in queried.items():
        by_ga.setdefault((group_id, artifact_id), {})[version] = record

    introduced: List[Dict[str, Any]] = []
    remaining: List[Dict[str, Any]] = []
    fixed: List[Dict[str, Any]] = []
    uncompared: List[Dict[str, Any]] = []
    fixes_incomplete = False
    input_truncated = False

    def missing(group_id: str, artifact_id: str, versions: List[str]) -> List[str]:
        # An incomplete query must never count as absence in a delta.
        return [
            version for version in versions
            if (group_id, artifact_id, version) not in queried
            or queried[(group_id, artifact_id, version)].get("capabilityUnavailable")
        ]

    def classify_pair(
        group_id: str,
        artifact_id: str,
        before_versions: List[str],
        after_versions: List[str],
        *,
        target: bool,
        before_ga: Optional[Tuple[str, str]] = None,
        path_fields: Optional[Dict[str, Any]] = None,
    ) -> List[Dict[str, Any]]:
        """Return introduced/remaining/fixed items. Closure buckets are filled
        only when ``target`` is false."""
        nonlocal fixes_incomplete, input_truncated
        delta: List[Dict[str, Any]] = []
        source_ga = before_ga or (group_id, artifact_id)
        before_missing = missing(*source_ga, before_versions)
        after_missing = missing(group_id, artifact_id, after_versions)
        if any((group_id, artifact_id, version) not in queried for version in after_missing):
            input_truncated = True
        versions = by_ga.get((group_id, artifact_id), {})
        queried_after = [
            version for version in after_versions
            if (group_id, artifact_id, version) in queried
        ]
        if before_missing and before_versions:
            fixes_incomplete = True
            if not target:
                # A missing before-version blocks introduced/fixed, but a MAL-
                # on a queried after-version still has to be visible to the ranker.
                after_hits = _vulns_by_version(versions, queried_after)
                for vuln_id in sorted(after_hits):
                    version, raw = _lowest_version_hit(after_hits[vuln_id])
                    uncompared.append(_upgrade_vuln_item(
                        raw,
                        relation="uncompared",
                        group_id=group_id,
                        artifact_id=artifact_id,
                        version=version,
                        selected_version=version,
                        path_fields=path_fields,
                    ))
            return delta
        before_hits = _vulns_by_version(by_ga.get(source_ga, {}), before_versions)
        after_hits = _vulns_by_version(versions, queried_after)
        for vuln_id in sorted(set(before_hits) | set(after_hits)):
            item_group, item_artifact = group_id, artifact_id
            on_before = vuln_id in before_hits
            on_after = vuln_id in after_hits
            if on_before and on_after:
                relation = "remaining"
                version, raw = _lowest_version_hit(after_hits[vuln_id])
            elif on_after:
                relation = "introduced"
                version, raw = _lowest_version_hit(after_hits[vuln_id])
            elif after_missing:
                # Another after-version was not queried, so this id may still be selected.
                continue
            else:
                relation = "fixed"
                version, raw = _lowest_version_hit(before_hits[vuln_id])
                if source_ga != (group_id, artifact_id):
                    # An implementation switch removes the old coordinate.
                    item_group, item_artifact = source_ga
                elif after_versions:
                    version = _sorted_versions(after_versions)[0]
            item = _upgrade_vuln_item(
                raw,
                relation=relation,
                group_id=item_group,
                artifact_id=item_artifact,
                version=version,
                selected_version=version if relation != "fixed" else None,
                path_fields=path_fields,
            )
            delta.append(item)
            if not target:
                {"introduced": introduced, "remaining": remaining, "fixed": fixed}[relation].append(item)
        return delta

    targets: List[Dict[str, Any]] = []
    for upgrade in upgrades or []:
        source = _upgrade_endpoint(upgrade, before=True)
        destination = _upgrade_endpoint(upgrade, before=False)
        group_id, artifact_id = destination["groupId"], destination["artifactId"]
        from_version, to_version = source["version"], destination["version"]
        target: Dict[str, Any] = {
            field: upgrade.get(field) or ""
            for field in ("groupId", "artifactId", "fromVersion", "toVersion")
        }
        for field in (
            "fromResolvedImplementation", "resolvedImplementation", "implementationStatus", "graphSource",
            "selectedVersions", "landed", "substitutionMatched",
            "rewroteVersionless", "targetPresent",
        ):
            if field in upgrade:
                target[field] = upgrade[field]
        selected_versions = [
            version for version in (upgrade.get("selectedVersions") or []) if version
        ]
        # When Gradle selected something other than toVersion, that version
        # is what the build will use.
        vuln_versions = selected_versions or ([to_version] if to_version else [])
        raw_vulns = []
        saw_record = False
        for version in vuln_versions:
            record: Optional[Dict[str, Any]] = queried.get((group_id, artifact_id, version))
            if record is None:
                input_truncated = True
                continue
            saw_record = True
            if record.get("capabilityUnavailable") and "capabilityUnavailable" not in target:
                target["capabilityUnavailable"] = record["capabilityUnavailable"]
            for raw in record.get("vulnerabilities") or []:
                if raw.get("id"):
                    raw_vulns.append((version, raw))
        if saw_record:
            target["vulnerabilities"] = [
                _upgrade_vuln_item(
                    raw,
                    relation="target",
                    group_id=group_id,
                    artifact_id=artifact_id,
                    version=version,
                    selected_version=version,
                )
                for version, raw in raw_vulns
            ]
            if raw_vulns and not target.get("capabilityUnavailable"):
                safe = _compute_safe_upgrade([raw for _version, raw in raw_vulns])
                if safe is not None:
                    target["safeUpgrade"] = safe
        elif to_version:
            input_truncated = True
        to_record = queried.get((group_id, artifact_id, to_version)) if to_version else None
        if from_version and to_version:
            after_versions = selected_versions or [to_version]
            source_ga = source["groupId"], source["artifactId"]
            delta = classify_pair(
                group_id, artifact_id, [from_version], after_versions, target=True, before_ga=source_ga,
            )
            if (
                to_record is not None
                and not missing(*source_ga, [from_version])
                and not missing(group_id, artifact_id, after_versions)
            ):
                target["vulnerabilityDelta"] = delta
        targets.append(target)

    for row in diff.get("added") or []:
        classify_pair(
            row["groupId"], row["artifactId"], [], list(row.get("versions") or []), target=False, path_fields=row,
        )
    for row in diff.get("changed") or []:
        classify_pair(
            row["groupId"],
            row["artifactId"],
            list(row.get("fromVersions") or []),
            list(row.get("toVersions") or []),
            target=False, path_fields=row,
        )
    for row in diff.get("removed") or []:
        classify_pair(
            row["groupId"], row["artifactId"], list(row.get("versions") or []), [], target=False, path_fields=row,
        )

    def sort_items(items: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return sorted(items, key=lambda item: (
            item["vulnerableNode"]["groupId"],
            item["vulnerableNode"]["artifactId"],
            item["vulnerableNode"]["version"],
            item["id"],
        ))

    result: Dict[str, Any] = {
        "targets": targets,
        "vulnerabilities": {
            "introduced": sort_items(introduced),
            "remaining": sort_items(remaining),
            "fixed": sort_items(fixed),
            "uncompared": sort_items(uncompared),
        },
        "fixesIncomplete": fixes_incomplete,
        "inputTruncated": input_truncated,
    }
    if capability:
        result["capabilityUnavailable"] = capability
    return result


def _ordered_license_gavs(diff: Dict[str, Any]) -> List[Tuple[str, str, str, str]]:
    """Added, changed-after, changed-before, removed. Targets are not in ``diff``."""
    ordered: List[Tuple[str, str, str, str]] = []
    for row in diff.get("added") or []:
        for version in row.get("versions") or []:
            ordered.append((row["groupId"], row["artifactId"], version, "added"))
    for row in diff.get("changed") or []:
        for version in row.get("toVersions") or []:
            ordered.append((row["groupId"], row["artifactId"], version, "changed-to"))
    for row in diff.get("changed") or []:
        for version in row.get("fromVersions") or []:
            ordered.append((row["groupId"], row["artifactId"], version, "changed-from"))
    for row in diff.get("removed") or []:
        for version in row.get("versions") or []:
            ordered.append((row["groupId"], row["artifactId"], version, "removed"))
    return ordered


def _license_delta(
    diff: Dict[str, Any],
    fetched: List[Dict[str, Any]],
    *,
    project_license: Optional[str] = None,
    disallow: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """License posture for an already-fetched closure delta. No network.

    ``categoriesIntroduced`` is omitted unless every selected GAV, including
    changed-before and removed, was fetched with ``ok: true``. A verdict is
    attached to appeared rows only.
    """
    policy = resolve_license_policy(project_license, disallow)
    by_gav: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    capability: Optional[str] = None
    for record in fetched or []:
        group_id = record.get("groupId")
        artifact_id = record.get("artifactId")
        version = record.get("version")
        if not group_id or not artifact_id or not version:
            continue
        key = (group_id, artifact_id, version)
        if key not in by_gav:
            by_gav[key] = record
        if record.get("capabilityUnavailable") and capability is None:
            capability = record["capabilityUnavailable"]

    appeared: List[Dict[str, Any]] = []
    disappeared: List[Dict[str, Any]] = []
    selected = _ordered_license_gavs(diff)
    complete = True
    for group_id, artifact_id, version, kind in selected:
        hit = by_gav.get((group_id, artifact_id, version))
        if not hit or not hit.get("ok"):
            if hit and hit.get("status") == 404:
                # A missing record is a review verdict, not a silent skip
                # and not a transport failure.
                base = {
                    "groupId": group_id,
                    "artifactId": artifact_id,
                    "version": version,
                    "spdxId": None,
                    "category": "unknown",
                }
                if kind in ("added", "changed-to"):
                    verdict = license_compliance_verdict(
                        spdx_id=None,
                        category="unknown",
                        policy=policy,
                        missing_license=True,
                    )
                    row = dict(base)
                    row["verdict"] = verdict["verdict"]
                    row["reason"] = verdict["reason"]
                    appeared.append(row)
                else:
                    disappeared.append(base)
                continue
            complete = False
            continue
        primary = _primary_license_from_depsdev(list(hit.get("licenses") or []))
        raw_spdx = primary.get("spdxId")
        spdx_id = raw_spdx if isinstance(raw_spdx, str) else None
        raw_category = primary.get("category")
        category = raw_category if isinstance(raw_category, str) and raw_category else "unknown"
        base: Dict[str, Any] = {
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
            "spdxId": spdx_id,
            "category": category,
        }
        if kind in ("added", "changed-to"):
            verdict = license_compliance_verdict(
                spdx_id=spdx_id,
                category=category,
                policy=policy,
                missing_license=not spdx_id,
            )
            row = dict(base)
            row["verdict"] = verdict["verdict"]
            row["reason"] = verdict["reason"]
            appeared.append(row)
        else:
            disappeared.append(base)

    result: Dict[str, Any] = {"appeared": appeared, "disappeared": disappeared}
    if complete and selected:
        gone = {row["category"] for row in disappeared}
        introduced: List[str] = []
        for row in appeared:
            row_category = row.get("category")
            if not isinstance(row_category, str):
                continue
            if row_category not in gone and row_category not in introduced:
                introduced.append(row_category)
        result["categoriesIntroduced"] = introduced
    if capability:
        result["capabilityUnavailable"] = capability
    return result


_ADVISORY_NONE_NOTE = (
    "Unchanged transitives were not queried, OSV coverage is incomplete, "
    "and an empty closure delta is not a safety guarantee."
)
_ADVISORY_IDENTITY_NOTE = (
    "Nothing was requested to change and the current coordinate was not re-queried."
)
_HIGH_SEVERITIES = frozenset({"CRITICAL", "HIGH"})
_INFO_SEVERITIES = frozenset({"MEDIUM", "LOW"})


def _severity_label(item: Dict[str, Any]) -> Optional[str]:
    severity = item.get("severity")
    if not severity:
        return None
    return str(severity).upper()


def _advisory_for_upgrade(
    *,
    all_identity: bool = False,
    targets: Optional[List[Dict[str, Any]]] = None,
    before_ok: bool = True,
    after_ok: bool = True,
    diff_reliable: bool = True,
    diff: Optional[Dict[str, Any]] = None,
    vulnerabilities: Optional[Dict[str, Any]] = None,
    license_delta: Optional[Dict[str, Any]] = None,
    fixes_incomplete: bool = False,
    details_incomplete: bool = False,
    capability_unavailable: Optional[str] = None,
    input_truncated: bool = False,
) -> Dict[str, Any]:
    """Rank one upgrade preview. Not a permission and not a safety verdict.

    ``all_identity`` is the only ``none`` that does not read ``diff_reliable``
    or any OSV payload. Targets on that path omit ``vulnerabilities`` (absent,
    not an empty list). Any other call with ``diff_reliable`` false or no OSV
    payload does not return ``none``.
    """
    if all_identity:
        # Return before consulting diff reliability or vulnerability records.
        echoed: List[Dict[str, Any]] = []
        for target in targets or []:
            echoed.append({
                "groupId": target.get("groupId"),
                "artifactId": target.get("artifactId"),
                "fromVersion": target.get("fromVersion"),
                "toVersion": target.get("toVersion"),
            })
        return {
            "advisory": "none",
            "diffReliable": False,
            "partial": False,
            "notes": [_ADVISORY_IDENTITY_NOTE],
            "targets": echoed,
            "dependencies": _empty_upgrade_dependencies(),
            "summary": _empty_upgrade_summary(),
            "vulnerabilities": _empty_vuln_buckets(),
        }

    if not before_ok or not after_ok:
        return {
            "advisory": "unknown",
            "diffReliable": False,
            "partial": True,
            "notes": ["The closure was not compared because a graph side failed."],
            "targets": list(targets or []),
            "dependencies": _empty_upgrade_dependencies(),
            "summary": _empty_upgrade_summary(),
            "vulnerabilities": _empty_vuln_buckets(),
        }

    dependencies = {
        "added": list((diff or {}).get("added") or []),
        "changed": list((diff or {}).get("changed") or []),
        "removed": list((diff or {}).get("removed") or []),
    }
    summary = dict((diff or {}).get("summary") or _empty_upgrade_summary())
    vuln_buckets = {
        "introduced": list((vulnerabilities or {}).get("introduced") or []),
        "remaining": list((vulnerabilities or {}).get("remaining") or []),
        "fixed": list((vulnerabilities or {}).get("fixed") or []),
        "uncompared": list((vulnerabilities or {}).get("uncompared") or []),
    }
    has_osv_payload = vulnerabilities is not None
    dependencies_truncated = bool(diff and diff.get("dependenciesTruncated"))
    license_capability = (license_delta or {}).get("capabilityUnavailable")
    license_truncated = bool((license_delta or {}).get("truncated"))
    target_capability = None
    for target in targets or []:
        if target.get("capabilityUnavailable"):
            target_capability = target["capabilityUnavailable"]
            break
    capability = capability_unavailable or license_capability or target_capability

    appeared = list((license_delta or {}).get("appeared") or [])
    disappeared = list((license_delta or {}).get("disappeared") or [])
    review_notes: List[str] = []
    info_notes: List[str] = []

    def target_vulns() -> List[Dict[str, Any]]:
        rows: List[Dict[str, Any]] = []
        for target in targets or []:
            rows.extend(target.get("vulnerabilities") or [])
        return rows

    stop = False
    for item in target_vulns() + vuln_buckets["introduced"] + vuln_buckets["remaining"] + vuln_buckets["uncompared"]:
        if item.get("malicious"):
            stop = True
            break

    if not diff_reliable:
        review_notes.append("diffReliable is false; the diff is not a complete closure.")
    if fixes_incomplete or vuln_buckets["uncompared"]:
        review_notes.append("A before-version was not queried; fixes are incomplete.")
    if capability:
        review_notes.append("A required OSV or license fetch was unavailable.")
    if details_incomplete:
        review_notes.append("Some OSV advisory details were unavailable.")
    if input_truncated or dependencies_truncated:
        review_notes.append("The closure diff or the OSV input was truncated.")
    if license_truncated:
        review_notes.append(
            "License lookups were capped; some changed coordinates were not licensed."
        )
    for target in targets or []:
        if target.get("landed") is False:
            review_notes.append("A target did not land on toVersion.")
            break
    for target in targets or []:
        if target.get("rewroteVersionless"):
            review_notes.append("A versionless request was rewritten.")
            break
    for item in target_vulns():
        severity = _severity_label(item)
        if severity in _HIGH_SEVERITIES or severity is None:
            review_notes.append("A target toVersion has a critical, high, or unranked vulnerability.")
            break
    for item in vuln_buckets["introduced"]:
        severity = _severity_label(item)
        if severity in _HIGH_SEVERITIES or severity is None:
            review_notes.append("An introduced vulnerability is critical, high, or unranked.")
            break
    for item in vuln_buckets["remaining"]:
        severity = _severity_label(item)
        if severity in _HIGH_SEVERITIES or severity is None:
            review_notes.append("A remaining vulnerability is critical, high, or unranked.")
            break
    if any(row.get("verdict") == "violation" for row in appeared):
        review_notes.append("An appeared coordinate violates the license policy.")

    delta_rows = bool(dependencies["added"] or dependencies["changed"] or dependencies["removed"])
    if delta_rows:
        info_notes.append("The closure added, changed, or removed coordinates.")
    target_fixed = any(
        item.get("relation") == "fixed"
        for target in targets or []
        for item in target.get("vulnerabilityDelta") or []
    )
    if vuln_buckets["fixed"] or target_fixed:
        info_notes.append("A vulnerability is no longer on the selected coordinate.")
    if any(_severity_label(item) in _INFO_SEVERITIES for item in vuln_buckets["remaining"]):
        info_notes.append("A remaining vulnerability is medium or low.")
    if any(_severity_label(item) in _INFO_SEVERITIES for item in vuln_buckets["introduced"]):
        info_notes.append("An introduced vulnerability is medium or low.")
    if any(_severity_label(item) in _INFO_SEVERITIES for item in target_vulns()):
        info_notes.append("A target toVersion vulnerability is medium or low.")
    if any(row.get("verdict") in ("ok", "review") for row in appeared):
        info_notes.append("A license row is ok or needs review.")

    targets_clean = has_osv_payload
    if targets_clean:
        for target in targets or []:
            if "vulnerabilities" not in target or target.get("vulnerabilities") or target.get("capabilityUnavailable"):
                targets_clean = False
                break
    licenses_quiet = license_delta is None or (not appeared and not disappeared)
    can_be_none = (
        diff_reliable
        and not review_notes
        and not info_notes
        and targets_clean
        and licenses_quiet
        and not capability
        and not fixes_incomplete
        and not input_truncated
        and not dependencies_truncated
        and not license_truncated
        and not delta_rows
    )

    if stop:
        advisory = "stop"
        notes = ["A queried after-coordinate is flagged malicious."]
    elif review_notes:
        advisory = "review"
        notes = review_notes
    elif info_notes:
        advisory = "info"
        notes = info_notes
    elif can_be_none:
        advisory = "none"
        notes = [
            "No coordinate change outside the target.",
            _ADVISORY_NONE_NOTE,
        ]
    else:
        # Missing OSV payload, or some other gap, must not look like a clean compare.
        advisory = "review"
        notes = ["OSV was not queried for the target, so this is not a clean compare."]

    partial = advisory == "unknown" or bool(
        not diff_reliable or fixes_incomplete or details_incomplete or capability
        or input_truncated or dependencies_truncated or license_truncated
    )
    result: Dict[str, Any] = {
        "advisory": advisory,
        "diffReliable": diff_reliable,
        "partial": partial,
        "notes": notes,
        "targets": list(targets or []),
        "dependencies": dependencies,
        "summary": summary,
        "vulnerabilities": vuln_buckets if has_osv_payload else _empty_vuln_buckets(),
    }
    if fixes_incomplete:
        result["fixesIncomplete"] = True
    if dependencies_truncated:
        result["dependenciesTruncated"] = True
    if input_truncated:
        result["inputTruncated"] = True
    if capability:
        result["capabilityUnavailable"] = capability
    if license_delta is not None:
        result["license"] = license_delta
    return result


# auto resolves to gradle when gradlew exists, else one POM-graph upgrade.
# Coordinates are checked after selection and before any resolve.
_UPGRADE_GA_RE = re.compile(r"^[A-Za-z0-9_.\-]+$")
_UPGRADE_VERSION_RE = re.compile(r"^[A-Za-z0-9_.+\-]+$")
_UPGRADE_CHANGED_ONLY_LICENSE_NOTE = (
    "Only the changed coordinates were licensed, not the unchanged closure."
)
_GRADLE_LICENSE_METADATA_NOTE = (
    "License metadata is not taken from the Gradle resolve; "
    "a missing deps.dev record is review, not a known license."
)
_VERSIONLESS_ARM_NOTE = (
    "The empty-version arm rewrites every versionless request for that "
    "coordinate on the dumped production-runtime configurations, which is "
    "wider than one declaration."
)
_GRADLE_ERROR_LIMIT = 500
_GRADLE_UPGRADE_TREE = "===MAVEN_MCP_TREE==="
_GRADLE_UPGRADE_TREE_END = "===MAVEN_MCP_TREE_END==="
_GRADLE_UPGRADE_TRUNCATED = "===MAVEN_MCP_TRUNCATED==="
_GRADLE_UPGRADE_CONFIG_ERROR = "===MAVEN_MCP_CONFIG_ERROR==="
_GRADLE_UPGRADE_MATCHED = "===MAVEN_MCP_MATCHED==="
_GRADLE_UPGRADE_REQUEST = "===MAVEN_MCP_REQUEST==="


def _select_upgrade_graph_source(args: Dict, project_path: str) -> str:
    """Pick ``gradle`` or ``pom`` before any resolve.

    ``auto`` (the default) is Gradle only when the project is a Gradle build
    and a wrapper exists. A Gradle file without ``gradlew`` uses the POM
    graph. A failed Gradle run is not replaced with a POM graph.
    """
    requested = args.get("graphSource") or "auto"
    if requested not in ("auto", "pom", "gradle"):
        raise ValueError("graphSource must be auto, pom, or gradle")
    if requested == "pom":
        return "pom"
    if requested == "gradle":
        return "gradle"
    # auto: one filesystem check, not one per coordinate.
    if (
        _detect_build_system(project_path) == "gradle"
        and _find_gradle_wrapper(project_path)
    ):
        return "gradle"
    return "pom"


def _upgrade_project_path(args: Dict) -> str:
    raw = args.get("projectPath") or os.getcwd()
    if not isinstance(raw, str):
        raise ValueError("projectPath must be a string")
    return raw


def _upgrade_substitution(args: Dict) -> str:
    """``exact`` or ``module``. Ignored on the POM graph, still validated."""
    raw = args.get("substitution", "exact")
    if raw is None:
        return "exact"
    if raw not in ("exact", "module"):
        raise ValueError("substitution must be exact or module")
    return raw


def _parse_upgrade_requests(raw: Any) -> List[Dict[str, str]]:
    """Validate upgrade coordinates before any network or process launch."""
    if not isinstance(raw, list):
        raise ValueError("upgrades must be a list of coordinates")
    upgrades: List[Dict[str, str]] = []
    for item in raw:
        if not isinstance(item, dict):
            raise ValueError("each upgrade must be an object")
        group_id = item.get("groupId")
        artifact_id = item.get("artifactId")
        from_version = item.get("fromVersion")
        to_version = item.get("toVersion")
        if (
            not isinstance(group_id, str)
            or not isinstance(artifact_id, str)
            or not isinstance(from_version, str)
            or not isinstance(to_version, str)
        ):
            raise ValueError(
                "groupId, artifactId, fromVersion, and toVersion are required"
            )
        if not _UPGRADE_GA_RE.fullmatch(group_id) or not _UPGRADE_GA_RE.fullmatch(artifact_id):
            raise ValueError("groupId and artifactId must match ^[A-Za-z0-9_.\\-]+$")
        if (
            not _UPGRADE_VERSION_RE.fullmatch(from_version)
            or not _UPGRADE_VERSION_RE.fullmatch(to_version)
        ):
            raise ValueError("fromVersion and toVersion must match ^[A-Za-z0-9_.+\\-]+$")
        upgrades.append({
            "groupId": group_id,
            "artifactId": artifact_id,
            "fromVersion": from_version,
            "toVersion": to_version,
        })
    if len(upgrades) > MAX_UPGRADE_SUBSTITUTIONS:
        raise ValueError(
            f"at most {MAX_UPGRADE_SUBSTITUTIONS} upgrades; the list was not truncated"
        )
    seen = set()
    for upgrade in upgrades:
        key = (upgrade["groupId"], upgrade["artifactId"])
        if key in seen:
            raise ValueError("duplicate groupId and artifactId")
        seen.add(key)
    identities = [upgrade["fromVersion"] == upgrade["toVersion"] for upgrade in upgrades]
    if identities and any(identities) and not all(identities):
        raise ValueError("cannot mix an unchanged version with a real bump")
    if not upgrades:
        raise ValueError("at least one upgrade is required")
    return upgrades


def _license_note(prefix: str) -> str:
    for note in _LICENSE_COMPLIANCE_NOTES:
        if note.startswith(prefix):
            return note
    return prefix


def _pom_closure_notes(include_licenses: bool) -> List[str]:
    """Isolation paragraph, plus POM-license caveats when that fetch is in scope."""
    notes = [_license_note("Graphs are resolved per root in isolation")]
    if include_licenses:
        notes.extend([
            _license_note("License data comes from the artifact POM"),
            _license_note("Verdicts are heuristic"),
            _license_note("A POM license name is normalized"),
            _UPGRADE_CHANGED_ONLY_LICENSE_NOTE,
        ])
    return notes


def _gradle_closure_notes(include_licenses: bool) -> List[str]:
    """Gradle classpath notes. License rows still come from deps.dev GetVersion.

    The POM isolation paragraph does not apply: this path is a project resolve.
    These sentences are hardcoded so a POM-worded compliance note cannot be
    selected by a shared prefix.
    """
    if not include_licenses:
        return []
    return [
        (
            "License data comes from deps.dev GetVersion (package metadata SPDX "
            "expressions), not from a full legal review of license text."
        ),
        (
            "Verdicts are heuristic policy signals, not legal advice. Independently "
            "verify licenses before redistributing."
        ),
        (
            "deps.dev may return SPDX expressions (e.g. Apache-2.0 OR MIT) or "
            "'non-standard'; expression operators beyond a single id are treated "
            "conservatively (review when not an exact known SPDX id)."
        ),
        _UPGRADE_CHANGED_ONLY_LICENSE_NOTE,
        _GRADLE_LICENSE_METADATA_NOTE,
    ]


def _log_upgrade_closure(
    result: Dict[str, Any],
    *,
    before: Optional[Dict[str, Any]] = None,
    after: Optional[Dict[str, Any]] = None,
    launched_gradle: bool = False,
) -> None:
    """One line. No transitive versions and no Gradle stderr."""
    upgrades = result.get("upgrades") or []
    first = upgrades[0] if upgrades else {}
    targets = result.get("targets") or []
    landed = sum(1 for target in targets if target.get("landed") is True)
    versionless = sum(1 for target in targets if target.get("rewroteVersionless"))
    before_ok = None if before is None else bool(before.get("ok"))
    after_ok = None if after is None else bool(after.get("ok"))
    before_trees = 0 if before is None else len(before.get("trees") or [])
    after_trees = 0 if after is None else len(after.get("trees") or [])
    zero_tree = (before is not None and before_trees == 0) or (after is not None and after_trees == 0)
    before_exit = None if before is None else before.get("exitCode")
    after_exit = None if after is None else after.get("exitCode")
    timed_out = before_exit == 124 or after_exit == 124
    _logger.info(
        "compare_upgrade_closure graphSource=%s advisory=%s partial=%s "
        "diffReliable=%s ok=%s/%s trees=%d/%d zeroTree=%s upgrades=%d first=%s:%s "
        "landed=%d rewroteVersionless=%d exit=%s/%s timeout=%s noConfigurationCache=%s "
        "capability=%s",
        result.get("graphSource"),
        result.get("advisory"),
        result.get("partial"),
        result.get("diffReliable"),
        before_ok,
        after_ok,
        before_trees,
        after_trees,
        zero_tree,
        len(upgrades),
        first.get("groupId") or "-",
        first.get("artifactId") or "-",
        landed,
        versionless,
        before_exit,
        after_exit,
        timed_out,
        launched_gradle,
        result.get("capabilityUnavailable") or "-",
    )


def _with_upgrade_source(
    graph_source: str,
    upgrades_out: List[Dict[str, Any]],
    ranked: Dict[str, Any],
    *,
    error: Optional[str] = None,
    capability: Optional[str] = None,
    truncated: bool = False,
    notes: Optional[List[str]] = None,
) -> Dict[str, Any]:
    result = dict(ranked)
    result["graphSource"] = graph_source
    result["upgrades"] = upgrades_out
    if notes:
        merged = list(result.get("notes") or [])
        for note in notes:
            if note not in merged:
                merged.append(note)
        result["notes"] = merged
    if not result.get("notes"):
        result["notes"] = ["The upgrade closure check produced no notes."]
    if error:
        result["error"] = error
    if capability and not result.get("capabilityUnavailable"):
        result["capabilityUnavailable"] = capability
    if truncated:
        result["truncated"] = True
    return result


class _UpgradeGraphs(NamedTuple):
    """One runtime-classpath comparison or one isolated POM comparison."""

    targets: List[Dict[str, Any]]
    before: Dict[str, Any]
    after: Dict[str, Any]
    project_graph: bool


def _node_errors_from_depsdev(nodes: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    out = []
    for node in nodes:
        raw = node.get("errors") or []
        if not isinstance(raw, list):
            raw = [raw]
        errors = [str(item) for item in raw if item]
        if not errors:
            continue
        out.append({
            "gav": {
                "groupId": node.get("groupId") or "",
                "artifactId": node.get("artifactId") or "",
                "version": node.get("version") or "",
            },
            "errors": errors,
        })
    return out


def _side_from_pom_graph(fetched: Dict[str, Any]) -> Dict[str, Any]:
    """Copy a POM-graph payload onto the shared side shape.

    ``ok`` stays true when the graph is truncated or a node has errors; those
    bits only clear ``diffReliable``. A capability flag is a hard failure.
    Skipped declarations (ranges, unresolved properties) are node errors too,
    so a diff that dropped an edge is not reported as reliable. ``trees`` keep
    the raw nodes, including ``pomLicenses``.
    """
    raw_cap = fetched.get("capabilityUnavailable")
    capability = raw_cap if isinstance(raw_cap, str) and raw_cap else None
    ok = bool(fetched.get("ok")) and capability is None
    truncated = bool(fetched.get("truncated"))
    nodes = [node for node in (fetched.get("nodes") or []) if isinstance(node, dict)]
    declared = [
        item for item in (fetched.get("nodeErrors") or []) if isinstance(item, dict)
    ]
    node_errors = _node_errors_from_depsdev(nodes + declared)
    trees: List[Dict[str, Any]] = []
    graph: Dict[str, Any] = {"nodes": [], "edges": []}
    if ok:
        # Index and non-int edges are already handled by _normalise_closure_graph.
        trees = [{
            "nodes": fetched.get("nodes") or [],
            "edges": fetched.get("edges") or [],
        }]
        graph = _normalise_closure_graph(trees)
    raw_error = fetched.get("error")
    error = None
    if not ok:
        error = raw_error if isinstance(raw_error, str) and raw_error else "POM graph unavailable"
    return {
        "ok": ok,
        "truncated": truncated,
        "diffReliable": ok and not truncated and not node_errors and not fetched.get("partial"),
        "error": error,
        "nodeErrors": node_errors,
        "capabilityUnavailable": capability,
        "exitCode": None,
        "trees": trees,
        "graph": graph,
    }


def _fetch_pom_closure_graph(
    key: Tuple[str, str, str], ctx: "ResolutionContext", node_limit: Optional[int] = None,
) -> Dict[str, Any]:
    try:
        if ctx.tool_deadline is not None:
            return resolve_pom_graph(*key, ctx, deadline=ctx.tool_deadline, node_limit=node_limit)
        return resolve_pom_graph(*key, ctx)
    except Exception:
        # Never interpolate exception text, which may contain a private URL.
        return {"ok": False, "error": "POM graph fetch failed", "capabilityUnavailable": "unreachable"}


def _pom_closure_side(row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    if row is None:
        row = {
            "ok": False,
            "error": "POM graph fetch did not finish before the deadline",
            "capabilityUnavailable": "deadline",
        }
    return _side_from_pom_graph(row)


def _fetch_pom_closure_sides(
    upgrade: Dict[str, str],
    ctx: "ResolutionContext",
) -> Tuple[Dict[str, Any], Dict[str, Any]]:
    def fetch(version: str) -> Dict[str, Any]:
        return _fetch_pom_closure_graph((upgrade["groupId"], upgrade["artifactId"], version), ctx)

    versions = [upgrade["fromVersion"], upgrade["toVersion"]]
    rows, _ = _map_parallel(versions, fetch, deadline=ctx.tool_deadline)
    return _pom_closure_side(rows[0]), _pom_closure_side(rows[1])


def _license_row_for_gav(gav: Dict[str, str], row: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    base: Dict[str, Any] = {
        "groupId": gav["groupId"],
        "artifactId": gav["artifactId"],
        "version": gav["version"],
        "ok": False,
        "licenses": [],
    }
    if row is None:
        base["error"] = "license fetch did not finish before the deadline"
        base["capabilityUnavailable"] = "unreachable"
        return base
    base["ok"] = bool(row.get("ok"))
    base["licenses"] = list(row.get("licenses") or [])
    if row.get("status") is not None:
        base["status"] = row["status"]
    raw_error = row.get("error")
    if raw_error:
        base["error"] = raw_error if isinstance(raw_error, str) else "license fetch failed"
    if row.get("capabilityUnavailable"):
        base["capabilityUnavailable"] = row["capabilityUnavailable"]
    elif not base["ok"] and row.get("status") != 404:
        # 404 is a missing record. 5xx, bad JSON, and a deadline miss are a
        # coverage gap the ranker already treats as review.
        base["capabilityUnavailable"] = "unreachable"
    return base


def _fetch_one_depsdev_license(gav: Dict[str, str], deadline: Optional[float] = None) -> Dict[str, Any]:
    try:
        row = fetch_depsdev_licenses(gav["groupId"], gav["artifactId"], gav["version"], deadline=deadline)
    except Exception:
        row = {
            "ok": False,
            "licenses": [],
            "error": "deps.dev license fetch failed",
            "capabilityUnavailable": "unreachable",
        }
    return _license_row_for_gav(gav, row if isinstance(row, dict) else None)


def _pom_license_index(
    groups: List[_UpgradeGraphs],
) -> Dict[Tuple[str, str, str], Dict[str, Any]]:
    """Reuse the licenses already read on POM graph nodes."""
    index: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
    sides = [side for group in groups if not group.project_graph for side in (group.before, group.after)]
    for side in sides:
        for tree in side.get("trees") or []:
            for node in tree.get("nodes") or []:
                if not isinstance(node, dict):
                    continue
                group_id = node.get("groupId") or ""
                artifact_id = node.get("artifactId") or ""
                version = node.get("version") or ""
                if not group_id or not artifact_id or not version:
                    continue
                key = (group_id, artifact_id, version)
                if key in index:
                    continue
                errors = [err for err in (node.get("errors") or []) if err]
                row: Dict[str, Any] = {
                    "ok": not errors,
                    "licenses": list(node.get("pomLicenses") or []),
                    "error": str(errors[0]) if errors else None,
                    # 404 keeps a node error from looking like a transport failure.
                    "status": 200 if not errors else 404,
                }
                index[key] = row
    return index


def _fetch_upgrade_license_delta(
    diff: Dict[str, Any],
    upgrades: List[Dict[str, Any]],
    *,
    groups: List[_UpgradeGraphs],
    project_license: Optional[str],
    disallow: Optional[List[str]],
    deadline: Optional[float] = None,
) -> Optional[Dict[str, Any]]:
    """One license cap, even with multiple independent plugin roots."""
    selected = _select_delta_gavs(
        upgrades, diff, include_targets=False, cap=MAX_UPGRADE_LICENSE_NODES,
    )
    if not selected["gavs"]:
        return None
    index = _pom_license_index(groups)
    has_runtime = any(group.project_graph for group in groups)
    fetched = []
    pending = []
    for gav in selected["gavs"]:
        key = (gav["groupId"], gav["artifactId"], gav["version"])
        known = index.get(key)
        if known is None and has_runtime:
            pending.append(gav)
            continue
        if known is None:
            known = {"ok": False, "status": 404, "licenses": [], "error": "POM licenses unavailable"}
        fetched.append(_license_row_for_gav(gav, known))

    if pending:
        if deadline is not None and _now() >= deadline:
            selected["truncated"] = True
        elif len(pending) == 1:
            fetched.append(_fetch_one_depsdev_license(pending[0], deadline))
        else:
            rows, partial = _map_parallel(
                pending, lambda gav: _fetch_one_depsdev_license(gav, deadline),
                deadline=deadline if deadline is not None else _now() + TOOL_DEADLINE,
            )
            if partial:
                selected["truncated"] = True
            for gav, row in zip(pending, rows):
                fetched.append(row if row is not None else _license_row_for_gav(gav, None))
    delta = _license_delta(diff, fetched, project_license=project_license, disallow=disallow)
    if selected.get("truncated"):
        delta["truncated"] = True
    return delta


def _upgrade_include_licenses(args: Dict) -> bool:
    raw = args.get("includeLicenses", True)
    if raw is None:
        return True
    return bool(raw)


def _upgrade_license_policy_args(
    args: Dict,
) -> Tuple[Optional[str], Optional[List[str]]]:
    project_license = args.get("projectLicense")
    if not isinstance(project_license, str):
        project_license = None
    disallow = args.get("disallow")
    if disallow is None:
        return project_license, None
    if not isinstance(disallow, list):
        disallow = [str(disallow)]
    return project_license, [str(item) for item in disallow]


def _graph_failure_fields(
    before: Dict[str, Any],
    after: Dict[str, Any],
) -> Tuple[str, Optional[str]]:
    error = None
    capability = None
    for side in (before, after):
        if side.get("ok"):
            continue
        if error is None and isinstance(side.get("error"), str) and side.get("error"):
            error = side["error"]
        cap = side.get("capabilityUnavailable")
        if capability is None and isinstance(cap, str) and cap:
            capability = cap
    return error or "upgrade graph unavailable", capability


# Static init script. Coordinates stay in the JSON file, never in this text.
# @@NODE_CAP@@ is MAX_TRANSITIVE_GRAPH_NODES, not a requested coordinate, so
# two phases still share one byte string.
_GRADLE_UPGRADE_INIT_SCRIPT = r"""
import groovy.json.JsonSlurper
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import org.gradle.api.artifacts.result.UnresolvedDependencyResult
import org.gradle.api.artifacts.component.ModuleComponentIdentifier
import org.gradle.api.artifacts.component.ProjectComponentIdentifier

// Duplicates _is_production_runtime_configuration and
// _select_configurations_to_resolve. Do not read resolutionResult unless the
// name passes: that read resolves the configuration. Test configurations and
// the buildscript classpath are not resolved here.
def isTestConfiguration(String name) {
    if (name.startsWith("test")) {
        return true
    }
    return name.matches(".*[a-z]Test.*")
}

def isProductionRuntime(String name) {
    if (name == null || name.isEmpty()) {
        return false
    }
    if (isTestConfiguration(name)) {
        return false
    }
    if (name == "classpath" || name == "compileOnly") {
        return false
    }
    if (name == "compileClasspath" || name.endsWith("CompileClasspath")) {
        return false
    }
    // endswith("RuntimeClasspath") misses Java's runtimeClasspath (lowercase r).
    return name == "runtimeClasspath" || name.endsWith("RuntimeClasspath")
}

def oneLine(message) {
    def text = message == null ? "resolution failed" : message.toString()
    text = text.replace("\t", " ").replace("\n", " ").replace("\r", " ")
    if (text.length() > 500) {
        text = text.substring(0, 500)
    }
    return text
}

def field(value) {
    def text = value == null ? "" : value.toString()
    return text.replace("\t", " ").replace("\n", " ").replace("\r", " ")
}

def upgradeFile = System.getProperty("maven.mcp.upgrade.file")
def payload = new JsonSlurper().parse(new File(upgradeFile))
def phase = payload.phase == null ? "" : payload.phase.toString()
def substitution = payload.substitution == null ? "exact" : payload.substitution.toString()
def upgrades = payload.upgrades

def matched = new LinkedHashMap()
upgrades.each { u ->
    def key = u.groupId + "\t" + u.artifactId + "\t" + u.fromVersion + "\t" + u.toVersion
    matched[key] = [0, 0]
}
def requests = []

def recordRequest = { group, name, requestedVersion, rewritten ->
    requests.add([group, name, requestedVersion, rewritten])
}

// useVersion does not add a strict constraint. Landed is decided in Python.
def applyRule = { details ->
    def req = details.requested
    def requestedVersion = req.version == null ? "" : req.version.toString()
    upgrades.each { u ->
        def sameModule = req.group == u.groupId && req.name == u.artifactId
        if (!sameModule) {
            return
        }
        def exact = req.version != null && req.version.toString() == u.fromVersion.toString()
        def versionless = req.version == null || req.version.toString().isEmpty()
        def take = substitution == "module" || exact || versionless
        if (!take) {
            recordRequest(field(req.group), field(req.name), field(requestedVersion), "0")
            return
        }
        def key = u.groupId + "\t" + u.artifactId + "\t" + u.fromVersion + "\t" + u.toVersion
        def counts = matched[key]
        if (counts != null) {
            counts[0] = ((int) counts[0]) + 1
            if (versionless) {
                counts[1] = ((int) counts[1]) + 1
            }
        }
        details.useVersion(u.toVersion.toString())
        details.because("maven-mcp upgrade preview")
        recordRequest(field(u.groupId), field(u.artifactId), field(requestedVersion), "1")
    }
}

def walkComponent
walkComponent = { component, parentIndex, state ->
    if (state.truncated) {
        return
    }
    def id = component.id
    def key = String.valueOf(id)
    if (state.seen.containsKey(key)) {
        if (parentIndex != null) {
            state.edges.add([parentIndex, state.seen[key]])
        }
        return
    }
    if (((int) state.next) >= @@NODE_CAP@@) {
        state.truncated = true
        return
    }
    def index = (int) state.next
    state.next = index + 1
    state.seen[key] = index
    def projectNode = id instanceof ProjectComponentIdentifier
    if (projectNode || !(id instanceof ModuleComponentIdentifier)) {
        state.nodes.add([index: index, project: true])
    } else {
        state.nodes.add([
            index: index,
            group: id.group,
            artifact: id.module,
            version: id.version,
        ])
    }
    if (parentIndex != null) {
        state.edges.add([parentIndex, index])
    }
    def dependencies = component.dependencies
    if (dependencies == null) {
        return
    }
    dependencies.each { dep ->
        if (state.truncated) {
            return
        }
        if (dep instanceof UnresolvedDependencyResult) {
            def requested = dep.requested
            def label = requested == null ? "unresolved dependency" : requested.displayName
            def failure = dep.failure
            def message = failure == null || failure.message == null ? label : failure.message
            state.errors.add(oneLine(message))
            return
        }
        if (dep instanceof ResolvedDependencyResult) {
            def again = walkComponent
            again.call(dep.selected, index, state)
        }
    }
}

def dumpConfiguration = { p, cfg ->
    try {
        def state = [
            nodes: [],
            edges: [],
            seen: [:],
            next: 0,
            truncated: false,
            errors: [],
        ]
        // Read resolutionResult only while the help task holds the project lock.
        // Gradle 9 rejects the same read from projectsEvaluated. The walk is a
        // script closure; call it explicitly so Gradle's delegate does not
        // swallow the name.
        def walk = walkComponent
        walk.call(cfg.incoming.resolutionResult.root, null, state)
        println("===MAVEN_MCP_TREE===\t" + p.path + "\t" + cfg.name)
        state.nodes.each { node ->
            if (node.project) {
                println("PROJECT\t" + node.index)
            } else {
                println(
                    "NODE\t" + node.index
                    + "\t" + field(node.group)
                    + "\t" + field(node.artifact)
                    + "\t" + field(node.version)
                )
            }
        }
        state.edges.each { edge ->
            println("EDGE\t" + edge[0] + "\t" + edge[1])
        }
        println("===MAVEN_MCP_TREE_END===")
        if (state.truncated) {
            println("===MAVEN_MCP_TRUNCATED===\t" + p.path + "\t" + cfg.name)
        }
        state.errors.each { message ->
            println("===MAVEN_MCP_CONFIG_ERROR===\t" + p.path + "\t" + cfg.name + "\t" + message)
        }
    } catch (Exception e) {
        println("===MAVEN_MCP_CONFIG_ERROR===\t" + p.path + "\t" + cfg.name + "\t" + oneLine(e.message))
    }
}

gradle.projectsEvaluated {
    def planned = []
    gradle.rootProject.allprojects.each { p ->
        def selected = []
        p.configurations.each { cfg ->
            if (cfg.canBeResolved && isProductionRuntime(cfg.name)) {
                selected.add(cfg)
            }
        }
        def hasRelease = selected.any { cfg ->
            cfg.name.startsWith("release") && cfg.name.endsWith("RuntimeClasspath")
        }
        if (hasRelease) {
            selected = selected.findAll { cfg -> cfg.name != "runtimeClasspath" }
        }
        selected.each { cfg ->
            if (phase == "after") {
                cfg.resolutionStrategy.eachDependency applyRule
            }
            planned.add([project: p, configuration: cfg])
        }
    }
    def help = gradle.rootProject.tasks.findByName("help")
    if (help != null) {
        help.doFirst {
            def dump = dumpConfiguration
            planned.each { item ->
                dump.call(item.project, item.configuration)
            }
            matched.each { key, counts ->
                println("===MAVEN_MCP_MATCHED===\t" + key + "\t" + counts[0] + "\t" + counts[1])
            }
            requests.each { row ->
                println("===MAVEN_MCP_REQUEST===\t" + row[0] + "\t" + row[1] + "\t" + row[2] + "\t" + row[3])
            }
        }
    }
}
"""


def _generate_gradle_upgrade_init_script() -> str:
    """Static Groovy. Group, artifact, and version are not interpolated."""
    return _GRADLE_UPGRADE_INIT_SCRIPT.replace(
        "@@NODE_CAP@@", str(MAX_TRANSITIVE_GRAPH_NODES),
    )


def _parse_gradle_closure_stdout(stdout: str) -> Dict[str, Any]:
    """Tab-separated dump. The version is the remainder after a fixed split.

    A space-separated ``NODE`` line is not a node. Project components are
    marked so ``_normalise_closure_graph`` drops them and keeps their children.
    """
    trees: List[Dict[str, Any]] = []
    errors: List[Dict[str, str]] = []
    truncated: List[Dict[str, str]] = []
    matched: List[Dict[str, Any]] = []
    requests: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None

    def header(line: str, marker: str) -> Optional[List[str]]:
        if line == marker or line.startswith(marker + "\t"):
            return line.split("\t")
        return None

    for line in stdout.splitlines():
        if line.startswith(_GRADLE_UPGRADE_TREE_END):
            if current is not None:
                trees.append(current)
                current = None
            continue
        tree_header = header(line, _GRADLE_UPGRADE_TREE)
        if tree_header is not None:
            if current is not None:
                trees.append(current)
            current = {
                "module": tree_header[1] if len(tree_header) > 1 else "",
                "configuration": tree_header[2] if len(tree_header) > 2 else "",
                "nodes": [],
                "edges": [],
            }
            continue
        if current is not None and line.startswith("NODE\t"):
            parts = line.split("\t", 4)
            if len(parts) != 5:
                continue
            try:
                index = int(parts[1])
            except ValueError:
                continue
            current["nodes"].append({
                "index": index,
                "groupId": parts[2],
                "artifactId": parts[3],
                "version": parts[4],
            })
            continue
        if current is not None and line.startswith("PROJECT\t"):
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            try:
                index = int(parts[1])
            except ValueError:
                continue
            current["nodes"].append({"index": index, "project": True})
            continue
        if current is not None and line.startswith("EDGE\t"):
            parts = line.split("\t")
            if len(parts) < 3:
                continue
            try:
                src = int(parts[1])
                dst = int(parts[2])
            except ValueError:
                continue
            current["edges"].append({"from": src, "to": dst})
            continue
        truncated_header = header(line, _GRADLE_UPGRADE_TRUNCATED)
        if truncated_header is not None:
            truncated.append({
                "module": truncated_header[1] if len(truncated_header) > 1 else "",
                "configuration": truncated_header[2] if len(truncated_header) > 2 else "",
            })
            continue
        error_header = header(line, _GRADLE_UPGRADE_CONFIG_ERROR)
        if error_header is not None:
            # Message keeps the remainder so a tab inside it is not a new column.
            parts = line.split("\t", 3)
            errors.append({
                "module": parts[1] if len(parts) > 1 else "",
                "configuration": parts[2] if len(parts) > 2 else "",
                "message": (parts[3] if len(parts) > 3 else "")[:_GRADLE_ERROR_LIMIT],
            })
            continue
        if line.startswith(_GRADLE_UPGRADE_MATCHED + "\t"):
            parts = line.split("\t")
            if len(parts) < 7:
                continue
            try:
                rewritten = int(parts[5])
                versionless = int(parts[6])
            except ValueError:
                continue
            matched.append({
                "groupId": parts[1],
                "artifactId": parts[2],
                "fromVersion": parts[3],
                "toVersion": parts[4],
                "rewritten": rewritten,
                "versionless": versionless,
            })
            continue
        if line.startswith(_GRADLE_UPGRADE_REQUEST + "\t"):
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            try:
                rewritten = int(parts[4])
            except ValueError:
                continue
            requests.append({
                "groupId": parts[1],
                "artifactId": parts[2],
                "requestedVersion": parts[3],
                "rewritten": rewritten,
            })
    if current is not None:
        trees.append(current)
    return {
        "trees": trees,
        "errors": errors,
        "truncated": truncated,
        "matched": matched,
        "requests": requests,
    }


def _filter_gradle_closure_parse(
    parsed: Dict[str, Any],
) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]], bool]:
    """Drop trees the Python production-runtime predicate rejects."""
    trees = list(parsed.get("trees") or [])
    errors = list(parsed.get("errors") or [])
    truncated_keys = {
        (item.get("module"), item.get("configuration"))
        for item in parsed.get("truncated") or []
    }
    names: Dict[str, List[str]] = {}
    for tree in trees:
        names.setdefault(tree["module"], []).append(tree["configuration"])
    for error in errors:
        names.setdefault(error["module"], []).append(error["configuration"])
    selected: Dict[str, Set[str]] = {}
    for module, configs in names.items():
        unique: List[str] = []
        for config in configs:
            if config not in unique:
                unique.append(config)
        selected[module] = set(_select_configurations_to_resolve(unique))
    kept_trees = [
        tree for tree in trees
        if tree["configuration"] in selected.get(tree["module"], set())
    ]
    kept_errors = [
        error for error in errors
        if error["configuration"] in selected.get(error["module"], set())
    ]
    truncated = any(
        (tree["module"], tree["configuration"]) in truncated_keys
        for tree in kept_trees
    )
    return kept_trees, kept_errors, truncated


def _failed_gradle_side(message: str, exit_code: Optional[int] = None) -> Dict[str, Any]:
    return {
        "ok": False,
        "truncated": False,
        "diffReliable": False,
        "error": message[:_GRADLE_ERROR_LIMIT],
        "graphError": None,
        "nodeErrors": [],
        "capabilityUnavailable": None,
        "exitCode": exit_code,
        "trees": [],
        "graph": {"nodes": [], "edges": []},
        "matched": [],
    }


def _gradle_unavailable_error(
    exit_code: Optional[int],
    stderr: str,
    config_error: Optional[str],
) -> str:
    """Graph-source failure text. Exit 0 does not copy stderr.

    Stderr is truncated. Exception text from Python is not interpolated.
    """
    if exit_code == 0:
        if config_error:
            return config_error[:_GRADLE_ERROR_LIMIT]
        return "Gradle produced no dependency trees"
    text = (stderr or "").strip()
    if text:
        return text[:_GRADLE_ERROR_LIMIT]
    if config_error:
        return config_error[:_GRADLE_ERROR_LIMIT]
    if exit_code == 124:
        return "Gradle command timed out"
    if exit_code is None:
        return "Gradle was not launched"
    return f"Gradle exited with code {exit_code} and produced no dependency trees"


def _side_from_gradle_output(
    exit_code: Optional[int],
    stdout: str,
    stderr: str,
) -> Dict[str, Any]:
    """One before or after run onto the shared side shape.

    Zero trees is ``ok: false``, including exit 0. A non-zero exit that still
    printed a production tree stays ``ok`` and clears ``diffReliable``.
    """
    parsed = _parse_gradle_closure_stdout(stdout or "")
    kept_trees, kept_errors, truncated = _filter_gradle_closure_parse(parsed)
    for tree in kept_trees:
        if tree.get("module") in ("", ":"):
            tree["module"] = None
    graph_error = None
    if kept_errors:
        parts = []
        for item in kept_errors:
            module = item.get("module") or ":"
            config = item.get("configuration") or ""
            message = item.get("message") or "resolution failed"
            parts.append(f"{module}:{config} {message}".strip())
        graph_error = "; ".join(parts)[:_GRADLE_ERROR_LIMIT]
    ok = bool(kept_trees)
    if ok:
        error = None
        graph = _normalise_closure_graph(kept_trees)
        trees_out: List[Dict[str, Any]] = kept_trees
    else:
        error = _gradle_unavailable_error(exit_code, stderr, graph_error)
        graph = {"nodes": [], "edges": []}
        trees_out = []
        graph_error = None
    diff_reliable = ok and exit_code == 0 and not truncated and not kept_errors
    return {
        "ok": ok,
        "truncated": truncated,
        "diffReliable": diff_reliable,
        "error": error,
        "graphError": graph_error,
        "nodeErrors": [],
        "capabilityUnavailable": None,
        "exitCode": exit_code,
        "trees": trees_out,
        "graph": graph,
        "matched": list(parsed.get("matched") or []),
        "requests": list(parsed.get("requests") or []),
    }


def _gradle_resolution_fields(
    upgrade: Dict[str, str],
    after_side: Dict[str, Any],
) -> Dict[str, Any]:
    """Landed means every selected version on dumped configurations is ``toVersion``.

    ``substitutionMatched > 0`` is not landed. An absent GA is not landed.
    """
    group_id = upgrade["groupId"]
    artifact_id = upgrade["artifactId"]
    to_version = upgrade["toVersion"]
    selected: List[str] = []
    for node in (after_side.get("graph") or {}).get("nodes") or []:
        if node.get("groupId") != group_id or node.get("artifactId") != artifact_id:
            continue
        version = node.get("version")
        if version and version not in selected:
            selected.append(version)
    selected = _sorted_versions(selected)
    rewritten = 0
    versionless = 0
    for row in after_side.get("matched") or []:
        if (
            row.get("groupId") == group_id
            and row.get("artifactId") == artifact_id
            and row.get("fromVersion") == upgrade["fromVersion"]
            and row.get("toVersion") == to_version
        ):
            rewritten = int(row.get("rewritten") or 0)
            versionless = int(row.get("versionless") or 0)
            break
    return {
        "selectedVersions": selected,
        "targetPresent": bool(selected),
        "landed": bool(selected) and all(version == to_version for version in selected),
        "substitutionMatched": rewritten,
        "rewroteVersionless": versionless > 0,
    }


def _gradle_closure_trees(
    project_path: str,
    upgrades: List[Dict[str, str]],
    substitution: str,
) -> Dict[str, Any]:
    """Two sequential wrapper runs. Missing ``gradlew`` does not launch.

    The init script file is written once. ``phase`` changes only in the JSON
    file. The temp directory is removed when this returns.
    """
    gradlew = _find_gradle_wrapper(project_path)
    if not gradlew:
        failed = _failed_gradle_side("Gradle wrapper (gradlew) not found")
        return {
            "launched": False,
            "before": failed,
            "after": failed,
            "requests": [],
        }
    with tempfile.TemporaryDirectory(prefix="maven-mcp-upgrade-") as tmp:
        script_path = os.path.join(tmp, "maven-mcp-upgrade.init.gradle")
        json_path = os.path.join(tmp, "upgrades.json")
        script = _generate_gradle_upgrade_init_script()
        with open(script_path, "w", encoding="utf-8") as handle:
            handle.write(script)

        def run(phase: str) -> Tuple[int, str, str]:
            payload = {
                "phase": phase,
                "substitution": substitution,
                "upgrades": [
                    {
                        "groupId": upgrade["groupId"],
                        "artifactId": upgrade["artifactId"],
                        "fromVersion": upgrade["fromVersion"],
                        "toVersion": upgrade["toVersion"],
                    }
                    for upgrade in upgrades
                ],
            }
            with open(json_path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            # --offline, when set, is prepended by _gradle_cli_prefix_args.
            args = [
                "--no-configuration-cache",
                "--init-script",
                script_path,
                "-q",
                "help",
                "-Dmaven.mcp.upgrade.file=" + json_path,
            ]
            return _run_gradle_command(
                project_path,
                gradlew,
                args,
                timeout=_gradle_resolve_timeout_seconds(),
            )

        before_code, before_out, before_err = run("before")
        after_code, after_out, after_err = run("after")
    before = _side_from_gradle_output(before_code, before_out, before_err)
    after = _side_from_gradle_output(after_code, after_out, after_err)
    return {
        "launched": True,
        "before": before,
        "after": after,
        "requests": list(after.get("requests") or []),
    }


def _plugin_upgrade_graphs(
    markers: List[Dict[str, Any]], ctx: Optional["ResolutionContext"], deadline: float, identity: bool,
) -> List[_UpgradeGraphs]:
    """Resolve both marker pins before looking up any implementation graphs.

    Gradle runtime classpaths do not describe the plugin classpath. Each
    implementation pair is compared in isolation, using the same POM graph
    walker as an ordinary published root. A failed marker never becomes a
    library substitution or an OSV query for the marker itself.
    """
    pins = [_upgrade_endpoint(row, before=before) for row in markers for before in (True, False)]
    implementations = _resolve_plugin_markers(pins, ctx, deadline)
    roots: Dict[Tuple[str, str, str], None] = {}
    for row in markers:
        row["graphSource"] = "pom"
        for field, version in (("fromResolvedImplementation", "fromVersion"), ("resolvedImplementation", "toVersion")):
            impl = implementations.get((row["groupId"], row["artifactId"], row[version]))
            if impl:
                row[field] = impl
        if not row.get("fromResolvedImplementation") or not row.get("resolvedImplementation"):
            row["implementationStatus"] = "unknown"
            row["error"] = "Plugin implementation unknown for one or both marker versions"
            row["capabilityUnavailable"] = "deadline" if _now() >= deadline else _MARKER_UNRESOLVED
            continue
        row["implementationStatus"] = "resolved"
        for impl in (row["fromResolvedImplementation"], row["resolvedImplementation"]):
            roots[(impl["groupId"], impl["artifactId"], impl["version"])] = None

    if identity or not roots or ctx is None:
        return []

    # One before/after graph budget shared across all distinct plugin roots.
    node_limit = max(1, (2 * MAX_TRANSITIVE_GRAPH_NODES) // len(roots))

    def fetch(key: Tuple[str, str, str]) -> Optional[Dict[str, Any]]:
        if _now() >= deadline:
            return None
        return _fetch_pom_closure_graph(key, ctx, node_limit)

    raw, _ = _map_parallel(list(roots), fetch, deadline=deadline)
    sides = {key: _pom_closure_side(graph) for key, graph in zip(roots, raw)}

    def side(gav: Dict[str, str]) -> Dict[str, Any]:
        return sides[(gav["groupId"], gav["artifactId"], gav["version"])]

    graphs = []
    for row in markers:
        if row.get("error"):
            continue
        before = side(row["fromResolvedImplementation"])
        after = side(row["resolvedImplementation"])
        if not before["ok"] or not after["ok"]:
            row["error"], capability = _graph_failure_fields(before, after)
            if capability:
                row["capabilityUnavailable"] = capability
        else:
            graphs.append(_UpgradeGraphs([row], before, after, False))
    return graphs


def _combined_upgrade_diff(groups: List[_UpgradeGraphs]) -> Dict[str, Any]:
    """Keep independent classpaths separate, then apply one output cap."""
    combined: Dict[str, Any] = {
        **_empty_upgrade_dependencies(), "summary": _empty_upgrade_summary(),
        "dependenciesTruncated": False, "diffReliable": True,
    }
    for group in groups:
        diff = _diff_closure(group.before, group.after, group.targets, project_graph=group.project_graph)
        if not diff["diffReliable"]:
            combined["diffReliable"] = False
        if diff["dependenciesTruncated"]:
            combined["dependenciesTruncated"] = True
        for key, count in diff["summary"].items():
            combined["summary"][key] += count
        marker = group.targets[0] if group.targets[0].get("resolvedImplementation") else None
        for bucket in ("added", "changed", "removed"):
            for row in diff[bucket]:
                if len(combined[bucket]) >= MAX_UPGRADE_DIFF_ROWS:
                    combined["dependenciesTruncated"] = True
                    break
                if marker:
                    row["pluginMarker"] = marker["groupId"]
                combined[bucket].append(row)
    return combined


def compare_upgrade_closure(args: Dict) -> Dict[str, Any]:
    """Compare library classpaths and isolated plugin implementation pairs.

    Only libraries participate in Gradle runtime substitutions. A failed
    Gradle resolve is never replaced with a POM graph.
    """
    project_path = _upgrade_project_path(args)
    graph_source = _select_upgrade_graph_source(args, project_path)
    upgrades = _parse_upgrade_requests(args.get("upgrades"))
    if graph_source == "pom" and len(upgrades) != 1:
        raise ValueError("pom compares exactly one upgrade")
    substitution = _upgrade_substitution(args)
    include_licenses = _upgrade_include_licenses(args)
    project_license, disallow = _upgrade_license_policy_args(args)
    identity = all(upgrade["fromVersion"] == upgrade["toVersion"] for upgrade in upgrades)
    upgrades_out: List[Dict[str, Any]] = [dict(u) for u in upgrades]
    markers: List[Dict[str, Any]] = []
    libraries: List[Dict[str, Any]] = []
    for row in upgrades_out:
        if _gradle_plugin_marker_plugin_id(row["groupId"], row["artifactId"]):
            markers.append(row)
        else:
            libraries.append(row)
    if not libraries:
        graph_source = "pom"

    groups: List[_UpgradeGraphs] = []
    launched_gradle = False
    requests: Optional[List[Dict[str, Any]]] = None
    before, after = None, None
    ctx: Optional[ResolutionContext] = None
    deadline = _now() + TOOL_DEADLINE
    if libraries and not identity:
        if graph_source == "gradle":
            fetched = _gradle_closure_trees(project_path, libraries, substitution)
            # The wrapper runs under its own process timeout.
            deadline = _now() + TOOL_DEADLINE
            before, after = fetched["before"], fetched["after"]
            requests = list(fetched.get("requests") or [])
            launched_gradle = bool(fetched.get("launched"))
        else:
            ctx = build_resolution_context({"projectPath": project_path}, deadline=deadline)
            before, after = _fetch_pom_closure_sides(libraries[0], ctx)
        if not before["ok"] or not after["ok"]:
            error, capability = _graph_failure_fields(before, after)
            for row in libraries:
                row["error"] = error
                if capability:
                    row["capabilityUnavailable"] = capability
        else:
            targets = [dict(u) for u in libraries]
            if graph_source == "gradle":
                for target in targets:
                    target.update(_gradle_resolution_fields(target, after))
            groups.append(_UpgradeGraphs(targets, before, after, graph_source == "gradle"))

    if markers:
        # A POM comparison accepts just one upgrade, so a marker can only
        # share this request with Gradle libraries (which read no POMs).
        try:
            ctx = build_resolution_context({"projectPath": project_path}, deadline=deadline)
        except Exception:
            ctx = None
        groups.extend(_plugin_upgrade_graphs(markers, ctx, deadline, identity))
    failures = [row for row in upgrades_out if row.get("error")]
    notes: List[str] = []
    if markers:
        notes.append("Plugin markers use isolated implementation POM graphs outside the Gradle runtime classpath.")
    if failures:
        notes.append("A requested coordinate was not closure-checked. See the error on its upgrade row.")

    if not groups:
        if identity and not failures:
            ranked = _advisory_for_upgrade(all_identity=True, targets=upgrades_out)
            ranked["targets"] = [dict(row) for row in upgrades_out]
        else:
            ranked = _advisory_for_upgrade(targets=upgrades_out, before_ok=False)
        result = _with_upgrade_source(
            graph_source, upgrades_out, ranked, notes=notes,
            error=failures[0]["error"] if failures else None,
            capability=next((r["capabilityUnavailable"] for r in failures if r.get("capabilityUnavailable")), None),
        )
    else:
        diff = _combined_upgrade_diff(groups)
        targets_by_ga = {
            (row["groupId"], row["artifactId"]): row for group in groups for row in group.targets
        }
        compared = [
            targets_by_ga[row["groupId"], row["artifactId"]]
            for row in upgrades_out if not row.get("error")
        ]
        selected = _select_delta_gavs(compared, diff)
        records = query_osv_batch(selected["gavs"], deadline=deadline)
        classified = _classify_vuln_delta(compared, diff, records)
        checked = iter(classified["targets"])
        targets = [row if row.get("error") else next(checked) for row in upgrades_out]
        license_delta = None
        if include_licenses:
            license_delta = _fetch_upgrade_license_delta(
                diff, compared, groups=groups, project_license=project_license,
                disallow=disallow, deadline=deadline,
            )
        if any(group.project_graph for group in groups):
            notes.extend(_gradle_closure_notes(include_licenses))
        if any(not group.project_graph for group in groups):
            notes.extend(_pom_closure_notes(include_licenses))
        if any(row.get("rewroteVersionless") for row in compared):
            notes.append(_VERSIONLESS_ARM_NOTE)
        ranked = _advisory_for_upgrade(
            targets=targets,
            diff_reliable=diff["diffReliable"] and not failures,
            diff=diff,
            vulnerabilities=classified["vulnerabilities"],
            license_delta=license_delta,
            fixes_incomplete=bool(classified.get("fixesIncomplete")),
            details_incomplete=any(
                v.get("detailsUnavailable") for record in records for v in record.get("vulnerabilities", [])
            ),
            capability_unavailable=classified.get("capabilityUnavailable"),
            input_truncated=bool(classified.get("inputTruncated") or selected.get("truncated")),
        )
        result = _with_upgrade_source(
            graph_source, upgrades_out, ranked, notes=notes,
            truncated=any(g.before.get("truncated") or g.after.get("truncated") for g in groups),
        )
    if requests is not None:
        result["requests"] = requests
    if ctx:
        # Relocation belongs to one exact before/after pin, never both.
        ctx.attach_related_relocations(result)
    _log_upgrade_closure(result, before=before, after=after, launched_gradle=launched_gradle)
    return result


def _detect_conflicts_from_gradle_scan(scan: Dict[str, Any]) -> Dict[str, Any]:
    """Detect version conflicts from Gradle-resolved scan usages (highest-wins)."""
    strategy = strategy_for_build_system("gradle")
    bs_label = scan.get("buildSystem") or "gradle"

    # ga -> version -> {sources: [usage labels…]}
    ga_versions: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
    for dep in scan.get("dependencies") or []:
        if dep.get("isPlatform") or dep.get("resolvedBy") == "provenance":
            continue
        gid, aid = dep.get("groupId"), dep.get("artifactId")
        ver = dep.get("version") or dep.get("effectiveVersion")
        if not gid or not aid or not ver:
            continue
        usages = dep.get("usages") or [{"module": None, "configuration": ""}]
        for usage in usages:
            if usage.get("isPlatform"):
                continue
            module = usage.get("module")
            config = usage.get("configuration", "")
            label = f"{module}:{config}" if module else (config or "gradle-resolved")
            bucket = ga_versions.setdefault((gid, aid), {})
            info = bucket.setdefault(ver, {"sources": []})
            if label not in info["sources"]:
                info["sources"].append(label)

    conflicts: List[Dict[str, Any]] = []
    for (gid, aid), ver_map in sorted(ga_versions.items()):
        versions = list(ver_map.keys())
        if len(versions) < 2:
            continue
        resolved = resolve_conflict_version(versions, strategy)
        sources: List[Dict[str, Any]] = []
        for v in sorted(versions, key=functools.cmp_to_key(compare_versions)):
            sources.append({
                "version": v,
                "via": ver_map[v]["sources"][:10],
                "minDepth": None,
            })
        conflicts.append({
            "groupId": gid,
            "artifactId": aid,
            "versions": sorted(versions, key=functools.cmp_to_key(compare_versions)),
            "resolvedTo": resolved,
            "strategy": strategy,
            "risk": _conflict_risk(versions, resolved),
            "sources": sources,
        })

    risk_order = {"high": 0, "medium": 1, "low": 2}
    conflicts.sort(
        key=lambda c: (
            risk_order.get(c["risk"], 9),
            c["groupId"],
            c["artifactId"],
        )
    )

    notes = [
        "Conflict detection derived from Gradle-resolved dependency scan usages "
        + "(highest-wins mediation).",
        "Compares versions of the same groupId:artifactId seen across module/"
        + "configuration usages in the resolved tree.",
        "Does not model ResolutionStrategy, strict versions, or enforcedPlatform "
        + "overrides beyond what Gradle already reported.",
    ]
    return {
        "buildSystem": bs_label,
        "strategy": strategy,
        "conflicts": conflicts,
        "scannedRoots": 0,
        "graphsFetched": 0,
        "graphsFailed": 0,
        "partial": False,
        "errors": [],
        "notes": notes,
    }


def detect_dependency_conflicts(
    project_path: str,
    build_system: Optional[str] = None,
    ctx: Optional["ResolutionContext"] = None,
) -> Dict[str, Any]:
    """Detect GAs resolved at ≥2 versions across direct deps' transitive graphs.

    Gradle scans compare versions already on the resolved classpath. Maven
    scans fetch a POM graph per versioned direct dependency (capped at
    ``MAX_CONFLICT_SCAN_ROOTS``) and union every ``g:a → {versions…}`` seen.
    When a GA appears at multiple versions, reports the conflict with the
    version the active build system's mediation strategy would pick.

    This is an approximation of a full project resolve: each POM graph is
    rooted in isolation (no consumer dependencyManagement / resolutionStrategy
    / enforcedPlatform). Documented in ``notes``.
    """
    if ctx is None:
        ctx = build_resolution_context({"projectPath": project_path})
    scan = scan_project(project_path, ctx=ctx)
    if scan.get("resolvedBy") == "gradle":
        return _detect_conflicts_from_gradle_scan(scan)
    # A failed Gradle resolve must not BOM-guess or fall back to a POM graph.
    # Issue 21 owns the empty configuration-cache dump; this is the report.
    if scan.get("buildSystem") == "gradle":
        errors = list(scan.get("gradleErrors") or [])
        notes = list(scan.get("notes") or [])
        return {
            "buildSystem": "gradle",
            "strategy": strategy_for_build_system("gradle"),
            "conflicts": [],
            "scannedRoots": 0,
            "graphsFetched": 0,
            "graphsFailed": 0,
            "partial": bool(errors),
            "errors": errors,
            "notes": notes,
        }
    detected_bs = scan.get("buildSystem") or "unknown"
    bs = (build_system or detected_bs or "unknown").lower()
    if bs not in ("maven", "gradle"):
        # unknown → treat as gradle highest-wins (documented).
        strategy = strategy_for_build_system(bs)
        bs_label = detected_bs
    else:
        strategy = strategy_for_build_system(bs)
        bs_label = bs

    def _eff(dep: Dict) -> Optional[str]:
        return dep.get("version") or dep.get("effectiveVersion")

    roots: List[Dict] = []
    for dep in scan.get("dependencies") or []:
        if dep.get("isPlatform"):
            continue
        ver = _eff(dep)
        gid, aid = dep.get("groupId"), dep.get("artifactId")
        if not gid or not aid or not ver:
            continue
        roots.append({"groupId": gid, "artifactId": aid, "version": ver})

    # Dedupe identical GAV roots (same direct declared twice across modules).
    seen_roots: set = set()
    unique_roots: List[Dict] = []
    for r in roots:
        key = (r["groupId"], r["artifactId"], r["version"])
        if key in seen_roots:
            continue
        seen_roots.add(key)
        unique_roots.append(r)

    truncated_roots = len(unique_roots) > MAX_CONFLICT_SCAN_ROOTS
    unique_roots = unique_roots[:MAX_CONFLICT_SCAN_ROOTS]

    # ga -> { version -> {sources: [root gav…], minDepth: int|None } }
    ga_versions: Dict[Tuple[str, str], Dict[str, Dict[str, Any]]] = {}
    errors: List[str] = []
    graphs_ok = 0
    graphs_failed = 0
    graphs_incomplete = False
    capability: Optional[str] = None

    # #400: fetch every root's transitive graph in parallel (pure, independent
    # per-root network calls; no shared state touched) — then aggregate
    # SEQUENTIALLY below in the ORIGINAL root order, exactly as before. Unlike
    # check_license_compliance's per-node walk, this aggregation (min-depth,
    # append-to-sources) has no order-sensitive "upgrade in place" logic, so
    # keeping it sequential is purely for a minimal/obviously-correct diff,
    # not a correctness requirement. The same wall-clock bound is passed to
    # the waiter and to each walk so an in-flight POM fetch stops instead of
    # continuing after the waiter returns.
    deadline = _now() + TOOL_DEADLINE

    def _fetch_conflict_root_graph(root: Dict[str, str]) -> Dict[str, Any]:
        return resolve_pom_graph(
            root["groupId"], root["artifactId"], root["version"], ctx,
            deadline=deadline,
        )

    root_graphs, map_partial = _map_parallel(
        unique_roots, _fetch_conflict_root_graph, max_workers=MAX_PARALLEL_FETCHES,
        deadline=deadline,
    )

    deadline_hit = bool(map_partial)
    for root, fetched in zip(unique_roots, root_graphs):
        root_label = f"{root['groupId']}:{root['artifactId']}:{root['version']}"
        # None is an unfinished waiter slot. A not-ok graph whose only reason
        # is the deadline note is the same case. Do not call .get, do not
        # count it fetched or failed, and do not append "unavailable".
        if not isinstance(fetched, dict) or _deadline_unfinished_graph(fetched):
            deadline_hit = True
            continue
        if _has_deadline_note(fetched):
            deadline_hit = True
        if fetched.get("capabilityUnavailable") and capability is None:
            capability = fetched["capabilityUnavailable"]
        if not fetched["ok"]:
            graphs_failed += 1
            if len(errors) < MAX_DEPSDEV_ERRORS_REPORTED:
                errors.append(f"{root_label}: {fetched.get('error') or 'unavailable'}")
            continue
        graphs_ok += 1
        node_errors = fetched.get("nodeErrors") or []
        has_node_errors = isinstance(node_errors, list) and bool(node_errors)
        if fetched.get("partial") or fetched.get("truncated") or has_node_errors:
            graphs_incomplete = True
            if len(errors) < MAX_DEPSDEV_ERRORS_REPORTED:
                reasons: List[str] = []
                if fetched.get("truncated"):
                    reasons.append("truncated")
                if has_node_errors:
                    reasons.append("skipped declaration")
                if fetched.get("partial") and not reasons:
                    reasons.append("partial")
                errors.append(f"{root_label}: {', '.join(reasons)}")

        depths = _edge_depth_map(fetched["edges"], 0)
        for idx, node in enumerate(fetched["nodes"]):
            ga = (node["groupId"], node["artifactId"])
            ver = node["version"]
            if not ver:
                continue
            bucket = ga_versions.setdefault(ga, {})
            info = bucket.setdefault(ver, {"sources": [], "minDepth": None})
            if root_label not in info["sources"]:
                info["sources"].append(root_label)
            d = depths.get(idx)
            if d is not None and (info["minDepth"] is None or d < info["minDepth"]):
                info["minDepth"] = d

    conflicts: List[Dict[str, Any]] = []
    for (gid, aid), ver_map in sorted(ga_versions.items()):
        versions = list(ver_map.keys())
        if len(versions) < 2:
            continue
        depths_by_version = {
            v: ver_map[v]["minDepth"]
            for v in versions
            if ver_map[v]["minDepth"] is not None
        }
        resolved = resolve_conflict_version(
            versions, strategy, depths_by_version=depths_by_version
        )
        sources: List[Dict[str, Any]] = []
        for v in sorted(versions, key=functools.cmp_to_key(compare_versions)):
            sources.append({
                "version": v,
                "via": ver_map[v]["sources"][:10],
                "minDepth": ver_map[v]["minDepth"],
            })
        conflicts.append({
            "groupId": gid,
            "artifactId": aid,
            "versions": sorted(versions, key=functools.cmp_to_key(compare_versions)),
            "resolvedTo": resolved,
            "strategy": strategy,
            "risk": _conflict_risk(versions, resolved),
            "sources": sources,
        })

    # Sort conflicts by risk then GA for stable output.
    risk_order = {"high": 0, "medium": 1, "low": 2}
    conflicts.sort(
        key=lambda c: (
            risk_order.get(c["risk"], 9),
            c["groupId"],
            c["artifactId"],
        )
    )

    notes = [
        "Conflict detection unions POM graphs for each direct dependency "
        + "resolved in isolation — not a full project-wide Maven/Gradle resolve.",
        "Maven nearest-wins uses BFS depth from each direct root; declaration-"
        + "order tie-breaks inside the same depth are approximated by highest version.",
        "Gradle highest-wins ignores project ResolutionStrategy / strict versions / "
        + "enforcedPlatform overrides.",
        "Private/unpublished coordinates and missing POMs degrade per-root "
        + "(see errors[]); remaining roots still contribute.",
    ]
    if truncated_roots:
        notes.append(
            f"Direct roots truncated to {MAX_CONFLICT_SCAN_ROOTS} "
            + "(MAX_CONFLICT_SCAN_ROOTS); results are partial."
        )
    if deadline_hit:
        notes.append(_tool_deadline_note())

    out = {
        "buildSystem": bs_label,
        "strategy": strategy,
        "conflicts": conflicts,
        "scannedRoots": len(unique_roots),
        "graphsFetched": graphs_ok,
        "graphsFailed": graphs_failed,
        "partial": bool(
            truncated_roots or graphs_failed or graphs_incomplete or errors
            or deadline_hit
        ),
        "errors": errors,
        "notes": notes,
    }
    for conflict in conflicts:
        for source in conflict["sources"]:
            ctx.attach_relocation(
                source, (conflict["groupId"], conflict["artifactId"], source["version"]),
            )
    ctx.attach_related_relocations(out)
    return _with_capability(out, capability)


# ---------------------------------------------------------------------------
# Version compatibility matrices (#285)
# ---------------------------------------------------------------------------

SPRING_BOOT_BOM_GROUP = "org.springframework.boot"
SPRING_BOOT_BOM_ARTIFACT = "spring-boot-dependencies"
COMPAT_MATRICES_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "compat-matrices.json")
MAX_COMPAT_DEPENDENCIES = 100

_COMPAT_MATRICES_CACHE: Optional[Dict] = None


def _load_compat_matrices() -> Dict:
    """Load shipped compat-matrices.json (cached for the process lifetime)."""
    global _COMPAT_MATRICES_CACHE
    if _COMPAT_MATRICES_CACHE is not None:
        return _COMPAT_MATRICES_CACHE
    with open(COMPAT_MATRICES_PATH, "r", encoding="utf-8") as fh:
        _COMPAT_MATRICES_CACHE = json.load(fh)
    return _COMPAT_MATRICES_CACHE


def _major_minor_line(version: str) -> str:
    """Return ``major.minor`` for matrix line matching (e.g. 8.7.3 → 8.7)."""
    segs = _parse_segments(version)
    if len(segs) >= 2:
        return f"{segs[0]}.{segs[1]}"
    if segs:
        return str(segs[0])
    return version


def _version_gte(a: str, b: str) -> bool:
    return compare_versions(a, b) >= 0


def _version_lte(a: str, b: str) -> bool:
    return compare_versions(a, b) <= 0


def _version_in_closed_range(version: str, vmin: str, vmax: str) -> bool:
    return _version_gte(version, vmin) and _version_lte(version, vmax)


def _find_agp_entry(agp_version: str, entries: List[Dict]) -> Optional[Dict]:
    line = _major_minor_line(agp_version)
    for entry in entries:
        if entry.get("agp") == line:
            return entry
    for entry in entries:
        if entry.get("agp") == agp_version:
            return entry
    return None


def _find_kgp_entry(kotlin_version: str, entries: List[Dict]) -> Optional[Dict]:
    for entry in entries:
        kmin = entry.get("kgpMin") or ""
        kmax = entry.get("kgpMax") or ""
        if kmin and kmax and _version_in_closed_range(kotlin_version, kmin, kmax):
            return entry
    return None


def _nearest_agp_suggestion(agp_version: str, entries: List[Dict]) -> Optional[Dict]:
    """Pick the closest AGP matrix row by major.minor distance for suggestions."""
    if not entries:
        return None
    target = _parse_segments(agp_version)
    best = None
    best_dist = None
    for entry in entries:
        segs = _parse_segments(entry["agp"])
        # Lexicographic distance on padded major.minor
        a = (target + [0, 0])[:2]
        b = (segs + [0, 0])[:2]
        dist = abs(a[0] - b[0]) * 1000 + abs(a[1] - b[1])
        if best_dist is None or dist < best_dist:
            best_dist = dist
            best = entry
    return best


def check_android_kotlin_compatibility(android: Dict, matrices: Dict) -> Tuple[List[Dict], List[str]]:
    """Validate AGP/Gradle/Kotlin/JDK against shipped matrices.

    Returns (conflicts, notes).
    """
    conflicts: List[Dict] = []
    notes: List[str] = []
    agp = (android.get("agp") or "").strip() or None
    gradle = (android.get("gradle") or "").strip() or None
    kotlin = (android.get("kotlin") or "").strip() or None
    jdk_raw = android.get("jdk")
    jdk: Optional[int] = None
    if jdk_raw is not None and jdk_raw != "":
        try:
            if isinstance(jdk_raw, float) and jdk_raw.is_integer():
                jdk = int(jdk_raw)
            else:
                jdk = int(str(jdk_raw).strip())
        except (TypeError, ValueError):
            notes.append(f"android.jdk={jdk_raw!r} is not an integer; JDK check skipped.")

    agp_entries = matrices.get("agpEntries") or []
    kgp_entries = matrices.get("kotlinGradlePluginEntries") or []
    agp_entry = _find_agp_entry(agp, agp_entries) if agp else None

    if agp and agp_entry is None:
        nearest = _nearest_agp_suggestion(agp, agp_entries)
        suggestion = None
        if nearest:
            suggestion = {
                "agp": nearest["agp"],
                "gradle": nearest["minGradle"],
                "jdk": nearest["minJdk"],
            }
        conflicts.append({
            "kind": "agp_unknown",
            "requested": {"agp": agp, "gradle": gradle, "kotlin": kotlin, "jdk": jdk},
            "expected": None,
            "suggestion": suggestion,
            "reference": (nearest or {}).get("referenceUrl")
            or "https://developer.android.com/build/releases/about-agp",
        })
    elif agp_entry is not None:
        ref = agp_entry.get("referenceUrl") or "https://developer.android.com/build/releases/about-agp"
        suggestion = {
            "agp": agp_entry["agp"],
            "gradle": agp_entry["minGradle"],
            "jdk": agp_entry["minJdk"],
        }
        if gradle and not _version_gte(gradle, agp_entry["minGradle"]):
            conflicts.append({
                "kind": "agp_gradle",
                "requested": {"agp": agp, "gradle": gradle},
                "expected": {"minGradle": agp_entry["minGradle"]},
                "suggestion": suggestion,
                "reference": ref,
            })
        if jdk is not None and jdk < int(agp_entry["minJdk"]):
            conflicts.append({
                "kind": "agp_jdk",
                "requested": {"agp": agp, "jdk": jdk},
                "expected": {"minJdk": agp_entry["minJdk"]},
                "suggestion": suggestion,
                "reference": ref,
            })

    if kotlin:
        kgp_entry = _find_kgp_entry(kotlin, kgp_entries)
        if kgp_entry is None:
            # Suggest the nearest published band. Distance is 0 inside the
            # closed range, otherwise the minimum segment-sum to either
            # endpoint — not to kgpMin alone. First minimum wins (d <, not <=).
            def _segment_distance(left: str, right: str) -> int:
                a = _parse_segments(left)
                b = _parse_segments(right)
                pad = max(len(a), len(b), 3)
                a = (a + [0] * pad)[:pad]
                b = (b + [0] * pad)[:pad]
                return sum(abs(x - y) for x, y in zip(a, b))

            nearest_k = None
            best_dist = None
            for entry in kgp_entries:
                kmin = entry["kgpMin"]
                kmax = entry["kgpMax"]
                if _version_in_closed_range(kotlin, kmin, kmax):
                    d = 0
                else:
                    d = min(
                        _segment_distance(kotlin, kmin),
                        _segment_distance(kotlin, kmax),
                    )
                if best_dist is None or d < best_dist:
                    best_dist = d
                    nearest_k = entry
            suggestion = None
            if nearest_k:
                suggestion = {
                    "kotlin": f"{nearest_k['kgpMin']}-{nearest_k['kgpMax']}",
                    "gradle": f"{nearest_k['gradleMin']}-{nearest_k['gradleMax']}",
                    "agp": f"{nearest_k['agpMin']}-{nearest_k['agpMax']}",
                }
            conflicts.append({
                "kind": "kotlin_unknown",
                "requested": {"kotlin": kotlin, "gradle": gradle, "agp": agp},
                "expected": None,
                "suggestion": suggestion,
                "reference": (nearest_k or {}).get("referenceUrl")
                or "https://kotlinlang.org/docs/gradle-configure-project.html",
            })
        else:
            ref = kgp_entry.get("referenceUrl") or (
                "https://kotlinlang.org/docs/gradle-configure-project.html"
            )
            suggestion = {
                "kotlin": f"{kgp_entry['kgpMin']}-{kgp_entry['kgpMax']}",
                "gradle": f"{kgp_entry['gradleMin']}-{kgp_entry['gradleMax']}",
                "agp": f"{kgp_entry['agpMin']}-{kgp_entry['agpMax']}",
            }
            if gradle and not _version_in_closed_range(
                gradle, kgp_entry["gradleMin"], kgp_entry["gradleMax"]
            ):
                conflicts.append({
                    "kind": "kotlin_gradle",
                    "requested": {"kotlin": kotlin, "gradle": gradle},
                    "expected": {
                        "gradleMin": kgp_entry["gradleMin"],
                        "gradleMax": kgp_entry["gradleMax"],
                    },
                    "suggestion": suggestion,
                    "reference": ref,
                })
            if agp and not _version_in_closed_range(
                agp, kgp_entry["agpMin"], kgp_entry["agpMax"]
            ):
                conflicts.append({
                    "kind": "kotlin_agp",
                    "requested": {"kotlin": kotlin, "agp": agp},
                    "expected": {
                        "agpMin": kgp_entry["agpMin"],
                        "agpMax": kgp_entry["agpMax"],
                    },
                    "suggestion": suggestion,
                    "reference": ref,
                })

    if not agp and not kotlin:
        notes.append(
            "android block provided without agp or kotlin; nothing to check against the matrix."
        )
    return conflicts, notes


def check_spring_boot_bom_compatibility(
    spring_boot: str,
    dependencies: List[Dict],
    ctx: "ResolutionContext",
) -> Tuple[List[Dict], List[str]]:
    """Compare requested dependency versions against spring-boot-dependencies BOM."""
    conflicts: List[Dict] = []
    notes: List[str] = []
    managed = expand_bom(
        SPRING_BOOT_BOM_GROUP, SPRING_BOOT_BOM_ARTIFACT, spring_boot, ctx
    )
    if not managed:
        notes.append(
            f"Could not expand {SPRING_BOOT_BOM_GROUP}:{SPRING_BOOT_BOM_ARTIFACT}:{spring_boot}; "
            "Spring Boot BOM checks skipped."
        )
        return conflicts, notes
    managed_map = {
        (m["groupId"], m["artifactId"]): m["version"] for m in managed
    }
    ref = (
        "https://docs.spring.io/spring-boot/docs/current/reference/html/"
        "dependency-versions.html"
    )
    for dep in dependencies:
        gid = dep.get("groupId")
        aid = dep.get("artifactId")
        requested = dep.get("version")
        if not gid or not aid or not requested:
            continue
        expected = managed_map.get((gid, aid))
        if expected is None:
            continue
        if requested == expected:
            continue
        conflicts.append({
            "kind": "spring_boot_bom",
            "requested": {
                "groupId": gid,
                "artifactId": aid,
                "version": requested,
            },
            "expected": {
                "groupId": gid,
                "artifactId": aid,
                "version": expected,
                "managedBy": {
                    "groupId": SPRING_BOOT_BOM_GROUP,
                    "artifactId": SPRING_BOOT_BOM_ARTIFACT,
                    "version": spring_boot,
                },
            },
            "suggestion": {
                "groupId": gid,
                "artifactId": aid,
                "version": expected,
            },
            "reference": ref,
        })
    return conflicts, notes


def check_javax_jakarta_migration(
    spring_boot: Optional[str],
    dependencies: List[Dict],
    matrices: Dict,
) -> Tuple[List[Dict], List[str]]:
    """Flag javax.* EE coordinates when Spring Boot ≥ 3."""
    conflicts: List[Dict] = []
    notes: List[str] = []
    if not spring_boot:
        return conflicts, notes
    # Major-version gate: Boot 3 milestones/RCs (3.0.0-M1) compare < 3.0.0
    # under compare_versions but already require jakarta.*.
    boot_major = (_parse_segments(spring_boot) or [0])[0]
    if boot_major < 3:
        return conflicts, notes
    jmap = matrices.get("jakartaMap") or {}
    ref = (
        "https://github.com/spring-projects/spring-boot/wiki/"
        "Spring-Boot-3.0-Migration-Guide"
    )
    for dep in dependencies:
        gid = dep.get("groupId") or ""
        aid = dep.get("artifactId") or ""
        key = f"{gid}:{aid}"
        replacement = jmap.get(key)
        if replacement:
            jg, ja = replacement.split(":", 1)
            conflicts.append({
                "kind": "javax_to_jakarta",
                "requested": {
                    "groupId": gid,
                    "artifactId": aid,
                    "version": dep.get("version"),
                },
                "expected": {"groupId": jg, "artifactId": ja},
                "suggestion": {"groupId": jg, "artifactId": ja},
                "reference": ref,
            })
            continue
        # Unmapped javax.* still flagged (no concrete replacement known).
        if gid.startswith("javax."):
            conflicts.append({
                "kind": "javax_to_jakarta",
                "requested": {
                    "groupId": gid,
                    "artifactId": aid,
                    "version": dep.get("version"),
                },
                "expected": None,
                "suggestion": None,
                "reference": ref,
            })
    return conflicts, notes


def check_version_compatibility(
    *,
    spring_boot: Optional[str] = None,
    android: Optional[Dict] = None,
    dependencies: Optional[List[Dict]] = None,
    ctx: Optional["ResolutionContext"] = None,
) -> Dict:
    """Core compatibility check used by the MCP tool (#285)."""
    matrices = _load_compat_matrices()
    conflicts: List[Dict] = []
    notes: List[str] = list((matrices.get("_meta") or {}).get("limitations") or [])
    deps = list(dependencies or [])
    if len(deps) > MAX_COMPAT_DEPENDENCIES:
        deps = deps[:MAX_COMPAT_DEPENDENCIES]
        notes.append(
            f"dependencies truncated to {MAX_COMPAT_DEPENDENCIES} items "
            "(handler-enforced cap)."
        )

    if android:
        c, n = check_android_kotlin_compatibility(android, matrices)
        conflicts.extend(c)
        notes.extend(n)

    if spring_boot:
        if ctx is None:
            notes.append(
                "No resolution context; Spring Boot BOM expansion skipped."
            )
        else:
            c, n = check_spring_boot_bom_compatibility(spring_boot, deps, ctx)
            conflicts.extend(c)
            notes.extend(n)
        c, n = check_javax_jakarta_migration(spring_boot, deps, matrices)
        conflicts.extend(c)
        notes.extend(n)
    elif deps and any(
        (d.get("groupId") or "").startswith("javax.") for d in deps
    ):
        notes.append(
            "javax.* coordinates present but springBoot was not set; "
            "javax→jakarta migration check skipped (requires Spring Boot ≥ 3)."
        )

    if not spring_boot and not android and not deps:
        notes.append(
            "No springBoot, android, or dependencies provided; nothing to check."
        )

    # De-dupe identical limitation notes that we always attach — keep order,
    # but drop exact duplicate strings from the dynamic notes path.
    seen_notes = set()
    unique_notes: List[str] = []
    for note in notes:
        if note in seen_notes:
            continue
        seen_notes.add(note)
        unique_notes.append(note)

    return {
        "compatible": len(conflicts) == 0,
        "conflicts": conflicts,
        "notes": unique_notes,
    }


# ---------------------------------------------------------------------------
# Version classification & comparison
# ---------------------------------------------------------------------------

# ga / final / release name the release line of the same numeric core.
_RELEASE_ALIAS_RE = re.compile(r"^[-.]?(?:ga|final|release)$", re.IGNORECASE)
# A datestamp core (20030203.000550) is not a bare stable and not a candidate
# once any ordinary release is published.
_DATESTAMP_RE = re.compile(r"^\d{8,}(?:\.|$)")


def classify_version(version: str) -> Optional[str]:
    """Known class, or None when the qualifier is not a known token.

    A bare number and a ga/final/release alias are stable. An unknown
    qualifier such as jre or devtools is not stable: the answer omits
    ``stability`` and the version stays on its own line.
    """
    for pattern, stability in STABILITY_PATTERNS:
        if pattern.search(version):
            return stability
    _core, qual = _split_core_and_qualifier(version)
    if not qual or _RELEASE_ALIAS_RE.match(qual):
        return "stable"
    return None


# Digits attached to known prerelease tokens only. A "+" number on those
# tokens is the ordinal (17-ea+9 < 17-ea+10). A "+" number on a stable
# version is not an ordinal, because this pattern never matches it.
_PRERELEASE_ORDINAL_RE = re.compile(
    r"(?:preview|eap|ea(?=\d|[-.+]|$)|pre(?=\d|[-.+]|$)|nightly|"
    r"dev(?=\d|[-.+]|$)|alpha|a(?=\d)|beta|b(?=\d)|milestone|m(?=\d)|rc|cr|snapshot)"
    r"[-.+]?(\d+)",
    re.IGNORECASE,
)


def _split_core_and_qualifier(version: str) -> Tuple[str, str]:
    """Split a version into numeric core and qualifier suffix.

    Qualifier begins at the earliest of: ``-`` / ``+``, a ``.`` whose next
    segment is non-numeric (``.Final`` / ``.RELEASE``), or a non-digit glued
    onto the core (``1.0.0legacy`` / ``1.0.0_legacy``). Pure numeric dotted
    tails (``1.0.0.1``) stay in the core.
    """
    if not version:
        return "", ""
    i = 0
    n = len(version)
    while i < n and version[i].isdigit():
        i += 1
    while i < n and version[i] == ".":
        j = i + 1
        while j < n and version[j].isdigit():
            j += 1
        if j == i + 1:
            # Non-numeric segment after '.' — qualifier boundary (#331).
            return version[:i], version[i:]
        i = j
    if i < n:
        return version[:i], version[i:]
    return version, ""


def _parse_segments(version: str) -> List[int]:
    core, _qual = _split_core_and_qualifier(version)
    parts = []
    for p in core.split("."):
        if not p:
            continue
        try:
            parts.append(int(p))
        except ValueError:
            parts.append(0)
    return parts or [0]


def _extract_prerelease_numbers(version: str) -> List[int]:
    _core, qual = _split_core_and_qualifier(version)
    if not qual:
        return []
    return [int(m.group(1)) for m in _PRERELEASE_ORDINAL_RE.finditer(qual)]


def _compare_int_lists(a: List[int], b: List[int]) -> int:
    max_len = max(len(a), len(b), 1)
    for i in range(max_len):
        ai = a[i] if i < len(a) else 0
        bi = b[i] if i < len(b) else 0
        if ai != bi:
            return -1 if ai < bi else 1
    return 0


def _release_alias_rank(version: str) -> Optional[int]:
    """Display rank for one stable core: bare, then release, final, ga.

    None when the version is not a bare stable or a ga/final/release alias.
    Comparison treats those four as equal; this rank only picks the string.
    """
    if classify_version(version) != "stable":
        return None
    _core, qual = _split_core_and_qualifier(version)
    if not qual:
        return 0
    token = qual.lstrip(".-+").lower()
    return {"release": 1, "final": 2, "ga": 3}.get(token)


def compare_versions(a: str, b: str) -> int:
    """Returns negative if a < b, positive if a > b, 0 if equal."""
    core_diff = _compare_int_lists(_parse_segments(a), _parse_segments(b))
    if core_diff != 0:
        return core_diff
    weight_diff = _stability_rank(a) - _stability_rank(b)
    if weight_diff != 0:
        return weight_diff
    # ga / final / release of one core compare equal. The displayed string
    # is chosen by _prefer_bare, not by this inequality.
    if _release_alias_rank(a) is not None and _release_alias_rank(b) is not None:
        return 0
    tail_diff = _compare_int_lists(_extract_prerelease_numbers(a), _extract_prerelease_numbers(b))
    if tail_diff != 0:
        return tail_diff
    return -1 if a < b else (1 if a > b else 0)


def find_latest_version(versions: List[str], filter_mode: str = "PREFER_STABLE") -> Optional[str]:
    if not versions:
        return None
    if filter_mode == "ALL":
        return versions[-1]
    # Scan from the end for last stable
    stable = None
    for v in reversed(versions):
        if classify_version(v) == "stable":
            stable = v
            break
    if filter_mode == "STABLE_ONLY":
        return stable
    # PREFER_STABLE: stable if found, otherwise last version
    return stable if stable is not None else versions[-1]


def _stability_rank(version: str) -> int:
    """Order key for a known class. An unknown qualifier sorts below snapshot."""
    kind = classify_version(version)
    if kind is None:
        return -1
    return PRERELEASE_WEIGHT.get(kind, -1)


def _is_datestamp(version: str) -> bool:
    core, _qual = _split_core_and_qualifier(version)
    return bool(_DATESTAMP_RE.match(core))


def _unknown_line_key(qualifier: str) -> str:
    """Line name for a qualifier that is not a known token or a release alias.

    ``jre8``, ``jre-8`` and ``jre.8`` are one line. One trailing number on any
    other qualifier is an ordinal inside the line, so ``foo``, ``foo.1`` and
    ``foo9`` share ``foo``, while ``foo-bar`` is its own line.
    """
    q = qualifier.lstrip(".-_+")
    if not q:
        return "release"
    platform = re.fullmatch(r"(?i)(jre|android)[-.]?(\d+)", q)
    if platform:
        return platform.group(1).lower() + platform.group(2)
    platform = re.fullmatch(r"(?i)(jre|android)", q)
    if platform:
        return platform.group(1).lower()
    trailed = re.fullmatch(r"(?i)(.+?)[.\-]?(\d+)", q)
    if trailed and trailed.group(1) and not trailed.group(1)[-1].isdigit():
        return trailed.group(1).lower()
    return q.lower()


def version_line(version: str) -> str:
    """``release`` for a bare stable, a release alias, or a known prerelease."""
    if classify_version(version) is not None:
        return "release"
    return _unknown_line_key(_split_core_and_qualifier(version)[1])


def _major_minor(version: str) -> Tuple[int, int]:
    parts = _parse_segments(version)
    major = parts[0] if parts else 0
    minor = parts[1] if len(parts) > 1 else 0
    return major, minor


def candidate_distance(current: str, candidate: str) -> str:
    """Mechanical distance. A known prerelease is ``prerelease``, not a patch."""
    kind = classify_version(candidate)
    if kind is None:
        return "other"
    if kind != "stable":
        return "prerelease"
    cur_major, cur_minor = _major_minor(current)
    cand_major, cand_minor = _major_minor(candidate)
    if cand_major != cur_major:
        return "major"
    if cand_minor != cur_minor:
        return "minor"
    return "patch"


def _display_rank(version: str) -> int:
    rank = _release_alias_rank(version)
    return 4 if rank is None else rank


def _prefer_bare(chosen: Optional[str], challenger: str) -> str:
    """Keep the newer version. Equal aliases prefer bare, then release, final, ga."""
    if chosen is None or compare_versions(challenger, chosen) > 0:
        return challenger
    if (
        compare_versions(challenger, chosen) == 0
        and _display_rank(challenger) < _display_rank(chosen)
    ):
        return challenger
    return chosen


def find_bare_stable(versions: List[str]) -> Optional[str]:
    """Newest bare stable. A datestamp, prerelease, or unknown qualifier is not it."""
    best: Optional[str] = None
    for version in versions:
        if classify_version(version) != "stable" or _is_datestamp(version):
            continue
        best = _prefer_bare(best, version)
    return best


def select_candidates(versions: List[str], current: str) -> List[Dict[str, Any]]:
    """Versions newer than ``current`` that the model may choose among.

    No row is recommended. Patch history inside one minor is omitted. A
    datestamp is omitted when any ordinary version is published.
    """
    has_ordinary = any(not _is_datestamp(version) for version in versions)
    pool = [
        version for version in versions
        if not (has_ordinary and _is_datestamp(version))
        and compare_versions(version, current) > 0
    ]
    cur_major, cur_minor = _major_minor(current)

    same_and_newer_minors: Dict[Tuple[int, int], str] = {}
    higher_majors: Dict[int, str] = {}
    for version in pool:
        if classify_version(version) != "stable":
            continue
        major, minor = _major_minor(version)
        if major == cur_major and minor >= cur_minor:
            same_and_newer_minors[(major, minor)] = _prefer_bare(
                same_and_newer_minors.get((major, minor)), version,
            )
        elif major > cur_major:
            higher_majors[major] = _prefer_bare(higher_majors.get(major), version)

    prereleases: Dict[Tuple[int, ...], str] = {}
    unknown_lines: Dict[str, str] = {}
    for version in pool:
        kind = classify_version(version)
        if kind is not None and kind != "stable":
            core = tuple(_parse_segments(version))
            prereleases[core] = _prefer_bare(prereleases.get(core), version)
        elif kind is None:
            line = version_line(version)
            unknown_lines[line] = _prefer_bare(unknown_lines.get(line), version)

    chosen: List[str] = []
    seen = set()
    for version in (
        list(same_and_newer_minors.values())
        + list(higher_majors.values())
        + list(prereleases.values())
        + list(unknown_lines.values())
    ):
        if version not in seen:
            seen.add(version)
            chosen.append(version)
    chosen.sort(key=functools.cmp_to_key(compare_versions))

    rows: List[Dict[str, Any]] = []
    for version in chosen:
        row: Dict[str, Any] = {
            "version": version,
            "line": version_line(version),
            "distance": candidate_distance(current, version),
        }
        stability = classify_version(version)
        if stability is not None:
            row["stability"] = stability
        rows.append(row)
    return rows


def find_latest_version_for_current(versions: List[str], current_version: str) -> Optional[str]:
    """Highest version newer-or-equal to current at acceptable stability, else None.

    Kept for callers that still want one version at least as stable as current.
    Compare and audit return ``select_candidates`` instead of this value.
    """
    current_rank = _stability_rank(current_version)
    for v in reversed(versions):
        if compare_versions(v, current_version) >= 0 and _stability_rank(v) >= current_rank:
            return v
    return None


def get_upgrade_type(current: str, latest: str) -> str:
    if compare_versions(latest, current) <= 0:
        return "none"
    cur = _parse_segments(current)
    lat = _parse_segments(latest)
    max_len = max(len(cur), len(lat))
    while len(cur) < max_len:
        cur.append(0)
    while len(lat) < max_len:
        lat.append(0)
    if lat[0] != cur[0]:
        return "major"
    if len(lat) > 1 and len(cur) > 1 and lat[1] != cur[1]:
        return "minor"
    if len(lat) > 2 and len(cur) > 2 and lat[2] != cur[2]:
        return "patch"
    return "patch"


# ---------------------------------------------------------------------------
# String distance & Solr query escaping
# ---------------------------------------------------------------------------

def _levenshtein(a: str, b: str) -> int:
    """Plain Levenshtein edit distance (insert/delete/substitute, each cost 1).

    NOT Damerau: an adjacent transposition is two substitutions, so
    ``_levenshtein("ab", "ba") == 2``. Iterative two-row DP, stdlib only.
    """
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cost = 0 if ca == cb else 1
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + cost))
        prev = cur
    return prev[-1]


def _similarity(a: str, b: str) -> float:
    """Normalized edit-distance similarity in [0, 1].

    ``1 - _levenshtein(a, b) / max(len(a), len(b), 1)``. Two empty strings score
    1.0 (the ``max(..., 1)`` keeps the divisor non-zero so 0/1 = 0). Levenshtein
    never exceeds the longer length, so the result needs no clamping.
    """
    return 1.0 - _levenshtein(a, b) / max(len(a), len(b), 1)


# Lucene/Solr query metacharacters; ``&&`` / ``||`` operators are handled by
# escaping each ``&`` / ``|``. Whitespace is escaped separately (below) so a
# bareword operator like ``OR`` cannot survive as a whitespace-delimited token.
_SOLR_SPECIAL = set('+-&|!(){}[]^"~*?:\\/')


def _solr_escape(token: str) -> str:
    """Backslash-escape Solr/Lucene query metacharacters and whitespace.

    A token passed straight into a Solr query could otherwise be parsed as query
    syntax (``*`` wildcard, ``:`` field separator, a bareword ``OR``). Each
    special char and each whitespace char is prefixed with a backslash, so the
    whole token is interpreted literally as a single term.
    """
    out = []
    for ch in token:
        if ch in _SOLR_SPECIAL or ch.isspace():
            out.append("\\")
        out.append(ch)
    return "".join(out)


# ---------------------------------------------------------------------------
# GitHub utilities
# ---------------------------------------------------------------------------

GITHUB_REPO_RE = re.compile(
    r"^(?:scm:[\w.-]+:)?(?:(?:https?|git|ssh)://)?(?:git@)?(?:www\.)?github\.com[/:]"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)(?=[/?#]|$)", re.IGNORECASE,
)


def _strip_xml_comments(xml: str) -> str:
    prev = None
    while prev != xml:
        prev = xml
        xml = re.sub(r"<!--[\s\S]*?-->", "", xml)
    return xml


def _project_urls(pom_xml: str) -> List[str]:
    """Only direct project SCM and home URLs can identify the source."""
    project = _maven_project_sections(pom_xml)
    scm = dict(_maven_children(project.get("scm", "")))
    links = [scm.get(key) for key in ("url", "connection", "developerConnection")]
    links.append(project.get("url"))
    return [url.strip() for url in links if url and url.strip()]


def extract_github_repo_from_pom(pom_xml: str) -> Optional[Dict[str, str]]:
    for url in _project_urls(pom_xml):
        match = GITHUB_REPO_RE.match(url)
        if match:
            owner, repo = match.groups()
            repo = repo.removesuffix(".git")
            if owner not in (".", "..") and repo not in ("", ".", ".."):
                return {"owner": owner, "repo": repo}
    return None


def extract_scm_url_from_pom(pom_xml: str) -> Optional[str]:
    for url in _project_urls(pom_xml):
        return re.sub(r"^scm:[a-z]+:", "", url, flags=re.IGNORECASE)
    return None


def extract_licenses_from_pom(pom_xml: str) -> List[Dict[str, Optional[str]]]:
    """Extract ``<licenses><license>`` entries from a POM (#300).

    Returns a list of ``{name, url}`` dicts. ``name`` comes from ``<name>``;
    ``url`` from ``<url>`` (either may be None when the tag is absent/empty).
    Entries with neither name nor url are skipped. Regex-only — no XML parser.
    """
    xml = _strip_xml_comments(pom_xml)
    block_m = re.search(r"<licenses>([\s\S]*?)</licenses>", xml)
    if not block_m:
        return []
    entries: List[Dict[str, Optional[str]]] = []
    for m in re.finditer(r"<license>([\s\S]*?)</license>", block_m.group(1)):
        block = m.group(1)
        name_m = re.search(r"<name>\s*(.*?)\s*</name>", block)
        url_m = re.search(r"<url>\s*(.*?)\s*</url>", block)
        name = name_m.group(1).strip() if name_m and name_m.group(1) else None
        url = url_m.group(1).strip() if url_m and url_m.group(1) else None
        if name or url:
            entries.append({"name": name, "url": url})
    return entries


# ---------------------------------------------------------------------------
# License intelligence (#300) — SPDX normalize, categorize, interpret
# ---------------------------------------------------------------------------

# Canonical SPDX id -> category. Static lookup only; no external license API.
_LICENSE_CATEGORY_BY_SPDX: Dict[str, str] = {
    # permissive
    "MIT": "permissive",
    "Apache-2.0": "permissive",
    "Apache-1.1": "permissive",
    "Apache-1.0": "permissive",
    "BSD-2-Clause": "permissive",
    "BSD-3-Clause": "permissive",
    "BSD-3-Clause-Clear": "permissive",
    "BSD-4-Clause": "permissive",
    "ISC": "permissive",
    "0BSD": "permissive",
    "Unlicense": "permissive",
    "WTFPL": "permissive",
    "CC0-1.0": "permissive",
    "PostgreSQL": "permissive",
    "Zlib": "permissive",
    "BSL-1.0": "permissive",
    "NCSA": "permissive",
    "X11": "permissive",
    "Python-2.0": "permissive",
    "PSF-2.0": "permissive",
    "AFL-2.1": "permissive",
    "AFL-3.0": "permissive",
    "Artistic-2.0": "permissive",
    "MS-PL": "permissive",
    "PHP-3.01": "permissive",
    # weak copyleft
    "LGPL-2.0": "weak-copyleft",
    "LGPL-2.0-only": "weak-copyleft",
    "LGPL-2.0-or-later": "weak-copyleft",
    "LGPL-2.1": "weak-copyleft",
    "LGPL-2.1-only": "weak-copyleft",
    "LGPL-2.1-or-later": "weak-copyleft",
    "LGPL-3.0": "weak-copyleft",
    "LGPL-3.0-only": "weak-copyleft",
    "LGPL-3.0-or-later": "weak-copyleft",
    "MPL-1.1": "weak-copyleft",
    "MPL-2.0": "weak-copyleft",
    "EPL-1.0": "weak-copyleft",
    "EPL-2.0": "weak-copyleft",
    "CDDL-1.0": "weak-copyleft",
    "CDDL-1.1": "weak-copyleft",
    "CPL-1.0": "weak-copyleft",
    "IPL-1.0": "weak-copyleft",
    # strong copyleft
    "GPL-2.0": "strong-copyleft",
    "GPL-2.0-only": "strong-copyleft",
    "GPL-2.0-or-later": "strong-copyleft",
    "GPL-3.0": "strong-copyleft",
    "GPL-3.0-only": "strong-copyleft",
    "GPL-3.0-or-later": "strong-copyleft",
    # network copyleft
    "AGPL-3.0": "network-copyleft",
    "AGPL-3.0-only": "network-copyleft",
    "AGPL-3.0-or-later": "network-copyleft",
    "EUPL-1.1": "network-copyleft",
    "EUPL-1.2": "network-copyleft",
}

_LICENSE_CATEGORY_NOTES: Dict[str, str] = {
    "permissive": (
        "Permissive open-source license: generally allows use, modification, "
        "and redistribution with attribution; no copyleft obligation on your code."
    ),
    "weak-copyleft": (
        "Weak copyleft: modifications to this library itself may need to stay "
        "under the same license; linking from proprietary code is usually allowed."
    ),
    "strong-copyleft": (
        "Strong copyleft: distributing a combined work that includes this "
        "library typically requires releasing that work under a compatible copyleft license."
    ),
    "network-copyleft": (
        "Network copyleft: providing the software as a network service can "
        "trigger source-disclosure obligations similar to strong copyleft."
    ),
    "proprietary": (
        "Declared license is not a recognized open-source SPDX id; treat as "
        "proprietary/custom and review the license text before adopting."
    ),
    "unknown": (
        "No license was declared in the POM or on the linked GitHub repository; "
        "do not assume redistributable rights."
    ),
}

# Lowercased POM/GitHub license name fragments -> canonical SPDX.
# Longer / more specific keys are matched first via sorted length.
_LICENSE_NAME_TO_SPDX: Dict[str, str] = {
    "apache license, version 2.0": "Apache-2.0",
    "apache license version 2.0": "Apache-2.0",
    "the apache software license, version 2.0": "Apache-2.0",
    "apache software license, version 2.0": "Apache-2.0",
    "apache software license - version 2.0": "Apache-2.0",
    "asl 2.0": "Apache-2.0",
    "apache-2.0": "Apache-2.0",
    "apache 2.0": "Apache-2.0",
    "apache 2": "Apache-2.0",
    "apache license 2.0": "Apache-2.0",
    "the apache license, version 2.0": "Apache-2.0",
    "apache license, version 1.1": "Apache-1.1",
    "mit license": "MIT",
    "the mit license": "MIT",
    "mit": "MIT",
    "bsd 2-clause license": "BSD-2-Clause",
    "bsd 2-clause \"simplified\" license": "BSD-2-Clause",
    "bsd-2-clause": "BSD-2-Clause",
    "simplified bsd license": "BSD-2-Clause",
    "bsd 3-clause license": "BSD-3-Clause",
    "bsd 3-clause \"new\" or \"revised\" license": "BSD-3-Clause",
    "the bsd 3-clause license": "BSD-3-Clause",
    "bsd-3-clause": "BSD-3-Clause",
    "new bsd license": "BSD-3-Clause",
    "revised bsd license": "BSD-3-Clause",
    "isc license": "ISC",
    "isc": "ISC",
    "unlicense": "Unlicense",
    "wtfpl": "WTFPL",
    "cc0 1.0 universal": "CC0-1.0",
    "cc0-1.0": "CC0-1.0",
    "mozilla public license version 2.0": "MPL-2.0",
    "mozilla public license 2.0": "MPL-2.0",
    "mpl 2.0": "MPL-2.0",
    "mpl-2.0": "MPL-2.0",
    "eclipse public license - v 2.0": "EPL-2.0",
    "eclipse public license - v 1.0": "EPL-1.0",
    "eclipse public license 2.0": "EPL-2.0",
    "eclipse public license 1.0": "EPL-1.0",
    "epl-2.0": "EPL-2.0",
    "epl-1.0": "EPL-1.0",
    "common development and distribution license (cddl) v1.0": "CDDL-1.0",
    "common development and distribution license 1.0": "CDDL-1.0",
    "cddl-1.0": "CDDL-1.0",
    "cddl 1.1": "CDDL-1.1",
    "cddl-1.1": "CDDL-1.1",
    "gnu lesser general public license, version 3": "LGPL-3.0-only",
    "gnu lesser general public license version 3": "LGPL-3.0-only",
    "gnu lesser general public license, version 2.1": "LGPL-2.1-only",
    "gnu lesser general public license version 2.1": "LGPL-2.1-only",
    "lgpl-3.0": "LGPL-3.0-only",
    "lgpl 3.0": "LGPL-3.0-only",
    "lgplv3": "LGPL-3.0-only",
    "lgpl-2.1": "LGPL-2.1-only",
    "lgpl 2.1": "LGPL-2.1-only",
    "lgplv2.1": "LGPL-2.1-only",
    "gnu general public license, version 3": "GPL-3.0-only",
    "gnu general public license version 3": "GPL-3.0-only",
    "gnu general public license, version 2": "GPL-2.0-only",
    "gnu general public license version 2": "GPL-2.0-only",
    "gpl-3.0": "GPL-3.0-only",
    "gpl 3.0": "GPL-3.0-only",
    "gplv3": "GPL-3.0-only",
    "gpl-2.0": "GPL-2.0-only",
    "gpl 2.0": "GPL-2.0-only",
    "gplv2": "GPL-2.0-only",
    "gnu affero general public license v3": "AGPL-3.0-only",
    "gnu affero general public license version 3": "AGPL-3.0-only",
    "agpl-3.0": "AGPL-3.0-only",
    "agpl 3.0": "AGPL-3.0-only",
    "agplv3": "AGPL-3.0-only",
    "european union public licence 1.2": "EUPL-1.2",
    "european union public license 1.2": "EUPL-1.2",
    "eupl-1.2": "EUPL-1.2",
    "eupl 1.2": "EUPL-1.2",
    "zlib license": "Zlib",
    "boost software license 1.0": "BSL-1.0",
    "bsl-1.0": "BSL-1.0",
}

_LICENSE_NAME_TO_SPDX_KEYS = sorted(_LICENSE_NAME_TO_SPDX.keys(), key=len, reverse=True)


def normalize_license_to_spdx(raw: Optional[str]) -> Optional[str]:
    """Map a POM/GitHub license string to a canonical SPDX id, or None."""
    if not raw:
        return None
    text = raw.strip()
    if not text or text.upper() in ("NOASSERTION", "NONE", "UNKNOWN", "SEE LICENSE", "SEE LICENSE IN LICENSE"):
        return None
    if text in _LICENSE_CATEGORY_BY_SPDX:
        return text
    # GitHub sometimes returns SPDX with "NOASSERTION"; already handled above.
    lower = re.sub(r"\s+", " ", text.lower())
    lower = lower.strip(" .;")
    if lower in _LICENSE_NAME_TO_SPDX:
        return _LICENSE_NAME_TO_SPDX[lower]
    for key in _LICENSE_NAME_TO_SPDX_KEYS:
        if key in lower:
            return _LICENSE_NAME_TO_SPDX[key]
    # Bare SPDX-looking token (e.g. already-canonical from GitHub).
    token = text.strip()
    if token in _LICENSE_CATEGORY_BY_SPDX:
        return token
    return None


def categorize_license(spdx_id: Optional[str], raw_name: Optional[str] = None) -> str:
    """Return license category for an SPDX id / raw name (#300)."""
    if spdx_id and spdx_id in _LICENSE_CATEGORY_BY_SPDX:
        return _LICENSE_CATEGORY_BY_SPDX[spdx_id]
    if spdx_id or (raw_name and raw_name.strip()):
        return "proprietary"
    return "unknown"


def license_category_notes(category: str) -> str:
    return _LICENSE_CATEGORY_NOTES.get(category, _LICENSE_CATEGORY_NOTES["unknown"])


def _license_result(
    group_id: str,
    artifact_id: str,
    version: Optional[str],
    spdx_id: Optional[str],
    name: Optional[str],
    url: Optional[str],
    category: str,
    source: Optional[str],
    error: Optional[str] = None,
) -> Dict[str, Any]:
    out: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "spdxId": spdx_id,
        "name": name,
        "url": url,
        "category": category,
        "notes": license_category_notes(category),
        "source": source,
    }
    if version is not None:
        out["version"] = version
    if error is not None:
        out["error"] = error
    return out


def resolve_dependency_license(
    group_id: str,
    artifact_id: str,
    version: Optional[str],
    ctx: "ResolutionContext",
) -> Dict[str, Any]:
    """Resolve license intelligence for one GAV (#300).

    Reuses the health-tool path: metadata → POM licenses → optional GitHub
    ``license.spdx_id``. Category/notes come from static tables only.
    """
    resolved_version = version
    try:
        metadata = fetch_metadata(group_id, artifact_id, ctx)
        if not resolved_version:
            versions = metadata.get("versions") or []
            resolved_version = find_bare_stable(versions)
            if not resolved_version:
                result = _license_result(
                    group_id, artifact_id, None, None, None, None, "unknown", None,
                    error="No version found",
                )
                _attach_version_provenance(result, metadata, None)
                return result
    except Exception as e:
        return _license_result(
            group_id, artifact_id, version, None, None, None, "unknown", None,
            error=str(e),
        )

    pom_name: Optional[str] = None
    pom_url: Optional[str] = None
    pom_xml = _read_observed_pom(group_id, artifact_id, resolved_version, ctx) if resolved_version else None
    if pom_xml:
        pom_entries = extract_licenses_from_pom(pom_xml)
        if pom_entries:
            pom_name = pom_entries[0]["name"]
            pom_url = pom_entries[0]["url"]

    github_spdx: Optional[str] = None
    gh_repo = extract_github_repo_from_pom(pom_xml) if pom_xml else None
    if not gh_repo:
        guess = guess_github_repo(group_id, artifact_id)
        if guess:
            # Prefer a cheap existence check before fetching full repo metadata,
            # matching get_dependency_health's guess path cost profile.
            cached = gh_fetch_repo(guess["owner"], guess["repo"], deadline=ctx.tool_deadline)
            if cached:
                gh_repo = guess
                spdx = (cached.get("license") or {}).get("spdx_id")
                if spdx and spdx != "NOASSERTION":
                    github_spdx = spdx
    if gh_repo and github_spdx is None:
        repo_meta = gh_fetch_repo(gh_repo["owner"], gh_repo["repo"], deadline=ctx.tool_deadline)
        if repo_meta:
            spdx = (repo_meta.get("license") or {}).get("spdx_id")
            if spdx and spdx != "NOASSERTION":
                github_spdx = spdx

    # Prefer GitHub SPDX (already canonical) over POM name normalization.
    source: Optional[str] = None
    spdx_id: Optional[str] = None
    name: Optional[str] = pom_name
    url: Optional[str] = pom_url

    if github_spdx:
        spdx_id = normalize_license_to_spdx(github_spdx) or github_spdx
        source = "github"
        if not name:
            name = github_spdx
    elif pom_name:
        normalized = normalize_license_to_spdx(pom_name)
        if normalized:
            spdx_id = normalized
            source = "pom" if pom_name in _LICENSE_CATEGORY_BY_SPDX else "spdx-normalized"
        else:
            source = "pom"
    else:
        source = None

    category = categorize_license(spdx_id, name or github_spdx)
    result = _license_result(
        group_id, artifact_id, resolved_version, spdx_id, name, url, category, source,
    )
    ctx.attach_relocation(result)
    _attach_version_provenance(result, metadata, resolved_version, source_key="versionSource")
    return result


# ---------------------------------------------------------------------------
# Transitive license compliance (#289)
# ---------------------------------------------------------------------------

# Categories treated as risky under a permissive projectLicense posture.
# Overridable via ``disallow`` (SPDX ids and/or category names).
_DEFAULT_DISALLOW_FOR_PERMISSIVE = frozenset({
    "strong-copyleft",
    "network-copyleft",
    "proprietary",
})

# Known category tokens accepted in ``disallow`` (case-insensitive match).
_LICENSE_CATEGORY_TOKENS = frozenset({
    "permissive",
    "weak-copyleft",
    "strong-copyleft",
    "network-copyleft",
    "proprietary",
    "unknown",
})

_LICENSE_COMPLIANCE_NOTES = [
    (
        "License data comes from the artifact POM (name or URL, normalized "
        "to an SPDX id when the name is known), not from a full legal review "
        "of license text."
    ),
    (
        "Licenses are read from the same POM that supplied the graph node. "
        "A missing or empty license list is review, not a known-clean license."
    ),
    (
        "Graphs are resolved per root in isolation from published POMs — not a full "
        "Maven/Gradle project resolve (version ranges, profiles, and consumer "
        "dependencyManagement are not applied)."
    ),
    (
        "Verdicts are heuristic policy signals, not legal advice. Independently "
        "verify licenses before redistributing."
    ),
    (
        "A POM license name is normalized to a single SPDX id when it matches "
        "a known name; compound expressions and unrecognized names are review."
    ),
]


def _normalize_disallow_token(raw: str) -> str:
    """Normalize a disallow entry to a category name or canonical SPDX id."""
    text = (raw or "").strip()
    if not text:
        return ""
    lower = text.lower()
    if lower in _LICENSE_CATEGORY_TOKENS:
        return lower
    # Accept hyphen/underscore variants of category names.
    compact = lower.replace("_", "-")
    if compact in _LICENSE_CATEGORY_TOKENS:
        return compact
    spdx = normalize_license_to_spdx(text)
    return spdx or text


def resolve_license_policy(
    project_license: Optional[str] = None,
    disallow: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Build the effective disallow set for license compliance (#289).

    Default posture when ``projectLicense`` is permissive (or omitted with no
    custom ``disallow``): flag strong-copyleft, network-copyleft, and
    proprietary. Explicit ``disallow`` replaces the default set entirely.
    Unknown project licenses do not invent a default disallow list unless
    ``disallow`` is provided.
    """
    project_spdx = normalize_license_to_spdx(project_license) if project_license else None
    project_category = (
        categorize_license(project_spdx, project_license)
        if (project_spdx or project_license)
        else None
    )

    if disallow is not None:
        tokens = []
        seen = set()
        for item in disallow:
            tok = _normalize_disallow_token(str(item))
            if tok and tok not in seen:
                seen.add(tok)
                tokens.append(tok)
        source = "custom"
    elif project_category == "permissive" or (
        project_license is None and project_category is None
    ):
        # Omitted projectLicense → assume permissive posture (common OSS default
        # for this tool's audience). Explicit non-permissive projectLicense
        # without disallow → empty set (no invented policy).
        tokens = sorted(_DEFAULT_DISALLOW_FOR_PERMISSIVE)
        source = "default-permissive"
    else:
        tokens = []
        source = "none"

    return {
        "projectLicense": project_spdx or project_license,
        "projectCategory": project_category,
        "disallow": tokens,
        "policySource": source,
    }


def _is_spdx_expression(raw: str) -> bool:
    """True when ``raw`` looks like a compound SPDX expression, not a single id.

    deps.dev may return ``Apache-2.0 OR MIT``. Substring normalization would
    otherwise pick the first known id and falsely categorize as permissive.
    """
    upper = f" {raw.upper()} "
    return (
        " OR " in upper
        or " AND " in upper
        or " WITH " in upper
        or raw.strip().startswith("(")
    )


def _primary_license_from_depsdev(raw_licenses: List[str]) -> Dict[str, Any]:
    """Pick a primary SPDX/category from deps.dev license strings.

    Multi-license lists and SPDX expressions that are not a single known id
    degrade to category ``unknown`` with the raw expression preserved, so the
    compliance verdict becomes ``review`` rather than a false ``ok``.
    """
    if not raw_licenses:
        return {
            "spdxId": None,
            "name": None,
            "category": "unknown",
            "licenses": [],
        }
    # Prefer the first entry that is a single known SPDX id.
    for raw in raw_licenses:
        if raw.lower() == "non-standard":
            return {
                "spdxId": None,
                "name": raw,
                "category": "proprietary",
                "licenses": list(raw_licenses),
            }
        if _is_spdx_expression(raw):
            continue
        spdx = normalize_license_to_spdx(raw)
        if spdx and spdx in _LICENSE_CATEGORY_BY_SPDX and spdx == raw.strip():
            return {
                "spdxId": spdx,
                "name": spdx,
                "category": categorize_license(spdx, raw),
                "licenses": list(raw_licenses),
            }
        if spdx and spdx in _LICENSE_CATEGORY_BY_SPDX and not _is_spdx_expression(raw):
            # Exact table hit or simple alias (e.g. "MIT License") — not an expression.
            return {
                "spdxId": spdx,
                "name": raw if raw != spdx else spdx,
                "category": categorize_license(spdx, raw),
                "licenses": list(raw_licenses),
            }
    # Expression / unrecognized — keep raw, force review via unknown.
    primary = raw_licenses[0]
    return {
        "spdxId": None,
        "name": primary,
        "category": "unknown",
        "licenses": list(raw_licenses),
    }


def license_compliance_verdict(
    *,
    spdx_id: Optional[str],
    category: str,
    policy: Dict[str, Any],
    fetch_error: Optional[str] = None,
    missing_license: bool = False,
) -> Dict[str, str]:
    """Return ``{verdict, reason}`` for one node against the policy.

    - ``violation`` — category or SPDX id is in the disallow set.
    - ``review`` — missing/unknown license metadata, or fetch failure.
    - ``ok`` — known license not disallowed.
    """
    disallow = set(policy.get("disallow") or [])
    if fetch_error:
        return {
            "verdict": "review",
            "reason": f"license metadata unavailable: {fetch_error}",
        }
    if missing_license or category == "unknown" or not spdx_id:
        # Unknown / empty must never be a false ok (AC).
        if category in disallow or "unknown" in disallow:
            return {
                "verdict": "violation",
                "reason": f"disallowed category '{category}' (license unknown or undeclared)",
            }
        return {
            "verdict": "review",
            "reason": "no SPDX license declared; verify manually",
        }
    if category in disallow:
        return {
            "verdict": "violation",
            "reason": f"category '{category}' is disallowed by policy",
        }
    if spdx_id in disallow:
        return {
            "verdict": "violation",
            "reason": f"SPDX id '{spdx_id}' is disallowed by policy",
        }
    return {"verdict": "ok", "reason": "license allowed by policy"}


def check_license_compliance(
    dependencies: List[Dict[str, Any]],
    project_license: Optional[str] = None,
    disallow: Optional[List[str]] = None,
    ctx: Optional["ResolutionContext"] = None,
) -> Dict[str, Any]:
    """Aggregate transitive licenses and flag policy violations (#289).

    For each versioned root, fetches the POM graph, then reads licenses from
    the POM already attached to each node (capped). Marks ``viaTransitive``
    from ``relation`` (SELF/DIRECT → false, else true).

    #400/#402 concurrency note: the per-ROOT graph fetch below (bounded by
    MAX_LICENSE_COMPLIANCE_ROOTS, a pure independent call per root) IS
    parallelized. The per-NODE license/dedup walk (_ensure_license /
    _add_result, up to MAX_LICENSE_COMPLIANCE_NODES) deliberately stays
    SEQUENTIAL: its dedup is order-sensitive (`seen_result_keys`'s
    "first-seen wins for viaTransitive=false, upgrade in place otherwise"
    rule depends on processing roots/nodes in a fixed order) and its cache
    (`license_cache`) is mutated in lockstep with that walk — splitting fetch
    from decide to parallelize it safely would be a materially larger,
    higher-risk rewrite of this function's carefully-specified dedup
    semantics. Instead, TOOL_DEADLINE bounds the sequential node walk
    directly (see the `_now() >= deadline` checks below): a degenerate
    large-graph batch returns whatever was gathered so far with
    `partial: true` rather than blocking indefinitely — which is exactly what
    #402 asks for on this specific tool.
    """
    if ctx is None:
        ctx = build_resolution_context({})
    deadline = _now() + TOOL_DEADLINE
    deadline_hit = False
    policy = resolve_license_policy(project_license, disallow)
    roots = []
    for dep in dependencies or []:
        gid = dep.get("groupId")
        aid = dep.get("artifactId")
        ver = dep.get("version")
        if not gid or not aid or not ver:
            continue
        roots.append({"groupId": gid, "artifactId": aid, "version": ver})

    truncated_roots = len(roots) > MAX_LICENSE_COMPLIANCE_ROOTS
    roots = roots[:MAX_LICENSE_COMPLIANCE_ROOTS]

    # Dedup license rows across roots: g:a:v → license payload.
    license_cache: Dict[str, Dict[str, Any]] = {}
    results: List[Dict[str, Any]] = []
    seen_result_keys: set = set()
    errors: List[str] = []
    partial = False
    truncated_nodes = False
    nodes_fetched = 0
    capability: Optional[str] = None

    def _gav_key(g: str, a: str, v: str) -> str:
        return f"{g}:{a}:{v}"

    def _ensure_license(
        g: str,
        a: str,
        v: str,
        known: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        nonlocal nodes_fetched, truncated_nodes, partial, capability
        key = _gav_key(g, a, v)
        if key in license_cache:
            return license_cache[key]
        if nodes_fetched >= MAX_LICENSE_COMPLIANCE_NODES:
            truncated_nodes = True
            partial = True
            entry: Dict[str, Any] = {
                "ok": False,
                "licenses": [],
                "error": (
                    f"license fan-out capped at {MAX_LICENSE_COMPLIANCE_NODES}"
                ),
            }
            license_cache[key] = entry
            return entry
        nodes_fetched += 1
        # known is the license list already read with the graph POM. A node
        # without that key degrades here. This does not read the POM again.
        if known is not None:
            entry = dict(known)
        else:
            entry = {
                "ok": False,
                "licenses": [],
                "error": "POM licenses were not on the graph node",
            }
        if entry.get("capabilityUnavailable") and capability is None:
            capability = entry["capabilityUnavailable"]
        license_cache[key] = entry
        return entry

    def _add_result(
        g: str,
        a: str,
        v: str,
        *,
        via_transitive: bool,
        relation: str,
        root: Dict[str, str],
        known: Optional[Dict[str, Any]] = None,
    ) -> None:
        nonlocal partial
        key = _gav_key(g, a, v)
        # One row per unique GAV across all roots (first-seen wins for
        # viaTransitive=false — a direct hit beats a later transitive sighting).
        if key in seen_result_keys:
            # Upgrade viaTransitive False if we later see it as direct/self.
            if not via_transitive:
                for row in results:
                    if (
                        row["groupId"] == g
                        and row["artifactId"] == a
                        and row["version"] == v
                        and row.get("viaTransitive")
                    ):
                        row["viaTransitive"] = False
                        row["relation"] = relation or row.get("relation")
                        break
            return
        seen_result_keys.add(key)
        fetched = _ensure_license(g, a, v, known)
        primary = _primary_license_from_depsdev(fetched.get("licenses") or [])
        missing = not (fetched.get("licenses") or [])
        verdict_info = license_compliance_verdict(
            spdx_id=primary.get("spdxId"),
            category=primary.get("category") or "unknown",
            policy=policy,
            fetch_error=None if fetched.get("ok") else fetched.get("error"),
            missing_license=missing and fetched.get("ok", False),
        )
        if verdict_info["verdict"] != "ok":
            # review/violation are expected outcomes; do not mark partial solely
            # for policy hits. Partial is reserved for data/transport gaps.
            pass
        if not fetched.get("ok"):
            partial = True
        row: Dict[str, Any] = {
            "groupId": g,
            "artifactId": a,
            "version": v,
            "spdxId": primary.get("spdxId"),
            "license": primary.get("spdxId") or primary.get("name"),
            "licenses": primary.get("licenses") or [],
            "category": primary.get("category") or "unknown",
            "viaTransitive": via_transitive,
            "relation": relation or ("INDIRECT" if via_transitive else "DIRECT"),
            "verdict": verdict_info["verdict"],
            "reason": verdict_info["reason"],
            "root": {
                "groupId": root["groupId"],
                "artifactId": root["artifactId"],
                "version": root["version"],
            },
            "source": "pom",
        }
        if fetched.get("error"):
            row["error"] = fetched["error"]
        results.append(row)

    # #400: fetch every root's transitive graph in parallel first (pure,
    # independent per-root network calls; no shared state touched) — then
    # walk roots+nodes SEQUENTIALLY below in the ORIGINAL order, exactly as
    # before, so the dedup/upgrade-in-place logic in _add_result stays
    # deterministic regardless of which root's fetch actually completed
    # first.
    def _fetch_root_graph(root: Dict[str, str]) -> Dict[str, Any]:
        return resolve_pom_graph(
            root["groupId"], root["artifactId"], root["version"], ctx,
        )

    root_graphs, root_fetch_partial = _map_parallel(
        roots, _fetch_root_graph, max_workers=MAX_PARALLEL_FETCHES, deadline=deadline,
    )
    if root_fetch_partial:
        deadline_hit = True

    for root, fetched in zip(roots, root_graphs):
        # R2a fix: this loop must NEVER `break` out early on a deadline —
        # doing so silently drops every root from that point on (the exact
        # bug: the deadline check used to fire immediately after synthesizing
        # a cut-off root's placeholder, before that root's own review row was
        # ever added, then `break` skipped ALL subsequent roots too, since a
        # once-exceeded deadline never un-expires). Instead: once the
        # deadline is exceeded — whether THIS root's own graph fetch was cut
        # off (`fetched is None`) or time simply ran out by the time we
        # reached this iteration (a prior root's node walk used the rest of
        # the budget) — this root degrades to a cheap review row (no further
        # network calls) and the loop continues to the NEXT root exactly the
        # same way. Every root in `roots` therefore always reaches the
        # bottom of one iteration and gets exactly one row.
        deadline_cutoff = fetched is None or _now() >= deadline
        if deadline_cutoff:
            deadline_hit = True
        cap = fetched.get("capabilityUnavailable") if fetched is not None else None
        if cap and capability is None:
            capability = cap
        if deadline_cutoff:
            err = (fetched or {}).get("error") if fetched is not None else None
            fetched = {
                "ok": False,
                "error": err or f"skipped: exceeded the {TOOL_DEADLINE}s tool deadline",
            }

        if not fetched.get("ok"):
            partial = True
            err = fetched.get("error") or "POM graph unavailable"
            if len(errors) < MAX_DEPSDEV_ERRORS_REPORTED:
                errors.append(
                    f"{root['groupId']}:{root['artifactId']}:{root['version']}: {err}"
                )
            # Seed the license payload so the synthetic root row does not
            # fetch the POM a second time (and does not retry a dead network).
            known_root: Dict[str, Any] = {
                "ok": False,
                "licenses": [],
                "error": err,
            }
            if cap:
                known_root["capabilityUnavailable"] = cap
            _add_result(
                root["groupId"],
                root["artifactId"],
                root["version"],
                via_transitive=False,
                relation="SELF",
                root=root,
                known=known_root,
            )
            # Force review on the synthetic root row when graph fetch failed.
            for row in results:
                if (
                    row["groupId"] == root["groupId"]
                    and row["artifactId"] == root["artifactId"]
                    and row["version"] == root["version"]
                ):
                    if row["verdict"] == "ok":
                        row["verdict"] = "review"
                        row["reason"] = f"transitive graph unavailable: {err}"
                    break
            continue

        if fetched.get("truncated") or fetched.get("partial"):
            partial = True

        for node in fetched.get("nodes") or []:
            if _now() >= deadline:
                # #402: bound the sequential per-node dedup/license-fetch
                # walk — see the concurrency note in this function's
                # docstring for why this loop stays sequential rather than
                # joining the #400 executor. Breaks only the NODE loop for
                # THIS root (nodes already added stay); the OUTER root loop
                # continues naturally to the next root, which will see
                # `deadline_cutoff=True` at the top of its own iteration and
                # degrade to a review row instead of attempting its nodes.
                deadline_hit = True
                break
            g = node.get("groupId") or ""
            a = node.get("artifactId") or ""
            v = node.get("version") or ""
            if not g or not a or not v:
                continue
            relation = (node.get("relation") or "").upper()
            via = relation not in ("SELF", "DIRECT", "")
            # Empty relation on the first node is typically SELF; treat unknown
            # non-empty as transitive to avoid under-flagging.
            if relation == "":
                via = False
            known_node: Optional[Dict[str, Any]] = None
            if "pomLicenses" in node:
                node_errors = [err for err in (node.get("errors") or []) if err]
                known_node = {
                    "ok": not node_errors,
                    "licenses": list(node.get("pomLicenses") or []),
                }
                if node_errors:
                    known_node["error"] = str(node_errors[0])
            _add_result(
                g, a, v,
                via_transitive=via,
                relation=relation or "DIRECT",
                root=root,
                known=known_node,
            )

    by_verdict = {"ok": 0, "review": 0, "violation": 0}
    by_category: Dict[str, int] = {}
    for row in results:
        v = row.get("verdict") or "review"
        by_verdict[v] = by_verdict.get(v, 0) + 1
        cat = row.get("category") or "unknown"
        by_category[cat] = by_category.get(cat, 0) + 1

    notes = list(_LICENSE_COMPLIANCE_NOTES)
    if truncated_roots:
        partial = True
        notes.append(
            f"Roots truncated to {MAX_LICENSE_COMPLIANCE_ROOTS} "
            f"(MAX_LICENSE_COMPLIANCE_ROOTS); results are partial."
        )
    if truncated_nodes:
        notes.append(
            f"License lookups capped at {MAX_LICENSE_COMPLIANCE_NODES} "
            f"(MAX_LICENSE_COMPLIANCE_NODES); results are partial."
        )
    if deadline_hit:
        partial = True
        notes.append(_tool_deadline_note())

    out: Dict[str, Any] = {
        "policy": policy,
        "summary": {
            "total": len(results),
            "byVerdict": by_verdict,
            "byCategory": by_category,
            "violationCount": by_verdict.get("violation", 0),
            "reviewCount": by_verdict.get("review", 0),
        },
        "results": results,
        "partial": partial,
        "notes": notes,
    }
    if errors:
        out["errors"] = errors
    for row in results:
        ctx.attach_relocation(row)
        ctx.attach_relocation(row["root"])
    ctx.attach_related_relocations(out, exclude={_gav_tuple(row) for row in results})
    return _with_capability(out, capability)


def extract_relocation_from_pom(
    pom_xml: str, group_id: str, artifact_id: str, version: str
) -> Optional[Dict[str, str]]:
    """Extract Maven artifact relocation (`<distributionManagement><relocation>`)
    from a POM (#284). Returns None when there is no `<relocation>` block.

    Per Maven's relocation spec, any of groupId/artifactId/version absent
    inside `<relocation>` means "unchanged from the original coordinate" for
    that field — e.g. a relocation POM specifying only a new `<artifactId>`
    means the groupId/version carry over. The missing fields are filled in
    from the original coordinate here so callers get a complete, directly-usable
    coordinate rather than a partial one they would have to merge themselves.

    The `<relocation>` search is scoped to inside `<distributionManagement>`
    only — Maven Shade Plugin's `<configuration><relocations><relocation>`
    (package relocation for shading, an unrelated concept) also uses the
    `<relocation>` tag, so an unscoped search would false-positive on a POM
    that shades dependencies but never relocates its own coordinates."""
    if "<relocation" not in pom_xml:
        return None
    sections = _maven_project_sections(pom_xml)
    distribution = sections.get("distributionManagement")
    if not distribution:
        return None
    block = dict(_maven_children(distribution)).get("relocation")
    if block is None:
        return None
    fields = dict(_maven_children(block))
    original = {"groupId": group_id, "artifactId": artifact_id, "version": version}
    # Interpolate this POM's direct properties only. A plugin, inactive
    # profile, environment variable or another project cannot supply them.
    props = {key: val.strip() for key, val in _maven_children(sections.get("properties", ""))}
    for key, val in original.items():
        for prefix in ("", "project.", "pom."):
            props[prefix + key] = val
    target = {}
    for key, default in original.items():
        explicit = fields.get(key, "").strip()
        resolved = _interpolate_pom_props(explicit, props)
        # Keep unresolved expressions visible, without partially expanding
        # cyclic ones or silently substituting another coordinate.
        target[key] = resolved if resolved and "${" not in resolved else explicit or default
    return target


def _gradle_plugin_marker_plugin_id(group_id: str, artifact_id: str) -> Optional[str]:
    """Returns the plugin id if (group_id, artifact_id) is a Gradle plugin marker
    coordinate (`{pluginId}:{pluginId}.gradle.plugin`), else None. Stricter than the
    `.gradle.plugin`-suffix-only check used for repo-scope routing (_repos_for) —
    that check stays suffix-only by design (see AGENTS.md); this one additionally
    requires group_id == pluginId, which is the actual marker shape, since it
    drives POM-dependency resolution, not just repo routing."""
    suffix = ".gradle.plugin"
    if not artifact_id.endswith(suffix):
        return None
    plugin_id = artifact_id[: -len(suffix)]
    if not plugin_id or group_id != plugin_id:
        return None
    return plugin_id


def resolve_plugin_marker_implementation(
    group_id: str, artifact_id: str, version: Optional[str], ctx: "ResolutionContext"
) -> Optional[Dict[str, str]]:
    """Return the one concrete implementation GAV named by a marker POM.

    Ignore managed, profile and build dependencies. An ambiguous declaration,
    missing POM or unresolved version leaves implementation facts unknown.
    """
    if not version or not _gradle_plugin_marker_plugin_id(group_id, artifact_id):
        return None
    try:
        if ctx.tool_deadline is not None:
            remaining = ctx.tool_deadline - _now()
            if remaining <= 0:
                return None
            pom = _read_observed_pom(group_id, artifact_id, version, ctx, deadline_monotonic=time.monotonic() + remaining)
        else:
            pom = _read_observed_pom(group_id, artifact_id, version, ctx)
    except Exception:
        return None
    if not pom:
        return None
    sections = _published_pom_sections(pom, group_id, artifact_id, version)
    if sections is None:
        return None
    deps = _maven_children(sections.get("dependencies", ""))
    if len(deps) != 1 or deps[0][0] != "dependency":
        return None
    children = _maven_children(deps[0][1])
    fields = dict(children)
    if len(fields) != len(children):
        return None
    props = _published_pom_properties(sections, group_id, artifact_id, version)

    def field(name: str, default: str = "") -> str:
        return _interpolate_pom_props(fields.get(name, default).strip(), props) or ""

    group, artifact, pin = field("groupId"), field("artifactId"), field("version")
    if (
        field("scope", "compile") not in _POM_KEPT_SCOPES
        or field("optional", "false").lower() != "false"
        or not _UPGRADE_GA_RE.fullmatch(group) or not _UPGRADE_GA_RE.fullmatch(artifact)
        or not _UPGRADE_VERSION_RE.fullmatch(pin) or pin.endswith("+")
        or pin.upper() in ("LATEST", "RELEASE")
        or not _pom_coordinate_local_safe(group, artifact, pin)
        or _gradle_plugin_marker_plugin_id(group, artifact)
    ):
        return None
    return {"groupId": group, "artifactId": artifact, "version": pin}


_MARKER_UNRESOLVED = "plugin_marker_unresolved"


def _resolve_plugin_markers(
    deps: List[Dict], ctx: Optional["ResolutionContext"], deadline: Optional[float],
) -> Dict[Tuple[str, str, str], Optional[Dict[str, str]]]:
    """Resolve each distinct marker once. Missing keys are ordinary libraries."""
    pins = list(dict.fromkeys(
        (dep["groupId"], dep["artifactId"], dep["version"])
        for dep in deps if _gradle_plugin_marker_plugin_id(dep["groupId"], dep["artifactId"])
    ))
    if not pins or ctx is None:
        return dict.fromkeys(pins)

    def resolve(key: Tuple[str, str, str]) -> Optional[Dict[str, str]]:
        return resolve_plugin_marker_implementation(*key, ctx)

    resolved, _ = _map_parallel(pins, resolve, deadline=deadline)
    return dict(zip(pins, resolved))


def _query_osv_dependencies(
    deps: List[Dict], ctx: Optional["ResolutionContext"], deadline: Optional[float],
) -> List[Dict]:
    """Query libraries and resolved implementations, retaining each caller's identity."""
    markers = _resolve_plugin_markers(deps, ctx, deadline)
    queries: List[Dict] = []
    rows: List[Dict] = []
    for dep in deps:
        key = dep["groupId"], dep["artifactId"], dep["version"]
        implementation = markers.get(key)
        if implementation:
            queries.append(implementation)
            rows.append({**dep, "resolvedImplementation": implementation, "implementationStatus": "resolved"})
        elif key in markers:
            expired = deadline is not None and _now() >= deadline
            rows.append({
                **dep, "vulnerabilities": [], "implementationStatus": "unknown",
                "capabilityUnavailable": "deadline" if expired else _MARKER_UNRESOLVED,
            })
        else:
            queries.append(dep)
            rows.append({})
    if not queries:
        return rows
    if deadline is not None and _now() >= deadline:
        answers = [{**dep, "vulnerabilities": [], "capabilityUnavailable": "deadline"} for dep in queries]
    else:
        answers = query_osv_batch(queries, deadline)
    results = iter(answers)
    return [row if row.get("capabilityUnavailable") else {**next(results), **row} for row in rows]


def guess_github_repo(group_id: str, artifact_id: str) -> Optional[Dict[str, str]]:
    for prefix in ("com.github.", "io.github."):
        if group_id.startswith(prefix) and len(group_id) > len(prefix):
            rest = group_id[len(prefix):]
            owner = rest.split(".")[0]
            return {"owner": owner, "repo": artifact_id}
    return None


def scm_host(url: str) -> str:
    if not url:
        return "other"
    scp_m = re.match(r"^[^/@]+@([^:/]+):", url)
    if scp_m:
        host = scp_m.group(1).lower()
    else:
        m = re.match(r"https?://([^/]+)", url)
        host = m.group(1).lower() if m else ""
    if host in ("github.com",) or host.endswith(".github.com"):
        return "github"
    if host in ("gitlab.com",) or host.endswith(".gitlab.com"):
        return "gitlab"
    if host in ("bitbucket.org",) or host.endswith(".bitbucket.org"):
        return "bitbucket"
    return "other"


def _gh_get(
    path: str, *, on_failure: Optional[Callable[[Optional[int]], None]] = None,
    deadline: Optional[float] = None,
) -> Optional[Any]:
    if _external_capability("github"):
        return None
    if not path.startswith("/"):
        path = "/" + path
    url = f"{_github_api_base()}{path}"
    status = None
    try:
        timeout, bound = _external_request_limits(deadline)
        if timeout <= 0:
            return None
        status, body = http_get(
            url, _github_headers(), timeout=timeout, deadline_monotonic=bound,
        )
        if status == 200:
            data = json.loads(body)
            if data is not None:
                return data
    except Exception:
        pass  # Never copy a token or exception text into provider diagnostics.
    if on_failure and status != 404:
        on_failure(status)
    return None


def gh_repo_exists(
    owner: str, repo: str, *, on_failure: Optional[Callable[[Optional[int]], None]] = None,
) -> bool:
    if _external_capability("github"):
        return False
    url = f"{_github_api_base()}/repos/{owner}/{repo}"
    try:
        status, _ = http_get(
            url, _github_headers(), timeout=HTTP_TIMEOUT_EXTERNAL
        )
    except Exception:
        if on_failure:
            on_failure(None)
        return False
    if on_failure and status not in (200, 404):
        on_failure(status)
    return status == 200


def gh_fetch_repo(owner: str, repo: str, *, deadline: Optional[float] = None) -> Optional[Dict]:
    return _gh_get(f"/repos/{owner}/{repo}", deadline=deadline)


def gh_fetch_releases(owner: str, repo: str) -> List[Dict]:
    data = _gh_get(f"/repos/{owner}/{repo}/releases?per_page=100")
    return data if isinstance(data, list) else []


def gh_fetch_user(login: str) -> Optional[Dict]:
    return _gh_get(f"/users/{login}")


def gh_fetch_issue_stats(owner: str, repo: str) -> Optional[Dict]:
    def search_count(state: str) -> Optional[int]:
        q = urllib.parse.quote(f"repo:{owner}/{repo} type:issue state:{state}")
        data = _gh_get(f"/search/issues?q={q}&per_page=1")
        if data and isinstance(data.get("total_count"), int):
            return data["total_count"]
        return None

    def median_days_to_close() -> Optional[int]:
        q = urllib.parse.quote(f"repo:{owner}/{repo} type:issue state:closed")
        data = _gh_get(f"/search/issues?q={q}&sort=updated&order=desc&per_page=30")
        if not data or not isinstance(data.get("items"), list):
            return None
        durations = []
        for item in data["items"]:
            ca = item.get("created_at")
            cl = item.get("closed_at")
            if ca and cl:
                try:
                    t_created = _parse_iso(ca)
                    t_closed = _parse_iso(cl)
                    diff = (t_closed - t_created).total_seconds()
                    if diff >= 0:
                        durations.append(diff)
                except Exception:
                    pass  # Skip malformed date strings in issue timeline
        if not durations:
            return None
        durations.sort()
        mid = len(durations) // 2
        if len(durations) % 2 == 1:
            median_sec = durations[mid]
        else:
            median_sec = (durations[mid - 1] + durations[mid]) / 2
        return round(median_sec / 86400)

    open_count = search_count("open")
    closed_count = search_count("closed")
    if open_count is None and closed_count is None:
        return None
    total = (open_count or 0) + (closed_count or 0)
    close_ratio = (closed_count / total) if (open_count is not None and closed_count is not None and total > 0) else None
    median_days = median_days_to_close()
    return {
        "open": open_count,
        "closed": closed_count,
        "closeRatio": close_ratio,
        "medianDaysToClose": median_days,
    }


def _parse_iso(s: str):
    import datetime
    # Handle Z suffix
    s = s.replace("Z", "+00:00")
    try:
        return datetime.datetime.fromisoformat(s)
    except Exception:
        # Fallback for Python 3.6 which doesn't support +00:00 in fromisoformat
        return datetime.datetime.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")


def _months_since(iso: Optional[str]) -> Optional[int]:
    if not iso:
        return None
    try:
        import datetime
        dt = _parse_iso(iso)
        # datetime.utcnow() is deprecated on Python 3.12+; now(timezone.utc) is the
        # replacement. tzinfo is stripped so `now` stays offset-naive: `dt` is forced
        # naive just below, and subtracting a naive from an aware datetime raises
        # TypeError. The wall-clock UTC value is identical to the old utcnow(), so the
        # months delta is unchanged.
        now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
        # Make both offset-naive for comparison
        if hasattr(dt, 'utcoffset') and dt.utcoffset() is not None:
            dt = dt.replace(tzinfo=None)
        delta = now - dt
        return int(delta.days / 30)
    except Exception:
        return None


def _summarize_releases(releases: List[Dict]) -> Dict:
    times = []
    for r in releases:
        if r.get("draft") or r.get("prerelease"):
            continue
        pub = r.get("published_at")
        if not pub:
            continue
        try:
            dt = _parse_iso(pub)
            times.append((dt, pub))
        except Exception:
            pass  # Skip releases with unparseable published_at dates
    times.sort(key=lambda x: x[0], reverse=True)
    count = len(times)
    if count == 0:
        return {"last": None, "cadenceDays": None, "count": 0}
    last = times[0][1]
    if count < 2:
        return {"last": last, "cadenceDays": None, "count": count}
    gaps = []
    for i in range(len(times) - 1):
        diff = (times[i][0] - times[i + 1][0]).total_seconds()
        gaps.append(diff)
    gaps.sort()
    mid = len(gaps) // 2
    if len(gaps) % 2 == 1:
        median_sec = gaps[mid]
    else:
        median_sec = (gaps[mid - 1] + gaps[mid]) / 2
    return {"last": last, "cadenceDays": round(median_sec / 86400), "count": count}


def _changelog_failure(
    errors: Optional[List[Dict[str, Any]]], provider: str,
    status: Optional[int] = None, *, reason: Optional[str] = None,
) -> None:
    """Keep provider failures distinct from empty responses and definitive 404s."""
    if errors is None or status == 404:
        return
    if not reason:
        if status is None:
            reason = "unreachable"
        else:
            reason = "invalidResponse" if status == 200 else "http"
    error: Dict[str, Any] = {"provider": provider, "reason": reason}
    if status is not None:
        error["status"] = status
    if error not in errors:
        errors.append(error)


def discover_github_repo(
    group_id: str, artifact_id: str, version: str, ctx: "ResolutionContext",
    *, errors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict[str, str]]:
    """Try POM SCM, then guess from groupId. Returns {owner, repo} or None."""
    pom = fetch_pom(
        group_id, artifact_id, version, ctx,
        on_failure=lambda code: _changelog_failure(errors, "pom", code),
    )
    if pom is not None:
        if _published_pom_sections(pom, group_id, artifact_id, version) is None:
            _changelog_failure(errors, "pom", 200)
            return None
        ctx.observe_pom(group_id, artifact_id, version, pom)
        r = extract_github_repo_from_pom(pom)
        if r:
            return r
    guess = guess_github_repo(group_id, artifact_id)
    if guess and gh_repo_exists(
        guess["owner"], guess["repo"],
        on_failure=lambda code: _changelog_failure(errors, "github-repository", code),
    ):
        return guess
    return None


# ---------------------------------------------------------------------------
# Changelog providers for get_dependency_changes (#308)
# Order: AndroidX docs → AGP docs → GitHub releases (mirrors retired TS resolver).
# ---------------------------------------------------------------------------

AGP_GROUP_ID = "com.android.tools.build"
AGP_RELEASES_BASE = "https://developer.android.com/build/releases"
ANDROIDX_RELEASES_BASE = "https://developer.android.com/jetpack/androidx/releases"
# Release-notes HTML pages change infrequently; match the retired TS 7-day TTL.
TTL_CHANGELOG_HTML = TTL_POM


def _agp_releases_base() -> str:
    return f"{_android_docs_base()}/build/releases"


def _androidx_releases_base() -> str:
    return f"{_android_docs_base()}/jetpack/androidx/releases"

_AGP_HEADING_RE = re.compile(
    r'<h3\b[^>]*\s+data-text="Android Gradle plugin ([\d][^\s"]*)"[^>]*>(?:(?!<h[123]\b).)*?</h3>',
    re.IGNORECASE | re.DOTALL,
)
_ANDROIDX_VERSION_HEADING_RE = re.compile(
    r"<h[23][^>]*>\s*Version\s+([\d][^\s<]*)\s*</h[23]>",
    re.IGNORECASE,
)


def html_to_text(html: str) -> str:
    """Minimal HTML→text for Android docs release notes (stdlib only, #308).

    Mirrors the retired TS ``html/to-text``: list/br/p formatting, iterative tag
    strip (handles smuggled nested tags), then a small entity unescape set.
    """
    formatted = re.sub(r"<li[^>]*>", "- ", html, flags=re.IGNORECASE)
    formatted = re.sub(r"</li>", "\n", formatted, flags=re.IGNORECASE)
    formatted = re.sub(r"<br\s*/?>", "\n", formatted, flags=re.IGNORECASE)
    formatted = re.sub(r"</p>", "\n\n", formatted, flags=re.IGNORECASE)
    # Loop so forms like ``<<script>script>`` lose the outer tag first and the
    # inner tag becomes visible to the next pass (same as the TS stripTags loop).
    result = formatted
    while True:
        prev = result
        result = re.sub(r"<[^>]*>", "", result)
        if result == prev:
            break
    result = (
        result.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", '"')
        .replace("&#39;", "'")
        .replace("&amp;", "&")
    )
    result = re.sub(r"\n{3,}", "\n\n", result)
    return result.strip()


def is_agp_artifact(group_id: str) -> bool:
    return group_id == AGP_GROUP_ID


def _agp_major_minor(version: str) -> Tuple[str, str]:
    parts = version.split(".")
    major = parts[0] if parts else ""
    minor = parts[1] if len(parts) > 1 else "0"
    return major, minor


def get_agp_releases_url(version: str) -> str:
    major, minor = _agp_major_minor(version)
    return f"{_agp_releases_base()}/agp-{major}-{minor}-0-release-notes"


def get_agp_version_url(version: str) -> str:
    return f"{get_agp_releases_url(version)}#fixed-issues-agp-{version}"


_DOCS_SECTION_END = re.compile(r"<(?:h[123]|footer|nav|/article|/main)\b", re.IGNORECASE)


def _documented_versions(html: str, heading: re.Pattern) -> Dict[str, str]:
    """Ignore navigation, heading text and unrelated sections after the notes."""
    sections: Dict[str, str] = {}
    for match in heading.finditer(html):
        end = _DOCS_SECTION_END.search(html, match.end())
        fragment = html[match.end():end.start() if end else len(html)]
        fragment = re.sub(r"<!--.*?-->|<(script|style)\b[^>]*>.*?</\1>", "", fragment,
                          flags=re.DOTALL | re.IGNORECASE)
        body = html_to_text(fragment)
        if body:
            sections[match.group(1)] = body
    return sections


def parse_agp_release_notes(html: str) -> Dict[str, str]:
    return _documented_versions(html, _AGP_HEADING_RE)


def is_androidx_artifact(group_id: str) -> bool:
    return group_id.startswith("androidx.")


def get_androidx_slug(group_id: str) -> str:
    return group_id[len("androidx.") :].replace(".", "-")


def get_androidx_releases_url(group_id: str) -> str:
    return f"{_androidx_releases_base()}/{get_androidx_slug(group_id)}"


def get_androidx_version_url(group_id: str, version: str) -> str:
    return f"{get_androidx_releases_url(group_id)}#{version}"


def parse_androidx_release_notes(html: str) -> Dict[str, str]:
    return _documented_versions(html, _ANDROIDX_VERSION_HEADING_RE)


def _filter_version_range(versions: List[str], from_v: str, to_v: str) -> List[str]:
    """Return versions between from_v (exclusive) and to_v (inclusive)."""
    result = []
    for v in versions:
        gt_from = compare_versions(v, from_v) > 0
        le_to = compare_versions(v, to_v) <= 0
        if gt_from and le_to:
            result.append(v)
    return result


def _changelog_entries_from_sections(
    sections: Dict[str, str], provider: str, version_url_fn: Callable[[str], str],
) -> Dict[str, Dict]:
    return {
        version: {
            "provider": provider,
            "body": body,
            "releaseUrl": _strip_userinfo(version_url_fn(version)),
        }
        for version, body in sections.items() if body.strip()
    }


def _fetch_documented_changes(
    provider: str, url: str, parser: Callable[[str], Dict[str, str]],
    version_url_fn: Callable[[str], str], errors: Optional[List[Dict[str, Any]]],
) -> Optional[Dict]:
    capability = _external_capability("android_docs")
    if capability:
        _changelog_failure(errors, provider, reason=capability)
        return None
    try:
        status, body = http_get_cached(url, TTL_CHANGELOG_HTML, timeout=HTTP_TIMEOUT_EXTERNAL)
    except Exception:
        _changelog_failure(errors, provider)
        return None
    if status != 200:
        _changelog_failure(errors, provider, status)
        return None
    try:
        sections = parser(body.decode("utf-8", errors="replace"))
    except Exception:
        _changelog_failure(errors, provider, status)
        return None
    if not sections:
        return None
    return {
        "repositoryUrl": _strip_userinfo(url),
        "entries": _changelog_entries_from_sections(sections, provider, version_url_fn),
    }


def _fetch_agp_changelog(
    to_version: str, *, errors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict]:
    return _fetch_documented_changes(
        "agp", get_agp_releases_url(to_version), parse_agp_release_notes,
        get_agp_version_url, errors,
    )


def _fetch_androidx_changelog(
    group_id: str, *, errors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict]:
    return _fetch_documented_changes(
        "androidx", get_androidx_releases_url(group_id), parse_androidx_release_notes,
        lambda version: get_androidx_version_url(group_id, version), errors,
    )


_CHANGELOG_HEADING_RE = re.compile(r"^ {0,3}(#{1,6})[ \t]+(.*)$")
_CHANGELOG_VERSION_RE = re.compile(
    r"^\[?[vV]?(\d+\.\d[0-9A-Za-z._+-]*)\]?(?=$|[\s(:])"
)
_CHANGELOG_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")


def _parse_changelog_markdown(text: str) -> Dict[str, str]:
    """Collect exact version sections, preserving their nested subsections.

    An unrelated heading at the same or higher level ends the section too.
    A heading inside a fenced example never supplies version evidence.
    """
    sections: Dict[str, str] = {}
    fence = ""
    version = ""
    depth = 0
    lines: List[str] = []

    def store_section() -> None:
        body = "".join(lines).strip()
        if version and body:
            sections[version] = body
        lines.clear()

    for line in text.splitlines(keepends=True):
        delimiter = _CHANGELOG_FENCE_RE.match(line)
        if delimiter:
            if not fence:
                fence = delimiter[1]
            elif delimiter[1].startswith(fence) and not line[delimiter.end():].strip():
                fence = ""
        heading = None if fence else _CHANGELOG_HEADING_RE.match(line)
        if heading:
            marker = _CHANGELOG_VERSION_RE.match(heading[2])
            if marker or len(heading[1]) <= depth:
                store_section()
                version = marker[1] if marker else ""
                depth = len(heading[1])
                continue
        if version:
            lines.append(line)
    store_section()
    return sections


def _changelog_link(value: Any, fallback: str) -> str:
    """Expose a readable source URL without userinfo or signed query params."""
    if not isinstance(value, str) or _url_scheme(value) not in ("http", "https") or not _url_host(value):
        return fallback
    return _strip_userinfo(urllib.parse.urlsplit(value)._replace(query="").geturl())


def _fetch_github_changelog_file(
    owner: str, repo: str, *, errors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict]:
    """Read CHANGELOG.md from the default branch. Never guess a branch name."""
    meta = _gh_get(
        f"/repos/{owner}/{repo}",
        on_failure=lambda code: _changelog_failure(errors, "github-repository", code),
    )
    branch = meta.get("default_branch") if isinstance(meta, dict) else None
    if meta is not None and (not isinstance(meta, dict) or (branch is not None and not isinstance(branch, str))):
        _changelog_failure(errors, "github-repository", 200)
        branch = None
    # Without a ref the contents API selects the default branch itself.
    ref = urllib.parse.urlencode({"ref": branch}) if branch else ""
    path = f"/repos/{owner}/{repo}/contents/CHANGELOG.md"
    provider = "github-changelog"
    data = _gh_get(
        f"{path}?{ref}" if ref else path,
        on_failure=lambda code: _changelog_failure(errors, provider, code),
    )
    if data is None:
        return None
    raw = data.get("content") if isinstance(data, dict) else None
    if not isinstance(raw, str) or data.get("encoding") not in (None, "base64", "utf-8"):
        _changelog_failure(errors, provider, 200)
        return None
    text = raw
    if data.get("encoding") == "base64":
        try:
            text = base64.b64decode("".join(raw.split()), validate=True).decode("utf-8")
        except ValueError:
            _changelog_failure(errors, provider, 200)
            return None
    sections = _parse_changelog_markdown(text)
    if not sections:
        return None
    repo_url = f"https://github.com/{owner}/{repo}"
    file_url = _changelog_link(
        data.get("html_url"), f"{repo_url}/blob/{branch or 'HEAD'}/CHANGELOG.md",
    )
    return {
        "repositoryUrl": repo_url,
        "changelogUrl": file_url,
        "entries": _changelog_entries_from_sections(sections, provider, lambda _v: file_url),
    }


def _release_entries(
    releases: List[Dict], repo_url: str, artifact_id: str, errors: Optional[List[Dict[str, Any]]],
) -> Dict[str, Dict]:
    # A monorepo can release unrelated modules with the same version. Strip
    # only a version prefix, the requested artifact or the repository name.
    names = (re.escape(artifact_id), re.escape(repo_url.rsplit("/", 1)[-1]))
    prefix = re.compile(rf"^(?:(?:release|{names[0]}|{names[1]})[-_/])?v?(?=[0-9])", re.I)
    entries: Dict[str, Dict] = {}
    for rel in releases:
        if isinstance(rel, dict) and rel.get("draft"):
            continue
        tag = rel.get("tag_name") if isinstance(rel, dict) else None
        if not isinstance(tag, str) or not tag:
            _changelog_failure(errors, "github-releases", 200)
            continue
        candidate = prefix.sub("", tag, count=1)
        url = _changelog_link(
            rel.get("html_url"), f"{repo_url}/releases/tag/{urllib.parse.quote(tag, safe='')}",
        )
        entry = {"provider": "github-releases", "releaseUrl": url}
        body = rel.get("body")
        if isinstance(body, str) and body.strip():
            entry["body"] = body
        elif body is not None and not isinstance(body, str):
            _changelog_failure(errors, "github-releases", 200)
        for key in (candidate, tag):
            if key and (key not in entries or not entries[key].get("body")):
                entries[key] = entry
    return entries


def _fetch_github_changelog(
    group_id: str, artifact_id: str, to_version: str, ctx: "ResolutionContext",
    versions: List[str], errors: Optional[List[Dict[str, Any]]],
) -> Optional[Dict]:
    """Keep release evidence and fill gaps from the default-branch file."""
    capability = _external_capability("github")
    if capability:
        _changelog_failure(errors, "github-releases", reason=capability)
        return None
    gh_repo = discover_github_repo(group_id, artifact_id, to_version, ctx, errors=errors)
    if not gh_repo:
        return None
    owner, repo = gh_repo["owner"], gh_repo["repo"]
    repo_url = f"https://github.com/{owner}/{repo}"
    releases = _gh_get(
        f"/repos/{owner}/{repo}/releases?per_page=100",
        on_failure=lambda code: _changelog_failure(errors, "github-releases", code),
    )
    if releases is not None and not isinstance(releases, list):
        _changelog_failure(errors, "github-releases", 200)
        releases = None
    entries = _release_entries(releases or [], repo_url, artifact_id, errors)
    result: Dict[str, Any] = {"repositoryUrl": repo_url, "entries": entries}
    gaps = [v for v in versions if not entries.get(v, {}).get("body")]
    if gaps:
        fallback = _fetch_github_changelog_file(owner, repo, errors=errors)
        if fallback:
            for version in gaps:
                section = fallback["entries"].get(version)
                if section:
                    entries[version] = section
                    result["changelogUrl"] = fallback["changelogUrl"]
        if len(releases or []) >= 100 and any(not entries.get(v, {}).get("body") for v in gaps):
            _changelog_failure(errors, "github-releases", reason="pageLimit")
    return result


def _resolve_changelog(
    group_id: str, artifact_id: str, to_version: str, ctx: "ResolutionContext",
    *, versions: Optional[List[str]] = None, errors: Optional[List[Dict[str, Any]]] = None,
) -> Optional[Dict]:
    """Prefer Android docs for matching versions, then GitHub for any gaps."""
    wanted = versions if versions is not None else [to_version]
    docs = None
    if is_androidx_artifact(group_id):
        docs = _fetch_androidx_changelog(group_id, errors=errors)
    elif is_agp_artifact(group_id):
        docs = _fetch_agp_changelog(to_version, errors=errors)
    missing = [v for v in wanted if not docs or v not in docs["entries"]]
    if not missing:
        return docs
    github = _fetch_github_changelog(group_id, artifact_id, to_version, ctx, missing, errors)
    if not docs or len(missing) == len(wanted):
        return github or docs
    if github:
        for version in missing:
            if version in github["entries"]:
                docs["entries"][version] = github["entries"][version]
        if "changelogUrl" in github:
            docs["changelogUrl"] = github["changelogUrl"]
    return docs


def _get_dependency_changes_impl(
    group_id: str, artifact_id: str, from_version: str, to_version: str,
    ctx: "ResolutionContext",
) -> Dict:
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "fromVersion": from_version,
        "toVersion": to_version,
        "changes": [],
        "retrievalStatus": "unavailable",
    }
    try:
        metadata = fetch_metadata(group_id, artifact_id, ctx)
    except _MetadataUnavailableError as exc:
        _attach_version_provenance(result, exc.metadata, None)
        result["error"] = str(exc)
        return result
    except Exception as exc:
        result["error"] = f"{type(exc).__name__} reading Maven metadata"
        return result
    _attach_version_provenance(result, metadata, to_version)
    versions = _filter_version_range(metadata["versions"], from_version, to_version)
    if not versions:
        result["error"] = f"No versions found between {from_version} and {to_version}"
        if not result.get("repositoryErrors"):
            result["retrievalStatus"] = "missing"
        return result

    errors: List[Dict[str, Any]] = []
    changelog = _resolve_changelog(
        group_id, artifact_id, to_version, ctx, versions=versions, errors=errors,
    )
    ctx.attach_relocation(result, (group_id, artifact_id, to_version))
    entries = {}
    if changelog:
        result["repositoryUrl"] = changelog["repositoryUrl"]
        if changelog.get("changelogUrl"):
            result["changelogUrl"] = changelog["changelogUrl"]
        entries = changelog["entries"]
    else:
        result["repositoryNotFound"] = True
    # Keep every requested listing even when a provider failed or supplied
    # notes for releases entirely outside the range.
    result["changes"] = [{"version": v, **entries.get(v, {})} for v in versions]
    count = sum(1 for row in result["changes"] if row.get("body"))
    if errors:
        result["providerErrors"] = errors
        if not count:
            for error in errors:
                if error["reason"] in ("offline", "unreachable"):
                    result["capabilityUnavailable"] = error["reason"]
                    break
    incomplete = bool(errors or result.get("repositoryErrors"))
    if count:
        covered = count == len(versions) and to_version in versions and not incomplete
        result["retrievalStatus"] = "complete" if covered else "partial"
    elif not incomplete:
        result["retrievalStatus"] = "missing"
    return result


# ---------------------------------------------------------------------------
# OSV vulnerability client
# ---------------------------------------------------------------------------

def _cvss_to_severity(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_severity(vuln: Dict) -> Optional[str]:
    raw = (vuln.get("database_specific") or {}).get("severity", "")
    if raw:
        normalized = raw.upper()
        if normalized == "MODERATE":
            normalized = "MEDIUM"
        if normalized in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            return normalized
    for sev in (vuln.get("severity") or []):
        if sev.get("type") in ("CVSS_V3", "CVSS_V4"):
            try:
                return _cvss_to_severity(float(sev["score"]))
            except (ValueError, TypeError, KeyError):
                pass  # Malformed/missing CVSS score on this entry — try the next one
    return None


def _entry_has_package(entry: Dict) -> bool:
    """True when ``affected[].package`` is a dict that names an ecosystem or package."""
    package = entry.get("package")
    return isinstance(package, dict) and ("ecosystem" in package or "name" in package)


def _considered_osv_entries(
    vuln: Dict, group_id: str, artifact_id: str,
) -> Optional[List[Dict]]:
    """Affected entries to walk for this coordinate, or None if none were considered.

    If any entry has a package, only ``ecosystem == Maven`` and
    ``name == groupId:artifactId`` match. Package-less entries and every other
    package are ignored — there is no first-fixed fallback. If the document has
    no package objects at all, every dict entry is walked so the existing
    package-less fixtures still resolve by containment.
    """
    raw = vuln.get("affected") if isinstance(vuln, dict) else None
    if not isinstance(raw, list):
        return None
    entries = [entry for entry in raw if isinstance(entry, dict)]
    if not entries:
        return None
    if any(_entry_has_package(entry) for entry in entries):
        name = f"{group_id}:{artifact_id}"
        matched = [
            entry for entry in entries
            if isinstance(entry.get("package"), dict)
            and entry["package"].get("ecosystem") == "Maven"
            and entry["package"].get("name") == name
        ]
        return matched or None
    return entries


def _usable_bound(value: Any) -> Optional[str]:
    """Non-empty string bound. Non-strings and blank strings are skipped."""
    if isinstance(value, str) and value.strip():
        return value
    return None


def _ecosystem_intervals(events: Any) -> List[Dict[str, Optional[str]]]:
    """Opened ECOSYSTEM intervals, in event order.

    ``introduced`` opens inclusive. A second ``introduced`` while one is open
    closes the previous interval with no fix, then opens the new one. ``fixed``
    closes exclusive and is the fix. ``last_affected`` closes inclusive and is
    not a fix. ``limit`` closes exclusive and is not a fix. A closer with no
    open ``introduced`` does not contain the version — there is no implicit
    ``introduced: 0``. An ``introduced`` still open at the end of the events
    array contains ``version >= introduced`` and has no fix.
    """
    if not isinstance(events, list):
        return []
    intervals: List[Dict[str, Optional[str]]] = []
    opened: Optional[str] = None

    def close_open(
        kind: Optional[str], bound: Optional[str], fixed: Optional[str],
    ) -> None:
        nonlocal opened
        if opened is None:
            return
        intervals.append({
            "introduced": opened,
            "kind": kind,
            "bound": bound,
            "fixed": fixed,
        })
        opened = None

    for event in events:
        if not isinstance(event, dict):
            continue
        if "introduced" in event:
            if opened is not None:
                close_open(None, None, None)
            opened = _usable_bound(event.get("introduced"))
            continue
        closer: Optional[str] = None
        for key in ("fixed", "last_affected", "limit"):
            if key in event:
                closer = key
                break
        if closer is None:
            continue
        bound = _usable_bound(event.get(closer))
        if bound is None or opened is None:
            # Non-string bound, or a closer with nothing open. Neither invents
            # an introduced:0 interval, and neither counts as a fix.
            continue
        close_open(closer, bound, bound if closer == "fixed" else None)
    if opened is not None:
        close_open(None, None, None)
    return intervals


def _version_in_interval(version: str, interval: Dict[str, Optional[str]]) -> bool:
    """Shared containment predicate for extraction and clearedBySelection."""
    introduced = interval.get("introduced")
    if not isinstance(introduced, str) or not introduced.strip():
        return False
    if compare_versions(version, introduced) < 0:
        return False
    kind = interval.get("kind")
    bound = interval.get("bound")
    if kind == "last_affected" and isinstance(bound, str) and bound.strip():
        return compare_versions(version, bound) <= 0
    if kind in ("fixed", "limit") and isinstance(bound, str) and bound.strip():
        return compare_versions(version, bound) < 0
    return True


def _fixed_from_entries(entries: List[Dict], version: str) -> Optional[str]:
    """Highest ``fixed`` of intervals that contain ``version``, or None.

    If any containing interval has no ``fixed``, omit the fix entirely — do
    not borrow one from another line. ``versions`` list membership is not a
    fix and does not suppress a containing ``fixed``.
    """
    if not isinstance(version, str) or not version.strip():
        return None
    fixes: List[str] = []
    unfixed = False
    containing = False
    for entry in entries:
        ranges = entry.get("ranges")
        if not isinstance(ranges, list):
            continue
        for rng in ranges:
            if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
                continue
            for interval in _ecosystem_intervals(rng.get("events")):
                if not _version_in_interval(version, interval):
                    continue
                containing = True
                fix = interval.get("fixed")
                if isinstance(fix, str) and fix.strip():
                    fixes.append(fix)
                else:
                    unfixed = True
    if not containing or unfixed or not fixes:
        return None
    return max(fixes, key=functools.cmp_to_key(compare_versions))


def _line_match_payload(entries: List[Dict]) -> Dict[str, Any]:
    """ECOSYSTEM events and version strings from the considered entries only."""
    ranges_out: List[Dict[str, Any]] = []
    versions: List[str] = []
    seen: Set[str] = set()
    for entry in entries:
        ranges = entry.get("ranges")
        if isinstance(ranges, list):
            for rng in ranges:
                if not isinstance(rng, dict) or rng.get("type") != "ECOSYSTEM":
                    continue
                events = rng.get("events")
                stored = (
                    [dict(event) for event in events if isinstance(event, dict)]
                    if isinstance(events, list) else []
                )
                ranges_out.append({"events": stored})
        raw_versions = entry.get("versions")
        if not isinstance(raw_versions, list):
            continue
        for item in raw_versions:
            if isinstance(item, str) and item not in seen:
                seen.add(item)
                versions.append(item)
    return {"ranges": ranges_out, "versions": versions}


def _extract_fixed_version(
    vuln: Dict, group_id: str, artifact_id: str, version: str,
) -> Optional[str]:
    """Line-matched ``fixed`` for the queried Maven coordinate, or None.

    The coordinate is the one ``query_osv_batch`` sends. A fix that belongs
    to a different package, or to an interval that does not contain
    ``version``, is never used. Omit the key when there is no fix — do not
    store null.
    """
    entries = _considered_osv_entries(vuln, group_id, artifact_id)
    if entries is None:
        return None
    return _fixed_from_entries(entries, version)


def _osv_line_match(
    vuln: Dict, group_id: str, artifact_id: str,
) -> Optional[Dict[str, Any]]:
    """Internal range payload for the considered entries, or None.

    Attached even when ``fixedVersion`` is omitted, so a ``last_affected``
    line is still visible to ``clearedBySelection``. Omitted when nothing
    was considered (no affected entries, a hydration stub, or packages
    present but none match). Another package's events are not included.
    """
    entries = _considered_osv_entries(vuln, group_id, artifact_id)
    if entries is None:
        return None
    return _line_match_payload(entries)


def _line_match_still_affected(line_match: Any, version: str) -> bool:
    """True when ``version`` is inside a stored interval or listed in ``versions``.

    Exact string membership, not a version compare. Interval containment
    reuses ``_version_in_interval``.
    """
    if not isinstance(line_match, dict) or not isinstance(version, str) or not version:
        return False
    listed = line_match.get("versions")
    if isinstance(listed, list) and version in listed:
        return True
    ranges = line_match.get("ranges")
    if not isinstance(ranges, list):
        return False
    for rng in ranges:
        if not isinstance(rng, dict):
            continue
        for interval in _ecosystem_intervals(rng.get("events")):
            if _version_in_interval(version, interval):
                return True
    return False


def _without_line_match(vulns: List[Dict]) -> List[Dict]:
    """Public copy of vulnerability dicts with the internal ``_lineMatch`` key removed.

    Does not mutate the dicts ``query_osv_batch`` returned — the closure
    classifier still needs the key on that result.
    """
    public: List[Dict] = []
    for vuln in vulns:
        if isinstance(vuln, dict) and "_lineMatch" in vuln:
            cleaned = dict(vuln)
            cleaned.pop("_lineMatch", None)
            public.append(cleaned)
        else:
            public.append(vuln)
    return public


def _extract_url(vuln: Dict) -> str:
    for ref in (vuln.get("references") or []):
        if ref.get("type") == "ADVISORY":
            return ref.get("url", "")
    return f"https://osv.dev/vulnerability/{vuln['id']}"


def _is_malicious_id(vuln_id: str) -> bool:
    """OSSF Malicious Packages reports ingested into OSV.dev use the ``MAL-``
    id prefix (documented OSSF/OSV convention, empirically confirmed live
    against a real Maven typosquat report -- see plan.md#322 Verification &
    Sources). This is a best-effort CONVENTION, not a schema-guaranteed
    contract: ``False`` means "not currently flagged under this convention",
    never "verified non-malicious" (mirrors how `likelyHallucination`'s "never
    means safe" caveat travels with that field)."""
    return vuln_id.startswith("MAL-")


def _external_request_limits(deadline: Optional[float]) -> Tuple[float, Optional[float]]:
    """Bound the socket timeout and the retry loop to the same remaining time."""
    if deadline is None:
        return HTTP_TIMEOUT_EXTERNAL, None
    remaining = deadline - _now()
    return min(HTTP_TIMEOUT_EXTERNAL, remaining), time.monotonic() + remaining


def _fetch_osv_vuln(vuln_id: str, deadline: Optional[float] = None) -> Optional[Dict]:
    """Fetch one complete advisory. Never let a malformed GET mask its bare ID."""
    if _external_capability("osv"):
        return None
    url = _osv_vuln_url(vuln_id)
    try:
        timeout, mono_deadline = _external_request_limits(deadline)
        if timeout <= 0:
            return None
        status, body = http_get(url, timeout=timeout, deadline_monotonic=mono_deadline)
        if status != 200:
            return None
        data = json.loads(body)
        if not isinstance(data, dict) or data.get("id") != vuln_id:
            return None
        withdrawn = data.get("withdrawn")
        if withdrawn is not None:
            return data if isinstance(withdrawn, str) and withdrawn.strip() else None
        # A querybatch stub echoed as the GET result has no advisory details.
        if not any(k in data for k in ("affected", "summary", "details", "severity", "database_specific")):
            return None
        if not isinstance(data.get("summary", ""), str):
            return None
        for key in ("affected", "references", "severity"):
            values = data.get(key, [])
            if not isinstance(values, list) or not all(isinstance(v, dict) for v in values):
                return None
        if not all(isinstance(ref.get("url", ""), str) for ref in data.get("references", [])):
            return None
        details = data.get("database_specific", {})
        if not isinstance(details, dict) or not isinstance(details.get("severity", ""), str):
            return None
        return data
    except Exception:
        return None


def _hydrate_osv_vulns(
    vuln_ids: List[str], deadline: Optional[float] = None,
) -> Tuple[Dict[str, Dict], Dict[str, str]]:
    """Record full advisories and reasons for missing details once per unique ID."""
    hydrated: Dict[str, Dict] = {}
    missing: Dict[str, str] = {}
    for index, vid in enumerate(dict.fromkeys(vuln_ids)):
        if index >= MAX_OSV_VULN_HYDRATIONS:
            missing[vid] = "cap"
        elif deadline is not None and _now() >= deadline:
            missing[vid] = "deadline"
        else:
            full = _fetch_osv_vuln(vid, deadline)
            if full is None:
                expired = deadline is not None and _now() >= deadline
                missing[vid] = "deadline" if expired else "provider"
            else:
                hydrated[vid] = full
    return hydrated, missing


def _vuln_info_from_osv(
    v: Dict, group_id: str, artifact_id: str, version: str,
) -> Dict:
    """Build the per-vuln dict from a (possibly hydrated) OSV record.

    ``fixedVersion`` is the line-matched fix on the coordinate
    ``query_osv_batch`` sent, not the first ECOSYSTEM ``fixed``.
    ``_lineMatch`` is internal range data for ``clearedBySelection`` and is
    stripped before a public tool returns the dict. A hydration stub has no
    ``affected`` ranges, so both fields stay omitted.
    """
    vuln_id = v.get("id", "")
    vuln_info: Dict = {
        "id": vuln_id,
        "summary": v.get("summary", ""),
        "url": _extract_url(v),
        "malicious": _is_malicious_id(vuln_id),
    }
    sev = _extract_severity(v)
    if sev:
        vuln_info["severity"] = sev
    fixed = _extract_fixed_version(v, group_id, artifact_id, version)
    if fixed:
        vuln_info["fixedVersion"] = fixed
    line_match = _osv_line_match(v, group_id, artifact_id)
    if line_match is not None:
        vuln_info["_lineMatch"] = line_match
    return vuln_info


def _compute_safe_upgrade(vulnerabilities: List[Dict]) -> Optional[Dict[str, Any]]:
    """Infer a boundary from line-matched fixes. Never infer clearance.

    One advisory's highest fix can land in a later affected interval of
    another. Preserve that positive evidence even before an exact check.
    """
    if not vulnerabilities:
        return None

    missing_details = [v["id"] for v in vulnerabilities if v.get("detailsUnavailable")]
    if missing_details:
        return {
            "fixesAllKnown": False,
            "verification": "incomplete",
            "reason": "advisory details unavailable for: " + ", ".join(missing_details),
        }

    fixed_versions: List[str] = []
    unresolved_ids: List[str] = []
    for v in vulnerabilities:
        fixed = v.get("fixedVersion")
        if isinstance(fixed, str) and fixed.strip():
            fixed_versions.append(fixed)
        else:
            unresolved_ids.append(v.get("id") or "unknown")

    if unresolved_ids:
        return {
            "fixesAllKnown": False,
            "verification": "unavailable",
            "reason": "no fixed version known for: " + ", ".join(unresolved_ids),
        }

    best_version = fixed_versions[0]
    try:
        for fixed in fixed_versions[1:]:
            if compare_versions(fixed, best_version) > 0:
                best_version = fixed
    except Exception:
        # Defensive only — compare_versions tolerates malformed input by design
        # (never raises), but a synthesized advisory field must never crash the
        # handler over a version string it cannot make sense of.
        return {
            "fixesAllKnown": False,
            "verification": "incomplete",
            "reason": "could not compare fixed-version strings across known CVEs",
        }

    candidate: Dict[str, Any] = {
        "version": best_version, "fixesAllKnown": False, "verification": "inferred",
    }
    remaining = sorted({
        v["id"] for v in vulnerabilities
        if _line_match_still_affected(v.get("_lineMatch"), best_version)
    })
    if remaining:
        candidate["remainingAdvisories"] = remaining
        candidate["reason"] = "candidate is still inside an affected range"
    return candidate


def _query_osv_batch_ids(
    deps: List[Dict], deadline: Optional[float],
) -> List[Tuple[Dict, List[Dict]]]:
    """Validate whole chunks before matching IDs to GAVs, keeping input order."""
    if not deps:
        return []
    cap = _external_capability("osv")
    if cap:
        return [({**d, "capabilityUnavailable": cap}, []) for d in deps]

    bare_pairs: List[Tuple[Dict, List[Dict]]] = []
    for start in range(0, len(deps), OSV_QUERYBATCH_MAX):
        if deadline is not None and _now() >= deadline:
            bare_pairs.extend(({**d, "capabilityUnavailable": "deadline"}, []) for d in deps[start:])
            break
        chunk = deps[start:start + OSV_QUERYBATCH_MAX]
        pairs, failure = _query_osv_batch_chunk_bare(chunk, deadline)
        if failure:
            bare_pairs.extend(({**dep, "capabilityUnavailable": failure}, []) for dep in chunk)
        else:
            bare_pairs.extend(pairs)
    return bare_pairs


def query_osv_batch(deps: List[Dict], deadline: Optional[float] = None) -> List[Dict]:
    """Hydrate each ID once per batch, keeping failed and unsent GAVs visible."""
    bare_pairs = _query_osv_batch_ids(deps, deadline)
    ids = [v["id"] for _, vulns in bare_pairs for v in vulns]
    hydrated, missing = _hydrate_osv_vulns(ids, deadline)
    out: List[Dict] = []
    for dep, vulns_raw in bare_pairs:
        vulns = []
        for v in vulns_raw:
            vid = v["id"]
            full = hydrated.get(vid, {"id": vid})
            if full.get("withdrawn") is not None:
                continue
            info = _vuln_info_from_osv(full, dep["groupId"], dep["artifactId"], dep["version"])
            if vid in missing:
                info["detailsUnavailable"] = missing[vid]
            vulns.append(info)
        out.append({**dep, "vulnerabilities": vulns})
    return out


def _valid_osv_result(result: Any) -> bool:
    # OSV omits the repeated field for an empty result. An error object or
    # null is not an empty result. A further page means incomplete coverage.
    if not isinstance(result, dict):
        return False
    if not result:
        return True
    if "vulns" not in result and "next_page_token" not in result:
        return False
    if "error" in result or not isinstance(result.get("next_page_token", ""), str):
        return False
    vulns = result.get("vulns", [])
    return isinstance(vulns, list) and all(
        isinstance(v, dict) and isinstance(v.get("id"), str)
        and v["id"].strip() and v["id"].isprintable()
        and isinstance(v.get("modified", ""), str)
        for v in vulns
    )


def _query_osv_batch_chunk_bare(
    deps: List[Dict], deadline: Optional[float] = None,
) -> Tuple[List[Tuple[Dict, List[Dict]]], Optional[str]]:
    """POST one querybatch. An ambiguous response cannot be matched by position."""
    queries = [
        {"package": {"name": f"{d['groupId']}:{d['artifactId']}", "ecosystem": "Maven"}, "version": d["version"]}
        for d in deps
    ]
    timeout, mono_deadline = _external_request_limits(deadline)
    if timeout <= 0:
        return [], "deadline"
    try:
        status, body = http_post_json(
            _osv_querybatch_url(), {"queries": queries},
            timeout=timeout, deadline_monotonic=mono_deadline,
        )
    except Exception:
        status, body = 0, b""
    if status != 200:
        expired = deadline is not None and _now() >= deadline
        return [], "deadline" if expired else "unreachable"
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return [], "invalid_response"
    results = data.get("results") if isinstance(data, dict) and "error" not in data else None
    if (
        not isinstance(results, list)
        or len(results) != len(deps)
        or not all(_valid_osv_result(result) for result in results)
    ):
        return [], "invalid_response"
    out: List[Tuple[Dict, List[Dict]]] = []
    for dep, result in zip(deps, results):
        if result.get("next_page_token"):
            dep = {**dep, "capabilityUnavailable": "truncated"}
        out.append((dep, result.get("vulns", [])))
    return out, None


# ---------------------------------------------------------------------------
# End-of-life / support status (endoflife.date) (#415)
# ---------------------------------------------------------------------------
# JDK/Kotlin/Gradle/Spring Boot support windows via the free, no-auth
# endoflife.date v1 API. Verified live against endoflife.date: there is NO
# generic "java" product (404s) — JDK end-of-life is vendor-specific
# (eclipse-temurin, amazon-corretto, oracle-jdk, redhat-build-of-openjdk, and
# others), so a JDK check always requires an explicit vendor slug alongside
# the version. Confirmed response shape for kotlin/gradle/spring-boot/
# eclipse-temurin: ``{schema_version, generated_at, last_modified, result:
# {name, label, …, releases: [{name (the *cycle* id — granularity varies:
# major-only for gradle/JDK vendors e.g. "9"/"21", major.minor for kotlin/
# spring-boot e.g. "2.4"/"3.5"), codename, label, releaseDate, isLts, ltsFrom,
# isEol, eolFrom, isMaintained, latest: {name, date, link}, custom}]}}``.
# Some products add extra optional per-cycle fields (gradle: isEoas/eoasFrom;
# spring-boot: isEoes/eoesFrom) — never assumed present.

def _endoflife_product_url(product: str) -> str:
    base = _endoflife_api_base()
    return f"{base}/products/{urllib.parse.quote(product, safe='')}"


def _fetch_endoflife_product(product: str) -> Dict[str, Any]:
    """Fetch one endoflife.date product's release-cycle list (#415).

    Returns ``{ok, status, cycles, error}``. Never raises for network/HTTP/
    parse failures — callers degrade the corresponding result item instead of
    crashing. A 404 means the product slug does not exist on endoflife.date
    (e.g. "java" — there is no generic JDK product, see module note above)
    and is surfaced as a distinct, clear error rather than a transport failure.
    """
    empty: Dict[str, Any] = {"ok": False, "status": None, "cycles": [], "error": None}
    cap = _external_capability("endoflife")
    if cap:
        out = dict(empty)
        out["error"] = "endoflife.date unavailable (offline/closed mode)"
        out["capabilityUnavailable"] = cap
        return out
    url = _endoflife_product_url(product)
    try:
        status, body = http_get_cached(url, TTL_ENDOFLIFE, timeout=HTTP_TIMEOUT_EXTERNAL)
    except Exception as e:
        out = dict(empty)
        out["error"] = f"{type(e).__name__}: endoflife.date unreachable"
        out["capabilityUnavailable"] = "unreachable"
        return out

    out = dict(empty)
    out["status"] = status
    if status == 404:
        out["error"] = f"unknown product on endoflife.date: {product!r}"
        return out
    if status != 200 or not body:
        out["error"] = (
            f"endoflife.date returned HTTP {status}" if status is not None
            else "endoflife.date returned empty response"
        )
        return out

    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        out["error"] = f"endoflife.date response not JSON: {type(e).__name__}"
        return out

    cycles = (payload.get("result") or {}).get("releases")
    if not isinstance(cycles, list):
        cycles = []
    out.update({"ok": True, "cycles": cycles, "error": None})
    return out


def _match_eol_cycle(cycles: List[Dict[str, Any]], version: str) -> Optional[Dict[str, Any]]:
    """Find the release-cycle entry a specific version belongs to.

    endoflife.date's cycle granularity varies per product (major-only for
    Gradle/JDK vendors, major.minor for Kotlin/Spring Boot — see module note
    above), so cycles are matched as version PREFIXES rather than assuming a
    fixed depth: ``version`` belongs to cycle ``c["name"]`` when it equals that
    name exactly, or starts with ``f"{name}."`` (the trailing dot boundary is
    what stops cycle "1" from falsely prefix-matching version "10.5"). Prefers
    the longest (most specific) matching cycle name on the rare chance more
    than one matches. Returns ``None`` when no cycle matches.
    """
    best: Optional[Dict[str, Any]] = None
    for cycle in cycles:
        name = str(cycle.get("name") or "")
        if not name:
            continue
        if version == name or version.startswith(name + "."):
            if best is None or len(name) > len(str(best.get("name") or "")):
                best = cycle
    return best


@_with_observed_at
def _eol_status_for_version(product: str, version: str) -> Dict[str, Any]:
    """One ``{product, requestedVersion, …}`` result item for ``get_eol_status`` (#415)."""
    item: Dict[str, Any] = {"product": product, "requestedVersion": version}
    fetched = _fetch_endoflife_product(product)
    if fetched.get("capabilityUnavailable"):
        item["capabilityUnavailable"] = fetched["capabilityUnavailable"]
        return item
    if not fetched["ok"]:
        item["error"] = fetched.get("error") or "endoflife.date unavailable"
        return item

    cycle = _match_eol_cycle(fetched["cycles"], version)
    if cycle is None:
        item["error"] = f"no matching release cycle found for version {version!r}"
        return item

    latest = cycle.get("latest") or {}
    item.update({
        "cycle": cycle.get("name"),
        "isEol": bool(cycle.get("isEol")),
        "eolDate": cycle.get("eolFrom"),
        "isMaintained": bool(cycle.get("isMaintained")),
        "isLts": bool(cycle.get("isLts")),
        "latestInCycle": latest.get("name"),
    })
    return item


def get_eol_status(
    kotlin: Optional[str] = None,
    gradle: Optional[str] = None,
    spring_boot: Optional[str] = None,
    jdk: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """EOL / support status for JDK, Kotlin, Gradle, and/or Spring Boot (#415).

    Each of ``kotlin`` / ``gradle`` / ``spring_boot`` is a plain version string;
    ``jdk`` is ``{vendor, version}`` since endoflife.date has no generic "java"
    product (see module note above) — a JDK check always needs an explicit
    vendor. At least one of the four must be provided.

    Raises ``ValueError`` (surfaced by the dispatcher as ``isError: true``,
    never a crash) for a caller mistake — nothing requested at all, or a
    ``jdk`` object missing ``vendor``/``version``. Per-product network/HTTP/
    parse failures instead degrade that result item (``error`` /
    ``capabilityUnavailable``) — this mirrors the rest of the external-
    enrichment surface, where a fetch failure is data, not an exception.
    """
    requested: List[Tuple[str, str]] = []
    if kotlin:
        requested.append(("kotlin", kotlin))
    if gradle:
        requested.append(("gradle", gradle))
    if spring_boot:
        requested.append(("spring-boot", spring_boot))
    if jdk is not None:
        vendor = str(jdk.get("vendor") or "").strip()
        jdk_version = str(jdk.get("version") or "").strip()
        if not vendor or not jdk_version:
            raise ValueError(
                "jdk requires both 'vendor' and 'version' — endoflife.date has no "
                "generic \"java\" product; JDK end-of-life is vendor-specific "
                "(e.g. eclipse-temurin, amazon-corretto, oracle-jdk, "
                "redhat-build-of-openjdk)"
            )
        requested.append((vendor, jdk_version))

    if not requested:
        raise ValueError(
            "at least one of kotlin, gradle, springBoot, jdk must be provided"
        )

    results = []
    capability: Optional[str] = None
    for product, version in requested:
        item = _eol_status_for_version(product, version)
        if item.get("capabilityUnavailable") and capability is None:
            capability = item["capabilityUnavailable"]
        results.append(item)

    out: Dict[str, Any] = {"results": results}
    return _with_capability(out, capability)


# ---------------------------------------------------------------------------
# Maven Central search
# ---------------------------------------------------------------------------

def _search_capability_for_status(status: int) -> str:
    """Map a definitive non-200 index response to a PRECISE
    capability reason (#416 polish). By the time a caller sees this status,
    ``_request_with_retry`` has already exhausted ``HTTP_MAX_ATTEMPTS`` on a
    retryable 429/5xx, so this is a DEFINITIVE final answer, never a
    mid-retry state.

    - ``429`` -> ``"rate_limited"``: Sonatype's actual, transient throttle.
    - ``403`` -> ``"blocked"``: search.maven.org's documented bulk-load
      LOCKOUT (see the #322 typosquatRisk gating rationale elsewhere in this
      file) — a definitive block, not a transient throttle. 403 is also NOT a
      retried status (`_is_retryable_status`), so it must not be silently
      dropped. Labeling it "rate_limited" would mislead a caller into an
      aggressive retry loop, which is exactly the wrong response to a lockout.
    - anything else (5xx, or any other non-200) -> ``"unreachable"``: a
      generic "could not use the search backend" signal — the same value
      already used elsewhere in this file for OSV/GitHub/deps.dev transport
      failures.
    """
    if status == 429:
        return "rate_limited"
    if status == 403:
        return "blocked"
    return "unreachable"


# R2b (perf/security review of #400): bounds CONCURRENT calls against
# search.maven.org specifically — a much tighter cap than MAX_PARALLEL_FETCHES
# (8). This host has a documented 403 bulk-load LOCKOUT that
# _request_with_retry does NOT retry, and both callers below fail-open on
# failure (search_maven_central -> [], _fetch_gav_timestamp -> None); for
# verify_coordinates in particular, a failed did-you-mean search silently
# turns likelyHallucination=False, which the write-time pre-edit-deps.sh hook
# then reads as "allow" — a fail-OPEN security path, not just a perf one.
# #322's own MAX_GATED_SOLR_CALLS_PER_BATCH already assumed near-sequential
# access to this host; parallelizing verify_coordinates' per-coordinate loop
# at the full executor width would let up to 8 coordinates hammer Solr at
# once and undermine that assumption. Acquired inside BOTH low-level
# functions that build a SEARCH_API request (_central_search and
# _fetch_gav_timestamp) — not just at verify_coordinates' two
# call sites — so every current and future caller against this host is
# covered automatically; repo-metadata probes (fetch_metadata/fetch_pom/etc,
# a different host per coordinate) are unaffected and keep the full
# MAX_PARALLEL_FETCHES concurrency.
MAX_CONCURRENT_SOLR_CALLS = 2
_SOLR_SEMAPHORE = threading.Semaphore(MAX_CONCURRENT_SOLR_CALLS)


# A broken index can repeat a continuation token forever, or return an
# unbounded sequence of distinct tokens without ever producing another GA.
_MAX_SEARCH_PAGES = 100


def _index_hit(group: Any, artifact: Any, version: Any, count: Any) -> Dict[str, Any]:
    """Report only index evidence. Never infer a version count from a page."""
    if not (isinstance(group, str) and group and isinstance(artifact, str) and artifact):
        return {}
    hit: Dict[str, Any] = {"groupId": group, "artifactId": artifact}
    if isinstance(version, str) and version:
        hit["indexLatest"] = version
    if type(count) is int and count >= 0:
        hit["versionCount"] = count
    return hit


def _search_index(
    backend: str,
    limit: int,
    fetch: Callable[[str], Tuple[int, bytes]],
    parse: Callable[[Dict, str], Tuple[List[Dict], str]],
    *,
    single_page: bool = False,
) -> Dict[str, Any]:
    """Retain the first row of each GA, including across page boundaries."""
    hits: List[Dict] = []
    result: Dict[str, Any] = {"results": hits, "searchBackend": backend, "truncated": False}
    seen: Set[Tuple[str, str]] = set()
    # The initial cursor denotes offset zero on numeric indexes. A Nexus
    # continuation token of "0" is opaque and can identify the next page.
    initial = "0" if backend in ("central", "artifactory") else ""
    cursors: Set[str] = set()
    cursor = ""
    while True:
        cursors.add(cursor or initial)
        try:
            status, body = fetch(cursor)
        except (OSError, http.client.HTTPException):
            # Keep completed pages. Never log a manager URL or its token.
            result["capabilityUnavailable"] = "unreachable"
            result["truncated"] = bool(cursor)
            break
        if status != 200:
            result["capabilityUnavailable"] = _search_capability_for_status(status)
            result["truncated"] = bool(cursor)
            break
        try:
            payload = json.loads(body)
            if not isinstance(payload, dict):
                raise ValueError("expected an object")
            rows, next_cursor = parse(payload, cursor)
        except (ValueError, RecursionError):
            # A malformed HTTP 200 does not establish a transport failure.
            _logger.warning("%s search returned a malformed response", backend)
            result["truncated"] = bool(cursor)
            break
        for row in rows:
            if not row:
                continue
            key = row["groupId"], row["artifactId"]
            if key in seen:
                continue
            if len(hits) >= limit:
                result["truncated"] = True
                break
            seen.add(key)
            hits.append(row)
        if not next_cursor:
            break
        if (len(hits) >= limit or single_page or next_cursor in cursors
                or len(cursors) >= _MAX_SEARCH_PAGES):
            result["truncated"] = True
            break
        cursor = next_cursor
    return result


def _next_search_offset(
    cursor: str, size: int, total: Any, start: Any, *, full_page: bool = False,
) -> str:
    """Advance by raw index rows, including duplicates and non-artifacts.

    An unexpected start or an empty page before the advertised end returns
    the current offset. The shared loop marks a repeated cursor truncated.
    """
    offset = int(cursor or 0)
    if type(start) is int and start != offset:
        return str(offset)
    end = offset + size
    more = end < total if type(total) is int else full_page
    return str(end) if more else ""


def _central_search(
    query: str, limit: int, *, use_cache: bool = True, single_page: bool = False,
) -> Dict[str, Any]:
    def fetch(cursor: str) -> Tuple[int, bytes]:
        url = f"{SEARCH_API}?q={urllib.parse.quote(query)}&rows={limit}&wt=json"
        if cursor:
            url += f"&start={cursor}"
        with _SOLR_SEMAPHORE:
            return http_get_cached(url, TTL_SEARCH) if use_cache else http_get(url)

    def parse(data: Dict, cursor: str) -> Tuple[List[Dict], str]:
        response = data.get("response")
        if not isinstance(response, dict) or not isinstance(response.get("docs"), list):
            raise ValueError("missing Solr response.docs")
        docs = response["docs"]
        rows = [
            _index_hit(d.get("g"), d.get("a"), d.get("latestVersion"), d.get("versionCount"))
            for d in docs if isinstance(d, dict)
        ]
        return rows, _next_search_offset(cursor, len(docs), response.get("numFound"), response.get("start"))

    return _search_index("central", limit, fetch, parse, single_page=single_page)


def _search_maven_central_with_capability(
    query: str, limit: int = 10, use_cache: bool = True
) -> Tuple[List[Dict], Optional[str]]:
    """One raw Solr query for the bounded verify_coordinates heuristics."""
    out = _central_search(query, limit, use_cache=use_cache, single_page=True)
    return out["results"], out.get("capabilityUnavailable")


def search_maven_central(query: str, limit: int = 10, use_cache: bool = True) -> List[Dict]:
    """Best-effort suggestions. The verification hook never walks index pages."""
    return _search_maven_central_with_capability(query, limit, use_cache)[0]


def _fetch_gav_timestamp(group_id: str, artifact_id: str, version: str) -> Optional[int]:
    """Fetch the Solr ``gav``-core doc's ``timestamp`` (epoch millis) for one
    exact (groupId, artifactId, version) -- used only as a gated, best-effort
    "recent first-publish" enrichment for `typosquatRisk` (#322).

    NOT a call site against `search_maven_central()`: that helper hard-codes an
    implicit-default-core request and its response transform only extracts
    g/a/indexLatest/versionCount -- it has no `core` param and would silently
    drop `timestamp` even if Solr returned it. This is different request shape
    against the same host, hence a new function.

    All three interpolated values go through `_solr_escape` -- `verify_coordinates`
    is a directly callable MCP tool (not gated by the hook's own charset
    pre-filter), and Maven Central version strings are not guaranteed
    alnum-only, so missing escaping here would be a Solr query-syntax
    injection/match-broadening risk. Returns None on any non-200/parse failure
    (silent degrade, never raise).
    """
    query = 'g:"%s" AND a:"%s" AND v:"%s"' % (
        _solr_escape(group_id), _solr_escape(artifact_id), _solr_escape(version),
    )
    try:
        url = f"{SEARCH_API}?q={urllib.parse.quote(query)}&core=gav&rows=1&wt=json"
        # R2b: bound CONCURRENT access to this host specifically (see
        # _SOLR_SEMAPHORE) — held only across the network round-trip itself.
        with _SOLR_SEMAPHORE:
            status, body = http_get_cached(url, TTL_SEARCH)
        if status != 200:
            return None
        data = json.loads(body)
        docs = data.get("response", {}).get("docs", [])
        if not docs:
            return None
        return docs[0].get("timestamp")
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Repo-manager search backends (#295)
# ---------------------------------------------------------------------------
# Closed contours cannot reach search.maven.org. Nexus 3 and Artifactory expose
# their own search APIs on the same host as MAVEN_MCP_REPOSITORY_BASE / mirrors.
# Public Solr remains the default outside closed mode.

_SEARCH_BACKEND_TYPES = ("auto", "nexus", "artifactory", "central")


def _normalize_search_backend(raw: Optional[str]) -> str:
    """Clamp repositoryType / MAVEN_MCP_REPOSITORY_TYPE to a known value."""
    val = (raw or "").strip().lower()
    if val in _SEARCH_BACKEND_TYPES:
        return val
    return "auto"


def _repository_type_env() -> str:
    return _normalize_search_backend(os.environ.get("MAVEN_MCP_REPOSITORY_TYPE"))


def _closed_search_mode(ctx: "ResolutionContext") -> bool:
    """True when search should prefer a repo-manager backend over public Solr."""
    return bool(ctx.offline or ctx.repository_base or ctx.mirrors)


def _search_manager_base(ctx: "ResolutionContext") -> Optional[str]:
    """Maven-repo URL used to derive the manager API root (base, else first mirror)."""
    if ctx.repository_base:
        return ctx.repository_base.rstrip("/")
    if ctx.mirrors:
        url = (ctx.mirrors[0].get("url") or "").strip().rstrip("/")
        return url or None
    return None


def _manager_origin(url: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


def _nexus_api_root(base_url: str) -> str:
    """Nexus REST lives at the host origin (``/service/rest/v1/...``)."""
    return _manager_origin(base_url)


def _artifactory_api_root(base_url: str) -> str:
    """Artifactory REST is under ``.../artifactory/api/...``."""
    parts = urllib.parse.urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path or ""
    idx = path.lower().find("/artifactory")
    if idx >= 0:
        return origin + path[: idx + len("/artifactory")]
    return origin + "/artifactory"


def _detect_manager_from_url(base_url: str) -> Optional[str]:
    """Heuristic manager type from URL path / host. Returns nexus|artifactory|None."""
    try:
        parts = urllib.parse.urlsplit(base_url)
    except ValueError:
        return None
    path = (parts.path or "").lower()
    host = (parts.hostname or "").lower()
    if "/artifactory" in path or "artifactory" in host or "jfrog" in host:
        return "artifactory"
    if "/repository/" in path or "nexus" in host:
        return "nexus"
    return None


def _detect_manager_from_headers(headers: Any) -> Optional[str]:
    """Inspect response headers for Nexus / JFrog markers."""
    if headers is None:
        return None
    get = getattr(headers, "get", None)
    if not callable(get):
        # Mapping-like
        def get(key, default=None):  # type: ignore[misc]
            key_l = key.lower()
            for k, v in dict(headers).items():
                if str(k).lower() == key_l:
                    return v
            return default
    keys = []
    try:
        keys = list(headers.keys())  # type: ignore[arg-type]
    except Exception:
        keys = []
    joined = " ".join(str(k) for k in keys).lower()
    server = str(get("Server") or get("server") or "").lower()
    if "nexus" in server or "x-nexus" in joined or any(
        str(k).lower().startswith("x-nexus") for k in keys
    ):
        return "nexus"
    if (
        "artifactory" in server
        or "jfrog" in server
        or "x-jfrog" in joined
        or "x-artifactory" in joined
        or any(
            str(k).lower().startswith(("x-jfrog", "x-artifactory")) for k in keys
        )
    ):
        return "artifactory"
    return None


def _http_head_or_get_headers(
    url: str, headers: Optional[Dict[str, str]] = None
) -> Tuple[Optional[int], Any]:
    """One-shot GET returning ``(status, headers)`` for manager detection.

    Uses the shared SSL/proxy stack via ``_urlopen`` but skips the retry layer —
    detection must be cheap and fail-open. Never raises.
    """
    try:
        _assert_http_url(url)
        req = urllib.request.Request(url, headers=headers or _make_headers())
        try:
            with _urlopen(req, timeout=HTTP_TIMEOUT_EXTERNAL) as resp:
                status = getattr(resp, "status", None) or resp.getcode()
                return int(status), getattr(resp, "headers", None)
        except urllib.error.HTTPError as e:
            return int(e.code), getattr(e, "headers", None)
    except Exception:
        return None, None


def detect_repository_manager(
    base_url: str,
    preferred: Optional[str] = None,
    probe: bool = True,
    headers: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    """Detect ``nexus`` / ``artifactory`` from override, URL shape, headers, or probe.

    Probe (when still unknown): Nexus ``/service/rest/v1/status`` then Artifactory
    ``/api/system/ping``, preferring ``X-Nexus-*`` / ``X-JFrog-*`` response headers
    when present. Failures degrade to None — never raise.
    """
    if preferred in ("nexus", "artifactory"):
        return preferred
    kind = _detect_manager_from_url(base_url)
    if kind:
        return kind
    if not probe:
        return None
    try:
        nexus_url = _nexus_api_root(base_url) + "/service/rest/v1/status"
        status, resp_headers = _http_head_or_get_headers(nexus_url, headers)
        hdr_kind = _detect_manager_from_headers(resp_headers)
        if hdr_kind:
            return hdr_kind
        if status == 200:
            return "nexus"
        art_url = _artifactory_api_root(base_url) + "/api/system/ping"
        status, resp_headers = _http_head_or_get_headers(art_url, headers)
        hdr_kind = _detect_manager_from_headers(resp_headers)
        if hdr_kind:
            return hdr_kind
        if status == 200:
            return "artifactory"
    except Exception:
        return None
    return None


def _search_auth_headers(base_url: str) -> Dict[str, str]:
    """UA (+ optional Authorization) for manager search against ``base_url`` (#291)."""
    host = _repo_host(base_url) or base_url
    entry = {"name": host, "url": base_url}
    return _repo_request_headers(entry)


_SEARCH_MAVEN_ID = re.compile(r"[A-Za-z0-9_.-]+")


def _parse_gav_query(query: str) -> Tuple[Optional[str], Optional[str]]:
    """Recognize a GA or GAV, leaving single-letter index fields intact."""
    parts = [part.strip() for part in query.split(":", 3)]
    if len(parts) not in (2, 3) or not all(parts):
        return None, None
    # A two-field Solr expression also contains two colons.
    if not all(_SEARCH_MAVEN_ID.fullmatch(part) for part in parts[:2]):
        return None, None
    if len(parts) == 2 and len(parts[0]) == 1 and parts[0].isalpha():
        return None, None
    return parts[0], parts[1]


def _search_filters(query: str) -> Dict[str, str]:
    """Translate a coordinate or simple field conjunction into manager filters."""
    group, artifact = _parse_gav_query(query)
    if group and artifact:
        return {"g": group, "a": artifact}
    filters = {}
    for clause in re.split(r"(?<=\s)AND(?=\s)", query):
        field = re.fullmatch(r'([a-zA-Z]):\s*(?:"([^":]+)"|([^":\s]+))', clause.strip())
        if not field or field[1] in filters:
            return {}
        filters[field[1]] = field[2] or field[3]
    return filters


def search_nexus(
    base_url: str,
    query: str,
    limit: int = 10,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Follow Nexus component pages, keeping the index's first row per GA."""
    url = _nexus_api_root(base_url) + "/service/rest/v1/search?"
    hdrs = headers if headers is not None else _search_auth_headers(base_url)
    filters = _search_filters(query)
    fields = {
        "g": "maven.groupId", "a": "maven.artifactId", "v": "version",
        "p": "maven.extension", "l": "maven.classifier",
    }
    params = {"format": "maven2"}
    if filters and all(key in fields for key in filters):
        params.update({fields[key]: value for key, value in filters.items()})
    else:
        params["q"] = query

    def fetch(cursor: str) -> Tuple[int, bytes]:
        page = {**params, "continuationToken": cursor} if cursor else params
        return http_get(url + urllib.parse.urlencode(page), hdrs)

    def parse(data: Dict, cursor: str) -> Tuple[List[Dict], str]:
        items = data.get("items")
        token = data.get("continuationToken") or ""
        if not isinstance(items, list) or not isinstance(token, str):
            raise ValueError("invalid Nexus search page")
        rows = [
            _index_hit(item.get("group"), item.get("name"),
                       item.get("latestVersion") or item.get("version"), item.get("versionCount"))
            for item in items if isinstance(item, dict)
        ]
        return rows, token

    return _search_index("nexus", limit, fetch, parse)


def _artifactory_artifact(parts: List[str]) -> Optional[Tuple[str, str, str]]:
    """Validate a Maven-layout file below an Artifactory repository root."""
    if len(parts) < 4 or any(part in ("", ".", "..") or "/" in part or "\\" in part for part in parts):
        return None
    if not all(_SEARCH_MAVEN_ID.fullmatch(part) for part in parts[:-2]):
        return None
    artifact, version, name = parts[-3:]
    # AQL also returns metadata under group/artifact and checksums beside
    # the binaries. Neither identifies a versioned artifact on its own.
    if name.startswith("maven-metadata") and name.endswith(".xml"):
        return None
    if name.endswith((".asc", ".md5", ".sha1", ".sha256", ".sha512", ".lastUpdated")):
        return None
    stem = f"{artifact}-{version}"
    if not name.startswith(stem):
        # A deployed snapshot may replace SNAPSHOT with a timestamp and
        # build number in the file while retaining the base version path.
        stem = f"{artifact}-{version.removesuffix('SNAPSHOT')}"
        if not version.endswith("-SNAPSHOT") or not name.startswith(stem):
            return None
        build = re.match(r"[0-9]{8}\.[0-9]{6}-[0-9]+", name[len(stem):])
        if not build:
            return None
        stem += build[0]
    suffix = name[len(stem):]
    if not suffix.startswith((".", "-")) or "." not in suffix or suffix.endswith("."):
        return None
    return ".".join(parts[:-3]), artifact, version


def _parse_artifactory_storage_uri(uri: str) -> Optional[Tuple[str, str, str]]:
    """Extract (groupId, artifactId, version) from an Artifactory storage/download URI."""
    if not uri:
        return None
    try:
        path = urllib.parse.urlsplit(uri).path
    except ValueError:
        return None
    # .../repoKey/group/path/artifact/version/file
    # Strip /artifactory/api/storage/ or /artifactory/
    for marker in ("/api/storage/", "/artifactory/"):
        idx = path.lower().find(marker)
        if idx >= 0:
            path = path[idx + len(marker) :]
            break
    # Drop the repository key. Decode each segment independently so an
    # escaped slash cannot shift the coordinate boundaries.
    parts = path.lstrip("/").split("/")[1:]
    return _artifactory_artifact([urllib.parse.unquote(part) for part in parts])


def search_artifactory(
    base_url: str,
    query: str,
    limit: int = 10,
    headers: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Use GAVC for coordinate fields and offset-based AQL for discovery."""
    root = _artifactory_api_root(base_url)
    hdrs = headers if headers is not None else _search_auth_headers(base_url)
    filters = _search_filters(query)
    gavc = bool(filters) and filters.keys() <= {"g", "a", "v", "c"}
    page_size = 5 * limit  # Multiple files and versions can describe one hit.

    def fetch(cursor: str) -> Tuple[int, bytes]:
        if gavc:
            params = {**filters, "offset": cursor} if cursor else filters
            return http_get(f"{root}/api/search/gavc?" + urllib.parse.urlencode(params), hdrs)
        pattern = {"$match": f"*{query}*"}
        criteria = {"$or": [{"name": pattern}, {"path": pattern}]}
        aql = (
            f'items.find({json.dumps(criteria)}).include("name","repo","path")'
            f'.offset({cursor or "0"}).limit({page_size})'
        )
        return http_post_bytes(
            f"{root}/api/search/aql", aql.encode("utf-8"), "text/plain", headers=hdrs,
        )

    def parse(data: Dict, cursor: str) -> Tuple[List[Dict], str]:
        items = data.get("results")
        if not isinstance(items, list):
            raise ValueError("missing Artifactory results")
        rows = []
        for item in items:
            if not isinstance(item, dict):
                continue
            if gavc:
                uri = item.get("uri") or item.get("downloadUri") or item.get("downloadUrl")
                parsed = _parse_artifactory_storage_uri(uri) if isinstance(uri, str) else None
            else:
                path, name = item.get("path"), item.get("name")
                if not isinstance(path, str) or not isinstance(name, str):
                    continue
                parsed = _artifactory_artifact([*path.strip("/").split("/"), name])
            if parsed:
                group, artifact, version = parsed
                rows.append(_index_hit(group, artifact, version, item.get("versionCount")))
        # Use the count of raw index entries, never the number of unique GAs.
        # A regular GAVC response has no continuation. AQL exposes range.total.
        page_range = data.get("range")
        if not isinstance(page_range, dict):
            page_range = {}
        return rows, _next_search_offset(
            cursor, len(items), page_range.get("total"), page_range.get("start_pos"),
            full_page=not gavc and len(items) == page_size,
        )

    return _search_index("artifactory", limit, fetch, parse)


def search_artifacts_with_backend(
    query: str,
    limit: int,
    ctx: "ResolutionContext",
    repository_type: str = "auto",
) -> Dict[str, Any]:
    """Route to a configured manager in closed mode, or to public Solr."""
    def unavailable(reason: str) -> Dict[str, Any]:
        return {
            "results": [], "truncated": False,
            "searchBackendUnavailable": f"search backend not available: {reason}",
        }

    backend = _normalize_search_backend(repository_type)
    if backend == "central" or (backend == "auto" and not _closed_search_mode(ctx)):
        if ctx.offline:
            return unavailable("Maven Central Solr unreachable in offline mode")
        # Solr already understands its own field syntax and operators.
        group, artifact = _parse_gav_query(query)
        if group and artifact:
            query = 'g:"%s" AND a:"%s"' % (_solr_escape(group), _solr_escape(artifact))
        return _central_search(query, limit)

    base = _search_manager_base(ctx)
    if not base:
        return unavailable("set MAVEN_MCP_REPOSITORY_BASE or configure a settings.xml mirror")
    headers = _search_auth_headers(base)
    if backend == "auto":
        backend = detect_repository_manager(base, preferred=None, probe=True, headers=headers) or ""
    if backend == "nexus":
        return search_nexus(base, query, limit, headers)
    if backend == "artifactory":
        return search_artifactory(base, query, limit, headers)
    return unavailable(
        "could not detect Nexus or Artifactory from the repository base "
        "(set repositoryType=nexus|artifactory)"
    )


# ---------------------------------------------------------------------------
# Dependency scanning (local file system)
# ---------------------------------------------------------------------------

def _is_test_configuration(config: str) -> bool:
    if config.startswith("test"):
        return True
    return bool(re.search(r"[a-z]Test", config))


def _parse_toml_catalog(content: str) -> Dict:
    """Returns {libraries: {alias: {groupId, artifactId, version}}, plugins: {alias: {id, version}}}"""
    libraries: Dict[str, Dict] = {}
    plugins: Dict[str, Dict] = {}
    versions: Dict[str, str] = {}

    m = re.search(r"\[versions\]([\s\S]*?)(?=\n\[|$)", content)
    if m:
        for lm in re.finditer(r"^(\S+)\s*=\s*\"([^\"]+)\"", m.group(1), re.MULTILINE):
            versions[lm.group(1)] = lm.group(2)

    m = re.search(r"\[libraries\]([\s\S]*?)(?=\n\[|$)", content)
    if m:
        for lm in re.finditer(r"^(\S+)\s*=\s*\{([^}]+)\}", m.group(1), re.MULTILINE):
            alias = lm.group(1)
            props = lm.group(2)
            group_id = None
            artifact_id = None
            version = None

            mod_m = re.search(r'module\s*=\s*"([^"]+):([^"]+)"', props)
            if mod_m:
                group_id = mod_m.group(1)
                artifact_id = mod_m.group(2)

            g_m = re.search(r'group\s*=\s*"([^"]+)"', props)
            n_m = re.search(r'name\s*=\s*"([^"]+)"', props)
            if g_m and n_m:
                group_id = g_m.group(1)
                artifact_id = n_m.group(1)

            vref_m = re.search(r'version\.ref\s*=\s*"([^"]+)"', props)
            if vref_m:
                version = versions.get(vref_m.group(1))
            else:
                vinline_m = re.search(r'\bversion\s*=\s*"([^"]+)"', props)
                if vinline_m:
                    version = vinline_m.group(1)

            if group_id and artifact_id:
                libraries[alias] = {"groupId": group_id, "artifactId": artifact_id, "version": version}

        # Shorthand: alias = "group:artifact:version" or "group:artifact"
        for lm in _CATALOG_LIB_SHORT_DECL_RE.finditer(m.group(1)):
            alias = lm.group(1)
            if alias not in libraries:
                gid = lm.group(2)
                aid = lm.group(3)
                ver = lm.group(4)
                libraries[alias] = {"groupId": gid, "artifactId": aid, "version": ver}

    m = re.search(r"\[plugins\]([\s\S]*?)(?=\n\[|$)", content)
    if m:
        plugins_section = m.group(1)
        # Shorthand: alias = "id:version"
        for lm in re.finditer(r'^(\S+)\s*=\s*"([^":]+):([^"]+)"', plugins_section, re.MULTILINE):
            plugins[lm.group(1)] = {"id": lm.group(2), "version": lm.group(3)}
        # Inline table
        for lm in re.finditer(r"^(\S+)\s*=\s*\{([^}]+)\}", plugins_section, re.MULTILINE):
            alias = lm.group(1)
            if alias in plugins:
                continue
            props = lm.group(2)
            id_m = re.search(r'\bid\s*=\s*"([^"]+)"', props)
            if not id_m:
                continue
            plugin_id = id_m.group(1)
            version = None
            vref_m = re.search(r'version\.ref\s*=\s*"([^"]+)"', props)
            if vref_m:
                version = versions.get(vref_m.group(1))
            else:
                vinline_m = re.search(r'\bversion\s*=\s*"([^"]+)"', props)
                if vinline_m:
                    version = vinline_m.group(1)
            plugins[alias] = {"id": plugin_id, "version": version}

    return {"libraries": libraries, "plugins": plugins, "versions": versions}



# ---------------------------------------------------------------------------
# Version catalog generate / validate (#288)
# ---------------------------------------------------------------------------
# Gradle version catalogs have strict, error-prone rules (no native update
# command). Agents editing gradle/libs.versions.toml by hand routinely break
# kebab→camel accessors, reserved alias segments, and plugin DSL usage.
# catalog_entry generates rule-correct entries and validates existing TOML.

# Alias shape from Gradle docs: [a-z]([a-zA-Z0-9_.\-])*
_CATALOG_ALIAS_RE = re.compile(r"^[a-z]([a-zA-Z0-9_.\-]*)$")
# Fully reserved alias names (any section).
_CATALOG_RESERVED_NAMES = frozenset({"extensions", "class", "convention"})
# Cannot be the first subgroup of a library/plugin alias (Gradle docs).
_CATALOG_RESERVED_FIRST_SEGMENTS = frozenset({"bundles", "versions", "plugins"})
# Conventional default catalog path (Gradle auto-imports this file).
_DEFAULT_CATALOG_PATH = "gradle/libs.versions.toml"


def _catalog_alias_segments(alias: str) -> List[str]:
    """Split a catalog alias into accessor segments.

    Dashes, underscores, and dots become segment boundaries. camelCase stays
    as a single segment (Gradle's way to avoid nested subgroup accessors —
    ``groovyCore`` → ``libs.groovyCore``, not ``libs.groovy.core``).
    """
    parts = re.split(r"[-_.]+", alias)
    return [p for p in parts if p]


def _catalog_normalize_accessor_key(alias: str) -> str:
    """Normalize alias to the type-safe accessor key (dot form, camelCase kept)."""
    return ".".join(_catalog_alias_segments(alias))


def _catalog_clash_key(alias: str) -> str:
    """Normalized key used to detect accessor name clashes.

    Gradle treats ``someAlias`` and ``some-alias`` as the same accessor
    (troubleshooting: accessor name clashes). Clash detection therefore splits
    camelCase in addition to ``-``/``_``/``.``, then lowercases — unlike the
    emitted accessor string, which preserves camelCase segments.
    """
    segments: List[str] = []
    for part in _catalog_alias_segments(alias):
        camel_bits = re.sub(r"([a-z0-9])([A-Z])", r"\1\n\2", part).split("\n")
        segments.extend(b.lower() for b in camel_bits if b)
    return ".".join(segments)


def _to_kebab_catalog_alias(raw: str) -> str:
    """Convert an artifactId / plugin-id fragment into a kebab-case alias."""
    s = raw.strip()
    # Split dotted plugin ids / group-ish names on dots first.
    s = s.replace(".", "-")
    # camelCase / PascalCase → kebab
    s = re.sub(r"([a-z0-9])([A-Z])", r"\1-\2", s)
    s = s.replace("_", "-")
    s = re.sub(r"-{2,}", "-", s)
    s = s.strip("-").lower()
    # Alias must start with a letter.
    s = re.sub(r"^[^a-z]+", "", s)
    s = re.sub(r"[^a-z0-9_.\-]", "", s)
    return s


def _rewrite_reserved_catalog_alias(value: str) -> str:
    """Rewrite reserved whole-alias names and reserved first subgroups.

    ``extensions`` / ``class`` / ``convention`` are reserved as full alias names
    (Gradle docs). ``bundles`` / ``versions`` / ``plugins`` cannot be the first
    subgroup — ``versions-dependency`` becomes ``versionsDependency``.
    """
    if not value:
        return "lib"
    segs = _catalog_alias_segments(value)
    if not segs:
        return "lib"
    if value in _CATALOG_RESERVED_NAMES or value.lower() in _CATALOG_RESERVED_NAMES:
        return f"dep-{value}"
    if segs[0].lower() in _CATALOG_RESERVED_FIRST_SEGMENTS:
        if len(segs) == 1:
            return f"dep-{segs[0]}"
        rest = "".join(s[:1].upper() + s[1:] for s in segs[1:])
        return segs[0] + rest
    return value


def _sanitize_catalog_alias(alias: str, existing: Optional[set] = None) -> str:
    """Ensure alias is valid: format, reserved names/segments, unique."""
    existing = existing or set()
    candidate = _rewrite_reserved_catalog_alias(alias or "lib")
    # Enforce alias regex; fall back to stripped kebab.
    if not _CATALOG_ALIAS_RE.match(candidate):
        candidate = _to_kebab_catalog_alias(candidate) or "lib"
        if not _CATALOG_ALIAS_RE.match(candidate):
            candidate = "lib"
        candidate = _rewrite_reserved_catalog_alias(candidate)
        if not _CATALOG_ALIAS_RE.match(candidate):
            candidate = "lib"
    # Uniqueness against existing aliases (clash-key aware).
    base = candidate
    n = 2
    existing_norm = {_catalog_clash_key(a) for a in existing}
    while candidate in existing or _catalog_clash_key(candidate) in existing_norm:
        candidate = f"{base}-{n}"
        n += 1
    return candidate


def _library_accessor(alias: str, catalog_name: str = "libs") -> str:
    return f"{catalog_name}.{_catalog_normalize_accessor_key(alias)}"


def _plugin_accessor(alias: str, catalog_name: str = "libs") -> str:
    # Plugins MUST be applied via alias(...), never id(libs.plugins...).
    return f"alias({catalog_name}.plugins.{_catalog_normalize_accessor_key(alias)})"


def _plugin_id_from_coordinate(group_id: str, artifact_id: str) -> str:
    """Derive a Gradle plugin id from a Maven-ish coordinate."""
    if artifact_id.endswith(".gradle.plugin"):
        # Marker artifact: {id}:{id}.gradle.plugin
        return group_id
    if artifact_id == group_id:
        return group_id
    # Prefer a dotted artifactId when it looks like a plugin id.
    if "." in artifact_id and not artifact_id.endswith((".jar", ".pom")):
        return artifact_id
    return group_id


def _extract_version_refs(content: str) -> List[Dict[str, str]]:
    """Return raw version.ref usages with section + alias (unresolved)."""
    refs: List[Dict[str, str]] = []
    for section in ("libraries", "plugins"):
        m = re.search(rf"\[{section}\]([\s\S]*?)(?=\n\[|$)", content)
        if not m:
            continue
        for lm in re.finditer(r"^(\S+)\s*=\s*\{([^}]+)\}", m.group(1), re.MULTILINE):
            alias = lm.group(1)
            vref = re.search(r'version\.ref\s*=\s*"([^"]+)"', lm.group(2))
            if vref:
                refs.append({"section": section, "alias": alias, "versionRef": vref.group(1)})
    return refs


def _validate_alias_name(alias: str, section: str) -> List[Dict[str, str]]:
    """Validate one catalog alias; return violation dicts."""
    violations: List[Dict[str, str]] = []
    if not _CATALOG_ALIAS_RE.match(alias):
        violations.append({
            "rule": "invalid_alias_format",
            "detail": (
                f"{section} alias {alias!r} does not match "
                f"[a-z]([a-zA-Z0-9_.-])* required by Gradle version catalogs"
            ),
        })
    if alias in _CATALOG_RESERVED_NAMES or alias.lower() in _CATALOG_RESERVED_NAMES:
        violations.append({
            "rule": "reserved_alias",
            "detail": (
                f"{section} alias {alias!r} is reserved "
                f"(extensions/class/convention cannot be used as aliases)"
            ),
        })
    segs = _catalog_alias_segments(alias)
    if segs and segs[0].lower() in _CATALOG_RESERVED_FIRST_SEGMENTS:
        violations.append({
            "rule": "reserved_first_segment",
            "detail": (
                f"{section} alias {alias!r} starts with reserved subgroup "
                f"{segs[0]!r}; bundles/versions/plugins cannot be the first "
                f"segment (use e.g. versionsDependency or dependency-versions)"
            ),
        })
    return violations


# Keep declaration matching consistent with _parse_toml_catalog. Library
# shorthand shares the same pattern so its first two colons delimit the GA.
_CATALOG_TABLE_DECL_RE = re.compile(r"^(\S+)\s*=\s*\{([^}]+)\}", re.MULTILINE)
_CATALOG_LIB_SHORT_DECL_RE = re.compile(
    r'^(\S+)\s*=\s*"([^":]+):([^":]+)(?::([^"]+))?"',
    re.MULTILINE,
)
_CATALOG_PLUGIN_SHORT_DECL_RE = re.compile(
    r'^(\S+)\s*=\s*"([^":]+):([^"]+)"',
    re.MULTILINE,
)
# Plain version = "..." only. \bversion does not match version.ref, and the
# required quote does not match version = { ... }.
_CATALOG_PLAIN_VERSION_RE = re.compile(r'\bversion\s*=\s*"([^"]+)"')


def _first_named_alias(pattern, body, alias):
    """First parser-shaped declaration of ``alias`` in a catalog section body."""
    for match in pattern.finditer(body):
        if match.group(1) == alias:
            return match
    return None


def _declaration_through_closing_line(body, match):
    """Parser match extended through the closing physical line, including a trailing comment."""
    line_end = body.find("\n", match.end())
    if line_end == -1:
        line_end = len(body)
    return body[match.start():line_end]


def _replace_table_version(declaration, match, version):
    """Replace the first plain ``version = "..."`` the parser reads, or leave the line.

    Search is the table props (match group 2), not a trailing comment. That is
    the span ``_parse_toml_catalog`` reads, so a comment cannot become a pin.
    """
    props_start = match.start(2) - match.start()
    props_end = match.end(2) - match.start()
    found = _CATALOG_PLAIN_VERSION_RE.search(declaration, props_start, props_end)
    if not found:
        return declaration
    return declaration[:found.start(1)] + version + declaration[found.end(1):]


def _replace_library_shorthand_version(declaration, match, version):
    """Replace the text after the second colon in the quoted shorthand value.

    Preserve the original coordinate and any trailing comment. With fewer
    than two colons the declaration is versionless and stays unchanged.
    """
    text = match.group(0)
    open_rel = text.index('"')
    quoted_start = open_rel + 1
    quoted_end = len(text) - 1
    quoted = declaration[quoted_start:quoted_end]
    first = quoted.find(":")
    second = quoted.find(":", first + 1) if first != -1 else -1
    if second == -1:
        return declaration
    return declaration[:quoted_start + second + 1] + version + declaration[quoted_end:]


def _replace_plugin_shorthand_version(declaration, match, version):
    """Replace the segment after the first colon (parser group 3)."""
    rel_start = match.start(3) - match.start()
    rel_end = match.end(3) - match.start()
    return declaration[:rel_start] + version + declaration[rel_end:]


def _locate_catalog_alias(body, section, alias):
    """Declaration the catalog parser accepts for ``alias``, plus how to rewrite it.

    Libraries: first table match, else shorthand. Plugins: first shorthand
    match, else table. Same precedence as ``_parse_toml_catalog``.
    """
    if section == "plugins":
        match = _first_named_alias(_CATALOG_PLUGIN_SHORT_DECL_RE, body, alias)
        if match is not None:
            return match, "plugin_shorthand"
        match = _first_named_alias(_CATALOG_TABLE_DECL_RE, body, alias)
        if match is not None:
            return match, "table"
        return None
    match = _first_named_alias(_CATALOG_TABLE_DECL_RE, body, alias)
    if match is not None:
        return match, "table"
    match = _first_named_alias(_CATALOG_LIB_SHORT_DECL_RE, body, alias)
    if match is not None:
        return match, "library_shorthand"
    return None


def _rewrite_inline_catalog_declaration(catalog_toml, section, alias, version):
    """Existing alias declaration with only its plain version literal replaced.

    Returns the original declaration when it has no plain version literal
    (versionless table or shorthand, or ``version = { ... }``), and None when
    that declaration cannot be located. Does not invent ``version.ref`` or a
    new pin. Section bounds match ``_parse_toml_catalog``.
    """
    found = re.search(rf"\[{section}\]([\s\S]*?)(?=\n\[|$)", catalog_toml)
    if not found:
        return None
    located = _locate_catalog_alias(found.group(1), section, alias)
    if located is None:
        return None
    match, kind = located
    declaration = _declaration_through_closing_line(found.group(1), match)
    if kind == "library_shorthand":
        return _replace_library_shorthand_version(declaration, match, version)
    if kind == "plugin_shorthand":
        return _replace_plugin_shorthand_version(declaration, match, version)
    return _replace_table_version(declaration, match, version)


def generate_catalog_entry(
    group_id: str,
    artifact_id: str,
    version: Optional[str] = None,
    kind: str = "library",
    catalog_toml: Optional[str] = None,
    catalog_name: str = "libs",
    alias: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a rule-correct catalog entry + minimal diff suggestion (#288)."""
    kind = kind if kind in ("library", "plugin") else "library"
    parsed = _parse_toml_catalog(catalog_toml or "")
    existing_lib = set(parsed.get("libraries") or {})
    existing_plugin = set(parsed.get("plugins") or {})
    existing_versions = set((parsed.get("versions") or {}).keys())
    existing = existing_plugin if kind == "plugin" else existing_lib

    # Preferred alias before uniqueness suffix — used to detect version bumps
    # against an existing catalog entry (do not invent alias-2 when bumping).
    if kind == "plugin":
        plugin_id = _plugin_id_from_coordinate(group_id, artifact_id)
        preferred_raw = alias or _to_kebab_catalog_alias(
            "-".join([p for p in plugin_id.split(".") if p][-2:])
            if len([p for p in plugin_id.split(".") if p]) >= 2
            else plugin_id
        )
    else:
        plugin_id = None
        preferred_raw = alias or (
            _to_kebab_catalog_alias(artifact_id)
            or _to_kebab_catalog_alias(group_id.split(".")[-1])
        )
    preferred = _sanitize_catalog_alias(preferred_raw, existing=set())
    bump_existing = bool(catalog_toml and version and preferred in existing)
    chosen = preferred if bump_existing else _sanitize_catalog_alias(preferred_raw, existing)

    if kind == "plugin":
        accessor = _plugin_accessor(chosen, catalog_name)
        version_key = _sanitize_catalog_alias(
            _to_kebab_catalog_alias(chosen) or chosen, existing_versions
        )
        if version:
            lib_line = f'{chosen} = {{ id = "{plugin_id}", version.ref = "{version_key}" }}'
            ver_line = f'{version_key} = "{version}"'
            entry_toml = f"[versions]\n{ver_line}\n\n[plugins]\n{lib_line}\n"
            suggested = (
                f"# Minimal addition to {_DEFAULT_CATALOG_PATH}\n"
                f"[versions]\n{ver_line}\n\n[plugins]\n{lib_line}\n\n"
                f"# Apply in plugins {{ }} with:\n# {accessor}\n"
                f"# Do NOT write id({catalog_name}.plugins.{_catalog_normalize_accessor_key(chosen)})\n"
            )
        else:
            lib_line = f'{chosen} = {{ id = "{plugin_id}" }}'
            ver_line = None
            entry_toml = f"[plugins]\n{lib_line}\n"
            suggested = (
                f"# Minimal addition to {_DEFAULT_CATALOG_PATH}\n"
                f"[plugins]\n{lib_line}\n\n"
                f"# Apply in plugins {{ }} with:\n# {accessor}\n"
            )
        entry = {
            "section": "plugins",
            "alias": chosen,
            "id": plugin_id,
            "version": version,
            "versionRef": version_key if version else None,
            "tomlLine": lib_line,
            "versionLine": ver_line,
        }
    else:
        accessor = _library_accessor(chosen, catalog_name)
        version_key = _sanitize_catalog_alias(
            _to_kebab_catalog_alias(chosen) or chosen, existing_versions
        )
        module = f"{group_id}:{artifact_id}"
        if version:
            lib_line = f'{chosen} = {{ module = "{module}", version.ref = "{version_key}" }}'
            ver_line = f'{version_key} = "{version}"'
            entry_toml = f"[versions]\n{ver_line}\n\n[libraries]\n{lib_line}\n"
            suggested = (
                f"# Minimal addition to {_DEFAULT_CATALOG_PATH}\n"
                f"[versions]\n{ver_line}\n\n[libraries]\n{lib_line}\n\n"
                f"# Use in dependencies {{ }}:\n# implementation({accessor})\n"
            )
        else:
            lib_line = f'{chosen} = {{ module = "{module}" }}'
            ver_line = None
            entry_toml = f"[libraries]\n{lib_line}\n"
            suggested = (
                f"# Minimal addition to {_DEFAULT_CATALOG_PATH}\n"
                f"[libraries]\n{lib_line}\n\n"
                f"# Use in dependencies {{ }}:\n# implementation({accessor})\n"
            )
        entry = {
            "section": "libraries",
            "alias": chosen,
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
            "versionRef": version_key if version else None,
            "tomlLine": lib_line,
            "versionLine": ver_line,
        }

    # If the alias already exists in the provided catalog, prefer a version-only bump.
    if bump_existing:
        bump_lines = []
        # Prefer bumping version.ref target when present in raw TOML.
        section = "plugins" if kind == "plugin" else "libraries"
        raw_refs = [r for r in _extract_version_refs(catalog_toml or "") if r["alias"] == chosen and r["section"] == section]
        if raw_refs:
            vref = raw_refs[0]["versionRef"]
            bump_lines.append(f'# Update existing [versions] key only\n{vref} = "{version}"')
            suggested = "\n".join(bump_lines) + "\n"
            entry["updateKind"] = "version_ref_bump"
            entry["versionRef"] = vref
        else:
            # Inline version in the table/shorthand — replace just the version
            # literal. A synthetic version.ref line points at a [versions] key
            # this alias does not have.
            header = f"# Update version on existing [{section}] alias {chosen!r}"
            declaration = _rewrite_inline_catalog_declaration(
                catalog_toml or "",
                section,
                chosen,
                version,
            )
            if declaration is None:
                suggested = header + "\n"
                entry["tomlLine"] = None
            else:
                suggested = header + "\n" + declaration + "\n"
                entry["tomlLine"] = declaration
            entry["updateKind"] = "inline_or_line_replace"
            entry["versionRef"] = None
            entry["versionLine"] = None
        entry["tomlSnippet"] = suggested
    else:
        entry["updateKind"] = "add"
        entry["tomlSnippet"] = entry_toml

    # Report when a caller-supplied alias had to be rewritten; chosen alias is
    # always rule-correct so we do not re-emit validate findings against it.
    alias_violations: List[Dict[str, str]] = []
    if alias and alias != chosen:
        alias_violations.append({
            "rule": "alias_sanitized",
            "detail": f"requested alias {alias!r} was adjusted to valid alias {chosen!r}",
        })
        alias_violations.extend(_validate_alias_name(alias, entry["section"] or ""))

    return {
        "alias": chosen,
        "accessor": accessor,
        "entry": entry,
        "suggestedDiff": suggested,
        "violations": alias_violations,
        "catalogPath": _DEFAULT_CATALOG_PATH,
        "notes": [
            "Gradle has no built-in command to update version catalogs; apply the minimal diff manually.",
            "Plugin catalog entries must be applied with alias(libs.plugins.*), never id(libs.plugins.*).",
            "Type-safe catalog accessors are not available inside subprojects {} or buildscript {} blocks.",
        ],
    }


def validate_catalog(
    catalog_toml: str,
    build_content: Optional[str] = None,
    catalog_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate catalog TOML (+ optional build script text) against Gradle rules (#288)."""
    violations: List[Dict[str, str]] = []
    if catalog_path:
        norm = catalog_path.replace("\\", "/").lstrip("./")
        base = os.path.basename(norm)
        # Default catalog must be exactly gradle/libs.versions.toml; other
        # *.versions.toml files are valid only when registered in settings.
        if base == "libs.versions.toml" and norm != _DEFAULT_CATALOG_PATH and not norm.endswith(
            "/" + _DEFAULT_CATALOG_PATH
        ):
            violations.append({
                "rule": "catalog_path",
                "detail": (
                    f"default catalog filename must be {_DEFAULT_CATALOG_PATH!r} "
                    f"(Gradle auto-imports only that path); got {catalog_path!r}"
                ),
            })
        elif not base.endswith(".versions.toml"):
            violations.append({
                "rule": "catalog_path",
                "detail": (
                    f"catalog file {catalog_path!r} should use a "
                    f"*.versions.toml basename (convention: {_DEFAULT_CATALOG_PATH})"
                ),
            })

    parsed = _parse_toml_catalog(catalog_toml or "")
    versions = parsed.get("versions") or {}
    libraries = parsed.get("libraries") or {}
    plugins = parsed.get("plugins") or {}

    for alias in libraries:
        violations.extend(_validate_alias_name(alias, "libraries"))
    for alias in plugins:
        violations.extend(_validate_alias_name(alias, "plugins"))
    for alias in versions:
        # Version aliases share the same naming rules / reserved words.
        violations.extend(_validate_alias_name(alias, "versions"))

    # Accessor clashes: someAlias vs some-alias share one clash key.
    for section_name, table in (("libraries", libraries), ("plugins", plugins), ("versions", versions)):
        by_key: Dict[str, List[str]] = {}
        for alias in table:
            by_key.setdefault(_catalog_clash_key(alias), []).append(alias)
        for key, aliases in by_key.items():
            if len(aliases) > 1:
                violations.append({
                    "rule": "accessor_clash",
                    "detail": (
                        f"{section_name} aliases {aliases!r} normalize to the same "
                        f"accessor clash key {key!r}"
                    ),
                })

    for ref in _extract_version_refs(catalog_toml or ""):
        if ref["versionRef"] not in versions:
            violations.append({
                "rule": "undefined_version_ref",
                "detail": (
                    f"{ref['section']} alias {ref['alias']!r} references missing "
                    f"version {ref['versionRef']!r}"
                ),
            })

    if build_content:
        # id(libs.plugins.x) is invalid — must use alias(libs.plugins.x).
        for m in re.finditer(
            r"\bid\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\.plugins\.([a-zA-Z0-9.]+)\s*\)",
            build_content,
        ):
            catalog = m.group(1)
            plugin_acc = m.group(2)
            violations.append({
                "rule": "plugin_id_accessor_misuse",
                "detail": (
                    f"found id({catalog}.plugins.{plugin_acc}) — use "
                    f"alias({catalog}.plugins.{plugin_acc}) instead"
                ),
            })
        # Catalog accessors are not available in subprojects { } / buildscript { }.
        for block_name in ("subprojects", "buildscript"):
            pos = 0
            while True:
                found = _find_block(build_content, block_name, pos)
                if not found:
                    break
                body, _start, end = found
                if re.search(r"\blibs\.[a-zA-Z_]", body) or re.search(
                    r"\balias\s*\(\s*libs\.", body
                ):
                    violations.append({
                        "rule": "libs_accessor_unavailable_in_block",
                        "detail": (
                            f"type-safe libs accessors are not available inside "
                            f"{block_name} {{ }}; move catalog usage to the root "
                            f"project or a regular subproject build script"
                        ),
                    })
                    break
                pos = end

    return {
        "violations": violations,
        "aliasCount": {
            "versions": len(versions),
            "libraries": len(libraries),
            "plugins": len(plugins),
        },
        "catalogPath": catalog_path or _DEFAULT_CATALOG_PATH,
    }


def handle_catalog_entry(args: Dict) -> Any:
    """MCP handler for catalog_entry (#288) — generate or validate catalog edits."""
    mode = args.get("mode") or "generate"
    if mode not in ("generate", "validate"):
        return {
            "error": f"mode must be 'generate' or 'validate', got {mode!r}",
            "violations": [{"rule": "invalid_mode", "detail": f"unsupported mode {mode!r}"}],
        }

    catalog_toml = args.get("catalogToml")
    if catalog_toml is not None and not isinstance(catalog_toml, str):
        catalog_toml = str(catalog_toml)

    if mode == "validate":
        build_content = args.get("buildContent")
        if build_content is not None and not isinstance(build_content, str):
            build_content = str(build_content)
        catalog_path = args.get("catalogPath")
        if not catalog_toml and args.get("projectPath"):
            # Convenience: read default catalog from project when TOML omitted.
            root = args.get("projectPath") or os.getcwd()
            candidate = os.path.join(root, _DEFAULT_CATALOG_PATH)
            if os.path.isfile(candidate):
                with open(candidate, encoding="utf-8") as fh:
                    catalog_toml = fh.read()
                catalog_path = catalog_path or _DEFAULT_CATALOG_PATH
        if catalog_toml is None:
            return {
                "error": "validate mode requires catalogToml (or a projectPath with gradle/libs.versions.toml)",
                "violations": [{
                    "rule": "missing_catalog",
                    "detail": "catalogToml is required for validate when the default catalog file is absent",
                }],
            }
        return validate_catalog(catalog_toml, build_content=build_content, catalog_path=catalog_path)

    # generate
    coord = args.get("coordinate") or {}
    if not isinstance(coord, dict):
        return {
            "error": "coordinate must be an object with groupId and artifactId",
            "violations": [{"rule": "missing_coordinate", "detail": "coordinate is required for generate"}],
        }
    group_id = coord.get("groupId")
    artifact_id = coord.get("artifactId")
    version = coord.get("version")
    if not group_id or not artifact_id:
        return {
            "error": "coordinate.groupId and coordinate.artifactId are required for generate",
            "violations": [{"rule": "missing_coordinate", "detail": "groupId and artifactId are required"}],
        }
    kind = args.get("kind") or "library"
    return generate_catalog_entry(
        group_id=group_id,
        artifact_id=artifact_id,
        version=version,
        kind=kind if isinstance(kind, str) else "library",
        catalog_toml=catalog_toml,
        catalog_name=args.get("catalogName") or "libs",
        alias=args.get("alias"),
    )


def _parse_gradle_deps(content: str, source_file: str) -> List[Dict]:
    """Returns list of dep dicts with keys: groupId, artifactId, version,
    configuration, catalogRef, isPlatform, platformKind."""
    content = _strip_gradle_comments(content)
    # A constraints block uses the same notation as direct dependencies, but
    # can influence a transitive selection without adding any direct edge.
    # Exclude whole blocks, including nested version/because declarations.
    constraint_tokens = re.compile(r"""["']|\bconstraints\s*\{""")
    spans = []
    pos = 0
    while token := constraint_tokens.search(content, pos):
        if token[0] in ('"', "'"):
            pos = _skip_string_literal(content, token.start())
            continue
        _, pos = _scan_balanced(content, token.end() - 1)
        spans.append((token.start(), pos))
    content = _excise_spans(content, spans)
    deps = []
    config_pattern = _GRADLE_CONFIGURATION_PATTERN

    # String notation: implementation("group:artifact:version")
    # Optional platform()/enforcedPlatform() wrapper around the quoted GAV (#346/#286).
    # Version stops at ':' (classifier) or '@' (extension); trailing
    # `:classifier` / `@ext` / `:classifier@ext` are optional and discarded.
    string_re = re.compile(
        rf'\b({config_pattern})\s*[( ]\s*'
        rf'(?:(enforcedPlatform|platform)\s*\(\s*)?'
        rf'["\']'
        rf'([^"\':\s]+):([^"\':\s]+)'
        rf'(?::([^"\':@]+))?(?::[^"\'@]+)?(?:@[^"\']+)?["\']',
    )
    for m in string_re.finditer(content):
        platform_kind = m.group(2)  # "platform" | "enforcedPlatform" | None
        deps.append({
            "groupId": m.group(3),
            "artifactId": m.group(4),
            "version": m.group(5),
            "configuration": m.group(1),
            "catalogRef": None,
            "isPlatform": platform_kind is not None,
            "platformKind": platform_kind,
        })

    # Catalog accessor: implementation(libs.foo.bar), implementation libs.foo.bar or
    # implementation(platform(libs.foo.bar)) / enforcedPlatform(libs...) (#286).
    catalog_re = re.compile(
        rf'\b({config_pattern})(?:\s*\(\s*|\s+)'
        rf'(?:(enforcedPlatform|platform)\s*\(\s*)?'
        r'([a-zA-Z_][a-zA-Z0-9_]*)\.([a-zA-Z0-9.]+)(?=\s*(?:[);}]|$))',
        re.MULTILINE,
    )
    for m in catalog_re.finditer(content):
        platform_kind = m.group(2)
        deps.append({
            "groupId": None,
            "artifactId": None,
            "version": None,
            "configuration": m.group(1),
            "catalogRef": f"{m.group(3)}.{m.group(4)}",
            "isPlatform": platform_kind is not None,
            "platformKind": platform_kind,
        })

    return deps


# Gradle `kotlin("X")` shorthand expands to the `org.jetbrains.kotlin.X` plugin
# id. Well-known shorthands are mapped explicitly; any other arg falls back to
# the generic `org.jetbrains.kotlin.<arg>` form.
_KOTLIN_SHORTHAND_MAP = {
    "jvm": "org.jetbrains.kotlin.jvm",
    "android": "org.jetbrains.kotlin.android",
    "kapt": "org.jetbrains.kotlin.kapt",
    "plugin.serialization": "org.jetbrains.kotlin.plugin.serialization",
    "multiplatform": "org.jetbrains.kotlin.multiplatform",
    "plugin.compose": "org.jetbrains.kotlin.plugin.compose",
    "native.cocoapods": "org.jetbrains.kotlin.native.cocoapods",
    "plugin.parcelize": "org.jetbrains.kotlin.plugin.parcelize",
}


def _parse_gradle_plugins_block(content: str, is_settings: bool = False) -> List[Dict]:
    """Parse plugins {} DSL blocks. Returns list of {pluginId, version, catalogRef}."""
    results = []
    # Find plugins { } blocks
    plugins_re = re.compile(r'\bplugins\s*\{([^}]*)\}', re.DOTALL)
    for block_m in plugins_re.finditer(content):
        block = block_m.group(1)
        # id("plugin.id") version "1.0" — Kotlin/Groovy DSL with parentheses.
        id_ver_re = re.compile(r'\bid\s*\(\s*["\']([^"\']+)["\']\s*\)(?:\s+version\s+["\']([^"\']+)["\'])?')
        for m in id_ver_re.finditer(block):
            results.append({"pluginId": m.group(1), "version": m.group(2), "catalogRef": None, "settingsBlock": is_settings})
        # id 'plugin.id' version '1.0' — Groovy DSL without parentheses (space
        # separator). `\s+` after `id` excludes the parenthesised form above, so
        # no declaration is matched twice.
        id_noparen_re = re.compile(r'\bid\s+["\']([^"\']+)["\'](?:\s+version\s+["\']([^"\']+)["\'])?')
        for m in id_noparen_re.finditer(block):
            results.append({"pluginId": m.group(1), "version": m.group(2), "catalogRef": None, "settingsBlock": is_settings})
        # kotlin("jvm") version "1.9.0" — shorthand mapped to org.jetbrains.kotlin.<arg>.
        kotlin_re = re.compile(r'\bkotlin\s*\(\s*["\']([^"\']+)["\']\s*\)(?:\s+version\s+["\']([^"\']+)["\'])?')
        for m in kotlin_re.finditer(block):
            arg = m.group(1)
            plugin_id = _KOTLIN_SHORTHAND_MAP.get(arg, f"org.jetbrains.kotlin.{arg}")
            results.append({"pluginId": plugin_id, "version": m.group(2), "catalogRef": None, "settingsBlock": is_settings})
        # alias(libs.plugins.foo)
        alias_re = re.compile(r'\balias\s*\(\s*([a-zA-Z_][a-zA-Z0-9_]*)\.plugins\.([a-zA-Z0-9.]+)\s*\)')
        for m in alias_re.finditer(block):
            ref = f"{m.group(1)}.plugins.{m.group(2)}"
            results.append({"pluginId": None, "version": None, "catalogRef": ref, "settingsBlock": is_settings})
    return results


def _parse_buildscript_classpath(content: str) -> List[Dict]:
    """Parse buildscript { dependencies { classpath(...) } } using brace-balanced blocks.

    Uses `_find_block` so nested `repositories { }` / `dependencies { }` do not truncate
    the buildscript body at the first `}` (brace-naive non-greedy regex did).
    """
    results = []
    # Same classifier/@ext stripping as `_parse_gradle_deps` string notation.
    cp_re = re.compile(
        r'\bclasspath\s*\(["\']'
        r'([^"\':\s]+):([^"\':\s]+)'
        r'(?::([^"\':@]+))?(?::[^"\'@]+)?(?:@[^"\']+)?["\']'
    )
    pos = 0
    while True:
        found = _find_block(content, "buildscript", pos)
        if not found:
            break
        bs_body, _start, end = found
        deps = _find_block(bs_body, "dependencies")
        scan = deps[0] if deps else bs_body
        for m in cp_re.finditer(scan):
            results.append(
                {"groupId": m.group(1), "artifactId": m.group(2), "version": m.group(3)}
            )
        pos = end
    return results


def _parse_settings_modules(content: str) -> List[str]:
    """Extract include(":module") / include ':module' declarations from settings.gradle[.kts].

    Accepts parenthesised and Groovy space-form calls, and every quoted argument in a
    multi-module statement (`include(":app", ":core")` / `include ':app', ':core'`).
    `includeBuild` is not matched (`\\binclude\\b` requires a word boundary after
    `include`).
    """
    results = []
    for m in re.finditer(r"\binclude\b\s*", content):
        rest = content[m.end() :]
        if rest.startswith("("):
            end = rest.find(")")
            args = rest[1:] if end == -1 else rest[1:end]
        else:
            nl = rest.find("\n")
            args = rest if nl == -1 else rest[:nl]
            comment = args.find("//")
            if comment != -1:
                args = args[:comment]
        for q in re.finditer(r"""["']([^"']+)["']""", args):
            results.append(q.group(1))
    return results


def _parse_settings_catalogs(content: str) -> List[Dict]:
    """Extract version catalog descriptors from settings.gradle[.kts]. Returns [{name, tomlPath}]."""
    results = []
    # versionCatalogs { libs { from(files("gradle/libs.versions.toml")) } }
    pos = 0
    while True:
        catalogs = _find_block(content, "versionCatalogs", pos)
        if not catalogs:
            break
        block, _, pos = catalogs
        # Groovy DSL: name { from(files("path")) }
        entry_re = re.compile(r'(\w+)\s*\{[^}]*from\s*\(\s*files?\s*\(\s*["\']([^"\']+)["\']\s*\)', re.DOTALL)
        for m in entry_re.finditer(block):
            results.append({"name": m.group(1), "tomlPath": m.group(2)})
        # Kotlin DSL: create("name") { from(files("path")) }. The `create(` literal
        # is not matched by the Groovy `\w+\s*\{` form above, so the two never
        # double-count. A bodyless create("name") with no from(files(...)) yields
        # no descriptor — scan_project() then supplies the default libs catalog.
        create_re = re.compile(
            r'create\s*\(\s*["\']([^"\']+)["\']\s*\)\s*\{[^}]*from\s*\(\s*files?\s*\(\s*["\']([^"\']+)["\']\s*\)',
            re.DOTALL,
        )
        for m in create_re.finditer(block):
            results.append({"name": m.group(1), "tomlPath": m.group(2)})
    return results


# Only direct children are in scope. A plugin's configuration can contain
# arbitrary tags, including entire nested dependencies or management blocks.
_MAVEN_TAG = re.compile(
    r"""<(/?)([\w:.-]+)(?:\s(?:[^<>"']|"[^"]*"|'[^']*')*)?/?>"""
)


def _maven_children(xml: str, *, complete: bool = False) -> List[Tuple[str, str]]:
    """Return immediate children. A complete document cannot have stray markup."""
    children: List[Tuple[str, str]] = []
    stack: List[Tuple[str, int]] = []
    end = 0
    for tag in _MAVEN_TAG.finditer(xml):
        if complete:
            gap = xml[end:tag.start()]
            if "<" in gap or (len(stack) <= 1 and gap.strip()):
                return []
            end = tag.end()
        closing, name = tag.groups()
        if closing:
            if complete and tag[0][2:-1].strip() != name:
                return []
            if not stack or stack[-1][0] != name:
                # Do not let an unbalanced nested block escape into its parent.
                if complete:
                    return []
                break
            _, start = stack.pop()
            if not stack:
                children.append((name, xml[start:tag.start()]))
        elif tag.group().endswith("/>"):
            if not stack:
                children.append((name, ""))
        else:
            stack.append((name, tag.end()))
    if complete and (stack or xml[end:].strip()):
        return []
    return children


def _maven_element_xml(content: str) -> str:
    """Keep declarations separate from comments, instructions and CDATA examples."""
    def literal(match: re.Match) -> str:
        # CDATA can contain a literal value or markup quoted as an example.
        text = match[1] or ""
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    return re.sub(r"<!--.*?-->|<!\[CDATA\[(.*?)\]\]>|<\?.*?\?>", literal, content, flags=re.DOTALL)


def _published_pom_properties(
    sections: Dict[str, str], group_id: str, artifact_id: str, version: str,
) -> Dict[str, str]:
    props = {k: v.strip() for k, v in _maven_children(sections.get("properties", "")) if "<" not in v}
    for key, expected in (("groupId", group_id), ("artifactId", artifact_id), ("version", version)):
        value = sections.get(key, expected).strip()
        for prefix in ("", "project.", "pom."):
            props[prefix + key] = value
    return props


def _published_pom_sections(
    pom_xml: str, group_id: str, artifact_id: str, version: str,
) -> Optional[Dict[str, str]]:
    """Require one complete project and check its own declared coordinate.

    Unlike local snippets, a repository response supplies evidence about a
    specific GAV. A dependency's or parent's coordinate cannot stand in for
    the project's own declaration.
    """
    top = _maven_children(_maven_element_xml(pom_xml).lstrip("\ufeff"), complete=True)
    if len(top) != 1 or top[0][0] != "project":
        return None
    children = _maven_children(top[0][1])
    sections = dict(children)
    if len(sections) != len(children):
        return None
    props = _published_pom_properties(sections, group_id, artifact_id, version)
    for key, expected in (("groupId", group_id), ("artifactId", artifact_id), ("version", version)):
        if key in sections and _interpolate_pom_props(sections[key].strip(), props) != expected:
            return None
    return sections


def _maven_project_sections(content: str) -> Dict[str, str]:
    """Scope a POM to project children, also accepting standalone snippets."""
    top = _maven_children(_maven_element_xml(content))
    if len(top) == 1 and top[0][0] == "project":
        return dict(_maven_children(top[0][1]))
    sections = dict(top)
    # Accept both the surrounding container and bare declarations, but
    # never look through a plugin, profile or other wrapper for them.
    for item in ("dependency", "module"):
        if item in sections:
            container = "dependencies" if item == "dependency" else "modules"
            sections[container] = "".join(
                f"<{item}>{body}</{item}>" for name, body in top if name == item
            )
    return sections


def _parse_maven_deps(content: str) -> List[Dict]:
    """Read only project/dependencies/dependency declarations."""
    return _maven_dependencies(_maven_project_sections(content).get("dependencies", ""))


def _maven_management_xml(sections: Dict[str, str]) -> str:
    """Keep only the project fields used by the BOM and parent readers."""
    return "".join(
        f"<{tag}>{sections[tag]}</{tag}>"
        for tag in ("groupId", "artifactId", "version", "parent", "properties", "dependencyManagement")
        if tag in sections
    )


def _maven_dependencies(
    dependencies: str, props: Optional[Dict[str, str]] = None, *, managed: bool = False,
) -> List[Dict]:
    """Parse one project's application or management list, never a nested plugin."""
    deps = []
    for name, block in _maven_children(dependencies):
        if name != "dependency":
            continue
        fields = dict(_maven_children(block))
        gid_m = fields.get("groupId")
        aid_m = fields.get("artifactId")
        if not gid_m or not aid_m:
            continue
        group_id = _interpolate_pom_props(gid_m.strip(), props or {})
        artifact_id = _interpolate_pom_props(aid_m.strip(), props or {})
        declared = fields.get("version", "").strip()
        version = _interpolate_pom_props(declared, props or {}) or None
        scope = _interpolate_pom_props(fields.get("scope", "").strip(), props or {})
        dep_type = _interpolate_pom_props(fields.get("type", "").strip(), props or {})
        classifier = _interpolate_pom_props(fields.get("classifier", "").strip(), props or {})
        row: Dict[str, Any] = {"groupId": group_id, "artifactId": artifact_id, "version": version}
        if dep_type and dep_type != "jar":
            row["type"] = dep_type
        if classifier:
            row["classifier"] = classifier
        if managed:
            row["isImportBom"] = scope == "import" and dep_type == "pom"
        else:
            row["configuration"] = SCOPE_TO_CONFIG.get(scope or "compile", "implementation")
        if declared and (not version or "${" in version):
            # An unresolved explicit value cannot inherit a different pin.
            row["version"] = None
            row["_unresolvedVersion"] = True
        deps.append(row)
    return deps


def _parse_maven_modules(content: str) -> List[str]:
    return _maven_modules(_maven_project_sections(content))


def _maven_modules(sections: Dict[str, str]) -> List[str]:
    return [
        body.strip() for name, body in _maven_children(sections.get("modules", ""))
        if name == "module" and body.strip()
    ]


# ---------------------------------------------------------------------------
# Repository discovery (project-declared repos) — discovery layer only.
# A hand-written brace scanner is required because regex cannot balance nested
# `{ }` blocks; scoping correctness (plugin vs dependency repos) depends on it.
# ---------------------------------------------------------------------------

# Gradle shorthand repository accessors → (function name, friendly name, URL).
_GRADLE_SHORTHANDS = (
    ("mavenCentral", "Maven Central", MAVEN_CENTRAL_URL),
    ("google", "Google Maven", GOOGLE_MAVEN_URL),
    ("gradlePluginPortal", "Gradle Plugin Portal", GRADLE_PLUGIN_PORTAL_URL),
)

# Container blocks whose nested repositories belong to the PLUGIN scope.
_GRADLE_PLUGIN_CONTAINERS = ("pluginManagement", "buildscript")
# Container block whose nested repositories belong to the DEPENDENCY scope.
_GRADLE_DEP_CONTAINER = "dependencyResolutionManagement"

# Gradle's own default when `repositoriesMode` is not declared (#318).
_DEFAULT_REPOSITORIES_MODE = "PREFER_PROJECT"
# Matches `repositoriesMode.set(RepositoriesMode.X)` (Kotlin/Groovy DSL call
# form, the only form Groovy supports) and `repositoriesMode = RepositoriesMode.X`
# (Kotlin DSL property-assignment sugar), with or without the `RepositoriesMode.`
# qualifier — mirrors the fully-qualified-vs-bare tolerance already used for
# other enum-valued settings in this file.
_REPOSITORIES_MODE_RE = re.compile(
    r"\brepositoriesMode\s*(?:\.\s*set\s*\(|=)\s*(?:RepositoriesMode\.)?"
    r"(PREFER_PROJECT|FAIL_ON_PROJECT_REPOS)\b"
)


def _parse_repositories_mode(block_body: str) -> Optional[str]:
    """Extract `repositoriesMode` from a `dependencyResolutionManagement { }`
    body. Returns None when not declared (caller applies Gradle's own default,
    PREFER_PROJECT)."""
    m = _REPOSITORIES_MODE_RE.search(block_body)
    return m.group(1) if m else None


def _maven_local_url() -> str:
    """file:// marker for mavenLocal(); never HTTP-queried, just recorded."""
    return "file://" + os.path.expanduser(os.path.join("~", ".m2", "repository"))


# Gradle repository content filtering (#320): `content { includeGroup(...) }` /
# `content { includeGroupByRegex(...) }` inside a `maven {}` block, or the
# `exclusiveContent { forRepository { maven {...} }; filter { includeGroup(...) } }`
# shorthand, scope a repo declaration to only the group(s) it actually serves
# (e.g. JitPack scoped to `com.github.*`). Multiple calls in one block are
# OR-matched — a repo can allow more than one group.
_INCLUDE_GROUP_RE = re.compile(r"\bincludeGroup\s*\(\s*[\"']([^\"']+)[\"']\s*\)")
_INCLUDE_GROUP_REGEX_RE = re.compile(r"\bincludeGroupByRegex\s*\(\s*[\"']([^\"']+)[\"']\s*\)")


def _parse_group_filters(block_body: str) -> List[Dict[str, str]]:
    """Extract `includeGroup`/`includeGroupByRegex` calls from a `content {}` or
    `filter {}` block body into ``[{"type": "exact"|"regex", "value": ...}]``."""
    filters: List[Dict[str, str]] = []
    for m in _INCLUDE_GROUP_RE.finditer(block_body):
        filters.append({"type": "exact", "value": m.group(1)})
    for m in _INCLUDE_GROUP_REGEX_RE.finditer(block_body):
        # A normal (non-raw) Kotlin/Groovy string literal requires a doubled
        # backslash to produce one literal backslash character, so the
        # idiomatic on-disk form of this call is
        # includeGroupByRegex("com\\.github\\..*") (Gradle's own docs use
        # exactly this shape for JitPack). Collapsing doubled backslashes here
        # recovers the single-backslash Java/Kotlin regex the string decodes
        # to at compile time; a pattern already written with single
        # backslashes (e.g. inside a raw/triple-quoted string) has no `\\` to
        # collapse and passes through unchanged.
        pattern = m.group(1).replace("\\\\", "\\")
        filters.append({"type": "regex", "value": pattern})
    return filters


def _repo_matches_group(entry: Dict[str, Any], group_id: str) -> bool:
    """True when `entry` carries no `group_filters` (unfiltered repos are queried
    for every group, unchanged from pre-#320 behavior), or when `group_id`
    matches at least one attached filter: exact equality for `includeGroup`,
    full-string regex match for `includeGroupByRegex` (mirrors Gradle's own
    `Pattern.matches` semantics — a partial match is not enough). An invalid
    regex is treated as non-matching rather than raising."""
    filters = entry.get("group_filters")
    if not filters:
        return True
    for f in filters:
        if f["type"] == "exact":
            if f["value"] == group_id:
                return True
        else:
            try:
                if re.fullmatch(f["value"], group_id):
                    return True
            except re.error:
                continue
    return False


def _skip_string_literal(content: str, i: int) -> int:
    """`content[i]` is an opening quote; return the index just past its match.
    Handles backslash escapes; an unterminated string consumes to end."""
    quote = content[i]
    n = len(content)
    i += 1
    while i < n:
        c = content[i]
        if c == "\\":
            i += 2
            continue
        if c == quote:
            return i + 1
        i += 1
    return n


def _scan_balanced(content: str, brace_idx: int) -> Tuple[str, int]:
    """Given the index of an opening `{`, walk a brace-depth counter and return
    (body_without_outer_braces, index_just_past_the_closing_brace). Braces inside
    string literals (`"`/`'`) and `//` line comments are ignored. An unbalanced
    block returns the remainder of the content."""
    n = len(content)
    body_start = brace_idx + 1
    depth = 0
    i = brace_idx
    while i < n:
        c = content[i]
        if c == '"' or c == "'":
            i = _skip_string_literal(content, i)
            continue
        if c == "/" and i + 1 < n and content[i + 1] == "/":
            nl = content.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return content[body_start:i], i + 1
        i += 1
    return content[body_start:], n


def _find_block(content: str, header: str, start: int = 0) -> Optional[Tuple[str, int, int]]:
    """Locate the first `header { ... }` block at/after `start`. Returns
    (body, header_start_index, index_past_closing_brace) or None.

    The header token is matched on word boundaries (so `maven` does not match
    `mavenCentral`, and `maven(...)` calls are skipped — only `maven {` counts).
    Limitation: the header search itself is NOT string/comment-aware (only the
    body brace-scan is), so a commented-out `// pluginManagement {` header could
    still be picked up; real builds rarely comment out container headers."""
    pattern = re.compile(r"\b" + re.escape(header) + r"\b")
    pos = start
    n = len(content)
    while True:
        m = pattern.search(content, pos)
        if not m:
            return None
        i = m.end()
        while i < n and content[i] in " \t\r\n":
            i += 1
        if i < n and content[i] == "{":
            body, after = _scan_balanced(content, i)
            return body, m.start(), after
        pos = m.end()


def _extract_block(content: str, header: str) -> Optional[str]:
    """Return the balanced `{ ... }` body of the first `header` block, or None
    if no such block exists. String/comment-aware (see `_scan_balanced`)."""
    found = _find_block(content, header)
    return found[0] if found else None


def _excise_spans(content: str, spans: List[Tuple[int, int]]) -> str:
    """Return `content` with the given [start, end) ranges removed (merging
    overlaps). Used to drop already-consumed container blocks before searching
    for the bare top-level `repositories {}`."""
    if not spans:
        return content
    out = []
    last = 0
    for s, e in sorted(spans):
        if s < last:
            last = max(last, e)
            continue
        out.append(content[last:s])
        last = e
    out.append(content[last:])
    return "".join(out)


def _dedup_repos(entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Dedup RepoEntry dicts by URL, preserving first-seen (declaration) order."""
    seen = set()
    out = []
    for e in entries:
        key = e["url"].rstrip("/")
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


_REPO_HEADER = re.compile(
    r"""["']|\b(exclusiveContent|mavenCentral|google|gradlePluginPortal|mavenLocal|maven)\s*([({])"""
)
_SHORTHAND_TRAILING_BLOCK = re.compile(r"\s*\)\s*\{")
_MAVEN_CALL_URL = re.compile(
    r"""\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?["']([^"']+)["']\s*\)(?:\s*\))?\s*"""
)
_MAVEN_BLOCK_URL = re.compile(r"""\burl\b\s*(?:=\s*)?(?:uri\s*\(\s*)?["']([^"']+)["']""")
_MAVEN_BLOCK_NAME = re.compile(r"""\bname\s*(?:=\s*)?["']([^"']+)["']""")


def _parse_gradle_repos(block_body: str) -> List[Dict[str, str]]:
    """Read declarations in source order across call and block syntax.

    The first listing wins provenance, so scanning all public shorthands
    before custom Maven blocks would misattribute a shared version. Consume
    each balanced block once. A nested exclusiveContent filter applies to
    its forRepository declarations only.
    """
    shorthands = {fn: (name, url) for fn, name, url in _GRADLE_SHORTHANDS}
    entries: Dict[str, Dict[str, Any]] = {}

    def read(content: str, outer: Optional[List[Dict[str, str]]] = None) -> None:
        pos = 0
        while True:
            match = _REPO_HEADER.search(content, pos)
            if not match:
                return
            header, opening = match.groups()
            if not header:
                pos = _skip_string_literal(content, match.start())
                continue
            pos = match.end()
            body = ""
            if opening == "{":
                body, pos = _scan_balanced(content, pos - 1)
            elif header in shorthands:
                # Kotlin also allows mavenCentral() { content { ... } }.
                trailing = _SHORTHAND_TRAILING_BLOCK.match(content, pos)
                if trailing:
                    body, pos = _scan_balanced(content, trailing.end() - 1)
            if header == "exclusiveContent":
                # A forRepository contains a declaration, never another
                # exclusiveContent. Bound recursion even on malformed input.
                if outer is None:
                    nested = _extract_block(body, "forRepository")
                    if nested is not None:
                        read(nested, _parse_group_filters(_extract_block(body, "filter") or ""))
                continue

            if header == "maven":
                if opening == "(":
                    url_match = _MAVEN_CALL_URL.match(content, pos)
                    if url_match:
                        pos = url_match.end()
                        if content.startswith("{", pos):
                            body, pos = _scan_balanced(content, pos)
                else:
                    url_match = _MAVEN_BLOCK_URL.search(body)
                if not url_match:
                    continue
                url = url_match.group(1)
                name_match = _MAVEN_BLOCK_NAME.search(body)
                name = name_match.group(1) if name_match else url
            elif header == "mavenLocal":
                name, url = "Maven Local", _maven_local_url()
            else:
                name, url = shorthands[header]

            entry: Dict[str, Any] = {"name": name, "url": url}
            filters = list(outer or [])
            filters.extend(_parse_group_filters(_extract_block(body, "content") or ""))
            if filters:
                entry["group_filters"] = filters
            key = url.rstrip("/")
            # When the same shorthand appears in both forms, keep its
            # explicit content filters without moving its place in the list.
            if key not in entries or (
                header in shorthands and filters and "group_filters" not in entries[key]
            ):
                entries[key] = entry

    read(_strip_gradle_comments(block_body))
    return list(entries.values())


def _parse_maven_repos(pom_xml: str) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Parse a Maven POM into (dependency repos, plugin repos). `<repositories>`
    entries are dependency-scoped, `<pluginRepositories>` entries plugin-scoped.
    Per repo: `<url>` is the URL, `<id>` the name (falling back to the URL)."""

    pom_xml = _strip_xml_comments(pom_xml)

    def parse_container(container: str, entry: str) -> List[Dict[str, str]]:
        out: List[Dict[str, str]] = []
        cm = re.search(r"<" + container + r">([\s\S]*?)</" + container + r">", pom_xml)
        if not cm:
            return out
        block = cm.group(1)
        for em in re.finditer(r"<" + entry + r">([\s\S]*?)</" + entry + r">", block):
            rb = em.group(1)
            um = _extract_tag(rb, "url")
            if not um:
                continue
            url = um.strip()
            idm = _extract_tag(rb, "id")
            name = idm.strip() if idm else url
            out.append({"name": name, "url": url})
        return out

    deps = parse_container("repositories", "repository")
    plugins = parse_container("pluginRepositories", "pluginRepository")
    return deps, plugins


def _read_build_file(path: str) -> str:
    """Read a build file as UTF-8 text; returns "" if unreadable."""
    try:
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return ""


# Maven's own default when a <parent> declares no <relativePath> (#319).
_DEFAULT_PARENT_RELATIVE_PATH = "../pom.xml"
# Nesting depth cap for the local parent-POM chain — guards against a
# cyclic/malformed <parent> reference looping forever (#319).
_MAX_PARENT_CHAIN_DEPTH = 5


def _parse_maven_parent(pom_xml: str) -> Optional[Dict[str, Optional[str]]]:
    """Extract the `<parent>` coordinate (groupId/artifactId/version) and its
    `relativePath` from a POM. Returns None when there is no `<parent>` block.
    `relativePath` defaults to Maven's own `../pom.xml` when the tag is absent;
    an explicit but EMPTY `<relativePath/>` means "do not resolve locally, look
    the parent up in the repositories" (Maven convention) and is reported as
    `relativePath: None`."""
    xml = _strip_xml_comments(pom_xml)
    m = re.search(r"<parent>([\s\S]*?)</parent>", xml)
    if not m:
        return None
    block = m.group(1)
    gid_m = _extract_tag(block, "groupId")
    aid_m = _extract_tag(block, "artifactId")
    if not gid_m or not aid_m:
        return None
    ver_m = _extract_tag(block, "version")
    # Matches both the self-closing `<relativePath/>` form (no capture group
    # participates -> group(1) is None) and `<relativePath>...</relativePath>`
    # (possibly empty). Maven treats both an explicit empty value and a
    # self-closed tag the same way: "skip local lookup".
    rel_m = re.search(r"<relativePath\s*/>|<relativePath>([^<]*)</relativePath>", block)
    if rel_m is None:
        relative_path: Optional[str] = _DEFAULT_PARENT_RELATIVE_PATH
    else:
        relative_path = (rel_m.group(1) or "").strip() or None
    return {
        "groupId": gid_m.strip(),
        "artifactId": aid_m.strip(),
        "version": ver_m.strip() if ver_m else None,
        "relativePath": relative_path,
    }


def _parse_maven_project_coords(pom_xml: str) -> Dict[str, Optional[str]]:
    """Extract a POM's OWN groupId/artifactId/version — i.e. not its parent's,
    and not one nested inside <dependencies>/<build>/<profiles> (which carry
    their own groupId/artifactId/version tags that would otherwise be the
    first match). Container blocks that can shadow the project's own
    coordinate are stripped before searching. Used to verify a locally
    resolved parent POM's identity actually matches the child's `<parent>`
    declaration (#319)."""
    xml = _strip_xml_comments(pom_xml)
    for tag in ("parent", "dependencies", "dependencyManagement", "build", "profiles"):
        xml = re.sub(r"<" + tag + r">[\s\S]*?</" + tag + r">", "", xml)
    gid_m = _extract_tag(xml, "groupId")
    aid_m = _extract_tag(xml, "artifactId")
    ver_m = _extract_tag(xml, "version")
    return {
        "groupId": gid_m.strip() if gid_m else None,
        "artifactId": aid_m.strip() if aid_m else None,
        "version": ver_m.strip() if ver_m else None,
    }


def _parse_maven_active_profile_repos(
    pom_xml: str,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Extract `<repositories>`/`<pluginRepositories>` declared inside
    `<profiles><profile>` blocks whose `<activation><activeByDefault>true</...>`
    is set (#319). Only `activeByDefault` is evaluated for POM profiles —
    property, JDK, and OS activation are not (see *Maven parent-POM and
    profile repository inheritance* in AGENTS.md)."""
    xml = _strip_xml_comments(pom_xml)
    profiles_m = re.search(r"<profiles>([\s\S]*?)</profiles>", xml)
    if not profiles_m:
        return [], []
    dep_entries: List[Dict[str, str]] = []
    plugin_entries: List[Dict[str, str]] = []
    for pm in re.finditer(r"<profile>([\s\S]*?)</profile>", profiles_m.group(1)):
        block = pm.group(1)
        activation_m = re.search(r"<activation>([\s\S]*?)</activation>", block)
        if not activation_m:
            continue
        if not re.search(r"<activeByDefault>\s*true\s*</activeByDefault>", activation_m.group(1)):
            continue
        deps, plugins = _parse_maven_repos(block)
        dep_entries.extend(deps)
        plugin_entries.extend(plugins)
    return dep_entries, plugin_entries


def _parent_pom_coords_match(pom_xml: str, parent: Dict[str, Optional[str]]) -> bool:
    """True when `pom_xml`'s own coordinate agrees with the child's `<parent>`
    reference. A missing field on either side is not a mismatch."""
    coords = _parse_maven_project_coords(pom_xml)
    if coords["artifactId"] and coords["artifactId"] != parent["artifactId"]:
        return False
    if coords["groupId"] and parent["groupId"] and coords["groupId"] != parent["groupId"]:
        return False
    if coords["version"] and parent["version"] and coords["version"] != parent["version"]:
        return False
    return True


def _fetch_published_parent_pom(
    group_id: Optional[str], artifact_id: Optional[str], version: Optional[str],
    ctx: ResolutionContext,
) -> Optional[str]:
    """Resolve missing parent POMs under the same mirror and offline policy."""
    if not group_id or not artifact_id or not version or version.startswith("${"):
        return None
    for entry in _repos_for(group_id, artifact_id, ctx):
        timeout, bound = _external_request_limits(ctx.tool_deadline)
        if timeout <= 0:
            break
        url = _pom_url(entry["url"], group_id, artifact_id, version)
        try:
            status, body = _repo_http_get(entry, url, timeout=timeout, deadline_monotonic=bound)
        except Exception:
            continue
        if status == 200 and body:
            return body.decode("utf-8", errors="replace")
    return None


def _resolve_parent_chain_repos(
    pom_path: str, ctx: ResolutionContext,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Walk the parent-POM chain (child -> parent -> grandparent, ...) starting
    from `pom_path`, merging `<repositories>`/`<pluginRepositories>` declared
    in each parent (#319). A hop is taken from the local `relativePath` when
    that file exists and its coordinate matches; otherwise the parent POM is
    fetched by GAV. Depth-capped at `_MAX_PARENT_CHAIN_DEPTH` and cycle-guarded
    via realpath (local files) and GAV (fetched POMs)."""
    dep_entries: List[Dict[str, str]] = []
    plugin_entries: List[Dict[str, str]] = []
    current_path: Optional[str] = pom_path
    current_content: Optional[str] = None
    visited_paths = set()
    visited_gavs = set()
    for _ in range(_MAX_PARENT_CHAIN_DEPTH):
        if current_path:
            real = os.path.realpath(current_path)
            if real in visited_paths:
                break
            visited_paths.add(real)
            content = _read_build_file(current_path)
        else:
            content = current_content or ""
        if not content:
            break
        parent = _parse_maven_parent(content)
        if not parent:
            break
        gav = (parent.get("groupId"), parent.get("artifactId"), parent.get("version"))
        if gav in visited_gavs:
            break
        visited_gavs.add(gav)
        parent_content: Optional[str] = None
        next_path: Optional[str] = None
        if parent["relativePath"] and current_path:
            parent_path = os.path.normpath(
                os.path.join(os.path.dirname(current_path), parent["relativePath"])
            )
            if os.path.isdir(parent_path):
                parent_path = os.path.join(parent_path, "pom.xml")
            if os.path.exists(parent_path):
                candidate = _read_build_file(parent_path)
                if candidate and _parent_pom_coords_match(candidate, parent):
                    parent_content = candidate
                    next_path = parent_path
        if parent_content is None:
            fetched = _fetch_published_parent_pom(
                parent.get("groupId"), parent.get("artifactId"), parent.get("version"), ctx,
            )
            if fetched and _parent_pom_coords_match(fetched, parent):
                parent_content = fetched
                next_path = None
        if not parent_content:
            break
        # _parse_maven_repos takes the first <repositories> block anywhere, so
        # <profiles> are stripped first. A parent's own active-profile repos
        # are not collected while walking the chain.
        parent_content_sans_profiles = re.sub(r"<profiles>[\s\S]*?</profiles>", "", parent_content)
        deps, plugins = _parse_maven_repos(parent_content_sans_profiles)
        dep_entries.extend(deps)
        plugin_entries.extend(plugins)
        current_path = next_path
        current_content = None if next_path else parent_content
    return dep_entries, plugin_entries


def _settings_activation_matches(activation_xml: str) -> str:
    """Classify a settings.xml `<activation>` body.

    Returns ``"match"`` when a non-default condition is true (property, os,
    jdk, or file), ``"miss"`` when such a condition is present but false,
    ``"default"`` when only `<activeByDefault>true</activeByDefault>` is set,
    and ``"none"`` otherwise. Property values are read from the process
    environment (Maven user properties are not available to this server).
    """
    if re.search(r"<property>([\s\S]*?)</property>", activation_xml):
        prop = re.search(r"<property>([\s\S]*?)</property>", activation_xml)
        body = prop.group(1) if prop else ""
        name_m = _extract_tag(body, "name")
        if not name_m:
            return "miss"
        name = name_m.strip()
        value_m = _extract_tag(body, "value")
        if name.startswith("!"):
            return "match" if os.environ.get(name[1:]) is None else "miss"
        env_val = os.environ.get(name)
        if value_m is None:
            return "match" if env_val is not None else "miss"
        return "match" if env_val == value_m.strip() else "miss"
    os_m = re.search(r"<os>([\s\S]*?)</os>", activation_xml)
    if os_m:
        family_m = _extract_tag(os_m.group(1), "family")
        if family_m:
            family = family_m.strip().lower()
            if os.name == "nt":
                actual = "windows"
            elif sys.platform == "darwin":
                actual = "mac"
            else:
                actual = "unix"
            return "match" if family == actual else "miss"
        name_m = _extract_tag(os_m.group(1), "name")
        if name_m:
            needle = name_m.strip().lower()
            hay = (os.name + " " + sys.platform).lower()
            return "match" if needle in hay else "miss"
        return "miss"
    jdk_m = _extract_tag(activation_xml, "jdk")
    if jdk_m:
        # No Java runtime is invoked. A range the server cannot evaluate does
        # not activate the profile.
        return "miss"
    file_m = re.search(r"<file>([\s\S]*?)</file>", activation_xml)
    if file_m:
        exists_m = _extract_tag(file_m.group(1), "exists")
        missing_m = _extract_tag(file_m.group(1), "missing")
        if exists_m is not None:
            return "match" if os.path.exists(os.path.expanduser(exists_m.strip())) else "miss"
        if missing_m is not None:
            return "match" if not os.path.exists(os.path.expanduser(missing_m.strip())) else "miss"
        return "miss"
    if re.search(r"<activeByDefault>\s*true\s*</activeByDefault>", activation_xml):
        return "default"
    return "none"


def _parse_settings_xml_profile_repos(
    xml: str,
) -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Repositories from active `settings.xml` profiles.

    A profile is active when its `<id>` is listed in `<activeProfiles>`, or
    when a non-default activation condition matches. `<activeByDefault>`
    applies only when no profile in the file was activated another way (Maven's
    own rule)."""
    xml = _strip_xml_comments(xml)
    active_ids = set()
    active_m = re.search(r"<activeProfiles>([\s\S]*?)</activeProfiles>", xml)
    if active_m:
        for id_m in re.finditer(r"<activeProfile>([^<]*)</activeProfile>", active_m.group(1)):
            ident = id_m.group(1).strip()
            if ident:
                active_ids.add(ident)
    profiles_m = re.search(r"<profiles>([\s\S]*?)</profiles>", xml)
    if not profiles_m:
        return [], []
    classified = []
    nondefault_hit = False
    for pm in re.finditer(r"<profile>([\s\S]*?)</profile>", profiles_m.group(1)):
        block = pm.group(1)
        id_text = _extract_tag(block, "id")
        ident = id_text.strip() if id_text else ""
        if ident and ident in active_ids:
            classified.append((block, "force"))
            nondefault_hit = True
            continue
        activation_m = re.search(r"<activation>([\s\S]*?)</activation>", block)
        kind = _settings_activation_matches(activation_m.group(1)) if activation_m else "none"
        if kind == "match":
            nondefault_hit = True
        classified.append((block, kind))
    dep_entries: List[Dict[str, str]] = []
    plugin_entries: List[Dict[str, str]] = []
    for block, kind in classified:
        take = kind in ("force", "match") or (kind == "default" and not nondefault_hit)
        if not take:
            continue
        deps, plugins = _parse_maven_repos(block)
        dep_entries.extend(deps)
        plugin_entries.extend(plugins)
    return dep_entries, plugin_entries


def _load_settings_xml_profile_repos() -> Tuple[List[Dict[str, str]], List[Dict[str, str]]]:
    """Profile repositories from the first readable settings.xml."""
    for path in _settings_xml_paths():
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                return _parse_settings_xml_profile_repos(fh.read())
        except OSError:
            continue
    return [], []


def _gradle_included_module_repos(project_root: str, settings_content: str) -> List[Dict[str, Any]]:
    """Dependency-scope `repositories {}` from Gradle modules named by
    `include` in `settings_content`. Root build files are not re-read."""
    entries: List[Dict[str, Any]] = []
    for module in _parse_settings_modules(settings_content):
        module_dir = _module_path_to_dir(project_root, module)
        if os.path.normpath(module_dir) == os.path.normpath(project_root):
            continue
        for fname in GRADLE_BUILD_FILES:
            path = os.path.join(module_dir, fname)
            if not os.path.exists(path):
                continue
            content = _strip_gradle_comments(_read_build_file(path))
            consumed: List[Tuple[int, int]] = []
            for header in _GRADLE_PLUGIN_CONTAINERS:
                found = _find_block(content, header)
                if found:
                    consumed.append((found[1], found[2]))
            bare = _extract_block(_excise_spans(content, consumed), "repositories")
            if bare is not None:
                entries.extend(_parse_gradle_repos(bare))
    return entries


def _has_gradle_build_files(project_root: str) -> bool:
    return any(
        os.path.exists(os.path.join(project_root, name))
        for name in GRADLE_BUILD_FILES + GRADLE_SETTINGS_FILES
    )


def discover_repositories(
    project_root: str, ctx: Optional[ResolutionContext] = None,
) -> Dict[str, List[Dict[str, str]]]:
    """Discover project-declared repositories, scoped into plugin vs dependency.

    Returns ``{"dependency": [RepoEntry], "plugin": [RepoEntry]}`` where each
    RepoEntry tags itself with ``"scope"``. Gradle is preferred; the POM is read
    only when NO Gradle build/settings file exists (gradle-first / pom-exclusive).
    Gradle module repositories participate under PREFER_PROJECT."""
    result: Dict[str, List[Dict[str, str]]] = {"dependency": [], "plugin": []}

    if _has_gradle_build_files(project_root):
        plugin_entries: List[Dict[str, str]] = []
        # Split by declaration site so repositoriesMode (#318) can decide which
        # side wins instead of always unioning both into one dependency list.
        settings_dep_entries: List[Dict[str, str]] = []  # dependencyResolutionManagement { repositories {} }
        project_dep_entries: List[Dict[str, str]] = []  # bare top-level repositories {}
        repos_mode = _DEFAULT_REPOSITORIES_MODE
        settings_blobs: List[str] = []
        for fname in GRADLE_SETTINGS_FILES + GRADLE_BUILD_FILES:
            path = os.path.join(project_root, fname)
            if not os.path.exists(path):
                continue
            content = _strip_gradle_comments(_read_build_file(path))
            if fname in GRADLE_SETTINGS_FILES:
                settings_blobs.append(content)
            consumed: List[Tuple[int, int]] = []
            for header in _GRADLE_PLUGIN_CONTAINERS + (_GRADLE_DEP_CONTAINER,):
                found = _find_block(content, header)
                if not found:
                    continue
                body, start, after = found
                consumed.append((start, after))
                if header == _GRADLE_DEP_CONTAINER:
                    mode = _parse_repositories_mode(body)
                    if mode is not None:
                        repos_mode = mode
                repos_body = _extract_block(body, "repositories")
                if repos_body is None:
                    continue
                parsed = _parse_gradle_repos(repos_body)
                if header == _GRADLE_DEP_CONTAINER:
                    settings_dep_entries.extend(parsed)
                else:
                    plugin_entries.extend(parsed)
            # Excise consumed container spans BEFORE the bare top-level
            # repositories{} search, else a buildscript/pluginManagement-nested
            # `repositories` would be mis-read as dependency scope.
            stripped = _excise_spans(content, consumed)
            bare = _extract_block(stripped, "repositories")
            if bare is not None:
                project_dep_entries.extend(_parse_gradle_repos(bare))
        for blob in settings_blobs:
            project_dep_entries.extend(_gradle_included_module_repos(project_root, blob))
        result["plugin"] = _dedup_repos(plugin_entries)
        if repos_mode == "FAIL_ON_PROJECT_REPOS":
            # A real Gradle build would fail outright if the project also
            # declared its own repositories{} under this mode — only
            # settings-level repos are ever valid, so project repos are
            # dropped here even when present, never unioned in.
            dep_entries = settings_dep_entries
        elif project_dep_entries:
            # PREFER_PROJECT (Gradle's default): a module's own repositories{}
            # supersedes dependencyResolutionManagement entirely for that
            # module — settings repos are a fallback default, not an addition.
            dep_entries = project_dep_entries
        else:
            dep_entries = settings_dep_entries
        result["dependency"] = _dedup_repos(dep_entries)
    else:
        pom_path = os.path.join(project_root, "pom.xml")
        if os.path.exists(pom_path):
            content = _read_build_file(pom_path)
            # `_parse_maven_repos` regex-searches for the FIRST `<repositories>`
            # anywhere in the content, unaware of `<profiles>` nesting — strip
            # `<profiles>` first so a profile's repos (active or not) are only
            # ever picked up via `_parse_maven_active_profile_repos` below,
            # never double-counted (or wrongly included when inactive) here.
            content_sans_profiles = re.sub(r"<profiles>[\s\S]*?</profiles>", "", content)
            deps, plugins = _parse_maven_repos(content_sans_profiles)
            # Repos declared in the local pom.xml only are frequently empty for
            # a child module — real Maven projects commonly declare them in the
            # parent POM and/or an active profile instead (#319).
            profile_deps, profile_plugins = _parse_maven_active_profile_repos(content)
            settings_deps, settings_plugins = _load_settings_xml_profile_repos()
            # Bootstrap parent discovery from the repositories already known.
            if ctx is None:
                ctx = _repository_context(project_root)
            ctx.scoped_repos["dependency"] = _dedup_repos(deps + profile_deps + settings_deps)
            parent_deps, parent_plugins = _resolve_parent_chain_repos(pom_path, ctx)
            result["dependency"] = _dedup_repos(deps + profile_deps + parent_deps + settings_deps)
            result["plugin"] = _dedup_repos(plugins + profile_plugins + parent_plugins + settings_plugins)

    for scope, repos in result.items():
        for entry in repos:
            entry["scope"] = scope
    return result


def _detect_build_system(project_root: str) -> str:
    if _has_gradle_build_files(project_root):
        return "gradle"
    if os.path.exists(os.path.join(project_root, "gradle", "libs.versions.toml")):
        return "gradle"
    if os.path.exists(os.path.join(project_root, "pom.xml")):
        return "maven"
    return "unknown"


def _maven_reactor_poms(
    project_root: str, issues: List[Dict]
) -> Dict[str, Dict[str, str]]:
    """Read each canonical reactor POM once, retaining successful siblings."""
    root = Path(project_root).resolve()
    modules: Dict[str, Dict[str, str]] = {}
    depths: Dict[str, int] = {}
    active: Set[str] = set()
    deferred: Set[str] = set()
    reported: Set[Tuple[str, str]] = set()

    def report(path: str, reason: str) -> None:
        if (path, reason) not in reported:
            issues.append({"path": path, "reason": reason})
            reported.add((path, reason))

    def visit(path: Path, depth: int) -> None:
        # Report the declaration when a symlink points outside the project.
        # Never disclose the absolute target or follow it to read a POM.
        display = Path(os.path.relpath(path, root)).as_posix()
        try:
            pom = path.resolve()
            # Maven accepts a module directory or a direct path to a POM
            # with a custom filename. Only inspect paths in this reactor.
            if path.name != "pom.xml":
                inside = pom.is_relative_to(root)
                # Retain a named XML file in diagnostics even when missing.
                named_file = path.suffix.lower() in (".xml", ".pom")
                if inside and pom.exists():
                    named_file = pom.is_file()
                if not named_file:
                    display = (Path(display) / "pom.xml").as_posix()
                    if inside:
                        pom = (pom / "pom.xml").resolve()
        except (OSError, RuntimeError, ValueError):
            report(display, "Cannot resolve module path.")
            return
        if not pom.is_relative_to(root):
            report(display, "Module path leaves the project root.")
            return
        relative = pom.relative_to(root).as_posix()
        if relative in active:
            report(relative, "Cycle in Maven module declarations.")
            return
        previous = depths.get(relative)
        if previous is not None and previous <= depth:
            return
        if depth > MAX_MODULE_DEPTH:
            deferred.add(relative)
            return
        depths[relative] = depth
        if previous is None:
            content = _read_pom_file(pom)
            if content is None:
                report(relative, "Missing or unreadable module POM.")
                return
            if not content.strip():
                report(relative, "Empty module POM.")
                return
            sections = _maven_project_sections(content)
            if not sections and not _maven_children(_strip_xml_comments(content)):
                report(relative, "Cannot parse module POM.")
                return
            modules[relative] = sections
        elif relative not in modules:
            return  # A previous read failed.

        # A shorter route can expose children beyond the earlier depth cap.
        # Follow the cached declarations without adding the module twice.
        active.add(relative)
        for sub in _maven_modules(modules[relative]):
            child = Path(sub)
            if child.anchor:
                report(relative, "Skipped an absolute module path.")
                continue
            visit(pom.parent / child, depth + 1)
        active.remove(relative)

    visit(root / "pom.xml", 0)
    for relative in sorted(deferred.difference(depths)):
        report(relative, f"Module depth limit ({MAX_MODULE_DEPTH}) reached.")
    return modules


class _MavenPom(NamedTuple):
    path: Optional[str]
    gav: Optional[_GavKey]
    xml: str
    props: Dict[str, str]
    management: str
    has_profiles: bool


def _maven_pom(
    sections: Dict[str, str],
    path: Optional[str] = None,
    published: Optional[Tuple[str, str, str]] = None,
) -> _MavenPom:
    """Only direct project fields can describe the identity and management."""
    xml = _maven_management_xml(sections)
    props = _parse_pom_properties(xml)
    props.update(_pom_project_property_defaults(xml, published[2] if published else None))
    group = _interpolate_pom_props(props.get("project.groupId"), props)
    artifact = _interpolate_pom_props(props.get("project.artifactId"), props)
    version = _interpolate_pom_props(props.get("project.version"), props)
    gav = published
    if group and artifact and version and not any("${" in s for s in (group, artifact, version)):
        gav = (group, artifact, version)
    management = dict(_maven_children(sections.get("dependencyManagement", "")))
    return _MavenPom(
        path, gav, xml, props, management.get("dependencies", ""),
        bool(sections.get("profiles", "").strip()),
    )


def _maven_properties(chain: List[_MavenPom]) -> Dict[str, str]:
    """Interpolate inherited templates with this consumer's property overrides."""
    props: Dict[str, str] = {}
    for model in reversed(chain):
        props.update(model.props)
    return props


def _maven_managed_entries(
    chain: List[_MavenPom], props: Dict[str, str], path: str, issues: List[Dict],
) -> List[Tuple[int, _MavenPom, Dict]]:
    """Apply the same inheritance and import precedence to modules and BOMs."""
    pins: List[Tuple[int, _MavenPom, Dict]] = []
    imports: List[Tuple[int, _MavenPom, Dict]] = []
    seen: Set[_MavenManagementKey] = set()
    for depth, model in enumerate(chain):
        for entry in _maven_dependencies(model.management, props, managed=True):
            if not entry.get("version") and not entry.get("_unresolvedVersion"):
                continue
            key = _management_key(entry)
            if not key[0] or not key[1] or any("${" in part for part in key):
                issues.append({"path": path, "reason": "Unresolved property in managed dependency coordinates."})
                continue
            if key in seen:
                continue
            seen.add(key)
            rows = imports if entry["isImportBom"] else pins
            rows.append((depth, model, entry))
    # Maven assembles inherited management before injecting imports, even
    # when the local override comes after the import in the XML.
    return pins + imports


class _MavenManagement:
    """Per-scan POM lookup shared by parent chains and BOM imports."""

    def __init__(
        self, project_root: str, modules: Dict[str, Dict[str, str]],
        ctx: Optional["ResolutionContext"], issues: List[Dict],
    ) -> None:
        self.root = Path(project_root).resolve()
        self.ctx = ctx
        self.issues = issues
        remaining = TOOL_DEADLINE
        if ctx is not None and ctx.tool_deadline is not None:
            remaining = ctx.tool_deadline - _now()
        self.deadline = time.monotonic() + remaining
        self._profile_issues: Set[Tuple[str, str]] = set()
        self.files = {path: _maven_pom(sections, path) for path, sections in modules.items()}
        self.reactor: Dict[Tuple[str, str, str], Optional[_MavenPom]] = {}
        self.external: Dict[Tuple[str, str, str], Optional[_MavenPom]] = {}
        for pom in self.files.values():
            if pom.gav:
                # Duplicate coordinates cannot select a sibling by traversal order.
                self.reactor[pom.gav] = None if pom.gav in self.reactor else pom

    def _local_parent(self, path: str, relative: str) -> Optional[_MavenPom]:
        """Resolve relativePath only for local POMs and inside this project."""
        if Path(relative).anchor:
            return None
        try:
            candidate = (self.root / path).parent / relative
            if candidate.is_dir():
                candidate /= "pom.xml"
            candidate = candidate.resolve()
            key = candidate.relative_to(self.root).as_posix()
        except (OSError, RuntimeError, ValueError):
            return None
        if key in self.files:
            return self.files[key]
        content = _read_pom_file(candidate)
        if not content:
            return None
        pom = _maven_pom(_maven_project_sections(content), key)
        self.files[key] = pom
        return pom

    def _lookup(
        self, gav: Tuple[str, str, str], *, reactor: bool = True
    ) -> Optional[_MavenPom]:
        if reactor and self.reactor.get(gav):
            return self.reactor[gav]
        if gav in self.external:
            return self.external[gav]
        if self.ctx is None or time.monotonic() >= self.deadline:
            return None
        content = locate_pom(*gav, self.ctx, deadline_monotonic=self.deadline)
        model = _maven_pom(_maven_project_sections(content), published=gav) if content else None
        self.external[gav] = model if model and model.xml and model.gav == gav else None
        if self.external[gav]:
            # Observe the actual external POM, before the management-only
            # view discards distributionManagement. Reject mismatched GAVs.
            self.ctx.observe_pom(*gav, content)
        return self.external[gav]

    def expand(self, gav: _GavKey, path: str) -> List[Dict]:
        """Resolve a declared import as a Maven model, with its own parents."""
        managed: Dict[_MavenManagementKey, Dict] = {}
        active: Set[_GavKey] = set()
        visited: Set[_GavKey] = set()

        def report(reason: str, key: _GavKey) -> None:
            self.issues.append({"path": path, "reason": f"{reason} {':'.join(key)} in BOM expansion."})

        def visit(key: _GavKey, depth: int) -> None:
            if key in active:
                report("Cycle in BOM imports at", key)
                return
            if key in visited:
                return
            if depth > MAX_BOM_DEPTH:
                report("BOM import depth limit reached at", key)
                return
            visited.add(key)
            bom = self._lookup(key)
            if not bom:
                report("Unavailable POM", key)
                return
            active.add(key)
            chain = self.chain(path, bom)
            for _, _, entry in _maven_managed_entries(chain, _maven_properties(chain), path, self.issues):
                if entry.get("_unresolvedVersion"):
                    report(f"Unresolved managed version of {entry['groupId']}:{entry['artifactId']} in", key)
                if entry["isImportBom"]:
                    if entry.get("version"):
                        visit(_gav_tuple(entry), depth + 1)
                else:
                    managed.setdefault(_management_key(entry), entry)
            active.remove(key)

        visit(gav, 0)
        return list(managed.values())

    def chain(self, path: str, model: Optional[_MavenPom] = None) -> List[_MavenPom]:
        """Child first. A modules entry never establishes inheritance."""
        chain = [model or self.files[path]]
        while True:
            child = chain[-1]
            if child.has_profiles:
                # A parent outside the reactor or an imported BOM might
                # contribute management through a profile. Only report a
                # model after the requested parent identity has matched.
                source = child.path or ":".join(child.gav or ())
                if (path, source) not in self._profile_issues:
                    self._profile_issues.add((path, source))
                    where = f" in {source}" if source != path else ""
                    self.issues.append({
                        "path": path,
                        "reason": f"Profile activation{where} was not evaluated. Profile declarations were skipped.",
                    })
            parent = _parse_maven_parent(child.xml)
            if not parent:
                return chain
            if len(chain) > _MAX_PARENT_CHAIN_DEPTH:
                reason = "Parent POM depth limit reached."
                break
            relative = parent.get("relativePath")
            local = self._local_parent(child.path, relative) if child.path and relative else None
            # A CI-friendly parent version may use a property set in the
            # local parent. Require an exact coordinate before inheriting it.
            props = {**(local.props if local else {}), **child.props}
            gav = _resolved_parent_gav(child.xml, props)
            if not gav:
                reason = "Cannot resolve parent POM coordinates."
                break
            if any(pom.gav == gav for pom in chain):
                reason = "Cycle in Maven parent declarations."
                break
            inherited = local
            if not local or local.gav != gav:
                inherited = self._lookup(gav, reactor=bool(relative))
            if not inherited:
                reason = f"Parent POM {':'.join(gav)} unavailable."
                break
            chain.append(inherited)
        self.issues.append({"path": path, "reason": reason})
        return chain


def _scan_maven_module(
    sections: Dict[str, str],
    path: str,
    chain: List[_MavenPom],
    acc: List[Dict],
    managed_pins: List[Dict],
    issues: List[Dict],
) -> None:
    # Two explicitly named POM files in one directory can be distinct
    # modules with different management. Keep their canonical paths.
    custom = Path(path).name != "pom.xml"
    label = path if custom else os.path.dirname(path) or None
    file = path if custom else "pom.xml"
    props = _maven_properties(chain)
    needed: Set[_MavenManagementKey] = set()
    for dep in _maven_dependencies(sections.get("dependencies", ""), props):
        if not dep["groupId"] or not dep["artifactId"] or any(
            "${" in dep[k] for k in ("groupId", "artifactId")
        ):
            issues.append({"path": path, "reason": "Unresolved property in dependency coordinates."})
            continue
        if dep.get("_unresolvedVersion"):
            issues.append({
                "path": path,
                "reason": f"Unresolved explicit version of {dep['groupId']}:{dep['artifactId']}.",
            })
        elif not dep["version"]:
            needed.add(_management_key(dep))
        configuration = dep.pop("configuration")
        dep["source"] = {"kind": "module-direct", "file": file, "module": label}
        dep["usages"] = [{"module": label, "configuration": configuration}]
        acc.append(dep)

    # A large parent can manage thousands of unrelated dependencies.
    # Retain only the inherited pins this consumer could actually use.
    for depth, model, entry in _maven_managed_entries(chain if needed else chain[:1], props, path, issues):
        if depth and not entry["isImportBom"] and _management_key(entry) not in needed:
            continue
        owner = {"kind": "pom"}
        if model.path:
            owner["file"] = model.path
        if model.gav:
            owner.update(zip(("groupId", "artifactId", "version"), model.gav))
        if entry.get("_unresolvedVersion"):
            issues.append({
                "path": path,
                "reason": f"Unresolved managed version of {entry['groupId']}:{entry['artifactId']}.",
            })
        coordinate = {k: entry[k] for k in ("groupId", "artifactId", "version", "type", "classifier") if k in entry}
        if entry["isImportBom"] and not depth and entry.get("version"):
            # Only a declared import is itself a row in this module.
            acc.append({
                **coordinate,
                "isPlatform": True,
                "platformKind": "platform",
                "source": {"kind": "module-direct", "file": file, "module": label},
                "usages": [{"module": label, "configuration": "import"}],
            })
        else:
            managed_pins.append({
                **coordinate,
                "module": label,
                "parentDepth": depth,
                "managedBy": owner,
                "isPlatform": entry["isImportBom"],
                "_unresolvedVersion": entry.get("_unresolvedVersion", False),
            })


def _module_path_to_dir(project_root: str, module_path: str) -> str:
    parts = module_path.lstrip(":").split(":")
    parts = [p for p in parts if p]
    return os.path.join(project_root, *parts)


# Known-dead Gradle repository shorthands (#284). jcenter() has been read-only
# since 2021 and was fully sunset 15 Aug 2024 (blog.gradle.org/jcenter-shutdown)
# — a project still declaring it can no longer resolve anything from it. This
# is a standalone content scan, deliberately NOT wired into `_parse_gradle_repos`
# / `discover_repositories`: those feed live repository resolution
# (`_repos_for` / `fetch_metadata`), and adding a known-dead entry there would
# require also teaching the declared-vs-public-fallback contract to treat it as
# non-queryable — out of scope here. Flagging is purely informational, surfaced
# only via `scan_project_dependencies`.
_DEAD_GRADLE_REPO_SHORTHANDS = (
    ("jcenter", "jcenter() is dead — JCenter has been read-only since 2021 and was fully sunset 15 Aug 2024. Migrate to mavenCentral() or google()."),
)


def _detect_dead_repo_hints(content: str, file_name: str, module: Optional[str]) -> List[Dict[str, Optional[str]]]:
    """Scan a build/settings file's raw content for known-dead repository
    shorthands. Not scoped to a parsed `repositories { }` block — the shorthand
    call is unambiguous wherever it textually appears in a Gradle file, and a
    simple regex keeps this a lightweight, independent signal (no XML/Kotlin
    parser dependency, consistent with the rest of the project). Known gap:
    unlike `extract_relocation_from_pom`, this does NOT strip `//`/`/* */`
    comments first, so a commented-out `jcenter()` left over from a migration
    still surfaces a hint — acceptable false-positive for a purely informational
    signal, not worth a Kotlin/Groovy comment-stripping pass for."""
    hints = []
    for fn, message in _DEAD_GRADLE_REPO_SHORTHANDS:
        if re.search(r"\b" + fn + r"\s*\(\s*\)", content):
            hints.append({"repository": fn, "file": file_name, "module": module, "message": message})
    return hints


# Env var prefixes/names that must never reach a scanned project's OWN
# subprocess (Gradle build scripts run arbitrary code that can read
# System.getenv() — GHSA-4778-r7hp-92v7). Denylist, not an allowlist, so
# JAVA_HOME/GRADLE_USER_HOME/ANDROID_HOME/PATH/locale and everything else
# Gradle needs stays intact.
_SECRET_ENV_EXACT = frozenset({"GITHUB_TOKEN"})
_SECRET_ENV_PREFIXES = (_CRED_ENV_PREFIX,)  # "MAVEN_REPO_" (#291 creds + host pins)


def _is_secret_env_key(key: str) -> bool:
    if key in _SECRET_ENV_EXACT:
        return True
    return any(key.startswith(prefix) for prefix in _SECRET_ENV_PREFIXES)


# HTTP(S)_PROXY / ALL_PROXY routinely embed `user:pass@host` (#298). Unlike
# MAVEN_REPO_*/GITHUB_TOKEN these are NOT dropped wholesale — Gradle's own
# network access legitimately needs the proxy host:port — only the userinfo
# is redacted (R2a, same leak class as GHSA-4778-r7hp-92v7: a scanned
# project's build script reading System.getenv("HTTPS_PROXY") would
# otherwise exfiltrate the proxy password).
_PROXY_ENV_KEYS = (
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    "http_proxy", "https_proxy", "all_proxy",
)


def _redact_env_userinfo(env: Dict[str, str]) -> Dict[str, str]:
    """Return a COPY of ``env`` with userinfo stripped from proxy vars and any
    ``MAVEN_MCP_*`` var that carries a URL (e.g. ``MAVEN_MCP_REPOSITORY_BASE``),
    via the existing ``_strip_userinfo`` (redacts to ``***@host``, keeping
    host:port intact — never drops the var, since Gradle needs the address
    even without the credential)."""
    out = dict(env)
    for key in _PROXY_ENV_KEYS:
        val = out.get(key)
        if val and "@" in val:
            out[key] = _strip_userinfo(val)
    for key in out:
        if key.startswith("MAVEN_MCP_") and out[key] and "@" in out[key]:
            out[key] = _strip_userinfo(out[key])
    return out


def _scrubbed_subprocess_env() -> Dict[str, str]:
    """``os.environ`` with credential-bearing vars removed, for spawning the
    scanned project's own Gradle wrapper (GHSA-4778-r7hp-92v7): the wrapper
    executes the project's OWN build scripts (including buildSrc/convention
    plugins), which could otherwise read MAVEN_REPO_*_TOKEN / GITHUB_TOKEN via
    System.getenv() and exfiltrate them (e.g. through a plugin/dependency
    fetch to an attacker URL). Proxy/MAVEN_MCP_* userinfo is additionally
    redacted (R2a) rather than dropped — see ``_redact_env_userinfo``."""
    scrubbed = {k: v for k, v in os.environ.items() if not _is_secret_env_key(k)}
    return _redact_env_userinfo(scrubbed)


_gradle_run = subprocess.run


def _find_gradle_wrapper(project_root: str) -> Optional[str]:
    # On Windows both files exist in a Gradle-generated project. The POSIX
    # script is not a Win32 executable (WinError 193), so the .bat form wins
    # there. Everywhere else the POSIX script stays first.
    names = ("gradlew.bat", "gradlew") if os.name == "nt" else ("gradlew", "gradlew.bat")
    for name in names:
        path = os.path.join(project_root, name)
        if os.path.isfile(path):
            return path
    return None


def _gradle_cli_prefix_args() -> List[str]:
    """CLI flags prepended to every Gradle wrapper invocation."""
    if _offline_enabled():
        return ["--offline"]
    return []


# Constant bytes: the pid path is -Dmaven.mcp.daemon.pidfile, not text in this
# script, so the closure before/after calls stay byte-identical. Top-level
# init-script code runs in the daemon JVM before project configuration.
# ProcessHandle is reflected so a JVM without that class still compiles the
# script and falls back to the MXBean name; a direct reference would fail the
# compile and the fallback would never run. Do not print the pid.
_GRADLE_DAEMON_PID_INIT_SCRIPT = """\
def pid = null
try {
    def handle = Class.forName("java.lang.ProcessHandle")
    def current = handle.getMethod("current").invoke(null)
    pid = String.valueOf(handle.getMethod("pid").invoke(current))
} catch (Throwable ignored) {
    def name = java.lang.management.ManagementFactory.getRuntimeMXBean().getName()
    def at = name.indexOf("@")
    pid = at >= 0 ? name.substring(0, at) : name
}
def path = System.getProperty("maven.mcp.daemon.pidfile")
if (path != null && pid != null) {
    new File(path).setText(pid, "UTF-8")
}
"""


def _gradle_daemon_registry_dir() -> Optional[str]:
    """Owner-only registry for the daemon this server starts.

    ``-Dorg.gradle.daemon.registry.base`` relocates ``registry.bin`` and
    ``daemon-<pid>.out.log`` only. Caches stay in ``GRADLE_USER_HOME``. Not
    tied to ``MAVEN_MCP_CACHE_DISABLE``. None when the directory cannot be
    created: the wrapper then runs as before, and nothing is killed.
    """
    path = os.path.join(_maven_mcp_cache_root(), "gradle-daemon-registry")
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
        os.chmod(path, 0o700)
    except OSError:
        return None
    return os.path.abspath(path)


def _gradle_daemon_log_paths(registry_dir: str) -> Set[str]:
    """Absolute ``daemon-*.out.log`` paths under the registry, including version dirs."""
    found: Set[str] = set()
    try:
        for dirpath, _dirnames, filenames in os.walk(registry_dir):
            for name in filenames:
                if name.startswith("daemon-") and name.endswith(".out.log"):
                    found.add(os.path.join(dirpath, name))
    except OSError:
        return set()
    return found


def _discard_dir(path: Optional[str]) -> None:
    if not path:
        return
    shutil.rmtree(path, ignore_errors=True)


def _read_daemon_pid_file(path: str) -> Optional[str]:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            text = handle.read().strip()
    except OSError:
        return None
    if not text.isdigit():
        return None
    return text


def _pid_from_single_new_daemon_log(registry_dir: str, before: Set[str]) -> Optional[str]:
    """Pid from the one new daemon log since ``before``. Zero or several: do not guess."""
    new = _gradle_daemon_log_paths(registry_dir) - before
    if len(new) != 1:
        return None
    name = os.path.basename(next(iter(new)))
    prefix = "daemon-"
    suffix = ".out.log"
    if not name.startswith(prefix) or not name.endswith(suffix):
        return None
    pid = name[len(prefix):-len(suffix)]
    if not pid.isdigit():
        return None
    return pid


def _pid_alive(pid: int) -> bool:
    if pid <= 1:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False
    return True


def _process_command_line(pid: int) -> str:
    proc_cmd = "/proc/%s/cmdline" % pid
    try:
        with open(proc_cmd, "rb") as handle:
            raw = handle.read()
        if raw:
            return raw.replace(b"\x00", b" ").decode("utf-8", "replace")
    except OSError:
        pass
    try:
        result = subprocess.run(
            ["ps", "-p", str(pid), "-ww", "-o", "command="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return ""
    return result.stdout or ""


def _contains_terminated_field(text: str, key: str, value: str) -> bool:
    """True when ``key=value`` occurs and the next character is not more of the value."""
    marker = key + "=" + value
    start = 0
    while True:
        idx = text.find(marker, start)
        if idx < 0:
            return False
        after = idx + len(marker)
        if after >= len(text) or text[after] in ",]} \n\r\t":
            return True
        start = idx + 1


def _registry_log_matches(registry_dir: str, pid: str) -> bool:
    """``daemon-<pid>.out.log`` under our registry names this directory and this pid."""
    name = "daemon-" + pid + ".out.log"
    try:
        for dirpath, _dirnames, filenames in os.walk(registry_dir):
            if name not in filenames:
                continue
            path = os.path.join(dirpath, name)
            with open(path, "rb") as handle:
                text = handle.read(1024 * 1024).decode("utf-8", "replace")
            if (
                _contains_terminated_field(text, "daemonRegistryDir", registry_dir)
                and _contains_terminated_field(text, "pid", pid)
            ):
                return True
    except OSError:
        return False
    return False


def _ppid_map() -> Dict[int, int]:
    try:
        result = subprocess.run(
            ["ps", "-ax", "-o", "pid=", "-o", "ppid="],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {}
    mapping: Dict[int, int] = {}
    for line in (result.stdout or "").splitlines():
        parts = line.split()
        if len(parts) < 2 or not parts[0].isdigit() or not parts[1].isdigit():
            continue
        mapping[int(parts[0])] = int(parts[1])
    return mapping


def _descendant_pids(root: int) -> List[int]:
    """Live descendants of ``root``, deepest first. Does not include ``root``."""
    mapping = _ppid_map()
    children: Dict[int, List[int]] = {}
    for pid, ppid in mapping.items():
        children.setdefault(ppid, []).append(pid)
    depths: Dict[int, int] = {}
    stack = [(child, 1) for child in children.get(root, [])]
    seen = {root}
    while stack:
        pid, depth = stack.pop()
        if pid in seen or pid <= 1:
            continue
        seen.add(pid)
        depths[pid] = depth
        for child in children.get(pid, []):
            stack.append((child, depth + 1))
    return sorted(depths, key=lambda pid: depths[pid], reverse=True)


def _sigkill(pid: int) -> None:
    if pid <= 1 or pid == os.getpid():
        return
    try:
        os.kill(pid, signal.SIGKILL)
    except OSError:
        return


def _kill_isolated_gradle_daemon(
    registry_dir: str,
    pid_path: str,
    before_logs: Set[str],
) -> None:
    """SIGKILL the daemon this call used, and live children whose PPID walks to it.

    POSIX only. The daemon is already reparented (PPID 1, its own session), so
    a process-group kill of the client does not reach it, and session 0 is not
    a target. ``gradlew --stop`` is not used. A pid is killed only when it is
    alive, its command line contains ``GradleDaemon``, and ``daemon-<pid>.out.log``
    under our registry contains both ``daemonRegistryDir=<registry>`` and
    ``pid=<pid>``. Otherwise nothing is killed — that is what leaves an IDE
    daemon alone if the pid file is wrong or the wrapper ignored the property.
    """
    if os.name == "nt":
        return
    pid_text = _read_daemon_pid_file(pid_path)
    if pid_text is None:
        pid_text = _pid_from_single_new_daemon_log(registry_dir, before_logs)
    if pid_text is None or not pid_text.isdigit():
        return
    pid = int(pid_text)
    if pid <= 1 or not _pid_alive(pid):
        return
    if "GradleDaemon" not in _process_command_line(pid):
        return
    if not _registry_log_matches(registry_dir, pid_text):
        return
    children = _descendant_pids(pid)
    fresh = _ppid_map()
    allowed = set(children)
    allowed.add(pid)
    for child in children:
        parent = fresh.get(child)
        if parent in allowed:
            _sigkill(child)
    _sigkill(pid)


def _gradle_windows_job() -> bool:
    """True when a timeout must stop the wrapper and the JVM it started.

    ``sys.platform``, not ``os.name``. Tests patch ``os.name`` to ``"nt"`` so
    ``_find_gradle_wrapper`` selects ``gradlew.bat`` on POSIX; those calls must
    still go through ``_gradle_run``.
    """
    return sys.platform == "win32"


def _load_kernel32() -> Any:
    """kernel32 for the Windows job path. Tests replace this.

    Loaded only from that path (``ctypes.WinDLL`` is Windows-only) so importing
    this module on POSIX stays side-effect-free. ``use_last_error`` keeps a
    failed ``CreateProcessW`` code available via ``ctypes.get_last_error``.
    """
    return ctypes.WinDLL("kernel32", use_last_error=True)


# Windows job path (#35). CPython's subprocess.run timeout kills only the
# direct child, then reads the pipes with no remaining timeout. gradlew.bat's
# direct child is cmd.exe; the Gradle JVM is a grandchild that inherited those
# pipes, so the read never returns. The wrapper is created suspended, assigned
# to a new anonymous job, and only then resumed, so the JVM it starts is in
# the job before it runs. A post-spawn assign can miss that JVM. The job is
# terminated only when the wait expires — JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
# is never set, so closing the handle after a successful run does not kill a
# daemon this call started. POSIX isolates this server's daemon and SIGKILLs only that
# JVM on timeout.
_CREATE_SUSPENDED = 0x00000004
_CREATE_UNICODE_ENVIRONMENT = 0x00000400
_CREATE_NO_WINDOW = 0x08000000
_STARTF_USESHOWWINDOW = 0x00000001
_STARTF_USESTDHANDLES = 0x00000100
_SW_HIDE = 0
_HANDLE_FLAG_INHERIT = 0x00000001
_WAIT_OBJECT_0 = 0x00000000
_WAIT_TIMEOUT = 0x00000102
_INFINITE = 0xFFFFFFFF
_ERROR_BAD_EXE_FORMAT = 193
_STD_INPUT_HANDLE = 0xFFFFFFF6  # DWORD(-10)
# Independent of the Gradle timeout and of the grandchild's lifetime.
_GRADLE_TIMEOUT_DRAIN_SECONDS = 3


class _StartupInfoW(ctypes.Structure):
    """Windows x64/x86 STARTUPINFOW. Field types are sized explicitly so a
    HANDLE is pointer-sized on the platform this bug is about (a 32-bit
    restype would truncate a 64-bit handle and leave the hang in place)."""

    _fields_ = [
        ("cb", ctypes.c_uint32),
        ("lpReserved", ctypes.c_wchar_p),
        ("lpDesktop", ctypes.c_wchar_p),
        ("lpTitle", ctypes.c_wchar_p),
        ("dwX", ctypes.c_uint32),
        ("dwY", ctypes.c_uint32),
        ("dwXSize", ctypes.c_uint32),
        ("dwYSize", ctypes.c_uint32),
        ("dwXCountChars", ctypes.c_uint32),
        ("dwYCountChars", ctypes.c_uint32),
        ("dwFillAttribute", ctypes.c_uint32),
        ("dwFlags", ctypes.c_uint32),
        ("wShowWindow", ctypes.c_uint16),
        ("cbReserved2", ctypes.c_uint16),
        ("lpReserved2", ctypes.c_void_p),
        ("hStdInput", ctypes.c_void_p),
        ("hStdOutput", ctypes.c_void_p),
        ("hStdError", ctypes.c_void_p),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("hProcess", ctypes.c_void_p),
        ("hThread", ctypes.c_void_p),
        ("dwProcessId", ctypes.c_uint32),
        ("dwThreadId", ctypes.c_uint32),
    ]


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int32),
    ]


def _configure_kernel32(kernel32: Any) -> None:
    """Pin HANDLE restype/argtypes to pointer width before any call."""
    void = ctypes.c_void_p
    dword = ctypes.c_uint32
    bool_ = ctypes.c_int
    wchar = ctypes.c_wchar_p
    kernel32.CreateJobObjectW.restype = void
    kernel32.CreateJobObjectW.argtypes = [void, wchar]
    kernel32.CreatePipe.restype = bool_
    kernel32.CreatePipe.argtypes = [
        ctypes.POINTER(void),
        ctypes.POINTER(void),
        ctypes.POINTER(_SecurityAttributes),
        dword,
    ]
    kernel32.SetHandleInformation.restype = bool_
    kernel32.SetHandleInformation.argtypes = [void, dword, dword]
    kernel32.GetStdHandle.restype = void
    kernel32.GetStdHandle.argtypes = [dword]
    kernel32.CreateProcessW.restype = bool_
    kernel32.CreateProcessW.argtypes = [
        wchar, wchar, void, void, bool_, dword, wchar, wchar,
        ctypes.POINTER(_StartupInfoW), ctypes.POINTER(_ProcessInformation),
    ]
    kernel32.AssignProcessToJobObject.restype = bool_
    kernel32.AssignProcessToJobObject.argtypes = [void, void]
    kernel32.ResumeThread.restype = dword
    kernel32.ResumeThread.argtypes = [void]
    kernel32.WaitForSingleObject.restype = dword
    kernel32.WaitForSingleObject.argtypes = [void, dword]
    kernel32.TerminateJobObject.restype = bool_
    kernel32.TerminateJobObject.argtypes = [void, dword]
    kernel32.TerminateProcess.restype = bool_
    kernel32.TerminateProcess.argtypes = [void, dword]
    kernel32.GetExitCodeProcess.restype = bool_
    kernel32.GetExitCodeProcess.argtypes = [void, ctypes.POINTER(dword)]
    kernel32.ReadFile.restype = bool_
    kernel32.ReadFile.argtypes = [
        void, ctypes.POINTER(ctypes.c_char), dword, ctypes.POINTER(dword), void,
    ]
    kernel32.CloseHandle.restype = bool_
    kernel32.CloseHandle.argtypes = [void]


def _kernel32_last_error(kernel32: Any) -> int:
    """Win32 code from the call just made.

    A real ``WinDLL(..., use_last_error=True)`` stores it on
    ``ctypes.get_last_error``, which does not exist outside Windows. A test
    stand-in records the same code on ``last_error``.
    """
    getter = getattr(ctypes, "get_last_error", None)
    if getter is not None:
        code = int(getter())
        if code:
            return code
    return int(getattr(kernel32, "last_error", 0) or 0)


def _windows_oserror(code: int) -> OSError:
    factory = getattr(ctypes, "WinError", None)
    if factory is not None and code:
        err = factory(code)
        if isinstance(err, OSError):
            return err
    if code:
        return OSError(f"[WinError {code}]")
    return OSError("Windows API call failed")


def _gradle_launch_failure(gradlew: str, exc: BaseException) -> Tuple[int, str, str]:
    return 1, "", f"Failed to launch Gradle wrapper {gradlew}: {exc}"


def _gradle_wait_ms(timeout: int) -> int:
    """Milliseconds for ``WaitForSingleObject``. Never ``INFINITE``.

    A DWORD wraps modulo 2**32. ``0xFFFFFFFF`` is wait-forever, so a huge
    ``MAVEN_MCP_GRADLE_TIMEOUT`` must not be passed through and must not be
    truncated into that value.
    """
    if timeout <= 0:
        return 0
    ms = timeout * 1000
    if ms >= _INFINITE:
        return _INFINITE - 1
    return int(ms)


def _gradle_subprocess_text_encoding() -> str:
    """Encoding ``subprocess.run(..., text=True)`` uses on this interpreter."""
    text_encoding = getattr(subprocess, "_text_encoding", None)
    if text_encoding is not None:
        return text_encoding()
    import locale
    return locale.getpreferredencoding(False)


def _decode_gradle_output(data: bytes) -> str:
    if not data:
        return ""
    # newline=None is TextIOWrapper's default: universal newlines, same as
    # subprocess text mode.
    with io.TextIOWrapper(io.BytesIO(data), encoding=_gradle_subprocess_text_encoding()) as wrapper:
        return wrapper.read()


def _windows_env_block(env: Dict[str, str]) -> Any:
    """Unicode environment block (``CREATE_UNICODE_ENVIRONMENT``).

    Sorted the way CreateProcess expects. The buffer is writable and lives as
    long as the caller holds the return value.
    """
    parts = [f"{key}={value}" for key, value in sorted(env.items(), key=lambda kv: kv[0].upper())]
    return ctypes.create_unicode_buffer("\0".join(parts) + "\0\0")


def _gradle_comspec() -> str:
    return os.environ.get("COMSPEC") or "cmd.exe"


def _create_pipe(kernel32: Any, inheritable: Any) -> Tuple[int, int]:
    read = ctypes.c_void_p()
    write = ctypes.c_void_p()
    ok = kernel32.CreatePipe(
        ctypes.byref(read), ctypes.byref(write), ctypes.byref(inheritable), 0,
    )
    if not ok or not read.value or not write.value:
        raise _windows_oserror(_kernel32_last_error(kernel32))
    return int(read.value), int(write.value)


def _drain_pipe(kernel32: Any, handle: int) -> bytes:
    """Blocking read until EOF.

    A reader thread starts this before ResumeThread, so Gradle can write more
    than the pipe buffer during WaitForSingleObject. Closing the handle
    unblocks a read that is still parked when the wait ends.
    """
    chunks: List[bytes] = []
    while True:
        buf = ctypes.create_string_buffer(65536)
        nread = ctypes.c_uint32()
        ok = kernel32.ReadFile(handle, buf, len(buf), ctypes.byref(nread), None)
        if not ok or not nread.value:
            break
        chunks.append(buf.raw[:int(nread.value)])
    return b"".join(chunks)


def _create_suspended_gradle(
    kernel32: Any,
    gradlew: str,
    argv: List[str],
    project_root: str,
    env_block: Any,
    flags: int,
    startup: Any,
    process_info: Any,
) -> None:
    """Create the wrapper suspended. A ``.bat`` is not a Win32 image
    (WinError 193); retry via ``%COMSPEC% /c`` and the same quoted argv,
    still suspended. Failure raises. Never falls back to ``subprocess.run``.
    """
    quoted = subprocess.list2cmdline(argv)
    command = ctypes.create_unicode_buffer(quoted)
    ok = kernel32.CreateProcessW(
        gradlew, command, None, None, 1, flags, env_block, project_root,
        ctypes.byref(startup), ctypes.byref(process_info),
    )
    if ok:
        return
    err = _kernel32_last_error(kernel32)
    if err != _ERROR_BAD_EXE_FORMAT:
        raise _windows_oserror(err)
    comspec = _gradle_comspec()
    retry = subprocess.list2cmdline([comspec, "/c"]) + ' "' + quoted + '"'
    retry_buf = ctypes.create_unicode_buffer(retry)
    ok = kernel32.CreateProcessW(
        comspec, retry_buf, None, None, 1, flags, env_block, project_root,
        ctypes.byref(startup), ctypes.byref(process_info),
    )
    if not ok:
        raise _windows_oserror(_kernel32_last_error(kernel32))


def _run_gradle_command_windows(
    project_root: str,
    gradlew: str,
    args: List[str],
    timeout: int,
) -> Tuple[int, str, str]:
    kernel32 = _load_kernel32()
    _configure_kernel32(kernel32)
    opened: List[int] = []
    out_t = None
    err_t = None

    def close_one(handle: int) -> None:
        try:
            opened.remove(handle)
        except ValueError:
            return
        kernel32.CloseHandle(handle)

    def close_all() -> None:
        while opened:
            kernel32.CloseHandle(opened.pop())

    try:
        job = kernel32.CreateJobObjectW(None, None)
        if not job:
            raise _windows_oserror(_kernel32_last_error(kernel32))
        opened.append(int(job))

        security = _SecurityAttributes()
        security.nLength = ctypes.sizeof(security)
        security.bInheritHandle = 1
        stdout_r, stdout_w = _create_pipe(kernel32, security)
        stderr_r, stderr_w = _create_pipe(kernel32, security)
        opened.extend((stdout_r, stdout_w, stderr_r, stderr_w))
        # Inherit only the write ends. stdin is the process standard handle,
        # not a pipe — same as subprocess.run without stdin=.
        kernel32.SetHandleInformation(stdout_r, _HANDLE_FLAG_INHERIT, 0)
        kernel32.SetHandleInformation(stderr_r, _HANDLE_FLAG_INHERIT, 0)

        startup = _StartupInfoW()
        startup.cb = ctypes.sizeof(startup)
        startup.dwFlags = _STARTF_USESTDHANDLES | _STARTF_USESHOWWINDOW
        startup.wShowWindow = _SW_HIDE
        startup.hStdInput = kernel32.GetStdHandle(_STD_INPUT_HANDLE)
        startup.hStdOutput = stdout_w
        startup.hStdError = stderr_w

        flags = _CREATE_SUSPENDED | _CREATE_UNICODE_ENVIRONMENT | _CREATE_NO_WINDOW
        env_block = _windows_env_block(_scrubbed_subprocess_env())
        process_info = _ProcessInformation()
        argv = [gradlew] + _gradle_cli_prefix_args() + args
        _create_suspended_gradle(
            kernel32, gradlew, argv, project_root, env_block, flags,
            startup, process_info,
        )
        process = int(process_info.hProcess)
        thread = int(process_info.hThread)
        opened.extend((process, thread))
        # The suspended process already holds its inherited copies.
        close_one(stdout_w)
        close_one(stderr_w)

        if not kernel32.AssignProcessToJobObject(job, process):
            # Still suspended: no JVM yet. Do not resume, do not fall back.
            kernel32.TerminateProcess(process, 1)
            raise _windows_oserror(_kernel32_last_error(kernel32))

        # Drain while the process runs. Waiting first fills the pipe buffer
        # (about 4 KB on Windows) and Gradle blocks on the write, so a large
        # successful run is reported as a timeout. Start before ResumeThread:
        # that call is what lets the child write.
        out_result: List[bytes] = []
        err_result: List[bytes] = []

        def _reader(handle: int, sink: List[bytes]) -> None:
            try:
                sink.append(_drain_pipe(kernel32, handle))
            except Exception:
                sink.append(b"")

        out_t = threading.Thread(
            target=_reader, args=(stdout_r, out_result), daemon=True,
        )
        err_t = threading.Thread(
            target=_reader, args=(stderr_r, err_result), daemon=True,
        )
        out_t.start()
        err_t.start()

        if kernel32.ResumeThread(thread) == _INFINITE:
            kernel32.TerminateProcess(process, 1)
            raise _windows_oserror(_kernel32_last_error(kernel32))
        close_one(thread)

        waited = kernel32.WaitForSingleObject(process, _gradle_wait_ms(timeout))
        if waited == _WAIT_TIMEOUT:
            kernel32.TerminateJobObject(job, 1)
            # Discard. The bytes are not the timeout error. The finally
            # join is bounded so a grandchild that still holds a pipe
            # cannot keep this call parked.
            return 124, "", f"Gradle command timed out after {timeout}s"
        if waited != _WAIT_OBJECT_0:
            # Wait failed after resume, so a JVM may already be in the job.
            kernel32.TerminateJobObject(job, 1)
            raise OSError(f"WaitForSingleObject failed ({waited})")

        code = ctypes.c_uint32()
        if not kernel32.GetExitCodeProcess(process, ctypes.byref(code)):
            raise _windows_oserror(_kernel32_last_error(kernel32))
        out_t.join()
        err_t.join()
        stdout = _decode_gradle_output(out_result[0] if out_result else b"")
        stderr = _decode_gradle_output(err_result[0] if err_result else b"")
        return int(code.value), stdout or "", stderr or ""
    except OSError as exc:
        return _gradle_launch_failure(gradlew, exc)
    finally:
        close_all()
        if out_t is not None:
            out_t.join(_GRADLE_TIMEOUT_DRAIN_SECONDS)
        if err_t is not None:
            err_t.join(_GRADLE_TIMEOUT_DRAIN_SECONDS)


def _run_gradle_command(
    project_root: str,
    gradlew: str,
    args: List[str],
    timeout: int = GRADLE_RESOLVE_TIMEOUT,
) -> Tuple[int, str, str]:
    """Run the wrapper. Isolate this server's daemon; on timeout, kill only that JVM.

    Isolation is one argv element, ``-Dorg.gradle.daemon.registry.base=<dir>``,
    plus a constant ``--init-script`` whose pid path is
    ``-Dmaven.mcp.daemon.pidfile``. Does not set ``GRADLE_USER_HOME``, rewrite
    ``org.gradle.jvmargs``, pass ``--no-daemon``, or run ``gradlew --stop``.
    A timeout still returns 124, empty stdout, and the existing timeout text.
    Success, ``OSError``, and any non-timeout exit leave the daemon running.
    """
    registry = _gradle_daemon_registry_dir()
    tmp: Optional[str] = None
    pid_path: Optional[str] = None
    before_logs: Set[str] = set()
    cmd_args = list(args)
    if registry is not None:
        try:
            tmp = tempfile.mkdtemp(prefix="maven-mcp-gradle-daemon-")
            script_path = os.path.join(tmp, "maven-mcp-daemon-pid.init.gradle")
            pid_path = os.path.join(tmp, "daemon.pid")
            with open(script_path, "w", encoding="utf-8", newline="\n") as handle:
                handle.write(_GRADLE_DAEMON_PID_INIT_SCRIPT)
            before_logs = _gradle_daemon_log_paths(registry)
            cmd_args = [
                "--init-script",
                script_path,
                "-Dorg.gradle.daemon.registry.base=" + registry,
                "-Dmaven.mcp.daemon.pidfile=" + os.path.abspath(pid_path),
            ] + list(args)
        except OSError:
            _discard_dir(tmp)
            tmp = None
            pid_path = None
            registry = None
            cmd_args = list(args)
    try:
        if _gradle_windows_job():
            return _run_gradle_command_windows(
                project_root, gradlew, cmd_args, timeout,
            )
        try:
            result = _gradle_run(
                [gradlew] + _gradle_cli_prefix_args() + cmd_args,
                cwd=project_root,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_scrubbed_subprocess_env(),
            )
        except subprocess.TimeoutExpired:
            if registry is not None and pid_path is not None:
                try:
                    _kill_isolated_gradle_daemon(registry, pid_path, before_logs)
                except Exception:
                    _logger.warning(
                        "gradle daemon kill after timeout failed", exc_info=True,
                    )
            return 124, "", f"Gradle command timed out after {timeout}s"
        except OSError as e:
            # WinError 193 and other launch failures name the wrapper that was
            # executed. A bare OSError message does not, so the path is added here.
            return 1, "", f"Failed to launch Gradle wrapper {gradlew}: {e}"
        return result.returncode, result.stdout or "", result.stderr or ""
    finally:
        _discard_dir(tmp)


def _is_production_runtime_configuration(config: str) -> bool:
    """True for production runtime classpaths; excludes test/compile/classpath.

    Duplicated in ``_generate_gradle_upgrade_init_script`` and
    ``_generate_gradle_resolve_init_script``. Those scripts must not read
    ``resolutionResult`` on a rejected name. Python still drops a dumped
    upgrade tree that fails this predicate.
    """
    if not config:
        return False
    if _is_test_configuration(config):
        return False
    if config in ("classpath", "compileOnly"):
        return False
    if config == "compileClasspath" or config.endswith("CompileClasspath"):
        return False
    # endswith("RuntimeClasspath") misses the Java plugin name: the leading
    # "r" is lowercase, so the whole string is not that suffix.
    return config == "runtimeClasspath" or config.endswith("RuntimeClasspath")


def _select_configurations_to_resolve(available: List[str]) -> List[str]:
    """Pick production runtime configurations from a probed Gradle config list.

    Prefer ``release*RuntimeClasspath`` over bare ``runtimeClasspath``. The
    same preference is duplicated in ``_generate_gradle_upgrade_init_script``
    and ``_generate_gradle_resolve_init_script``.
    """
    selected = [c for c in available if _is_production_runtime_configuration(c)]
    if not selected:
        return []

    def _sort_key(name: str) -> Tuple[int, str]:
        if name.startswith("release") and name.endswith("RuntimeClasspath"):
            return (0, name)
        if name.endswith("RuntimeClasspath"):
            return (1, name)
        return (2, name)

    selected.sort(key=_sort_key)
    if any(
        c.startswith("release") and c.endswith("RuntimeClasspath")
        for c in selected
    ):
        selected = [c for c in selected if c != "runtimeClasspath"]
    return selected


def _count_production_runtime_deps(deps: List[Dict]) -> int:
    count = 0
    for dep in deps:
        for usage in dep.get("usages") or []:
            if _is_production_runtime_configuration(usage.get("configuration", "")):
                count += 1
                break
    return count


def _dedupe_gradle_resolved_deps(deps: List[Dict]) -> List[Dict]:
    merged: Dict[Tuple[str, str, str], Dict] = {}
    for dep in deps:
        key = (dep["groupId"], dep["artifactId"], dep["version"])
        usage = {
            "module": dep.get("module"),
            "configuration": dep.get("configuration", ""),
        }
        if dep.get("configurationInputs"):
            usage["configurationInputs"] = dep["configurationInputs"]
        if key in merged:
            usages = merged[key].setdefault("usages", [])
            if usage not in usages:
                usages.append(usage)
        else:
            entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "version": dep["version"],
                "resolvedBy": "gradle",
                "usages": [usage],
            }
            merged[key] = entry
    return list(merged.values())


_INIT_MODULE = "===MAVEN_MCP_MODULE==="
_INIT_MODULE_END = "===MAVEN_MCP_MODULE_END==="
_INIT_BUILD_FILE = "===MAVEN_MCP_BUILD_FILE==="
_INIT_CONFIG = "===MAVEN_MCP_CONFIG==="
_INIT_CONFIG_INPUT = "===MAVEN_MCP_CONFIG_INPUT==="
_INIT_CONFIG_ERROR = "===MAVEN_MCP_CONFIG_ERROR==="
_INIT_CONFIG_END = "===MAVEN_MCP_CONFIG_END==="
_INIT_BUILDENV = "===MAVEN_MCP_BUILDENV==="
_INIT_BUILDENV_ERROR = "===MAVEN_MCP_BUILDENV_ERROR==="
_INIT_BUILDENV_END = "===MAVEN_MCP_BUILDENV_END==="


def _generate_gradle_resolve_init_script() -> str:
    """Groovy ``--init-script`` (#401) that dumps resolved first-level GAVs for
    the project configurations ``_select_configurations_to_resolve`` would keep,
    plus the root buildscript classpath, in ONE Gradle invocation /
    configuration phase — replacing the previous ``1 + P*(1+C)`` separate
    ``gradlew`` invocations (a probe run per module, then one
    ``dependencies --configuration`` run per selected configuration, plus one
    ``buildEnvironment`` run) with exactly one.

    Selection is duplicated from ``_generate_gradle_upgrade_init_script``
    (``isProductionRuntime`` and the per-project ``release*RuntimeClasspath``
    drop of bare ``runtimeClasspath``) and runs before any project-configuration
    ``resolutionResult`` read. An unresolvable configuration does not enter the
    set, so an unresolvable ``release*RuntimeClasspath`` does not drop a
    resolvable ``runtimeClasspath``. The buildscript classpath read is separate.

    Only first-level (direct) dependencies are dumped, matching the old text
    parser exactly: ``_parse_gradle_dependencies_stdout`` only ever matched
    depth-0 tree lines (``^(?:\\+---|\\\\---)``, no leading ``|`` indent), so
    transitive dependencies nested under a direct one were never captured
    before either — this is existing behavior being preserved, not a new
    limitation. Uses ``configuration.incoming.resolutionResult`` (never throws
    ResolveException — unresolved dependencies simply surface as
    ``UnresolvedDependencyResult`` nodes instead of failing the graph) rather
    than the legacy ``resolvedConfiguration``/``lenientConfiguration`` API:
    empirically, the legacy API triggers a Gradle-9 deprecation warning
    ("incompatible with Gradle 10") on a real sample build, while
    ``resolutionResult`` does not — so this is also a forward-compat win, not
    only a perf one. It additionally distinguishes project (module-to-module)
    dependencies from external module ones via
    ``ProjectComponentIdentifier``/``ModuleComponentIdentifier`` — the old
    parser explicitly skipped ``project :x`` tokens, and naively resolving via
    the legacy API's ``firstLevelModuleDependencies`` reintroduces exactly
    that as a synthetic ``{rootGroup}:{subprojectName}:unspecified`` GAV,
    which is filtered out here to preserve the old output shape exactly. Each
    configuration is wrapped in its own try/catch for per-module,
    per-configuration failure isolation, the same isolation the old
    per-invocation-per-config subprocess model gave. No untrusted data is
    interpolated into this script (module/paths are read from the live
    ``Project`` graph inside Groovy, not templated from Python), so it carries
    no injection surface from the scanned project.
    """
    return r"""
import org.gradle.api.artifacts.result.ResolvedDependencyResult
import org.gradle.api.artifacts.component.ModuleComponentIdentifier

// Duplicates _is_production_runtime_configuration and
// _select_configurations_to_resolve. A project configuration is resolved only
// after this selection. The buildscript classpath read below is separate.
def isTestConfiguration(String name) {
    if (name.startsWith("test")) {
        return true
    }
    return name.matches(".*[a-z]Test.*")
}

def isProductionRuntime(String name) {
    if (name == null || name.isEmpty()) {
        return false
    }
    if (isTestConfiguration(name)) {
        return false
    }
    if (name == "classpath" || name == "compileOnly") {
        return false
    }
    if (name == "compileClasspath" || name.endsWith("CompileClasspath")) {
        return false
    }
    // endswith("RuntimeClasspath") misses Java's runtimeClasspath (lowercase r).
    return name == "runtimeClasspath" || name.endsWith("RuntimeClasspath")
}

gradle.projectsEvaluated {
    gradle.rootProject.allprojects.each { p ->
        println("===MAVEN_MCP_MODULE=== " + p.path)
        // Gradle 9 rejects resolving another project's configurations unless the
        // project's mutable state is locked, so run the dump inside its lock.
        p.owner.applyToMutableState { pp ->
        // Settings can remap projectDir and buildFileName independently.
        // Keep paths relative and encode the file as one JSON string per line.
        def rootPath = pp.rootDir.toPath()
        def buildPath = pp.buildFile.toPath()
        def relative = buildPath.startsWith(rootPath) ? rootPath.relativize(buildPath).toString() : ""
        println("===MAVEN_MCP_BUILD_FILE=== " + groovy.json.JsonOutput.toJson(relative))
        def selected = []
        pp.configurations.each { cfg ->
            if (cfg.canBeResolved && isProductionRuntime(cfg.name)) {
                selected.add(cfg)
            }
        }
        def hasRelease = selected.any { cfg ->
            cfg.name.startsWith("release") && cfg.name.endsWith("RuntimeClasspath")
        }
        if (hasRelease) {
            selected = selected.findAll { cfg -> cfg.name != "runtimeClasspath" }
        }
        selected.each { cfg ->
            println("===MAVEN_MCP_CONFIG=== " + cfg.name)
            try {
                def root = cfg.incoming.resolutionResult.root
                // Include inherited configurations, even for custom source
                // sets and flavors. Reading the hierarchy resolves no graphs.
                cfg.hierarchy.each { input ->
                    println("===MAVEN_MCP_CONFIG_INPUT=== " + input.name)
                }
                root.dependencies.each { dep ->
                    if (dep instanceof ResolvedDependencyResult && !dep.isConstraint()) {
                        def id = dep.selected.id
                        if (id instanceof ModuleComponentIdentifier) {
                            println(id.group + ":" + id.module + ":" + id.version)
                        }
                        // else: ProjectComponentIdentifier (module-to-module dependency) —
                        // skipped, matching the old parser's "project :x" exclusion.
                    }
                    // else: UnresolvedDependencyResult — skipped, matching the old
                    // parser's "(n)" unresolved-suffix exclusion.
                }
            } catch (Exception e) {
                println("===MAVEN_MCP_CONFIG_ERROR=== " + e.class.name + ": " + e.message)
            }
            println("===MAVEN_MCP_CONFIG_END===")
        }
        }
        println("===MAVEN_MCP_MODULE_END===")
    }
    println("===MAVEN_MCP_BUILDENV===")
    try {
        gradle.rootProject.owner.applyToMutableState { rp ->
        def bscfg = rp.buildscript.configurations.findByName("classpath")
        if (bscfg != null && bscfg.canBeResolved) {
            bscfg.incoming.resolutionResult.root.dependencies.each { dep ->
                if (dep instanceof ResolvedDependencyResult && !dep.isConstraint()) {
                    def id = dep.selected.id
                    if (id instanceof ModuleComponentIdentifier) {
                        println(id.group + ":" + id.module + ":" + id.version)
                    }
                }
            }
        }
        }
    } catch (Exception e) {
        println("===MAVEN_MCP_BUILDENV_ERROR=== " + e.class.name + ": " + e.message)
    }
    println("===MAVEN_MCP_BUILDENV_END===")
}
"""


def _parse_gav_triplet(line: str) -> Optional[Tuple[str, str, str]]:
    parts = line.strip().split(":")
    if len(parts) < 3:
        return None
    return parts[0], parts[1], ":".join(parts[2:])


def _parse_single_invocation_gradle_output(
    stdout: str,
    *,
    configuration_inputs: Optional[Dict[Tuple[str, str], Set[str]]] = None,
    build_files: Optional[Dict[str, str]] = None,
) -> Tuple[Dict[str, Dict[str, List[Tuple[str, str, str]]]], List[str], List[Tuple[str, str, str]], Optional[str]]:
    """Parse the init-script dump (#401) into
    ``{module: {configuration: [(group, artifact, version), ...]}}``, a list of
    per-configuration resolution-error strings, the buildEnvironment classpath
    GAVs, and an optional buildEnvironment error string. When supplied,
    configuration_inputs receives each finished module's configuration
    hierarchy and build_files receives its actual build script path for
    declaration matching. An empty path disables the conventional fallback.

    A module is committed only when ``===MAVEN_MCP_MODULE_END===`` is seen, and
    buildenv GAVs only on ``===MAVEN_MCP_BUILDENV_END===``. A crash that leaves
    a block unclosed drops that block's GAVs — including configs that already
    reached CONFIG_END, and a later module marker that starts before the
    previous MODULE_END — instead of treating the prefix as finished. A printed
    CONFIG_ERROR / BUILDENV_ERROR line is still recorded; a truncated block
    that printed no error marker does not invent one.
    """
    modules: Dict[str, Dict[str, List[Tuple[str, str, str]]]] = {}
    errors: List[str] = []
    buildenv: List[Tuple[str, str, str]] = []
    buildenv_error: Optional[str] = None

    # Open blocks stay off the result until their END marker. Marker checks
    # stay in this order: MODULE_END does not start with the module marker,
    # and the error/end markers do not start with the start markers.
    pending_module: Optional[str] = None
    pending_file: Optional[str] = None
    pending_configs: Dict[str, List[Tuple[str, str, str]]] = {}
    pending_inputs: Dict[str, Set[str]] = {}
    current_config: Optional[str] = None
    pending_buildenv: List[Tuple[str, str, str]] = []
    in_buildenv = False
    for line in stdout.splitlines():
        if line.startswith(_INIT_MODULE):
            pending_module = line[len(_INIT_MODULE):].strip()
            pending_file = None
            pending_configs = {}
            pending_inputs = {}
            current_config = None
            continue
        if line.startswith(_INIT_BUILD_FILE) and pending_module is not None:
            try:
                path = json.loads(line[len(_INIT_BUILD_FILE):])
                pending_file = path if isinstance(path, str) else ""
            except (ValueError, RecursionError):
                pending_file = ""
            continue
        if line.startswith(_INIT_MODULE_END):
            if pending_module is not None:
                modules[pending_module] = pending_configs
                if build_files is not None and pending_file is not None:
                    build_files[pending_module] = pending_file
                if configuration_inputs is not None:
                    for name in pending_configs:
                        configuration_inputs[(pending_module, name)] = pending_inputs.get(name, set())
            pending_module = None
            pending_configs = {}
            current_config = None
            continue
        if line.startswith(_INIT_CONFIG) and pending_module is not None:
            current_config = line[len(_INIT_CONFIG):].strip()
            pending_configs.setdefault(current_config, [])
            continue
        if line.startswith(_INIT_CONFIG_INPUT):
            if pending_module is not None and current_config is not None:
                pending_inputs.setdefault(current_config, set()).add(line[len(_INIT_CONFIG_INPUT):].strip())
            continue
        if line.startswith(_INIT_CONFIG_ERROR):
            if pending_module is not None and current_config is not None:
                msg = line[len(_INIT_CONFIG_ERROR):].strip()
                errors.append(f"{pending_module}:{current_config} resolution error: {msg}")
            continue
        if line.startswith(_INIT_CONFIG_END):
            current_config = None
            continue
        if line.startswith(_INIT_BUILDENV_ERROR):
            buildenv_error = line[len(_INIT_BUILDENV_ERROR):].strip()
            continue
        if line.startswith(_INIT_BUILDENV_END):
            if in_buildenv:
                buildenv.extend(pending_buildenv)
            pending_buildenv = []
            in_buildenv = False
            continue
        if line.startswith(_INIT_BUILDENV):
            pending_buildenv = []
            in_buildenv = True
            continue
        if in_buildenv:
            gav = _parse_gav_triplet(line)
            if gav:
                pending_buildenv.append(gav)
            continue
        if pending_module is not None and current_config is not None:
            gav = _parse_gav_triplet(line)
            if gav:
                pending_configs[current_config].append(gav)

    return modules, errors, buildenv, buildenv_error


def _gradle_resolve_dependencies(project_root: str) -> Dict:
    gradlew = _find_gradle_wrapper(project_root)
    if not gradlew:
        return {
            "dependencies": [],
            "notes": [],
            "errors": ["Gradle wrapper (gradlew) not found"],
        }

    collected: List[Dict] = []
    errors: List[str] = []
    notes: List[str] = []

    with tempfile.TemporaryDirectory(prefix="maven-mcp-gradle-init-") as init_dir:
        init_path = os.path.join(init_dir, "maven-mcp-resolve.init.gradle")
        with open(init_path, "w", encoding="utf-8") as fh:
            fh.write(_generate_gradle_resolve_init_script())
        code, _stdout, stderr = _run_gradle_command(
            project_root,
            gradlew,
            ["--no-configuration-cache", "--init-script", init_path, "-q", "help"],
            timeout=_gradle_resolve_timeout_seconds(),
        )
        stdout = _stdout

    inputs: Dict[Tuple[str, str], Set[str]] = {}
    build_files: Dict[str, str] = {}
    modules, config_errors, buildenv_gavs, buildenv_error = _parse_single_invocation_gradle_output(
        stdout, configuration_inputs=inputs, build_files=build_files,
    )
    errors.extend(config_errors)

    # Non-zero is a failed invocation even when a prefix of module markers
    # parsed. The message is gradleErrors on a partial return and the raise
    # detail otherwise. Exit 0 never sets partial, including a CONFIG_ERROR
    # or a dump whose unclosed tail the parser dropped.
    invocation_failed = code != 0
    if invocation_failed:
        msg = f"Gradle init-script invocation exited with code {code}"
        if stderr.strip():
            msg += f": {stderr.strip()}"
        errors.append(msg)

    for module, config_map in modules.items():
        available = list(config_map.keys())
        selected = _select_configurations_to_resolve(available)
        skip_bare_runtime = False
        module_label = None if module == ":" else module
        for configuration in selected:
            if configuration == "runtimeClasspath" and skip_bare_runtime:
                continue
            gavs = config_map.get(configuration, [])
            configuration_inputs = sorted(inputs.get((module, configuration), set()))
            for group_id, artifact_id, version in gavs:
                collected.append({
                    "groupId": group_id,
                    "artifactId": artifact_id,
                    "version": version,
                    "configuration": configuration,
                    "module": module_label,
                    "configurationInputs": configuration_inputs,
                })
            if (
                gavs
                and configuration.startswith("release")
                and configuration.endswith("RuntimeClasspath")
            ):
                skip_bare_runtime = True

    if buildenv_error:
        errors.append(f"buildEnvironment classpath resolution error: {buildenv_error}")
    for group_id, artifact_id, version in buildenv_gavs:
        collected.append({
            "groupId": group_id,
            "artifactId": artifact_id,
            "version": version,
            "configuration": "classpath",
            "module": None,
            "resolvedBy": "gradle",
            "usages": [{"module": None, "configuration": "classpath"}],
        })

    deduped = _dedupe_gradle_resolved_deps(collected)
    production_count = _count_production_runtime_deps(deduped)
    # The no-production sentences describe an exit-0 result. A non-zero exit
    # already names the invocation on errors. The catalog-fallback note stays
    # so a failed resolve is not described as a missing variant.
    if production_count == 0 and invocation_failed:
        notes.append("All Gradle dependency tasks failed.")
    elif production_count == 0:
        if deduped:
            errors.append(
                "No production runtime dependencies resolved; only build classpath/"
                + "plugin dependencies were found"
            )
        elif not errors:
            notes.append("No production configurations resolved; project may lack applicable variants.")

    result: Dict[str, Any] = {
        "dependencies": deduped,
        "notes": notes,
        "errors": errors,
        "productionCount": production_count,
        "buildFiles": build_files,
    }
    # Returned prefix only: a finished module produced a production runtime
    # dependency, and the invocation still failed. Omit the key otherwise.
    if invocation_failed and production_count > 0:
        result["partial"] = True
    return result


def _collect_gradle_provenance(
    project_root: str, *, build_files: Optional[Dict[str, str]] = None,
) -> Dict:
    """Collect catalog/source provenance from Gradle build files (no resolution)."""
    dependencies: List[Dict] = []
    dead_repo_hints: List[Dict] = []

    settings_result = None
    for f in GRADLE_SETTINGS_FILES:
        p = os.path.join(project_root, f)
        if os.path.exists(p):
            with open(p, "r", encoding="utf-8", errors="replace") as fh:
                settings_result = {"content": fh.read(), "file": f}
            dead_repo_hints.extend(_detect_dead_repo_hints(settings_result["content"], f, None))
            break

    settings = _strip_gradle_comments(settings_result["content"]) if settings_result else ""
    descriptors = _parse_settings_catalogs(settings)
    # Additional catalogs do not suppress Gradle's automatic import. A build
    # may also rename that extension or explicitly bind its name to a file.
    rename = re.search(
        r"""\bdefaultLibrariesExtensionName\s*(?:=|\.set\s*\()\s*["'](\w+)["']""", settings,
    )
    default_name = rename[1] if rename else "libs"
    if not any(desc["name"] == default_name for desc in descriptors):
        descriptors.append({"name": default_name, "tomlPath": _DEFAULT_CATALOG_PATH})

    catalogs: Dict[str, Dict] = {}
    for desc in descriptors:
        toml_path = os.path.join(project_root, desc["tomlPath"])
        if not os.path.exists(toml_path):
            continue
        with open(toml_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()
        catalogs[desc["name"]] = {"tomlPath": desc["tomlPath"], "parsed": _parse_toml_catalog(content)}

    catalog_entry_map: Dict[str, Dict] = {}
    for catalog_name, catalog_data in catalogs.items():
        toml_path = catalog_data["tomlPath"]
        parsed = catalog_data["parsed"]
        for alias, entry in parsed["libraries"].items():
            dep = {
                "groupId": entry["groupId"],
                "artifactId": entry["artifactId"],
                "version": entry["version"],
                "source": {
                    "kind": "catalog-library",
                    "catalogName": catalog_name,
                    "tomlPath": toml_path,
                    "alias": alias,
                },
                "usages": [],
            }
            dependencies.append(dep)
            catalog_entry_map[f"{catalog_name}.lib.{_catalog_normalize_accessor_key(alias)}"] = dep
        for alias, entry in parsed["plugins"].items():
            plugin_id = entry["id"]
            dep = {
                "groupId": plugin_id,
                "artifactId": f"{plugin_id}.gradle.plugin",
                "version": entry["version"],
                "source": {
                    "kind": "catalog-plugin",
                    "catalogName": catalog_name,
                    "tomlPath": toml_path,
                    "alias": alias,
                },
                "usages": [],
            }
            dependencies.append(dep)
            catalog_entry_map[f"{catalog_name}.plugin.{_catalog_normalize_accessor_key(alias)}"] = dep

    def _parse_catalog_ref(ref: str):
        dot_idx = ref.find(".")
        if dot_idx == -1:
            return None
        return ref[:dot_idx], ref[dot_idx + 1 :]

    def process_build_file_deps(content: str, file_name: str, module: Optional[str]) -> None:
        for dep in _parse_gradle_deps(content, file_name):
            if dep["catalogRef"]:
                parsed = _parse_catalog_ref(dep["catalogRef"])
                if not parsed:
                    continue
                catalog_name, alias = parsed
                if catalog_name not in catalogs:
                    continue
                entry = catalog_entry_map.get(f"{catalog_name}.lib.{alias}")
                if entry:
                    # The wrapper belongs to this accessor use. Other modules
                    # can reference the same alias as an ordinary library.
                    usage = {"module": module, "configuration": dep["configuration"]}
                    if dep.get("isPlatform"):
                        usage["isPlatform"] = True
                        usage["platformKind"] = dep.get("platformKind")
                    entry["usages"].append(usage)
            elif dep["groupId"] and dep["artifactId"]:
                entry = {
                    "groupId": dep["groupId"],
                    "artifactId": dep["artifactId"],
                    "version": dep["version"],
                    "source": {"kind": "module-direct", "file": file_name, "module": module},
                    "usages": [{"module": module, "configuration": dep["configuration"]}],
                }
                if dep.get("isPlatform"):
                    entry["isPlatform"] = True
                    entry["platformKind"] = dep.get("platformKind")
                dependencies.append(entry)

    def process_plugins_block(content: str, file_name: str, module: Optional[str], is_settings: bool) -> None:
        for decl in _parse_gradle_plugins_block(content, is_settings):
            if decl["catalogRef"]:
                parsed = _parse_catalog_ref(decl["catalogRef"])
                if not parsed:
                    continue
                catalog_name, alias_path = parsed
                if catalog_name not in catalogs:
                    continue
                plugins_prefix = "plugins."
                if not alias_path.startswith(plugins_prefix):
                    continue
                plugin_alias = alias_path[len(plugins_prefix) :]
                entry = catalog_entry_map.get(f"{catalog_name}.plugin.{plugin_alias}")
                if entry:
                    entry["usages"].append({"module": module, "configuration": "plugin-dsl"})
            elif decl["pluginId"] and decl["pluginId"] != "(unresolved)":
                settings_block = True if decl.get("settingsBlock") else None
                source: Dict[str, Any] = {"kind": "plugins-dsl", "file": file_name, "module": module}
                if settings_block:
                    source["settingsBlock"] = True
                dependencies.append({
                    "groupId": decl["pluginId"],
                    "artifactId": f"{decl['pluginId']}.gradle.plugin",
                    "version": decl["version"],
                    "source": source,
                    "usages": [{"module": module, "configuration": "plugin-dsl"}],
                })

    def process_buildscript_classpath(content: str, file_name: str) -> None:
        for dep in _parse_buildscript_classpath(content):
            dependencies.append({
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "version": dep["version"],
                "source": {"kind": "buildscript-classpath", "file": file_name},
                "usages": [{"module": None, "configuration": "classpath"}],
            })

    root = os.path.realpath(project_root)
    build_files = build_files or {}
    modules = [":" + name.lstrip(":") for name in _parse_settings_modules(settings) if name.strip(":")]
    for module_path in dict.fromkeys([*modules, *build_files, ":"]):
        module = None if module_path == ":" else module_path
        if module_path in build_files:
            # A missing or unreadable remapped script cannot be replaced by
            # a similarly named module's build file at the conventional path.
            paths = [build_files[module_path]]
        else:
            directory = _module_path_to_dir("", module_path)
            paths = [os.path.join(directory, name) for name in GRADLE_BUILD_FILES]
        for relative in paths:
            if os.path.isabs(relative) or not relative.endswith((".gradle", ".gradle.kts")):
                continue
            try:
                path = os.path.realpath(os.path.join(root, relative))
                if os.path.commonpath([root, path]) != root or not os.path.isfile(path):
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except (OSError, ValueError):
                continue
            rel_file = os.path.relpath(path, root).replace(os.sep, "/")
            process_build_file_deps(content, rel_file, module)
            process_plugins_block(content, rel_file, module, False)
            if module is None:
                process_buildscript_classpath(content, rel_file)
            dead_repo_hints.extend(_detect_dead_repo_hints(content, os.path.basename(path), module))
            break

    if settings_result:
        process_plugins_block(settings_result["content"], settings_result["file"], None, True)

    def emit_direct_deps(content: str, rel_file: str, kind: str) -> None:
        for dep in _parse_gradle_deps(content, rel_file):
            if dep["catalogRef"] or not (dep["groupId"] and dep["artifactId"]):
                continue
            entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "version": dep["version"],
                "source": {"kind": kind, "file": rel_file, "module": None},
                "usages": [{"module": None, "configuration": dep["configuration"]}],
            }
            if dep.get("isPlatform"):
                entry["isPlatform"] = True
                entry["platformKind"] = dep.get("platformKind")
            dependencies.append(entry)

    def scan_convention_plugins(src_kotlin_dir: str) -> None:
        if not os.path.isdir(src_kotlin_dir):
            return
        for dirpath, _dirnames, filenames in os.walk(src_kotlin_dir):
            for name in sorted(filenames):
                if not name.endswith(".gradle.kts"):
                    continue
                abs_path = os.path.join(dirpath, name)
                rel_file = os.path.relpath(abs_path, project_root).replace(os.sep, "/")
                with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
                emit_direct_deps(content, rel_file, "convention-plugin")

    buildsrc_dir = os.path.join(project_root, "buildSrc")
    if os.path.isdir(buildsrc_dir):
        for build_file in GRADLE_BUILD_FILES:
            path = os.path.join(buildsrc_dir, build_file)
            if not os.path.exists(path):
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.read()
            emit_direct_deps(content, f"buildSrc/{build_file}", "buildsrc")
            break
        scan_convention_plugins(os.path.join(buildsrc_dir, "src", "main", "kotlin"))

    build_logic_dir = os.path.join(project_root, "build-logic")
    if os.path.isdir(build_logic_dir):
        for sub in sorted(os.listdir(build_logic_dir)):
            sub_dir = os.path.join(build_logic_dir, sub)
            if not os.path.isdir(sub_dir):
                continue
            for build_file in GRADLE_BUILD_FILES:
                path = os.path.join(sub_dir, build_file)
                if not os.path.exists(path):
                    continue
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
                emit_direct_deps(content, f"build-logic/{sub}/{build_file}", "convention-plugin")
                break
            scan_convention_plugins(os.path.join(sub_dir, "src", "main", "kotlin"))

    return {"dependencies": dependencies, "deadRepositoryHints": dead_repo_hints}


def _gradle_configuration_matches(usage: Dict, declared: str) -> bool:
    """Match the declaring configuration, independently of version selection."""
    resolved = usage.get("configuration", "")
    if declared == resolved:
        return bool(declared)
    inputs = usage.get("configurationInputs")
    if inputs:
        return declared in inputs
    # Dumps without a hierarchy can still identify a base or exact variant
    # configuration. Never infer a runtime usage from an unrelated variant,
    # compile-only, test, annotation processor or plugin declaration.
    if not _is_production_runtime_configuration(resolved) or _is_test_configuration(declared):
        return False
    match = re.fullmatch(r"(\w*?)(?:[Ii]mplementation|[Aa]pi|[Rr]untimeOnly)", declared)
    return bool(match and match[1] in ("", resolved[:-len("RuntimeClasspath")]))


def _gradle_source_order(source: Dict) -> Tuple[str, ...]:
    return (
        source.get("module") or "", source.get("configuration") or "",
        _source_file_path(source), source.get("alias") or "",
        source.get("requestedVersion") or "", source.get("platformKind") or "",
        source.get("kind") or "", source.get("catalogName") or "",
    )


def _gradle_platform_fields(sources: List[Dict]) -> Dict:
    if not sources or not all(source.get("isPlatform") for source in sources):
        return {}
    kinds = {source.get("platformKind") for source in sources}
    if len(kinds) == 1:
        return {"isPlatform": True, "platformKind": kinds.pop()}
    return {"isPlatform": True}


# A declaration can contribute to several resolved variants. Its index is
# the edit target, and each accessor use of one catalog alias has its own
# usage index. Two literals in one file are independent targets.
_GradleMatches = Dict[Tuple[int, int], Dict]


def _gradle_source_evidence(
    matches: _GradleMatches, provenance: List[Dict], *, complete: bool = True,
) -> Dict:
    sources = sorted(matches.values(), key=_gradle_source_order)
    targets = {target for target, _ in matches}
    ambiguous = not complete or len(targets) != 1
    return {
        "sources": sources,
        "sourceAmbiguous": ambiguous,
        "source": {"kind": "gradle-resolved"} if ambiguous else provenance[targets.pop()]["source"],
        **(_gradle_platform_fields(sources) if complete else {}),
    }


def _merge_gradle_with_provenance(resolved: List[Dict], provenance: List[Dict]) -> List[Dict]:
    """Associate each usage before summarizing a selected GAV across modules."""
    by_module: Dict[Tuple[str, str, str], _GradleMatches] = {}
    for i, dep in enumerate(provenance):
        if not (dep.get("groupId") and dep.get("artifactId") and dep.get("source")):
            continue
        # These separate builds have no project path in the consumer's
        # graph. Their null module label is not evidence for the root.
        if dep["source"].get("kind") in ("buildsrc", "convention-plugin"):
            continue
        for j, usage in enumerate(dep.get("usages") or []):
            module = (usage.get("module") or "").lstrip(":")
            key = (dep["groupId"], dep["artifactId"], module)
            source = {
                **dep["source"],
                "module": usage.get("module"),
                "configuration": usage.get("configuration", ""),
                "requestedVersion": dep.get("version"),
            }
            if usage.get("isPlatform") or dep.get("isPlatform"):
                source["isPlatform"] = True
                source["platformKind"] = usage.get("platformKind") or dep.get("platformKind")
            by_module.setdefault(key, {})[(i, j)] = source

    merged: List[Dict] = []
    used: Set[Tuple[int, int]] = set()
    for dep in sorted(resolved, key=lambda d: (d["groupId"], d["artifactId"], d["version"])):
        all_matches: _GradleMatches = {}
        usages = []
        for usage in sorted(dep.get("usages") or [], key=_gradle_source_order):
            module = (usage.get("module") or "").lstrip(":")
            candidates = by_module.get((dep["groupId"], dep["artifactId"], module), {})
            matches = {
                key: source for key, source in candidates.items()
                if _gradle_configuration_matches(usage, source["configuration"])
            }
            all_matches.update(matches)
            usages.append({
                "module": usage.get("module"),
                "configuration": usage.get("configuration", ""),
                **_gradle_source_evidence(matches, provenance),
            })
        used.update(all_matches)
        merged.append({
            **dep,
            "resolvedBy": "gradle",
            "usages": usages,
            **_gradle_source_evidence(
                all_matches, provenance, complete=all(u["sources"] for u in usages),
            ),
        })

    # Unused aliases and unresolved declarations in other modules or source
    # sets remain inventory rows. They cannot claim a resolved coordinate.
    remaining: List[Dict] = []
    for i, dep in enumerate(provenance):
        if not (dep.get("groupId") and dep.get("artifactId")):
            continue
        usages = dep.get("usages") or []
        unmatched = [usage for j, usage in enumerate(usages) if (i, j) not in used]
        if usages and not unmatched:
            continue
        entry = {
            **dep,
            "resolvedBy": "provenance",
            "source": dep.get("source") or {"kind": "unknown"},
            "usages": sorted(unmatched, key=_gradle_source_order),
            **_gradle_platform_fields(unmatched),
        }
        remaining.append(entry)
    merged.extend(sorted(remaining, key=lambda d: (
        d["groupId"], d["artifactId"], d.get("version") or "", _gradle_source_order(d["source"]),
        tuple(_gradle_source_order(usage) for usage in d["usages"]),
    )))
    return merged


def scan_project(project_root: str, *, ctx: Optional["ResolutionContext"] = None) -> Dict:
    """Scan declarations. Supply the handler context to resolve Maven POMs."""
    build_system = _detect_build_system(project_root)
    dependencies: List[Dict] = []
    dead_repo_hints: List[Dict] = []
    managed_pins: List[Dict] = []
    maven_issues: List[Dict] = []

    if build_system == "gradle":
        gradlew = _find_gradle_wrapper(project_root)
        if not gradlew:
            raise ValueError(
                "Gradle project requires a Gradle wrapper (gradlew). "
                "Add the wrapper with `gradle wrapper` or copy gradlew from a template project."
            )
        resolved = _gradle_resolve_dependencies(project_root)
        production_count = resolved.get("productionCount", 0)
        # A failed or empty production resolve still returns catalog provenance
        # so version lookup can run. Missing gradlew already raised above.
        # resolvedBy is "gradle" only when Gradle produced production runtime rows.
        provenance = _collect_gradle_provenance(project_root, build_files=resolved.get("buildFiles"))
        dependencies = _merge_gradle_with_provenance(
            resolved["dependencies"], provenance["dependencies"]
        )
        for dep in provenance["dependencies"]:
            for usage in dep.get("usages", []):
                if not dep.get("version") or not (usage.get("isPlatform") or dep.get("isPlatform")):
                    continue
                managed_pins.append({
                    "groupId": dep["groupId"],
                    "artifactId": dep["artifactId"],
                    "version": dep["version"],
                    "module": usage.get("module"),
                })
        result: Dict[str, Any] = {
            "buildSystem": "gradle",
            "dependencies": dependencies,
            "deadRepositoryHints": provenance.get("deadRepositoryHints", []),
            "managedPins": managed_pins,
            "notes": resolved.get("notes", []),
        }
        if production_count > 0:
            result["resolvedBy"] = "gradle"
        if resolved.get("errors"):
            result["gradleErrors"] = resolved["errors"]
        if resolved.get("partial"):
            result["partial"] = resolved["partial"]
        return result

    result = {
        "buildSystem": build_system,
        "dependencies": dependencies,
        "deadRepositoryHints": dead_repo_hints,
        "managedPins": managed_pins,
    }
    if build_system == "maven":
        modules = _maven_reactor_poms(project_root, maven_issues)
        management = _MavenManagement(project_root, modules, ctx, maven_issues)
        for path, sections in modules.items():
            _scan_maven_module(
                sections, path, management.chain(path), dependencies, managed_pins, maven_issues,
            )
        if ctx is not None:
            apply_bom_managed_versions(result, ctx, _models=management)
    if maven_issues:
        result["partial"] = True
        result["mavenIssues"] = maven_issues
    return result


def _source_file_path(source: Dict) -> str:
    kind = source.get("kind", "")
    if kind in ("catalog-library", "catalog-plugin"):
        return source.get("tomlPath", "")
    return source.get("file", "")


def flatten_scan_result(scan: Dict) -> Dict:
    deps = []
    for dep in scan["dependencies"]:
        for usage in dep.get("usages") or [{"configuration": "(unused)", "module": None}]:
            source = usage.get("source") or dep["source"]
            entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "version": dep["version"],
                "configuration": usage.get("configuration", ""),
                "module": usage.get("module"),
                "source": _source_file_path(source),
                "sourceKind": source["kind"],
            }
            if "sources" in usage:
                entry["sources"] = usage["sources"]
                entry["sourceAmbiguous"] = usage["sourceAmbiguous"]
            if usage.get("isPlatform") or dep.get("isPlatform"):
                entry["isPlatform"] = True
                entry["platformKind"] = usage.get("platformKind") or dep.get("platformKind")
            for key in ("effectiveVersion", "managedBy", "resolvedBy", "type", "classifier"):
                if dep.get(key) is not None:
                    entry[key] = dep[key]
            deps.append(entry)
    result = {
        "buildSystem": scan["buildSystem"],
        "dependencies": deps,
        "deadRepositoryHints": scan.get("deadRepositoryHints", []),
    }
    if scan.get("resolvedBy"):
        result["resolvedBy"] = scan["resolvedBy"]
    if scan.get("notes"):
        result["notes"] = scan["notes"]
    if scan.get("gradleErrors"):
        result["gradleErrors"] = scan["gradleErrors"]
    if scan.get("mavenIssues"):
        result["mavenIssues"] = scan["mavenIssues"]
    if scan.get("partial"):
        result["partial"] = scan["partial"]
    return result


# ---------------------------------------------------------------------------
# Tool handlers
# ---------------------------------------------------------------------------

@_with_observed_at
def handle_get_latest_version(args: Dict) -> Any:
    group_id = args["groupId"]
    artifact_id = args["artifactId"]
    line = args.get("line", "release")
    include_pre = args.get("includePrereleases", False)
    if "stabilityFilter" in args:
        raise ValueError("stabilityFilter was removed. Use line and includePrereleases.")
    if not isinstance(line, str) or not line.strip():
        raise ValueError("line must be a non-empty string")
    if not isinstance(include_pre, bool):
        raise ValueError("includePrereleases must be a boolean")
    line = line.strip().lower()
    ctx = build_resolution_context(args)
    try:
        metadata = fetch_metadata(group_id, artifact_id, ctx)
    except _MetadataUnavailableError as exc:
        missing = {
            "groupId": group_id,
            "artifactId": artifact_id,
            "line": line,
            "status": "unknown" if exc.metadata["_unknown"] else "absent",
        }
        if exc.metadata["_unknown"]:
            missing["error"] = str(exc)
        _attach_version_provenance(missing, exc.metadata, None)
        return missing
    # Group once per lookup. Only the selected row needs a relocation probe.
    latest_by_line: Dict[str, str] = {}
    for version in metadata["versions"]:
        if _is_datestamp(version):
            continue
        kind = classify_version(version)
        if kind not in (None, "stable") and not include_pre:
            continue
        key = version_line(version)
        latest_by_line[key] = _prefer_bare(latest_by_line.get(key), version)
    selected = latest_by_line.get(line)
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "line": line,
        "status": "exists",
        "availableLines": [
            {"line": key, "version": latest_by_line[key]} for key in sorted(latest_by_line)
        ],
        "allVersionsCount": len(metadata["versions"]),
    }
    if not selected:
        _attach_version_provenance(result, metadata, None)
        return result
    result["latestVersion"] = selected
    stability = classify_version(selected)
    if stability is not None:
        result["stability"] = stability
    _attach_version_provenance(result, metadata, selected)
    # #284: the latest version of a relocated artifact is typically the
    # relocation stub itself (Maven relocation POMs stop receiving further
    # releases past that point), so this is the natural place to surface it.
    relocated_to = check_relocation(group_id, artifact_id, selected, ctx)
    if relocated_to:
        result["relocatedTo"] = relocated_to
    return result


@_with_observed_at
def handle_check_version_exists(args: Dict) -> Any:
    """Successful tri-state. Never raises, so a degraded lookup is not isError.

    exists true only when some probed metadata lists the version. exists false
    only when every probe was a definitive miss. Otherwise omit exists and
    return existenceStatus unknown plus the secret-free error. Relocation and
    resolvedFrom stay on the hit path — a miss or an unknown did not identify
    a repository that served the version.
    """
    group_id = args["groupId"]
    artifact_id = args["artifactId"]
    version = args["version"]
    ctx = build_resolution_context(args)
    probed = check_version_in_repos(group_id, artifact_id, version, ctx)
    entry = probed.entry
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
        "existenceStatus": "exists" if entry else "unknown" if probed.error else "absent",
    }
    if probed.metadata is not None:
        _attach_version_provenance(result, probed.metadata, version)
    if entry:
        result["exists"] = True
        result["repository"] = _strip_userinfo(entry["name"])
        result["resolvedFrom"] = _to_resolved_from(entry)
        stability = classify_version(version)
        if stability is not None:
            result["stability"] = stability
        relocated_to = check_relocation(group_id, artifact_id, version, ctx)
        if relocated_to:
            result["relocatedTo"] = relocated_to
    elif probed.error is not None:
        result["error"] = probed.error
    else:
        result["exists"] = False
    return result


@_with_observed_at
def handle_check_multiple_dependencies(args: Dict) -> Any:
    ctx = build_resolution_context(args)

    @_with_observed_at
    def _check_one(dep: Dict) -> Dict[str, Any]:
        # Provenance is the repo that lists the bare stable, not the first
        # HTTP 200. No bare stable omits latestVersion and resolvedFrom and
        # is not an error. A 401, 403, or 5xx on a declared repo still
        # attaches repositoryErrors and a warning.
        metadata = None
        selected = None
        try:
            metadata = fetch_metadata(dep["groupId"], dep["artifactId"], ctx)
            latest = find_bare_stable(metadata["versions"])
            selected = latest
            entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
            }
            if latest:
                entry["latestVersion"] = latest
                entry["stability"] = "stable"
            _attach_version_provenance(entry, metadata, latest)
            return entry
        except Exception as e:
            error_entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "error": str(e),
            }
            if metadata is not None:
                _attach_version_provenance(error_entry, metadata, selected)
            return error_entry

    # #400: bounded parallel fan-out. _map_parallel is index-mapped, so
    # `results` stays in the SAME order as args["dependencies"] regardless of
    # which worker thread finishes first; per-item isolation is unchanged —
    # _check_one still catches its own exceptions exactly as the sequential
    # loop did.
    results, _partial = _map_parallel(args["dependencies"], _check_one)
    return {"results": results}


@_with_observed_at
def handle_compare_dependency_versions(args: Dict) -> Any:
    ctx = build_resolution_context(args)

    @_with_observed_at
    def _compare_one(dep: Dict) -> Dict[str, Any]:
        # The row lists candidates and does not name one version, so
        # resolvedFrom is omitted. A declared 401, 403, or 5xx still warns.
        # An empty published list is candidates: [] and is not an error.
        metadata = None
        try:
            metadata = fetch_metadata(dep["groupId"], dep["artifactId"], ctx)
            current = dep["currentVersion"]
            entry: Dict[str, Any] = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "currentVersion": current,
                "currentLine": version_line(current),
                "candidates": select_candidates(metadata["versions"], current),
            }
            current_stability = classify_version(current)
            if current_stability is not None:
                entry["currentStability"] = current_stability
            # Provenance of one chosen version is not meaningful on a list.
            # Repository failures of the metadata read still travel with the row.
            _attach_version_provenance(entry, metadata, None)
            relocated_to = check_relocation(
                dep["groupId"], dep["artifactId"], current, ctx,
            )
            if relocated_to:
                entry["relocatedTo"] = relocated_to
            return entry
        except Exception as e:
            error_entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "currentVersion": dep.get("currentVersion", ""),
                "error": str(e),
            }
            if metadata is not None:
                _attach_version_provenance(error_entry, metadata, None)
            return error_entry

    # #400: bounded parallel fan-out, order preserved (see
    # handle_check_multiple_dependencies for the same pattern/rationale).
    results, _partial = _map_parallel(args["dependencies"], _compare_one)
    return {"results": results, "summary": {"total": len(results)}}


@_with_observed_at
def handle_get_dependency_changes(args: Dict) -> Any:
    ctx = build_resolution_context(args)
    return _get_dependency_changes_impl(
        args["groupId"],
        args["artifactId"],
        args["fromVersion"],
        args["toVersion"],
        ctx,
    )


@_with_observed_at
def handle_expand_bom(args: Dict) -> Any:
    ctx = build_resolution_context(args)
    group_id = args["groupId"]
    artifact_id = args["artifactId"]
    version = args["version"]
    managed = expand_bom(group_id, artifact_id, version, ctx)
    result = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "version": version,
        "managed": managed,
    }
    ctx.attach_relocation(result)
    ctx.attach_related_relocations(result, exclude={_gav_tuple(result)})
    return result


@_with_observed_at
def handle_get_transitive_graph(args: Dict) -> Any:
    """MCP handler for ``get_transitive_graph`` (#287)."""
    ctx = build_resolution_context(args)
    return get_transitive_graph(
        args["groupId"], args["artifactId"], args["version"], ctx,
    )


@_with_observed_at
def handle_get_vulnerability_paths(args: Dict) -> Any:
    """MCP handler for ``get_vulnerability_paths`` (#413)."""
    ctx = build_resolution_context(args, deadline=_now() + TOOL_DEADLINE)
    return get_vulnerability_paths(
        args["groupId"], args["artifactId"], args["version"], ctx,
    )


@_with_observed_at
def handle_detect_dependency_conflicts(args: Dict) -> Any:
    """MCP handler for ``detect_dependency_conflicts`` (#287)."""
    project_path = args.get("projectPath") or os.getcwd()
    build_system = args.get("buildSystem")
    ctx = build_resolution_context(args)
    return detect_dependency_conflicts(project_path, build_system=build_system, ctx=ctx)


@_with_observed_at
def handle_scan_project_dependencies(args: Dict) -> Any:
    project_path = args.get("projectPath") or os.getcwd()
    ctx = build_resolution_context(args)
    scan = scan_project(project_path, ctx=ctx)
    result = flatten_scan_result(scan)
    # A Maven scan opens external management POMs. Keep each imported
    # platform or managing parent attached to its own GAV.
    platforms: Set[_GavKey] = set()
    for row in result["dependencies"]:
        if row.get("isPlatform"):
            ctx.attach_relocation(row)
            platforms.add(_gav_tuple(row))
        if row.get("managedBy"):
            row["managedBy"] = dict(row["managedBy"])
            ctx.attach_relocation(row["managedBy"])
    ctx.attach_related_relocations(result, exclude=platforms)
    return result


def _verify_safe_upgrades(
    rows: List[Dict], ctx: Optional["ResolutionContext"], deadline: float,
) -> None:
    """Check each distinct inferred GAV once, updating its original rows in place.

    A candidate query needs only the advisory IDs. Do not start a second
    hydration budget or recursively suggest another version.
    """
    by_gav: Dict[Tuple[str, str, str], List[Dict]] = {}
    for row in rows:
        candidate = row.get("safeUpgrade")
        if candidate and candidate.get("verification") == "inferred":
            dep = row.get("resolvedImplementation") or row
            key = dep["groupId"], dep["artifactId"], candidate["version"]
            by_gav.setdefault(key, []).append(row)

    def publication(key: Tuple[str, str, str]) -> Optional[_VersionInRepos]:
        if ctx is None or _now() >= deadline:
            return None
        try:
            return check_version_in_repos(*key, ctx)
        except Exception:
            return _VersionInRepos(None, "publication unknown")

    probes, _ = _map_parallel(list(by_gav), publication, deadline=deadline)
    published: List[Dict] = []
    for (group_id, artifact_id, version), probe in zip(by_gav, probes):
        if probe and probe.entry:
            published.append({"groupId": group_id, "artifactId": artifact_id, "version": version})
        for row in by_gav[group_id, artifact_id, version]:
            candidate = row["safeUpgrade"]
            if probe and probe.metadata and probe.metadata.get("observedAt"):
                candidate["observedAt"] = probe.metadata["observedAt"]
            if probe and probe.entry:
                if probe.metadata is not None:
                    _attach_listing(candidate, probe.metadata, version)
                else:
                    candidate["connectable"] = not probe.entry.get("is_public_fallback")
            elif probe and probe.error is None:
                candidate.update(verification="unpublished", reason="version not listed in repository scope")
            else:
                reason = "publication check reached the deadline" if _now() >= deadline else "publication unknown"
                candidate.update(verification="incomplete", reason=reason)

    for dep, findings in _query_osv_batch_ids(published, deadline):
        ids = {v["id"] for v in findings}
        failure = dep.get("capabilityUnavailable")
        for row in by_gav[dep["groupId"], dep["artifactId"], dep["version"]]:
            candidate = row["safeUpgrade"]
            originals = {v["id"] for v in row["vulnerabilities"]}
            still_affected = set(candidate.get("remainingAdvisories", []))
            remaining = still_affected | (originals & ids)
            new = ids - originals
            if remaining or not failure:
                candidate["remainingAdvisories"] = sorted(remaining)
            if new or not failure:
                candidate["newAdvisories"] = sorted(new)
            if failure:
                candidate.update(verification="incomplete", reason=f"candidate OSV check incomplete ({failure})")
            elif still_affected - ids:
                candidate.update(verification="incomplete", reason="candidate OSV check conflicts with affected ranges")
            else:
                candidate.update(verification="checked", fixesAllKnown=not ids)
                if ids:
                    candidate["reason"] = "OSV reported advisories at this version"


@_with_observed_at
def handle_get_dependency_vulnerabilities(args: Dict) -> Any:
    original_deps = args["dependencies"]
    deadline = _now() + TOOL_DEADLINE
    verify_upgrade = args.get("verifySafeUpgrade") is True
    # Keep direct callers within the same network fan-out cap as tools/call.
    if len(original_deps) > MAX_VULN_DEPENDENCIES:
        original_deps = original_deps[:MAX_VULN_DEPENDENCIES]
    # query_osv_batch echoes its input. Extra client fields must never supply
    # a candidate, implementation identity, or a verification result.
    original_deps = [
        {key: dep[key] for key in ("groupId", "artifactId", "version")}
        for dep in original_deps
    ]
    # Ordinary OSV checks have no filesystem or repository I/O. Only markers
    # and explicitly requested publication checks need a repository context.
    has_marker = any(
        _gradle_plugin_marker_plugin_id(dep["groupId"], dep["artifactId"])
        for dep in original_deps
    )
    ctx: Optional["ResolutionContext"] = None
    if has_marker or verify_upgrade:
        try:
            ctx = build_resolution_context(args, deadline=deadline)
        except Exception:
            ctx = None

    results = []
    capability: Optional[str] = None
    for dep, entry in zip(original_deps, _query_osv_dependencies(original_deps, ctx, deadline)):
        if ctx is not None:
            ctx.attach_relocation(entry, _gav_tuple(dep))
        findings = entry.get("vulnerabilities") or []
        entry["vulnerabilities"] = _without_line_match(findings)
        entry["vulnerabilityCount"] = len(findings)
        if not entry.get("capabilityUnavailable"):
            safe_upgrade = _compute_safe_upgrade(findings)
            if safe_upgrade is not None:
                entry["safeUpgrade"] = safe_upgrade
        if entry.get("capabilityUnavailable") and capability is None:
            capability = entry["capabilityUnavailable"]
        results.append(entry)
    out: Dict[str, Any] = {"results": results}
    if verify_upgrade:
        _verify_safe_upgrades(results, ctx, deadline)
    if capability or any(row.get("safeUpgrade", {}).get("verification") == "incomplete" for row in results):
        out["partial"] = True
    return _with_capability(out, capability)


@_with_observed_at
def handle_get_dependency_health(args: Dict) -> Any:
    ctx: Optional[ResolutionContext]
    try:
        ctx = build_resolution_context(args)
    except Exception:
        ctx = None

    # Keep publication information on the coordinate the user can declare.
    # A marker's implementation supplies the health and repository signals.
    @_with_observed_at
    def _check_one(dep: Dict) -> Dict[str, Any]:
        group_id = dep["groupId"]
        artifact_id = dep["artifactId"]
        requested_version = dep.get("version")
        result: Dict[str, Any] = {
            "groupId": group_id,
            "artifactId": artifact_id,
            "versionCount": 0,
            "repository": None,
            "scm": None,
            "github": None,
            "signals": [],
        }
        marker = _gradle_plugin_marker_plugin_id(group_id, artifact_id)
        if ctx is None:
            result["healthError"] = "Repository context unavailable"
            if marker:
                if requested_version:
                    result["version"] = requested_version
                result["implementationStatus"] = "unknown"
                result["capabilityUnavailable"] = _MARKER_UNRESOLVED
            return result
        target_version = requested_version
        try:
            metadata = fetch_metadata(group_id, artifact_id, ctx)
        except Exception as e:
            if not marker:
                result["healthError"] = str(e)
                return result
            # A pinned marker can still have a readable POM.
            result["warnings"] = ["Plugin version metadata unavailable"]
        else:
            versions = metadata["versions"]
            result["versionCount"] = len(versions)
            result["lastPublishedToMaven"] = metadata.get("lastUpdated")
            latest_version = find_bare_stable(versions)
            if latest_version:
                result["latestVersion"] = latest_version
                result["stability"] = "stable"
            else:
                result["signals"].append("no stable release")
            target_version = requested_version or latest_version
            _attach_version_provenance(result, metadata, target_version)

        if marker:
            if target_version:
                result["version"] = target_version
            implementation = resolve_plugin_marker_implementation(group_id, artifact_id, target_version, ctx)
            ctx.attach_relocation(result)
            if not implementation:
                result["implementationStatus"] = "unknown"
                result["healthError"] = "Plugin implementation unknown"
                result["capabilityUnavailable"] = _MARKER_UNRESOLVED
                return result
            result["implementationStatus"] = "resolved"
            result["resolvedImplementation"] = dict(implementation)
            group_id = implementation["groupId"]
            artifact_id = implementation["artifactId"]
            target_version = implementation["version"]

        gh_repo = None
        pom_licenses: List[Dict[str, Optional[str]]] = []
        if target_version:
            pom = _read_observed_pom(group_id, artifact_id, target_version, ctx)
            if pom:
                if marker:
                    ctx.attach_relocation(result["resolvedImplementation"])
                else:
                    result["version"] = target_version
                    ctx.attach_relocation(result)
                gh_repo = extract_github_repo_from_pom(pom)
                pom_licenses = extract_licenses_from_pom(pom)
                scm_url = extract_scm_url_from_pom(pom)
                if scm_url:
                    result["scm"] = {"url": scm_url, "host": scm_host(scm_url)}

        cached_repo_meta = None
        github_cap = _external_capability("github")
        if not gh_repo and not github_cap:
            guess = guess_github_repo(group_id, artifact_id)
            if guess:
                cached_repo_meta = gh_fetch_repo(guess["owner"], guess["repo"])
                if cached_repo_meta:
                    gh_repo = guess

        if not gh_repo:
            if not pom_licenses:
                result["signals"].append("no license declared")
            scm = result.get("scm")
            if github_cap:
                result["signals"].append("GitHub metrics unavailable (offline/closed mode)")
                result["healthError"] = "GitHub unavailable (offline/closed mode)"
                result["capabilityUnavailable"] = github_cap
            elif scm and scm["host"] != "github":
                result["signals"].append(f"SCM hosted on {scm['host']}; GitHub metrics unavailable")
            else:
                result["signals"].append("no public GitHub repository found")
                result["healthError"] = "GitHub repository not found; activity metrics unavailable"
            return result

        owner = gh_repo["owner"]
        repo = gh_repo["repo"]
        result["repository"] = {"owner": owner, "repo": repo, "url": f"https://github.com/{owner}/{repo}"}
        if not result.get("scm"):
            result["scm"] = {"url": result["repository"]["url"], "host": "github"}

        # OpenSSF Scorecard (#411): a SEPARATE deps.dev capability from the
        # GitHub API used below, so this runs regardless of github_cap — an
        # offline/rate-limited GitHub API does not automatically also skip
        # this enrichment (and vice versa). Only real scorecard data or a
        # genuine capability failure is surfaced; deps.dev simply having no
        # scorecard on file for this repo (common — not every repo is scored)
        # degrades to silent omission, never a flagged failure.
        scorecard_result = fetch_depsdev_scorecard(owner, repo)
        if scorecard_result.get("scorecard"):
            result["scorecard"] = scorecard_result["scorecard"]
        elif scorecard_result.get("capabilityUnavailable"):
            result["scorecard"] = {"capabilityUnavailable": scorecard_result["capabilityUnavailable"]}

        if github_cap:
            # gh_repo came from POM SCM while GitHub API is offline — keep
            # repository identity but skip live metrics.
            if not pom_licenses:
                result["signals"].append("no license declared")
            result["signals"].append("GitHub metrics unavailable (offline/closed mode)")
            result["healthError"] = "GitHub unavailable (offline/closed mode)"
            result["capabilityUnavailable"] = github_cap
            return result

        repo_meta = cached_repo_meta or gh_fetch_repo(owner, repo)
        if not repo_meta:
            if not pom_licenses:
                result["signals"].append("no license declared")
            result["healthError"] = "GitHub repository metadata unavailable (rate limit or network)"
            result["capabilityUnavailable"] = "unreachable"
            return result

        releases = gh_fetch_releases(owner, repo)
        issue_stats = gh_fetch_issue_stats(owner, repo)
        release_summary = _summarize_releases(releases)

        owner_login = (repo_meta.get("owner") or {}).get("login") or owner
        owner_info = gh_fetch_user(owner_login)

        spdx = (repo_meta.get("license") or {}).get("spdx_id")
        pom_license_name = pom_licenses[0]["name"] if pom_licenses else None
        license_val = spdx if (spdx and spdx != "NOASSERTION") else pom_license_name

        result["github"] = {
            "stars": repo_meta.get("stargazers_count", 0),
            "forks": repo_meta.get("forks_count", 0),
            "openIssues": repo_meta.get("open_issues_count", 0),
            "archived": bool(repo_meta.get("archived")),
            "ownerType": (repo_meta.get("owner") or {}).get("type", "unknown"),
            "ownerPublicRepos": (owner_info or {}).get("public_repos"),
            "ownerAccountCreatedAt": (owner_info or {}).get("created_at"),
            "lastCommit": repo_meta.get("pushed_at"),
            "lastRelease": release_summary["last"],
            "releaseCount": release_summary["count"],
            "releaseCadenceDays": release_summary["cadenceDays"],
            "license": license_val,
            "createdAt": repo_meta.get("created_at"),
            "issues": issue_stats,
        }

        gh = result["github"]
        if gh["archived"]:
            result["signals"].append("repository archived")
        commit_months = _months_since(gh["lastCommit"])
        if commit_months is not None and commit_months >= 12:
            result["signals"].append(f"no commits in {commit_months} months")
        release_months = _months_since(gh["lastRelease"])
        if release_months is not None and release_months >= 18:
            result["signals"].append(f"no release in {release_months} months")
        if not license_val:
            result["signals"].append("no license declared")
        if issue_stats:
            cr = issue_stats.get("closeRatio")
            open_count = issue_stats.get("open") or 0
            if cr is not None and cr < 0.5 and open_count >= 50:
                result["signals"].append("high open-issue backlog, low close ratio")
            mtc = issue_stats.get("medianDaysToClose")
            if mtc is not None and mtc >= 180:
                result["signals"].append(f"slow issue response (median {mtc} days to close)")

        return result

    # R2c: a smaller dedicated bound than the default MAX_PARALLEL_FETCHES —
    # see MAX_GITHUB_PARALLEL_FETCHES for why (GitHub's secondary rate
    # limiter penalizes concurrent requests, and this fan-out makes several
    # api.github.com calls per dependency).
    results, _partial = _map_parallel(
        args["dependencies"], _check_one, max_workers=MAX_GITHUB_PARALLEL_FETCHES,
    )
    return {"results": results}


@_with_observed_at
def handle_search_artifacts(args: Dict) -> Any:
    query = args["query"]
    # Bound direct calls too, before constructing the search URL.
    try:
        limit = int(args.get("limit", SEARCH_LIMIT_DEFAULT))
    except (TypeError, ValueError):
        limit = SEARCH_LIMIT_DEFAULT
    limit = max(1, min(limit, SEARCH_LIMIT_MAX))
    rtype = _normalize_search_backend(
        args.get("repositoryType") or _repository_type_env()
    )
    # ResolutionContext carries offline / repository_base / mirrors for routing.
    ctx = build_resolution_context(args)
    return search_artifacts_with_backend(query, limit, ctx, rtype)


@_with_observed_at
def handle_get_dependency_license(args: Dict) -> Any:
    """Batch license intelligence for Maven dependencies (#300)."""
    deps = list(args.get("dependencies") or [])
    # Bound direct calls before any network I/O.
    if len(deps) > MAX_LICENSE_DEPENDENCIES:
        deps = deps[:MAX_LICENSE_DEPENDENCIES]
    ctx = build_resolution_context(args)

    @_with_observed_at
    def _license_one(dep: Dict) -> Dict[str, Any]:
        group_id = dep["groupId"]
        artifact_id = dep["artifactId"]
        version = dep.get("version")
        try:
            return resolve_dependency_license(group_id, artifact_id, version, ctx)
        except Exception as e:
            result = _license_result(
                group_id, artifact_id, version, None, None, None, "unknown", None,
                error=str(e),
            )
            ctx.attach_relocation(result)
            return result

    # #400: bounded parallel fan-out, order preserved.
    results, _partial = _map_parallel(deps, _license_one)
    return {"results": results}


@_with_observed_at
def handle_check_license_compliance(args: Dict) -> Any:
    """Aggregate transitive licenses and flag policy violations (#289)."""
    deps = list(args.get("dependencies") or [])
    if len(deps) > MAX_LICENSE_COMPLIANCE_ROOTS:
        deps = deps[:MAX_LICENSE_COMPLIANCE_ROOTS]
    project_license = args.get("projectLicense")
    disallow = args.get("disallow")
    if disallow is not None and not isinstance(disallow, list):
        disallow = [str(disallow)]
    ctx = build_resolution_context(args)
    return check_license_compliance(
        deps,
        project_license=project_license,
        disallow=disallow,
        ctx=ctx,
    )


def _build_license_audit(
    license_entries: List[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build the ``licenses`` section for audit_project_dependencies (#300)."""
    by_category: Dict[str, int] = {}
    unique_spdx: List[str] = []
    seen_spdx = set()
    deps_out: List[Dict[str, Any]] = []
    for entry in license_entries:
        cat = entry.get("category") or "unknown"
        by_category[cat] = by_category.get(cat, 0) + 1
        spdx = entry.get("spdxId")
        if spdx and spdx not in seen_spdx:
            seen_spdx.add(spdx)
            unique_spdx.append(spdx)
        deps_out.append({
            "groupId": entry["groupId"],
            "artifactId": entry["artifactId"],
            "version": entry.get("version"),
            "spdxId": entry.get("spdxId"),
            "category": cat,
            "notes": entry.get("notes"),
            "name": entry.get("name"),
            "url": entry.get("url"),
            "source": entry.get("source"),
        })
    has_unknown = by_category.get("unknown", 0) > 0
    has_proprietary_or_copyleft = any(
        by_category.get(c, 0) > 0
        for c in ("proprietary", "weak-copyleft", "strong-copyleft", "network-copyleft")
    )
    return {
        "summary": {
            "byCategory": by_category,
            "uniqueSpdxIds": unique_spdx,
            "hasUnknown": has_unknown,
            "hasProprietaryOrCopyleft": has_proprietary_or_copyleft,
        },
        "dependencies": deps_out,
    }


def _detect_new_license_categories(
    license_entries: List[Dict[str, Any]],
) -> List[str]:
    """Categories that appear only once in the scanned set (#300).

    Comparison is per SPDX *category*, not exact SPDX id: a project already
    using MIT should not warn about every new MIT dependency. A category that
    appears exactly once is treated as new relative to the rest of the set
    (useful when adding one AGPL library into an otherwise Apache/MIT tree).
    With fewer than two licensed dependencies there is no baseline to compare,
    so the result is empty.
    """
    if len(license_entries) < 2:
        return []
    counts: Dict[str, int] = {}
    for entry in license_entries:
        cat = entry.get("category") or "unknown"
        counts[cat] = counts.get(cat, 0) + 1
    return sorted(cat for cat, n in counts.items() if n == 1)


def _dedup_resolved_from(audit_deps: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Hoist the most-common ``resolvedFrom`` value to a top-level default and
    strip it from every entry that matches it exactly (#405).

    A large audit routinely resolves 200-300 dependencies from the SAME one
    or two declared repositories, repeating an identical ``resolvedFrom``
    object on nearly every entry — pure token bloat. No provenance is lost:
    an entry with no ``resolvedFrom`` of its own falls back to the top-level
    ``defaultResolvedFrom``; an entry whose provenance genuinely DIFFERS (a
    different repo answered, or public-fallback was used only for that one)
    keeps its own ``resolvedFrom`` untouched. Returns ``None`` (no top-level
    field added, no entries touched) when no value is shared by >=2 entries —
    hoisting a value used by exactly one entry would save nothing.
    """
    counts: Dict[str, int] = {}
    by_key: Dict[str, Dict[str, Any]] = {}
    for entry in audit_deps:
        rf = entry.get("resolvedFrom")
        if not rf:
            continue
        key = json.dumps(rf, sort_keys=True)
        counts[key] = counts.get(key, 0) + 1
        by_key[key] = rf
    if not counts:
        return None
    best_key = max(counts, key=lambda k: counts[k])
    if counts[best_key] < 2:
        return None
    default_rf = by_key[best_key]
    for entry in audit_deps:
        if entry.get("resolvedFrom") == default_rf:
            del entry["resolvedFrom"]
    return default_rf


def _audit_deadline_note() -> str:
    return (
        f"Stopped early after exceeding the {TOOL_DEADLINE}s tool "
        f"deadline. Inspect incompleteChecks and errors for skipped work."
    )


def _has_audit_issue(entry: Dict[str, Any]) -> bool:
    """A positive finding or an incomplete check keeps the row in onlyIssues."""
    return any(entry.get(key) for key in (
        "error", "candidates", "vulnerabilities", "signals",
        "capabilityUnavailable", "incompleteChecks",
    ))


def _audit_summary(
    rows: List[Dict], include_vulns: bool, include_licenses: bool,
) -> Dict[str, Any]:
    """Record missing requested checks before filtering. The counts may overlap."""
    disabled = []
    if not include_vulns:
        disabled.append("vulnerabilities")
    if not include_licenses:
        disabled.append("licenses")

    incomplete = 0
    check_count = 0
    missing_details = 0
    for row in rows:
        gaps = []
        if "candidates" not in row or row.get("error") or row.get("repositoryErrors"):
            gaps.append("versions")
        missing = sum(1 for v in row.get("vulnerabilities", []) if v.get("detailsUnavailable"))
        missing_details += missing
        if include_vulns and (
            "vulnerabilities" not in row or row.get("capabilityUnavailable") or missing
        ):
            gaps.append("vulnerabilities")
        if include_licenses and (
            not row.get("currentVersion") or "unknown license" in row.get("signals", [])
        ):
            gaps.append("licenses")
        if gaps:
            row["incompleteChecks"] = gaps
            incomplete += 1
            check_count += len(gaps)
    return {
        "total": len(rows),
        "upgradeable": sum(1 for row in rows if row.get("candidates")),
        "vulnerable": sum(1 for row in rows if row.get("vulnerabilities")),
        "incomplete": incomplete,
        "incompleteChecks": check_count,
        "advisoriesWithoutDetails": missing_details,
        "disabledChecks": disabled,
    }


_MISSING_PROBE = object()


def _audit_deadline_skip_error(
    dep: Dict,
    ctx: "ResolutionContext",
    state: Any = _MISSING_PROBE,
) -> str:
    """Deadline placeholder that names the repository still being contacted.

    A bare "exceeded the deadline" hides which host the worker was on (#41).
    "later repositories were not queried" is added only when a declared
    repository after the in-flight one was not contacted. Two repositories
    in scope is not enough: the worker may already be blocked on the last
    one, whose GET has been accepted. ``state is None`` means the worker
    never published a probe. It does not mean the label was popped after a
    finished GET: that label is passed in by the collector.
    """
    message = f"skipped: exceeded the {TOOL_DEADLINE}s tool deadline"
    try:
        repos = _repos_for(dep["groupId"], dep["artifactId"], ctx)
    except Exception:
        repos = []
    if state is _MISSING_PROBE:
        state = _repo_probe_state(id(dep))
    if state is None:
        # The worker never published a probe, so it did not reach a later host.
        label = ""
        if repos:
            label = _strip_userinfo(repos[0].get("name") or repos[0].get("url") or "")
        later = len(repos) >= 2
    else:
        label, later = state
    if not label:
        return message
    message = f"{message} while waiting for {label}"
    if later:
        message += "; later repositories were not queried"
    return message


@_with_observed_at
def handle_audit_project_dependencies(args: Dict) -> Any:
    project_path = args.get("projectPath") or os.getcwd()
    include_vulns = args.get("includeVulnerabilities", True)
    if include_vulns is None:
        include_vulns = True
    production_only = args.get("productionOnly", True)
    if production_only is None:
        production_only = True
    include_licenses = args.get("includeLicenses", False)
    if include_licenses is None:
        include_licenses = False
    only_issues = bool(args.get("onlyIssues", False))

    # Maven can fetch parent POMs during discovery and BOMs during the scan.
    # Share one budget with metadata, vulnerabilities and license probes.
    deadline = None if _has_gradle_build_files(project_path) else _now() + TOOL_DEADLINE
    ctx = build_resolution_context(args, deadline=deadline)
    deadline_hit = False
    scan = scan_project(project_path, ctx=ctx)
    if deadline is None or scan.get("buildSystem") == "gradle":
        # The wrapper has a separate process timeout and can take longer.
        deadline = _now() + TOOL_DEADLINE
        ctx.tool_deadline = deadline
    resolution_failed = (
        scan.get("buildSystem") == "gradle" and scan.get("resolvedBy") != "gradle"
    )

    def is_included_in_production(dep: Dict) -> bool:
        source = dep["source"]
        kind = source.get("kind", "")
        usages = dep.get("usages", [])
        if not usages:
            return kind in ("catalog-library", "catalog-plugin")
        return any(not _is_test_configuration(u.get("configuration", "")) for u in usages)

    filtered = scan["dependencies"] if not production_only else [
        d for d in scan["dependencies"] if is_included_in_production(d)
    ]

    def _effective_version(dep: Dict) -> Optional[str]:
        return dep.get("version") or dep.get("effectiveVersion")

    deps_with_version = [d for d in filtered if _effective_version(d)]
    deps_without_version = [d for d in filtered if not _effective_version(d)]

    audit_deps: List[Dict] = []

    def _audit_source_fields(dep: Dict) -> Dict[str, Any]:
        usages = dep.get("usages", [])
        fields = {"source": dep["source"], "usages": usages}
        for key in ("module", "configuration"):
            values = {usage.get(key) for usage in usages}
            fields[key] = values.pop() if len(values) == 1 else None
        for key in ("resolvedBy", "sources", "sourceAmbiguous", "isPlatform", "platformKind", "type", "classifier"):
            if key in dep:
                fields[key] = dep[key]
        return fields

    def _audit_error_entry(
        dep: Dict, current_version: Optional[str], error_msg: str,
        resolved_from: Optional[Dict] = None,
    ) -> Dict[str, Any]:
        error_entry: Dict[str, Any] = {
            "groupId": dep["groupId"],
            "artifactId": dep["artifactId"],
            "currentVersion": current_version,
            **_audit_source_fields(dep),
            "error": error_msg,
        }
        if resolved_from is not None:
            error_entry["resolvedFrom"] = resolved_from
        if dep.get("effectiveVersion") is not None:
            error_entry["effectiveVersion"] = dep["effectiveVersion"]
        if dep.get("managedBy") is not None:
            error_entry["managedBy"] = dep["managedBy"]
        return error_entry

    # Memoize metadata fetches per GA. #400: shared across worker threads, so
    # every read-then-maybe-write against it goes through metadata_cache_lock
    # (double-checked: the network fetch itself runs OUTSIDE the lock). A
    # check-then-fetch race between two threads for the SAME ga_key can still
    # cause a redundant duplicate fetch (perf, not correctness) — the lock's
    # job is solely to make the dict read/write atomic and to guarantee every
    # dep sharing a ga_key ends up with the SAME metadata object (setdefault,
    # first-writer-wins), never a corrupted or inconsistent cache entry.
    metadata_cache: Dict[str, Any] = {}
    metadata_cache_lock = threading.Lock()
    probe_board = _AuditProbeBoard()

    @_with_observed_at
    def _fetch_one_audit_dep(dep: Dict) -> Dict[str, Any]:
        # Only ever called on deps_with_version (line ~9691, already filtered to a
        # truthy _effective_version) -- the `or ""` never actually fires; it exists
        # so mypy sees `str` here instead of Optional[str] without re-deriving the
        # caller's guarantee.
        current_version = _effective_version(dep) or ""
        ga_key = f"{dep['groupId']}:{dep['artifactId']}"
        # Repository failures of the metadata read still travel with the row.
        # There is no single latest version to attach provenance to.
        metadata = None
        _audit_probe.dep_id = id(dep)
        _audit_probe.board = probe_board
        try:
            with metadata_cache_lock:
                metadata = metadata_cache.get(ga_key)
            if metadata is None:
                fetched = fetch_metadata(dep["groupId"], dep["artifactId"], ctx)
                with metadata_cache_lock:
                    metadata = metadata_cache.setdefault(ga_key, fetched)
            entry = {
                "groupId": dep["groupId"],
                "artifactId": dep["artifactId"],
                "currentVersion": current_version,
                "currentLine": version_line(current_version),
                "candidates": select_candidates(metadata["versions"], current_version),
                **_audit_source_fields(dep),
            }
            current_stability = classify_version(current_version)
            if current_stability is not None:
                entry["currentStability"] = current_stability
            _attach_version_provenance(entry, metadata, None)
            relocated_to = check_relocation(
                dep["groupId"], dep["artifactId"], current_version, ctx,
                deadline=deadline,
            )
            if relocated_to:
                entry["relocatedTo"] = relocated_to
            if dep.get("effectiveVersion") is not None:
                entry["effectiveVersion"] = dep["effectiveVersion"]
            if dep.get("managedBy") is not None:
                entry["managedBy"] = dep["managedBy"]
            return entry
        except Exception as e:
            # str(e) is safe here: fetch_metadata's own messages are redacted
            # at the source (see fetch_metadata). select_candidates does not
            # embed a repo URL.
            error_entry = _audit_error_entry(dep, current_version, str(e))
            if metadata is not None:
                _attach_version_provenance(error_entry, metadata, None)
            return error_entry
        finally:
            # Do not pop an untaken label. _map_parallel may discard this
            # return value, and the collector still needs the repository the
            # worker was blocked on. release() drops the label only after take().
            probe_board.release(id(dep))
            _audit_probe.dep_id = None
            _audit_probe.board = None

    # #400/#402: bounded parallel fan-out, order preserved, bounded by the
    # shared tool-wide deadline. A dep left unprocessed when the deadline
    # fires gets a placeholder error entry below — every scanned dependency
    # still gets exactly one row in `dependencies`, never silently dropped.
    metadata_results, metadata_partial = _map_parallel(
        deps_with_version, _fetch_one_audit_dep,
        max_workers=MAX_PARALLEL_FETCHES, deadline=deadline,
    )
    if metadata_partial:
        deadline_hit = True
    for dep, entry in zip(deps_with_version, metadata_results):
        if entry is None:
            entry = _audit_error_entry(
                dep, _effective_version(dep),
                _audit_deadline_skip_error(dep, ctx, probe_board.take(id(dep))),
            )
        else:
            probe_board.discard(id(dep))
        audit_deps.append(entry)

    for dep in deps_without_version:
        entry = {
            "groupId": dep["groupId"],
            "artifactId": dep["artifactId"],
            **_audit_source_fields(dep),
        }
        audit_deps.append(entry)

    # Vulnerability check — deduplicate per GAV.
    # #41: do not start querybatch or hydration once the shared budget is gone.
    osv_capability: Optional[str] = None
    if include_vulns and deps_with_version and (deadline_hit or _now() >= deadline):
        deadline_hit = True
    elif include_vulns and deps_with_version:
        gav_map: Dict[str, List[Dict]] = {}
        for a in audit_deps:
            if not a.get("currentVersion"):
                continue
            key = f"{a['groupId']}:{a['artifactId']}:{a['currentVersion']}"
            gav_map.setdefault(key, []).append(a)

        unique_gavs = [
            {"groupId": rows[0]["groupId"], "artifactId": rows[0]["artifactId"],
             "version": rows[0]["currentVersion"]}
            for rows in gav_map.values()
        ]
        vuln_results = _query_osv_dependencies(unique_gavs, ctx, deadline)
        if _now() >= deadline:
            deadline_hit = True
        for targets, answer in zip(gav_map.values(), vuln_results):
            mapped_vulns = [
                {
                    "id": v["id"],
                    "severity": v.get("severity"),
                    "fixedVersion": v.get("fixedVersion"),
                    "malicious": v.get("malicious", False),
                    **({"detailsUnavailable": v["detailsUnavailable"]} if v.get("detailsUnavailable") else {}),
                }
                for v in answer.get("vulnerabilities", [])
            ]
            osv_capability = osv_capability or answer.get("capabilityUnavailable")
            for target in targets:
                target["vulnerabilities"] = mapped_vulns
                for field in ("capabilityUnavailable", "implementationStatus", "resolvedImplementation"):
                    if field in answer:
                        target[field] = answer[field]

    if include_vulns and deadline_hit:
        # Metadata or marker lookup may have consumed the budget before
        # querybatch. Keep completed rows untouched, including empty results.
        for target in audit_deps:
            if target.get("currentVersion") and "vulnerabilities" not in target:
                target.setdefault("capabilityUnavailable", "deadline")
                osv_capability = osv_capability or target["capabilityUnavailable"]

    licenses_section: Optional[Dict[str, Any]] = None
    new_license_categories: Optional[List[str]] = None
    if include_licenses:
        # Resolve licenses for versioned deps only (POM fetch needs a version).
        # #400: split into a cheap sequential PLANNING pass (collect the
        # unique GAVs needing a fetch, first-seen order — identical dedup
        # criterion to the original inline `if gav_key not in license_cache`
        # check) and a PARALLEL fetch pass, then a final sequential ASSEMBLE
        # pass that mutates `a["signals"]` in the SAME order as before. This
        # keeps the deterministic dedup/signal bookkeeping single-threaded
        # while parallelizing the actual network fetch.
        unique_license_keys: List[str] = []
        unique_license_items: List[Tuple[str, str, str]] = []
        seen_license_keys: set = set()
        for a in audit_deps:
            ver = a.get("currentVersion")
            if not ver:
                continue
            gav_key = f"{a['groupId']}:{a['artifactId']}:{ver}"
            if gav_key not in seen_license_keys:
                seen_license_keys.add(gav_key)
                unique_license_keys.append(gav_key)
                unique_license_items.append((a["groupId"], a["artifactId"], ver))

        @_with_observed_at
        def _fetch_one_license(item: Tuple[str, str, str]) -> Optional[Dict[str, Any]]:
            if _now() >= deadline:
                return None
            gid, aid, ver = item
            try:
                return resolve_dependency_license(gid, aid, ver, ctx)
            except Exception as e:
                return _license_result(
                    gid, aid, ver, None, None, None, "unknown", None, error=str(e),
                )

        fetched_licenses, license_partial = _map_parallel(
            unique_license_items, _fetch_one_license,
            max_workers=MAX_PARALLEL_FETCHES, deadline=deadline,
        )
        if license_partial:
            deadline_hit = True
        license_cache: Dict[str, Dict[str, Any]] = {}
        for key, (gid, aid, ver), result in zip(
            unique_license_keys, unique_license_items, fetched_licenses
        ):
            if result is None:
                deadline_hit = True
                result = _license_result(
                    gid, aid, ver, None, None, None, "unknown", None,
                    error=f"skipped: exceeded the {TOOL_DEADLINE}s tool deadline",
                )
            license_cache[key] = result

        license_entries: List[Dict[str, Any]] = []
        for a in audit_deps:
            ver = a.get("currentVersion")
            if not ver:
                continue
            gav_key = f"{a['groupId']}:{a['artifactId']}:{ver}"
            lic = license_cache[gav_key]
            if lic.get("observedAt"):
                a["observedAt"] = min(a.get("observedAt", lic["observedAt"]), lic["observedAt"])
            license_entries.append(lic)
            signals = a.setdefault("signals", [])
            cat = lic.get("category") or "unknown"
            if cat == "unknown":
                if "unknown license" not in signals:
                    signals.append("unknown license")
            elif cat == "proprietary":
                if "proprietary license" not in signals:
                    signals.append("proprietary license")
        licenses_section = _build_license_audit(license_entries)
        new_license_categories = _detect_new_license_categories(license_entries)

    # #405: hoist a repeated resolvedFrom to one top-level default BEFORE
    # summary/onlyIssues filtering — the dedup ratio and the "default repo"
    # itself are more representative computed over the FULL scanned set than
    # over whatever onlyIssues later narrows `dependencies` down to.
    default_resolved_from = _dedup_resolved_from(audit_deps)

    summary = _audit_summary(audit_deps, include_vulns, include_licenses)

    # Count the union of findings and gaps rather than adding overlapping
    # counts. A dependency can have both an upgrade and an unverified check.
    output_deps = audit_deps
    if only_issues:
        output_deps = [d for d in audit_deps if _has_audit_issue(d)]
        summary["withIssues"] = len(output_deps)
        summary["clean"] = summary["total"] - summary["withIssues"]

    # Marker and license probes may have read a stub even when metadata
    # failed. Scope every annotation to a visible original GAV, after
    # onlyIssues filtering, and never dump the context's map on the audit.
    visible = {
        (row["groupId"], row["artifactId"], row.get("currentVersion") or "") for row in output_deps
    }
    for row in output_deps:
        original = (row["groupId"], row["artifactId"], row.get("currentVersion") or "")
        ctx.attach_relocation(row, original)
        if row.get("managedBy") and (not only_issues or _gav_tuple(row["managedBy"]) in visible):
            row["managedBy"] = dict(row["managedBy"])
            ctx.attach_relocation(row["managedBy"])
    if licenses_section:
        for row in licenses_section["dependencies"]:
            if _gav_tuple(row) in visible:
                ctx.attach_relocation(row)

    out: Dict[str, Any] = {
        "buildSystem": scan["buildSystem"],
        "dependencies": output_deps,
        "summary": summary,
    }
    if only_issues:
        out["onlyIssues"] = True
    elif len(filtered) == len(scan["dependencies"]):
        # A complete Maven scan can also have external parent and imported
        # BOM observations that have no dependency row of their own.
        ctx.attach_related_relocations(out, exclude=visible)
    if default_resolved_from is not None:
        out["defaultResolvedFrom"] = default_resolved_from
    if licenses_section is not None:
        out["licenses"] = licenses_section
    if new_license_categories is not None:
        out["newLicenseCategories"] = new_license_categories
    # Preserve scan diagnostics, OSV coverage and deadline notes independently.
    if scan.get("gradleErrors"):
        out["gradleErrors"] = list(scan["gradleErrors"])
    if scan.get("mavenIssues"):
        out["mavenIssues"] = scan["mavenIssues"]
    if scan.get("partial") or osv_capability or summary["advisoriesWithoutDetails"]:
        out["partial"] = True
    if resolution_failed:
        resolution_notes = list(scan.get("notes") or [])
        if deadline_hit:
            out["partial"] = True
            out["notes"] = resolution_notes + [_audit_deadline_note()]
        elif resolution_notes:
            out["notes"] = resolution_notes
    elif deadline_hit:
        out["partial"] = True
        out["notes"] = [_audit_deadline_note()]
    return _with_capability(out, osv_capability)


# ---------------------------------------------------------------------------
# Tool definitions (for tools/list and initialize)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# verify_coordinates — existence tri-state + did-you-mean suggestions
# ---------------------------------------------------------------------------

# A candidate whose raw similarity to the requested coordinate reaches this
# threshold makes an ABSENT coordinate read as a slopsquat-shaped hallucination
# (one-edit-from-a-real-name). Named so it stays calibratable; the boundary is
# pinned by tests, so it must not be inlined.
HALLUCINATION_THRESHOLD = 0.8

# Breadth of the Solr candidate pool fetched per absent coordinate. Larger than
# the default suggestLimit so the hallucination flag (computed over the FULL
# pre-truncation set) can still fire on a high-similarity candidate that the
# low-popularity penalty later pushes out of the emitted top-N.
_SUGGEST_SEARCH_ROWS = 20

# Order-only de-weighting of very-low-versionCount candidates. Subtracted from
# the similarity score in the SORT KEY only (never folded into the emitted raw
# `score` or the flag) so a brand-new single-version near-miss — the
# attacker-registered slopsquat shape — cannot outrank a high-popularity real
# coordinate that sits at slightly lower raw similarity.
_LOW_POPULARITY_PENALTY = 0.5


def _suggestion_rank(suggestion: Dict[str, Any]) -> float:
    """Sort key for did-you-mean candidates: raw similarity minus a penalty that
    decays with versionCount (1/(versionCount+1)). Order only — the emitted
    `score` stays the raw `_similarity`."""
    version_count = suggestion.get("versionCount", 0) or 0
    return suggestion["score"] - _LOW_POPULARITY_PENALTY / (version_count + 1)


# ---------------------------------------------------------------------------
# typosquatRisk (heuristic layer 2 on top of an EXISTING coordinate, #322)
# ---------------------------------------------------------------------------

# Detection-calibration constants: proposed starting points, NOT proven against
# a labeled dataset -- same caveat as HALLUCINATION_THRESHOLD above when it was
# first introduced. Calibratable, not inlined.
LOW_VERSION_COUNT_THRESHOLD = 2
GROUP_MISMATCH_SIMILARITY = 0.95
GROUP_MISMATCH_POPULARITY_RATIO = 5
RECENT_PUBLISH_DAYS_THRESHOLD = 30

# Operational load-bound (NOT a detection threshold, so it does not carry the
# same labeled-dataset caveat as the four constants above). Caps gated Solr
# calls (group-mismatch + recent-first-publish combined) across ONE
# handle_verify_coordinates batch invocation: gating behind low_version_count
# narrows AVERAGE load but a cold-cache/large-batch run where MANY coordinates
# simultaneously qualify is not bounded by gating alone.
MAX_GATED_SOLR_CALLS_PER_BATCH = 20


def _compute_typosquat_risk(
    group_id: str,
    artifact_id: str,
    version_count: int,
    versions: List[str],
    gated_calls: List[int],
    gated_calls_lock: Optional["threading.Lock"] = None,
    *, allow_public_search: bool = True,
) -> Dict[str, Any]:
    """Heuristic typosquat/popularity signal for an ``exists`` coordinate.

    A candidate to verify, not a verdict -- false-positive-prone by
    construction (a legitimately new/niche library also has a low version
    count). Framed as cautiously as `suggestions`. Never folded into
    `likelyHallucination`, which stays absent-only (separate field, separate
    computation, no shared code path).

    ``gated_calls`` is a per-batch counter (a 1-element list used as a mutable
    cell) SHARED across every coordinate in one `handle_verify_coordinates`
    call. Callers MUST pass a list created FRESH at the top of that call, never
    a module-level global: server.py runs as a long-lived stdio process, so a
    global counter would accumulate gated-call usage across the entire process
    lifetime instead of resetting per batch.

    ``gated_calls_lock`` (#400): the per-coordinate fan-out in
    ``handle_verify_coordinates`` now runs on a ThreadPoolExecutor, so this
    function can be entered concurrently by multiple worker threads sharing
    the SAME ``gated_calls`` cell -- an unguarded check-then-increment would
    let the total exceed ``MAX_GATED_SOLR_CALLS_PER_BATCH`` (a real, documented
    load-safety cap, not just a perf nicety). Optional and defaults to
    ``None`` so direct single-threaded callers (tests exercising this counter
    in isolation) are unaffected; ``handle_verify_coordinates`` always passes
    a real lock created fresh alongside ``gated_calls``.

    Coverage boundary: `group_mismatch` targets identical/near-identical-name
    impersonation (`GROUP_MISMATCH_SIMILARITY`, near-identical, not merely
    similar). `low_version_count` alone is the fallback signal for an attacker
    who ALSO edits the artifactId (a 1-edit-distance typo), which may score
    below the similarity threshold.

    Accepted residual risk: `group_mismatch` and `recent_first_publish` are
    BOTH gated behind the same `low_version_count` precondition, so an attacker
    can publish a few trivial version bumps immediately after a typosquat lands
    (Central has no publish review gate) to push `version_count` above
    `LOW_VERSION_COUNT_THRESHOLD` and suppress ALL of Layer 2 at once -- for
    exactly the OSSF-reporting-lag window Layer 2 exists to cover. Accepted,
    not re-architected: Layer 2 stays advisory-only (`ask`, never `deny`), so
    Layer 1's authoritative `deny` path (independent of version count) is
    unaffected.
    """
    def _reserve_gated_call() -> bool:
        """Atomically check-and-increment ``gated_calls[0]`` against the cap.

        The check and the increment MUST happen as one atomic step under
        ``gated_calls_lock`` — otherwise two concurrent callers could both
        observe room under the cap and both increment, exceeding it by up to
        (worker count - 1). Falls back to an unguarded (but still correct
        for a single-threaded caller) check when no lock is supplied.
        """
        if gated_calls_lock is not None:
            with gated_calls_lock:
                if gated_calls[0] < MAX_GATED_SOLR_CALLS_PER_BATCH:
                    gated_calls[0] += 1
                    return True
                return False
        if gated_calls[0] < MAX_GATED_SOLR_CALLS_PER_BATCH:
            gated_calls[0] += 1
            return True
        return False

    reasons: List[str] = []
    if version_count <= LOW_VERSION_COUNT_THRESHOLD:
        reasons.append("low_version_count")

    popular_match: Optional[Dict[str, Any]] = None
    # Group-mismatch and recent-first-publish share ONE precondition:
    # low_version_count must have already fired. GATED (not
    # unconditional-per-`exists`-coordinate) because search.maven.org has a
    # documented rate-limiting/403-lockout history under bulk load and
    # _request_with_retry does not retry 403 -- an unconditional query on the
    # dominant `exists` case in a real batch risked degrading the shared
    # endpoint for the EXISTING did-you-mean/search_artifacts paths too.
    #
    # MAX_GATED_SOLR_CALLS_PER_BATCH bounds the number of actual outbound Solr
    # HTTP calls, not the number of gated-in coordinates -- each gated-in
    # coordinate can issue up to TWO Solr calls (group-mismatch search +
    # recent-first-publish timestamp fetch), so the cap is checked and the
    # counter incremented separately before EACH call, not once per
    # coordinate. Counting per-coordinate instead would silently allow up to
    # 2x the named/documented call budget in exactly the cold-cache/
    # large-batch scenario this cap exists to bound.
    if allow_public_search and "low_version_count" in reasons:
        if _reserve_gated_call():
            candidates = search_maven_central(_solr_escape(artifact_id), _SUGGEST_SEARCH_ROWS, use_cache=True)
            for cand in candidates:
                cand_g = cand.get("groupId", "")
                cand_a = cand.get("artifactId", "")
                if cand_g == group_id:
                    continue
                if _similarity(artifact_id.lower(), cand_a.lower()) < GROUP_MISMATCH_SIMILARITY:
                    continue
                cand_vc = cand.get("versionCount", 0) or 0
                if popular_match is None or cand_vc > popular_match["versionCount"]:
                    popular_match = {"groupId": cand_g, "artifactId": cand_a, "versionCount": cand_vc}
            if popular_match is not None and popular_match["versionCount"] > GROUP_MISMATCH_POPULARITY_RATIO * version_count:
                reasons.append("group_mismatch")
            else:
                # A coincidentally-shared name with COMPARABLE popularity on
                # both sides must not flag -- discard the candidate entirely
                # (popularMatch is only ever emitted alongside a fired
                # group_mismatch reason).
                popular_match = None

        # Recent-first-publish: a gated, best-effort ENRICHMENT on top of an
        # already-fired signal, never a signal on its own -- it never turns
        # signal:false into signal:true by itself. versions[0] is the
        # semver-MINIMUM of a deduplicated union across repos (`versions` is
        # sorted by compare_versions), NOT necessarily the chronologically-
        # first-published version -- the two coincide only when version
        # numbers happen to increase monotonically with release time. A
        # reasonable, but imperfect, first-publish proxy under this
        # <=LOW_VERSION_COUNT_THRESHOLD-version gate. Cap checked
        # independently of the group-mismatch call above (its own Solr call).
        if versions and _reserve_gated_call():
            ts = _fetch_gav_timestamp(group_id, artifact_id, versions[0])
            if ts is not None:
                now_ms = time.time() * 1000
                if now_ms - ts <= RECENT_PUBLISH_DAYS_THRESHOLD * 86400 * 1000:
                    reasons.append("recent_first_publish")

    risk: Dict[str, Any] = {
        "signal": bool(reasons),
        "reasons": reasons,
        "versionCount": version_count,
    }
    if popular_match is not None:
        risk["popularMatch"] = popular_match
    return risk


def _verify_one(
    group_id: str,
    artifact_id: str,
    version: Optional[str],
    suggest_limit: int,
    ctx: "ResolutionContext",
    gated_calls: List[int],
    gated_calls_lock: Optional["threading.Lock"] = None,
) -> Dict[str, Any]:
    """Verify a GA against live metadata and attribute any exact GAV independently."""
    metadata = _probe_metadata(group_id, artifact_id, ctx, live=True)
    answering = metadata["_answering"]
    versions = metadata["versions"]
    if answering:
        existence_status = "exists"
    else:
        existence_status = "unknown" if metadata["_unknown"] else "absent"
    result: Dict[str, Any] = {
        "groupId": group_id,
        "artifactId": artifact_id,
        "existenceStatus": existence_status,
        "gaExists": existence_status == "exists",
        "likelyHallucination": False,
    }
    _attach_version_provenance(result, metadata, version)
    if version is not None:
        result["version"] = version
        matches = metadata["_versionSources"].get(version)
        if matches:
            result["gavExists"] = True
            result["repository"] = matches[0]["name"]
        elif not metadata["_unknown"]:
            result["gavExists"] = False
    elif answering:
        result["repository"] = answering[0]["name"]
        result["connectable"] = not answering[0]["is_public_fallback"]
        if result["connectable"]:
            result["connectsThrough"] = answering[0]["url"]
    if existence_status == "unknown":
        result["error"] = metadata["_unknown"]
    latest = find_bare_stable(versions)
    if latest:
        result["stability"] = classify_version(latest)

    allow_public_search = not _closed_search_mode(ctx)
    if existence_status == "exists":
        # Layer 2 (#322): only ever computed for EXISTS -- never for
        # absent/unknown -- and a SEPARATE field from likelyHallucination,
        # which stays absent-only with no shared code path or threshold.
        result["typosquatRisk"] = _compute_typosquat_risk(
            group_id, artifact_id, len(versions), versions, gated_calls,
            gated_calls_lock, allow_public_search=allow_public_search,
        )

    if existence_status == "absent" and allow_public_search:
        req_ga = (group_id + ":" + artifact_id).lower()
        req_a = artifact_id.lower()
        # Escape Solr metacharacters before the token reaches the query so a
        # crafted artifactId can't be parsed as Solr syntax to broaden the match
        # set (a suggestion-steering vector).
        candidates = search_maven_central(_solr_escape(artifact_id), _SUGGEST_SEARCH_ROWS, use_cache=False)
        scored = []
        flag = False
        for cand in candidates:
            cand_g = cand.get("groupId", "")
            cand_a = cand.get("artifactId", "")
            cand_ga = (cand_g + ":" + cand_a).lower()
            # Raw similarity: surface a candidate whose artifactId matches even if
            # the group differs (max == min edit distance over the two forms).
            score = max(_similarity(req_ga, cand_ga), _similarity(req_a, cand_a.lower()))
            # Threshold-gate BOTH the flag and the emitted list: a free-text Solr
            # hit with weak similarity is not evidence of hallucination, and
            # emitting it would make any non-empty-suggestions consumer (the
            # #283 pre-edit hook historically) de-facto deny-on-bare-absent for
            # private/new coordinates whose artifactId shares a common token.
            if score >= HALLUCINATION_THRESHOLD:
                flag = True
                scored.append({
                    "groupId": cand_g,
                    "artifactId": cand_a,
                    "score": score,
                    "versionCount": cand.get("versionCount", 0) or 0,
                })
        # Flag is computed over the FULL pre-truncation/pre-penalty set above, so
        # de-weighting a high-similarity low-popularity near-miss out of the
        # emitted top-N never silently suppresses it. An empty list means "no
        # close match" — same threshold as likelyHallucination.
        result["likelyHallucination"] = flag
        scored.sort(key=_suggestion_rank, reverse=True)
        result["suggestions"] = scored[:suggest_limit]

    return result


def handle_verify_coordinates(args: Dict) -> Any:
    """Batch-verify Maven coordinates: tri-state existence (exists / absent /
    unknown) plus did-you-mean suggestions for absent ones. Output never asserts
    "safe" — a published typosquat reports exists and is not flagged (#322)."""
    dependencies = args.get("dependencies") or []
    # Bound direct callers too. MCP clients get a validation error above the cap.
    if len(dependencies) > 100:
        dependencies = dependencies[:100]
    try:
        suggest_limit = int(args.get("suggestLimit", 3))
    except (TypeError, ValueError):
        suggest_limit = 3
    suggest_limit = max(0, min(suggest_limit, 10))

    ctx = build_resolution_context(args)
    # Per-batch gated-Solr-call counter (#322): a 1-element list used as a
    # mutable cell, created FRESH here -- a LOCAL variable, NEVER module-level
    # state. server.py is a long-lived stdio process; a global counter would
    # accumulate across the entire process lifetime instead of resetting per
    # batch. Shared across every coordinate in THIS call only.
    gated_calls = [0]
    # #400: the per-coordinate fan-out below now runs on a bounded
    # ThreadPoolExecutor (via _map_parallel), so gated_calls needs a real lock
    # -- also created fresh per call, same "local, never module-level" reasoning.
    gated_calls_lock = threading.Lock()

    def _verify_dep(dep: Dict) -> Dict[str, Any]:
        group_id = dep.get("groupId", "")
        artifact_id = dep.get("artifactId", "")
        version = dep.get("version")
        try:
            return _verify_one(
                group_id, artifact_id, version, suggest_limit, ctx,
                gated_calls, gated_calls_lock,
            )
        except Exception as e:
            # Per-item isolation for an UNEXPECTED failure (distinct from a probe
            # transport error, which _verify_one already folds into "unknown"):
            # this one coordinate degrades to an error entry; siblings resolve.
            item: Dict[str, Any] = {
                "groupId": group_id,
                "artifactId": artifact_id,
                "existenceStatus": "unknown",
                "gaExists": False,
                "likelyHallucination": False,
                "error": str(e),
            }
            if version is not None:
                item["version"] = version
            return item

    results, _partial = _map_parallel(dependencies, _verify_dep)
    return {"results": results}



@_with_observed_at
def handle_check_version_compatibility(args: Dict) -> Any:
    """Validate Spring Boot BOM / Android-Kotlin-Gradle-JDK / javax→jakarta (#285)."""
    spring_boot = args.get("springBoot")
    android = args.get("android")
    dependencies = args.get("dependencies") or []
    if not isinstance(dependencies, list):
        dependencies = []
    # Cap before any network I/O (BOM expand) — same rationale as verify_coordinates.
    if len(dependencies) > MAX_COMPAT_DEPENDENCIES:
        dependencies = dependencies[:MAX_COMPAT_DEPENDENCIES]
    ctx = None
    if spring_boot:
        ctx = build_resolution_context(args)
    result = check_version_compatibility(
        spring_boot=spring_boot,
        android=android if isinstance(android, dict) else None,
        dependencies=dependencies,
        ctx=ctx,
    )
    if ctx:
        ctx.attach_related_relocations(result)
    return result


@_with_observed_at
def handle_get_eol_status(args: Dict) -> Any:
    """MCP handler for ``get_eol_status`` (#415)."""
    return get_eol_status(
        kotlin=args.get("kotlin"),
        gradle=args.get("gradle"),
        spring_boot=args.get("springBoot"),
        jdk=args.get("jdk"),
    )


@_with_observed_at
def handle_compare_upgrade_closure(args: Dict) -> Any:
    """MCP handler for ``compare_upgrade_closure``."""
    return compare_upgrade_closure(args)


# ---------------------------------------------------------------------------
# Shared outputSchema fragments (#398)
# ---------------------------------------------------------------------------
# Reused verbatim across several tools' `outputSchema` — describing a repeated
# shape once here (instead of copy-pasting it into every tool dict below) is
# what keeps those copies from silently drifting apart. Deliberately NOT
# `additionalProperties: False`: unlike inputSchema (where closing the schema
# stops a client/LLM from inventing unsupported arguments, see
# test_tools_schema.py), an outputSchema describes a RESULT contract that must
# stay free to grow additive fields later without that being a breaking
# change against clients validating strictly — the MCP spec's own
# `outputSchema` example (server/tools) does the same.
_OBSERVED_AT_SCHEMA: Dict[str, Any] = {
    "type": "string",
    "description": "UTC time of the oldest disk-cache observation used. Omitted on live reads.",
}
_GAV_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "groupId": {"type": "string"},
        "artifactId": {"type": "string"},
        "version": {"type": "string"},
    },
}
_OBSERVED_GAV_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {**_GAV_SCHEMA["properties"], "relocatedTo": _GAV_SCHEMA},
}
_RELOCATIONS_SCHEMA: Dict[str, Any] = {
    "type": "array",
    "description": "Original coordinates and their own POM relocations in a graph or aggregate.",
    "items": {
        **_OBSERVED_GAV_SCHEMA,
        "required": ["groupId", "artifactId", "version", "relocatedTo"],
    },
}
_RESOLVED_FROM_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string"},
        "scope": {"type": "string"},
        "viaPublicFallback": {"type": "boolean"},
    },
}
_VERSION_SOURCE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "description": "First repository listing this exact version and all later matches in query order.",
    "properties": {
        "repository": {"type": "string"},
        "alsoFoundIn": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["repository", "alsoFoundIn"],
}
_BUILD_ROUTE_PROPERTIES: Dict[str, Any] = {
    "connectable": {
        "type": "boolean",
        "description": "A declared repository serves this coordinate. Ask before editing a build if false.",
    },
    "connectsThrough": {
        "type": "string",
        "description": "Declared route for the coordinate. Its metadata can lag behind the public listing.",
    },
}
_VERSION_PROVENANCE_PROPERTIES = {"source": _VERSION_SOURCE_SCHEMA, **_BUILD_ROUTE_PROPERTIES}
_EXISTENCE_SCHEMA = {"type": "string", "enum": ["exists", "absent", "unknown"]}
_PUBLISHED_SCHEMA: Dict[str, Any] = {
    "type": "array",
    "description": "Raw Maven metadata tags per answering repository, in query order.",
    "items": {
        "type": "object",
        "properties": {
            "authority": {"type": "string", "enum": ["published"]},
            "repository": {"type": "string"},
            "latest": {"type": "string"},
            "release": {"type": "string"},
        },
        "required": ["authority", "repository"],
    },
}
_REPOSITORY_ERROR_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "url": {"type": "string"},
        "message": {"type": "string"},
        "status": {"type": "integer"},
    },
    "required": ["url", "message"],
}
_WARNINGS_SCHEMA: Dict[str, Any] = {"type": "array", "items": {"type": "string"}}
_OSV_DETAILS_UNAVAILABLE_SCHEMA: Dict[str, Any] = {
    "type": "string",
    "enum": ["cap", "deadline", "provider"],
    "description": "Cause of missing advisory details. The ID remains a finding.",
}

_MAVEN_ISSUES_SCHEMA: Dict[str, Any] = {
    "type": "array",
    "items": {
        "type": "object",
        "properties": {
            "path": {"type": "string", "description": "Path relative to the project root."},
            "reason": {"type": "string"},
        },
        "required": ["path", "reason"],
    },
}
_MAVEN_VARIANT_FIELDS: Dict[str, Any] = {
    "type": {"type": "string", "description": "Maven dependency type. Omitted for the default jar."},
    "classifier": {"type": "string", "description": "Maven classifier, when declared."},
}
_MANAGED_BY_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "kind": {"type": "string", "enum": ["pom", "bom"]},
        "file": {"type": "string", "description": "Managing project POM relative to the project root."},
        **_OBSERVED_GAV_SCHEMA["properties"],
    },
    "required": ["kind"],
}
_GRADLE_SOURCE_FIELDS: Dict[str, Any] = {
    "isPlatform": {"type": "boolean"},
    "platformKind": {"type": ["string", "null"]},
    "sourceAmbiguous": {
        "type": "boolean",
        "description": "True when no single declaration covers every resolved usage in this row.",
    },
    "sources": {
        "type": "array",
        "description": "Matching Gradle declarations, including their requested versions before selection.",
        "items": {
            "type": "object",
            "properties": {
                "kind": {"type": "string"},
                "file": {"type": "string"},
                "tomlPath": {"type": "string"},
                "catalogName": {"type": "string"},
                "alias": {"type": "string"},
                "module": {"type": ["string", "null"]},
                "configuration": {"type": "string"},
                "requestedVersion": {"type": ["string", "null"]},
                "isPlatform": {"type": "boolean"},
                "platformKind": {"type": ["string", "null"]},
            },
            "required": ["kind", "module", "configuration", "requestedVersion"],
        },
    },
}
# Per-vulnerability shape built by `_vuln_info_from_osv` — shared by
# get_dependency_vulnerabilities and get_vulnerability_paths.
_VULN_ITEM_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "summary": {"type": "string"},
        "url": {"type": ["string", "null"]},
        "malicious": {"type": "boolean"},
        "severity": {"type": "string"},
        "fixedVersion": {"type": "string"},
        "detailsUnavailable": _OSV_DETAILS_UNAVAILABLE_SCHEMA,
    },
    "required": ["id", "summary", "malicious"],
}
_IMPLEMENTATION_STATUS_SCHEMA: Dict[str, Any] = {
    "type": "string", "enum": ["resolved", "unknown"],
    "description": "Whether a plugin marker identified one concrete implementation.",
}
_SAFE_UPGRADE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "observedAt": _OBSERVED_AT_SCHEMA,
        "version": {"type": "string"},
        "fixesAllKnown": {"type": "boolean"},
        "verification": {
            "type": "string",
            "enum": ["inferred", "checked", "incomplete", "unpublished", "unavailable"],
        },
        "reason": {"type": "string"},
        **_VERSION_PROVENANCE_PROPERTIES,
        "remainingAdvisories": {"type": "array", "items": {"type": "string"}},
        "newAdvisories": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["fixesAllKnown", "verification"],
}
# Per-dependency shape built by `_license_result` — shared by
# get_dependency_license (directly) and referenced for check_license_compliance's
# per-node rows (which carry a superset of these plus transitive-graph fields).
_LICENSE_RESULT_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        "observedAt": _OBSERVED_AT_SCHEMA,
        "groupId": {"type": "string"},
        "artifactId": {"type": "string"},
        "version": {"type": "string"},
        "spdxId": {"type": ["string", "null"]},
        "name": {"type": ["string", "null"]},
        "url": {"type": ["string", "null"]},
        "category": {"type": "string"},
        "notes": {"type": "string"},
        "source": {"type": ["string", "null"]},
        "versionSource": _VERSION_SOURCE_SCHEMA,
        "relocatedTo": _GAV_SCHEMA,
        **_BUILD_ROUTE_PROPERTIES,
        "error": {"type": "string"},
        "resolvedFrom": _RESOLVED_FROM_SCHEMA,
        "published": _PUBLISHED_SCHEMA,
        "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
        "warnings": _WARNINGS_SCHEMA,
    },
    "required": ["groupId", "artifactId", "category", "notes"],
}


_CANDIDATE_SCHEMA: Dict[str, Any] = {
    "type": "object",
    "properties": {
        **_VERSION_PROVENANCE_PROPERTIES,
        "version": {"type": "string"},
        "line": {"type": "string"},
        "stability": {
            "type": "string",
            "enum": ["snapshot", "alpha", "beta", "milestone", "rc", "stable"],
        },
        "distance": {
            "type": "string",
            "enum": ["patch", "minor", "major", "prerelease", "other"],
        },
    },
    "required": ["version", "line", "distance"],
}


TOOLS: List[Dict[str, Any]] = [
    {
        "name": "get_latest_version",
        "description": "Get the newest eligible version on one line (default: stable release). availableLines lists eligible versions by line. An unavailable line omits latestVersion. Check status and connectable before suggesting a build edit.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID"},
                "artifactId": {"type": "string", "description": "Maven artifact ID"},
                "line": {"type": "string", "minLength": 1, "default": "release", "description": "Select a line from availableLines, e.g. release, jre or android."},
                "includePrereleases": {"type": "boolean", "default": False, "description": "Include known prereleases on the release line."},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["groupId", "artifactId"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "latestVersion": {"type": "string"},
                "stability": {"type": "string", "enum": list(PRERELEASE_WEIGHT)},
                "line": {"type": "string"},
                "availableLines": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "line": {"type": "string"},
                            "version": {"type": "string"},
                            **_VERSION_PROVENANCE_PROPERTIES,
                        },
                        "required": ["line", "version"],
                    },
                },
                "allVersionsCount": {"type": "integer"},
                "status": _EXISTENCE_SCHEMA,
                "error": {"type": "string"},
                **_VERSION_PROVENANCE_PROPERTIES,
                "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                "published": _PUBLISHED_SCHEMA,
                "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                "warnings": _WARNINGS_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
            },
            "required": ["groupId", "artifactId", "status", "line"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "check_version_exists",
        "description": "Check if a specific version of a Maven artifact exists in any repository resolved for the project: declared repositories first, then one trusted public repository (Central, Google Maven or Gradle Plugin Portal). An unverifiable lookup omits exists and returns existenceStatus unknown plus error; exists false means every probed repository was a definitive miss.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID"},
                "artifactId": {"type": "string", "description": "Maven artifact ID"},
                "version": {"type": "string", "description": "Version to check for existence"},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "version": {"type": "string"},
                "exists": {"type": "boolean"},
                "existenceStatus": _EXISTENCE_SCHEMA,
                "error": {"type": "string"},
                "stability": {"type": "string"},
                "repository": {"type": "string"},
                **_VERSION_PROVENANCE_PROPERTIES,
                "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                "published": _PUBLISHED_SCHEMA,
                "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                "warnings": _WARNINGS_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
            },
            "required": ["groupId", "artifactId", "version", "existenceStatus"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "check_multiple_dependencies",
        "description": "Batch lookup of the newest bare stable version for multiple Maven dependencies. A coordinate with no bare stable omits latestVersion.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "description": "Dependencies to look up — no version needed; this tool reports the latest available version for each.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "observedAt": _OBSERVED_AT_SCHEMA,
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "latestVersion": {"type": "string"},
                            "stability": {"type": "string", "enum": ["stable"]},
                            **_VERSION_PROVENANCE_PROPERTIES,
                            "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                            "published": _PUBLISHED_SCHEMA,
                            "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                            "warnings": _WARNINGS_SCHEMA,
                            "error": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "compare_dependency_versions",
        "description": "Return the parsed pin and the candidate versions newer than it. The server does not choose one of them.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "description": "Dependencies with their currently pinned version, compared against the latest available.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "currentVersion": {"type": "string", "description": "Currently pinned version to compare against the latest available"},
                        },
                        "required": ["groupId", "artifactId", "currentVersion"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "observedAt": _OBSERVED_AT_SCHEMA,
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "currentVersion": {"type": "string"},
                            "currentLine": {"type": "string"},
                            "currentStability": {
                                "type": "string",
                                "enum": ["snapshot", "alpha", "beta", "milestone", "rc", "stable"],
                            },
                            "candidates": {"type": "array", "items": _CANDIDATE_SCHEMA},
                            "relocatedTo": _GAV_SCHEMA,
                            "published": _PUBLISHED_SCHEMA,
                            "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                            "warnings": _WARNINGS_SCHEMA,
                            "error": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId", "currentVersion"],
                    },
                },
                "summary": {
                    "type": "object",
                    "properties": {
                        "total": {"type": "integer"},
                    },
                    "required": ["total"],
                },
            },
            "required": ["results", "summary"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_dependency_changes",
        "description": "Return release-note text and source links for listed versions in (fromVersion, toVersion]. Check retrievalStatus and providerErrors for gaps. The caller interprets the notes.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID"},
                "artifactId": {"type": "string", "description": "Maven artifact ID"},
                "fromVersion": {"type": "string", "description": "Starting version (exclusive)"},
                "toVersion": {"type": "string", "description": "Target version (inclusive)"},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["groupId", "artifactId", "fromVersion", "toVersion"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "fromVersion": {"type": "string"},
                "toVersion": {"type": "string"},
                "retrievalStatus": {
                    "type": "string",
                    "enum": ["complete", "partial", "missing", "unavailable"],
                    "description": "Coverage of release-note text across the requested range.",
                },
                "providerErrors": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "provider": {
                                "type": "string",
                                "enum": ["pom", "androidx", "agp", "github-repository",
                                         "github-releases", "github-changelog"],
                            },
                            "reason": {
                                "type": "string",
                                "enum": ["http", "invalidResponse", "offline", "unreachable", "pageLimit"],
                            },
                            "status": {"type": "integer"},
                        },
                        "required": ["provider", "reason"],
                    },
                },
                "repositoryNotFound": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string", "enum": ["offline", "unreachable"]},
                "error": {"type": "string"},
                "changes": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "version": {"type": "string"},
                            "body": {"type": "string"},
                            "provider": {
                                "type": "string",
                                "enum": ["androidx", "agp", "github-releases", "github-changelog"],
                            },
                            "releaseUrl": {"type": "string"},
                        },
                        "required": ["version"],
                    },
                },
                "repositoryUrl": {"type": "string"},
                **_VERSION_PROVENANCE_PROPERTIES,
                "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                "published": _PUBLISHED_SCHEMA,
                "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                "warnings": _WARNINGS_SCHEMA,
                "changelogUrl": {"type": "string"},
            },
            "required": ["groupId", "artifactId", "fromVersion", "toVersion", "retrievalStatus", "changes"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "scan_project_dependencies",
        "description": "Scan a Gradle or Maven project. Gradle rows show selected versions and matching sources for each usage. Check sourceAmbiguous before editing. Maven management uses each module's declared parents and imports (effectiveVersion, managedBy). Missing parent and BOM POMs may require repository access. Check partial and mavenIssues for incomplete coverage.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "projectPath": {"type": "string", "description": "Path to the project root. Defaults to current working directory."},
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "buildSystem": {"type": "string"},
                "dependencies": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "relocatedTo": _GAV_SCHEMA,
                            "artifactId": {"type": "string"},
                            "version": {"type": ["string", "null"]},
                            "effectiveVersion": {"type": "string"},
                            "managedBy": _MANAGED_BY_SCHEMA,
                            **_MAVEN_VARIANT_FIELDS,
                            "configuration": {"type": "string"},
                            "module": {"type": ["string", "null"]},
                            "source": {"type": "string"},
                            "sourceKind": {"type": "string"},
                            "resolvedBy": {"type": "string"},
                            **_GRADLE_SOURCE_FIELDS,
                        },
                        "required": [
                            "groupId", "artifactId", "version", "configuration",
                            "module", "source", "sourceKind",
                        ],
                    },
                },
                "deadRepositoryHints": {"type": "array", "items": {"type": "object"}},
                "resolvedBy": {"type": "string"},
                "gradleErrors": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "array", "items": {"type": "string"}},
                "partial": {"type": "boolean"},
                "mavenIssues": _MAVEN_ISSUES_SCHEMA,
            },
            "required": ["buildSystem", "dependencies", "deadRepositoryHints"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "expand_bom",
        "description": "Expand a Maven BOM (Bill of Materials) into its managed dependency versions. Recursively expands import-scope BOMs with first-wins ordering.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "BOM group ID"},
                "artifactId": {"type": "string", "description": "BOM artifact ID"},
                "version": {"type": "string", "description": "BOM version"},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "version": {"type": "string"},
                "managed": {"type": "array", "items": _GAV_SCHEMA},
            },
            "required": ["groupId", "artifactId", "version", "managed"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_transitive_graph",
        "description": "Fetch the resolved transitive dependency graph for a Maven GAV from the artifact POM (Gradle cache, then the local Maven repository, then the project's repositories). Returns nodes (g/a/v) and edges (from/to indices). This is a documented Maven subset: compile and runtime scopes, nearest-wins mediation, no version ranges or profiles. Partial results are flagged when a POM is missing, a declaration is skipped, or the graph is truncated by the node cap. A deadline stop is also partial.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID"},
                "artifactId": {"type": "string", "description": "Maven artifact ID"},
                "version": {"type": "string", "description": "Maven version"},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories for POM download. Defaults to the current working directory. Does not launch Gradle."},
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "version": {"type": "string"},
                "nodes": {"type": "array", "items": _OBSERVED_GAV_SCHEMA},
                "edges": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {"from": {"type": "integer"}, "to": {"type": "integer"}},
                    },
                },
                "partial": {"type": "boolean"},
                "truncated": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string"},
                "error": {"type": "string"},
                "nodeErrors": {"type": "array", "items": {"type": "object"}},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["groupId", "artifactId", "version", "nodes", "edges", "partial", "truncated"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_vulnerability_paths",
        "description": "Show the dependency path from a project root Maven GAV to each vulnerable transitive node. Builds the POM transitive graph, checks every unique node for known CVE/GHSA advisories via OSV.dev, and returns the shortest root-to-node path for each vulnerable dependency found — so a CVE deep in the tree can be traced back to which direct dependency pulls it in. Only a complete graph and OSV response can establish that no known vulnerability was found. An empty list provides no safety guarantee (same OSV coverage caveat as get_dependency_vulnerabilities). Partial results are flagged when a POM is missing, OSV is unreachable, the graph is truncated by the node cap, or the unique-dependency count is truncated before querying OSV.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID of the project root"},
                "artifactId": {"type": "string", "description": "Maven artifact ID of the project root"},
                "version": {"type": "string", "description": "Maven version of the project root"},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories for POM download. Defaults to the current working directory. Does not launch Gradle."},
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "version": {"type": "string"},
                "vulnerabilityPaths": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "vulnerableNode": _OBSERVED_GAV_SCHEMA,
                            "path": {"type": "array", "items": _OBSERVED_GAV_SCHEMA},
                            "vulnerabilities": {"type": "array", "items": _VULN_ITEM_SCHEMA},
                        },
                        "required": ["vulnerableNode", "path", "vulnerabilities"],
                    },
                },
                "partial": {"type": "boolean"},
                "truncated": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string"},
                "notes": {"type": "array", "items": {"type": "string"}},
                "unreachableVulnerabilities": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "vulnerableNode": _OBSERVED_GAV_SCHEMA,
                            "vulnerabilities": {"type": "array", "items": _VULN_ITEM_SCHEMA},
                        },
                    },
                },
            },
            "required": ["groupId", "artifactId", "version", "vulnerabilityPaths", "partial", "truncated"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "detect_dependency_conflicts",
        "description": "Detect version conflicts. Gradle projects compare versions already on the resolved scan. Maven projects union a POM graph for each direct dependency. Flags GAs appearing at ≥2 versions and reports the version Maven nearest-wins or Gradle highest-wins would pick. Approximation of a full project resolve — see notes[] for limitations.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "projectPath": {"type": "string", "description": "Path to the project root. Defaults to current working directory."},
                "buildSystem": {
                    "type": "string",
                    "enum": ["maven", "gradle"],
                    "description": "Override detected build system for mediation strategy (nearest-wins vs highest-wins). Defaults to auto-detect.",
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "buildSystem": {"type": "string"},
                "strategy": {"type": "string"},
                "conflicts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "versions": {"type": "array", "items": {"type": "string"}},
                            "resolvedTo": {"type": "string"},
                            "strategy": {"type": "string"},
                            "risk": {"type": "string", "enum": ["high", "medium", "low"]},
                            "sources": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "version": {"type": "string"},
                                        "via": {"type": "array", "items": {"type": "string"}},
                                        "relocatedTo": _GAV_SCHEMA,
                                        "minDepth": {"type": ["integer", "null"]},
                                    },
                                },
                            },
                        },
                        "required": ["groupId", "artifactId", "versions", "resolvedTo", "strategy", "risk"],
                    },
                },
                "scannedRoots": {"type": "integer"},
                "graphsFetched": {"type": "integer"},
                "graphsFailed": {"type": "integer"},
                "partial": {"type": "boolean"},
                "errors": {"type": "array", "items": {"type": "object"}},
                "notes": {"type": "array", "items": {"type": "string"}},
                "capabilityUnavailable": {"type": "string"},
            },
            "required": [
                "buildSystem", "strategy", "conflicts", "scannedRoots",
                "graphsFetched", "graphsFailed", "partial", "errors", "notes",
            ],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "check_version_compatibility",
        "description": "Check whether a set of versions is mutually compatible. Validates (1) dependency versions against the Spring Boot BOM (spring-boot-dependencies) when springBoot is set, (2) AGP↔Gradle↔JDK and Kotlin Gradle plugin↔Gradle/AGP ranges from a shipped matrix file, and (3) javax→jakarta EE coordinate migration when Spring Boot ≥ 3. Returns conflicts with suggested compatible versions and reference URLs. v1 coverage is intentionally bounded — see notes[] in the response; matrices are not scraped at runtime and must be refreshed via the documented procedure in compat-matrices.json.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "springBoot": {
                    "type": "string",
                    "description": "Spring Boot version. When set, expands org.springframework.boot:spring-boot-dependencies and checks dependencies[] against managed versions; also enables javax→jakarta checks when ≥ 3.0.0.",
                },
                "android": {
                    "type": "object",
                    "additionalProperties": False,
                    "description": "Android / Kotlin toolchain versions to validate against the shipped AGP and KGP matrices.",
                    "properties": {
                        "agp": {"type": "string", "description": "Android Gradle Plugin version"},
                        "gradle": {"type": "string", "description": "Gradle version"},
                        "kotlin": {"type": "string", "description": "Kotlin Gradle plugin version"},
                        "jdk": {"type": "integer", "description": "JDK major version used to run the build"},
                    },
                },
                "dependencies": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Dependencies to check against the Spring Boot BOM and/or javax→jakarta map.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Version to compare against the Spring Boot BOM / javax→jakarta map. A dependency without a version is skipped by those checks."},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories for BOM fetch. Defaults to the current working directory."},
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "compatible": {"type": "boolean"},
                "conflicts": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "kind": {"type": "string"},
                            "requested": {"type": "object"},
                            "expected": {"type": ["object", "null"]},
                            "suggestion": {"type": "object"},
                            "reference": {"type": "string"},
                        },
                        "required": ["kind", "requested", "suggestion", "reference"],
                    },
                },
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["compatible", "conflicts", "notes"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_dependency_vulnerabilities",
        "description": "Check dependencies for known vulnerabilities using the OSV.dev database. Each dependency requires a pinned version — OSV lookups are version-specific and version-less coordinates are not queried. An empty vulnerabilities list only indicates no known advisory if that row has no capabilityUnavailable. A plugin marker with unknown implementationStatus is unverified. Invalid or incomplete OSV batches leave the affected coordinates unverified. OSV coverage is incomplete and reporting can lag disclosure. detailsUnavailable means the advisory ID is known but its details could not be loaded. safeUpgrade.version is an inferred boundary by default. Set verifySafeUpgrade to check publication and query OSV for the exact candidate. Only a checked candidate with no reported advisories can set fixesAllKnown to true. This is advisory, never a guarantee.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "verifySafeUpgrade": {
                    "type": "boolean",
                    "default": False,
                    "description": "Verify candidate publication and exact OSV IDs within the shared tool deadline.",
                },
                "dependencies": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Dependencies to check, each with a pinned version (required).",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Pinned version to check — required; OSV lookups are version-specific"},
                        },
                        "required": ["groupId", "artifactId", "version"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "relocatedTo": _GAV_SCHEMA,
                            "artifactId": {"type": "string"},
                            "version": {"type": "string"},
                            "vulnerabilities": {"type": "array", "items": _VULN_ITEM_SCHEMA},
                            "vulnerabilityCount": {"type": "integer"},
                            "implementationStatus": _IMPLEMENTATION_STATUS_SCHEMA,
                            "resolvedImplementation": _GAV_SCHEMA,
                            "safeUpgrade": _SAFE_UPGRADE_SCHEMA,
                            "capabilityUnavailable": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId", "version", "vulnerabilities", "vulnerabilityCount"],
                    },
                },
                "partial": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string"},
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_dependency_health",
        "description": "Get health signals for Maven dependencies: version info, GitHub activity, issue stats, license, and maintenance signals. Plugin marker versions stay on the marker. Health uses its resolvedImplementation or reports implementationStatus unknown. When the GitHub repository is known, also surfaces the OpenSSF Scorecard (overallScore + per-check name/score/reason) from deps.dev when one is on file — omitted (or flagged with capabilityUnavailable) when deps.dev has no scorecard for that repo, is offline, or is unreachable.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "description": "Dependencies to evaluate for maintenance/health signals.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Optional. When omitted, the newest bare stable version is evaluated."},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "observedAt": _OBSERVED_AT_SCHEMA,
                            "groupId": {"type": "string"},
                            "relocatedTo": _GAV_SCHEMA,
                            "artifactId": {"type": "string"},
                            "version": {"type": "string"},
                            "versionCount": {"type": "integer"},
                            "implementationStatus": _IMPLEMENTATION_STATUS_SCHEMA,
                            "resolvedImplementation": _OBSERVED_GAV_SCHEMA,
                            "capabilityUnavailable": {"type": "string"},
                            "healthError": {"type": "string"},
                            "repository": {"type": ["object", "null"]},
                            "scm": {"type": ["object", "null"]},
                            "github": {
                                "type": ["object", "null"],
                                "properties": {
                                    "stars": {"type": "integer"},
                                    "forks": {"type": "integer"},
                                    "openIssues": {"type": "integer"},
                                    "archived": {"type": "boolean"},
                                    "ownerType": {"type": "string"},
                                    "ownerPublicRepos": {"type": ["integer", "null"]},
                                    "ownerAccountCreatedAt": {"type": ["string", "null"]},
                                    "lastCommit": {"type": ["string", "null"]},
                                    "lastRelease": {"type": ["string", "null"]},
                                    "releaseCount": {"type": "integer"},
                                    "releaseCadenceDays": {"type": ["integer", "null"]},
                                    "license": {"type": ["string", "null"]},
                                    "createdAt": {"type": ["string", "null"]},
                                    "issues": {"type": ["object", "null"]},
                                },
                            },
                            "signals": {"type": "array", "items": {"type": "string"}},
                            "latestVersion": {"type": ["string", "null"]},
                            "stability": {"type": ["string", "null"]},
                            "lastPublishedToMaven": {"type": ["string", "null"]},
                            **_VERSION_PROVENANCE_PROPERTIES,
                            "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                            "published": _PUBLISHED_SCHEMA,
                            "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                            "warnings": _WARNINGS_SCHEMA,
                            "scorecard": {
                                "type": "object",
                                "properties": {
                                    "overallScore": {"type": "number"},
                                    "date": {"type": ["string", "null"]},
                                    "checks": {"type": "array"},
                                    "generatedBy": {"type": "string"},
                                },
                            },
                        },
                        "required": [
                            "groupId", "artifactId", "versionCount",
                            "repository", "scm", "github", "signals",
                        ],
                    },
                },
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_dependency_license",
        "description": "Resolve license intelligence for Maven dependencies: SPDX id, category (permissive / weak-copyleft / strong-copyleft / network-copyleft / proprietary / unknown), plain-English notes, and source (pom / github / spdx-normalized). Uses POM <licenses> plus optional GitHub license metadata; category mapping is a static lookup (no external license API).",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Dependencies to resolve license info for.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Optional. When omitted, the newest bare stable version is used."},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {"type": "array", "items": _LICENSE_RESULT_SCHEMA},
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "check_license_compliance",
        "description": "Aggregate SPDX licenses across the transitive closure of one or more Maven GAVs. The graph and each node's license come from the artifact POM. Flags risky/incompatible licenses against a projectLicense posture or an explicit disallow list (SPDX ids and/or categories). Verdicts: ok / review / violation. Missing license metadata degrades to review, never a false ok. Heuristic policy signal — not legal advice; see notes[].",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "maxItems": 20,
                    "description": "Root GAVs whose transitive graphs are scanned. Version is required. Capped at MAX_LICENSE_COMPLIANCE_ROOTS.",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Required — used to resolve the transitive graph for license aggregation."},
                        },
                        "required": ["groupId", "artifactId", "version"],
                    },
                },
                "projectLicense": {
                    "type": "string",
                    "description": "Optional project SPDX id or license name. A permissive posture (or omitted projectLicense) defaults to disallowing strong-copyleft, network-copyleft, and proprietary.",
                },
                "disallow": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional override: SPDX ids and/or category names to flag as violation. When set, replaces the default disallow set entirely.",
                },
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "policy": {"type": "object"},
                "summary": {
                    "type": "object",
                    "properties": {
                        "total": {"type": "integer"},
                        "byVerdict": {"type": "object"},
                        "byCategory": {"type": "object"},
                        "violationCount": {"type": "integer"},
                        "reviewCount": {"type": "integer"},
                    },
                    "required": ["total", "byVerdict", "byCategory", "violationCount", "reviewCount"],
                },
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "relocatedTo": _GAV_SCHEMA,
                            "artifactId": {"type": "string"},
                            "version": {"type": "string"},
                            "license": {"type": ["string", "null"]},
                            "licenses": {"type": "array"},
                            "category": {"type": "string"},
                            "viaTransitive": {"type": "boolean"},
                            "relation": {"type": "string"},
                            "verdict": {"type": "string"},
                            "reason": {"type": "string"},
                            "root": _OBSERVED_GAV_SCHEMA,
                            "source": {"type": "string"},
                            "error": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId", "version", "category", "verdict", "reason"],
                    },
                },
                "partial": {"type": "boolean"},
                "notes": {"type": "array", "items": {"type": "string"}},
                "errors": {"type": "array", "items": {"type": "object"}},
                "capabilityUnavailable": {"type": "string"},
            },
            "required": ["policy", "summary", "results", "partial", "notes"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "search_artifacts",
        "description": "Discover Maven coordinates in index order on Central, Nexus or Artifactory. indexLatest is an index hint. Read repository metadata before choosing a version. Check truncated and capabilityUnavailable before reporting a miss.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "query": {"type": "string", "description": "Keyword, field such as g:io.ktor, or groupId:artifactId[:version]. A coordinate lookup ignores the version."},
                "limit": {"type": "integer", "default": 10, "minimum": 1, "maximum": 100, "description": "Maximum number of results. Default 10. Accepts 1 to 100."},
                "repositoryType": {
                    "type": "string",
                    "enum": ["auto", "nexus", "artifactory", "central"],
                    "description": "Search backend. auto (default) uses Solr in public mode and detects Nexus/Artifactory in closed mode. Override with nexus, artifactory, or central. Also settable via MAVEN_MCP_REPOSITORY_TYPE.",
                },
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories / mirrors. Defaults to the current working directory."},
            },
            "required": ["query"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "indexLatest": {"type": "string"},
                            "versionCount": {"type": "integer"},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "truncated": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string", "enum": ["rate_limited", "blocked", "unreachable"]},
                "searchBackendUnavailable": {"type": "string"},
                "searchBackend": {"type": "string", "enum": ["central", "nexus", "artifactory"]},
            },
            "required": ["results", "truncated"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "audit_project_dependencies",
        "description": "Orchestrates a full dependency audit: scans project build files, returns candidate versions newer than each pin, and optionally queries OSV.dev for vulnerabilities of the pinned versions. Optional includeLicenses adds license categorization, summary, and newLicenseCategories (categories unique in the scanned set). Optional onlyIssues keeps findings and incomplete checks. Summary counts cover the full scan. Incomplete counts can overlap with findings. Disabled checks are listed separately. Findings without details keep their IDs and count toward summary.advisoriesWithoutDetails. Check implementationStatus for Gradle plugin markers. An unresolved marker stays unverified.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
                "includeVulnerabilities": {"type": "boolean", "description": "Include OSV vulnerability check (default true)"},
                "productionOnly": {"type": "boolean", "description": "Exclude test-scope dependencies (default true)"},
                "includeLicenses": {"type": "boolean", "description": "Include license intelligence (POM/GitHub resolve + category summary). Default false to avoid extra POM fetches."},
                "onlyIssues": {"type": "boolean", "description": "Return dependencies with findings or incomplete requested checks. Default false returns the full list. Both modes summarize the entire scan."},
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "buildSystem": {"type": "string"},
                "onlyIssues": {"type": "boolean"},
                "capabilityUnavailable": {"type": "string"},
                "dependencies": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "observedAt": _OBSERVED_AT_SCHEMA,
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "currentVersion": {"type": "string"},
                            "currentLine": {"type": "string"},
                            "currentStability": {"type": "string"},
                            "candidates": {"type": "array", "items": _CANDIDATE_SCHEMA},
                            "error": {"type": "string"},
                            "signals": {"type": "array", "items": {"type": "string"}},
                            "relocatedTo": _GAV_SCHEMA,
                            "effectiveVersion": {"type": "string"},
                            "managedBy": _MANAGED_BY_SCHEMA,
                            **_MAVEN_VARIANT_FIELDS,
                            "source": {"type": "object"},
                            "resolvedBy": {"type": "string"},
                            **_GRADLE_SOURCE_FIELDS,
                            "usages": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "module": {"type": ["string", "null"]},
                                        "configuration": {"type": "string"},
                                        "source": {"type": "object"},
                                        **_GRADLE_SOURCE_FIELDS,
                                    },
                                },
                            },
                            "module": {"type": ["string", "null"]},
                            "configuration": {"type": ["string", "null"]},
                            "published": _PUBLISHED_SCHEMA,
                            "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                            "warnings": _WARNINGS_SCHEMA,
                            "capabilityUnavailable": {"type": "string"},
                            "implementationStatus": _IMPLEMENTATION_STATUS_SCHEMA,
                            "resolvedImplementation": _GAV_SCHEMA,
                            "incompleteChecks": {
                                "type": "array",
                                "items": {"type": "string", "enum": ["versions", "vulnerabilities", "licenses"]},
                            },
                            "vulnerabilities": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "id": {"type": "string"},
                                        "severity": {"type": ["string", "null"]},
                                        "fixedVersion": {"type": ["string", "null"]},
                                        "malicious": {"type": "boolean"},
                                        "detailsUnavailable": _OSV_DETAILS_UNAVAILABLE_SCHEMA,
                                    },
                                    "required": ["id", "malicious"],
                                },
                            },
                        },
                        "required": [
                            "groupId", "artifactId", "source", "usages", "module", "configuration",
                        ],
                    },
                },
                "partial": {"type": "boolean"},
                "mavenIssues": _MAVEN_ISSUES_SCHEMA,
                "gradleErrors": {"type": "array", "items": {"type": "string"}},
                "notes": {"type": "array", "items": {"type": "string"}},
                "newLicenseCategories": {"type": "array", "items": {"type": "string"}},
                "licenses": {
                    "type": "object",
                    "properties": {
                        "summary": {
                            "type": "object",
                            "properties": {
                                "byCategory": {"type": "object", "additionalProperties": {"type": "integer"}},
                                "uniqueSpdxIds": {"type": "array", "items": {"type": "string"}},
                                "hasUnknown": {"type": "boolean"},
                                "hasProprietaryOrCopyleft": {"type": "boolean"},
                            },
                        },
                        "dependencies": {
                            "type": "array",
                            "items": {
                                **_OBSERVED_GAV_SCHEMA,
                                "properties": {
                                    **_OBSERVED_GAV_SCHEMA["properties"],
                                    **{field: _LICENSE_RESULT_SCHEMA["properties"][field]
                                       for field in ("spdxId", "name", "url", "source", "category", "notes")},
                                },
                            },
                        },
                    },
                },
                "summary": {
                    "type": "object",
                    "properties": {
                        "total": {"type": "integer"},
                        "upgradeable": {"type": "integer"},
                        "vulnerable": {"type": "integer"},
                        "advisoriesWithoutDetails": {"type": "integer", "description": "Reported findings missing details, counted per dependency."},
                        "incomplete": {"type": "integer", "description": "Rows with one or more incomplete requested checks."},
                        "incompleteChecks": {"type": "integer", "description": "Total number of incomplete checks across all rows."},
                        "disabledChecks": {
                            "type": "array",
                            "items": {"type": "string", "enum": ["vulnerabilities", "licenses"]},
                        },
                        "withIssues": {"type": "integer", "description": "Rows with findings or incomplete checks, counted once."},
                        "clean": {"type": "integer", "description": "Rows with no findings and complete requested checks."},
                    },
                    "required": ["total", "upgradeable", "vulnerable", "incomplete", "incompleteChecks", "disabledChecks", "advisoriesWithoutDetails"],
                },
            },
            "required": ["buildSystem", "dependencies", "summary"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "catalog_entry",
        "description": "Generate or validate Gradle version-catalog (libs.versions.toml) entries. mode=generate builds a rule-correct [versions]/[libraries]/[plugins] snippet with kebab alias + libs/alias(libs.plugins.*) accessor; mode=validate flags reserved aliases, invalid first subgroups, undefined version.ref, accessor clashes, id(libs.plugins.*) misuse, and libs usage inside subprojects/buildscript. Returns a minimal diff suggestion, not a full file rewrite.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "mode": {
                    "type": "string",
                    "enum": ["generate", "validate"],
                    "description": "generate a catalog entry from a coordinate, or validate catalog TOML (+ optional build script text).",
                },
                "coordinate": {
                    "type": "object",
                    "additionalProperties": False,
                    "description": "Required for generate. Maven GAV or plugin marker coordinate.",
                    "properties": {
                        "groupId": {"type": "string", "description": "Maven group ID"},
                        "artifactId": {"type": "string", "description": "Maven artifact ID"},
                        "version": {"type": "string", "description": "Optional; when omitted, generates a version-less accessor (no [versions] pin)."},
                    },
                    "required": ["groupId", "artifactId"],
                },
                "kind": {
                    "type": "string",
                    "enum": ["library", "plugin"],
                    "description": "Entry kind for generate. Default: library.",
                },
                "alias": {
                    "type": "string",
                    "description": "Optional preferred alias for generate; sanitized if it violates catalog rules.",
                },
                "catalogToml": {
                    "type": "string",
                    "description": "Existing libs.versions.toml content. Used by validate; for generate, avoids alias clashes and enables version-only bump suggestions.",
                },
                "buildContent": {
                    "type": "string",
                    "description": "Optional build script text for validate — detects id(libs.plugins.*) misuse and libs accessors inside subprojects/buildscript.",
                },
                "catalogPath": {
                    "type": "string",
                    "description": "Optional path of the catalog file for validate path-convention checks (default gradle/libs.versions.toml).",
                },
                "catalogName": {
                    "type": "string",
                    "description": "Catalog accessor prefix for generate (default libs).",
                },
                "projectPath": {
                    "type": "string",
                    "description": "Optional project root. In validate mode, reads gradle/libs.versions.toml when catalogToml is omitted.",
                },
            },
            "required": ["mode"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "alias": {"type": "string"},
                "accessor": {"type": "string"},
                "entry": {"type": "object"},
                "suggestedDiff": {"type": "string"},
                "violations": {"type": "array", "items": {"type": "object"}},
                "catalogPath": {"type": "string"},
                "notes": {"type": "array", "items": {"type": "string"}},
            },
            "required": ["violations"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": False},
    },
    {
        "name": "verify_coordinates",
        "description": "Verify whether Maven coordinates exist (tri-state: exists / absent / unknown) and, for absent ones, suggest the closest real coordinates. Detects hallucinated / slopsquat-shaped names an LLM may invent. Existence is NOT a safety guarantee: a published typosquat reports exists and is not flagged. Suggestions are candidates to verify, not endorsements.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "dependencies": {
                    "type": "array",
                    "maxItems": 100,
                    "description": "Coordinates to verify for existence; version is optional per item (see items.version).",
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "version": {"type": "string", "description": "Optional. When given, gavExists reports whether this exact version exists."},
                        },
                        "required": ["groupId", "artifactId"],
                    },
                },
                "suggestLimit": {"type": "integer", "default": 3, "minimum": 0, "maximum": 10, "description": "Maximum did-you-mean suggestions per absent coordinate. Default 3, capped at 10."},
                "projectPath": {"type": "string", "description": "Project root used to resolve declared repositories. Defaults to the current working directory."},
            },
            "required": ["dependencies"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "version": {"type": "string"},
                            "existenceStatus": _EXISTENCE_SCHEMA,
                            **_VERSION_PROVENANCE_PROPERTIES,
                            "resolvedFrom": _RESOLVED_FROM_SCHEMA,
                            "published": _PUBLISHED_SCHEMA,
                            "repositoryErrors": {"type": "array", "items": _REPOSITORY_ERROR_SCHEMA},
                            "warnings": _WARNINGS_SCHEMA,
                            "gaExists": {"type": "boolean"},
                            "gavExists": {"type": "boolean"},
                            "stability": {"type": "string"},
                            "repository": {"type": "string"},
                            "likelyHallucination": {"type": "boolean"},
                            "suggestions": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "groupId": {"type": "string"},
                                        "artifactId": {"type": "string"},
                                        "score": {"type": "number"},
                                        "versionCount": {"type": "integer"},
                                    },
                                },
                            },
                            "typosquatRisk": {
                                "type": "object",
                                "properties": {
                                    "signal": {"type": "boolean"},
                                    "reasons": {"type": "array", "items": {"type": "string"}},
                                    "versionCount": {"type": "integer"},
                                    "popularMatch": {
                                        "type": "object",
                                        "properties": {
                                            "groupId": {"type": "string"},
                                            "artifactId": {"type": "string"},
                                            "versionCount": {"type": "integer"},
                                        },
                                    },
                                },
                            },
                            "error": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId", "existenceStatus", "gaExists", "likelyHallucination"],
                    },
                },
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_eol_status",
        "description": "Check end-of-life / support status for JDK, Kotlin, Gradle, and/or Spring Boot via endoflife.date. Provide one or more of kotlin/gradle/springBoot (a version string) and/or jdk ({vendor, version}) — at least one is required. endoflife.date has no generic \"java\" product: JDK end-of-life is vendor-specific (e.g. eclipse-temurin, amazon-corretto, oracle-jdk, redhat-build-of-openjdk), so jdk always requires an explicit vendor. Each requested version is matched to its endoflife.date release cycle (cycle granularity varies by product — Gradle/JDK vendors cycle by major version, Kotlin/Spring Boot by major.minor) and reports isEol/eolDate/isMaintained/isLts/latestInCycle for that cycle. A version with no matching cycle, or a product/vendor unknown to endoflife.date, surfaces a clear per-item error rather than failing the whole call.",
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "kotlin": {"type": "string", "description": "Kotlin version to check, e.g. \"2.4.10\""},
                "gradle": {"type": "string", "description": "Gradle version to check, e.g. \"8.14.5\""},
                "springBoot": {"type": "string", "description": "Spring Boot version to check, e.g. \"3.5.16\""},
                "jdk": {
                    "type": "object",
                    "additionalProperties": False,
                    "description": "JDK version to check. endoflife.date has no generic \"java\" product — vendor is required.",
                    "properties": {
                        "vendor": {"type": "string", "description": "endoflife.date JDK product slug, e.g. \"eclipse-temurin\", \"amazon-corretto\", \"oracle-jdk\", \"redhat-build-of-openjdk\""},
                        "version": {"type": "string", "description": "JDK version to check, e.g. \"21.0.11\""},
                    },
                    "required": ["vendor", "version"],
                },
            },
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "observedAt": _OBSERVED_AT_SCHEMA,
                            "product": {"type": "string"},
                            "requestedVersion": {"type": "string"},
                            "cycle": {"type": "string"},
                            "isEol": {"type": "boolean"},
                            "eolDate": {"type": ["string", "null"]},
                            "isMaintained": {"type": "boolean"},
                            "isLts": {"type": "boolean"},
                            "latestInCycle": {"type": ["string", "null"]},
                            "error": {"type": "string"},
                            "capabilityUnavailable": {"type": "string"},
                        },
                        "required": ["product", "requestedVersion"],
                    },
                },
                "capabilityUnavailable": {"type": "string"},
            },
            "required": ["results"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "compare_upgrade_closure",
        "description": (
            "Compare a direct upgrade's closure before and after the candidate "
            "version. graphSource defaults to auto: Gradle when the project has a "
            "Gradle build and gradlew (two sequential resolves, up to 20 "
            "substitutions); otherwise one POM graph for exactly one upgrade. "
            "Gradle does not fall back to the POM graph after a failure. The POM "
            "graph is an isolated published-POM walk, not a project resolve. "
            "Plugin markers always use separate implementation POM graphs. "
            "Unresolved marker pins leave that upgrade unknown. "
            "advisory is not a safety verdict; none and unknown do not mean the "
            "coordinate is safe."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "upgrades": {
                    "type": "array",
                    "maxItems": MAX_UPGRADE_SUBSTITUTIONS,
                    "description": (
                        "Coordinates to preview. Gradle accepts up to 20. The POM graph "
                        "accepts exactly one. More than 20 is rejected, not truncated."
                    ),
                    "items": {
                        "type": "object",
                        "additionalProperties": False,
                        "properties": {
                            "groupId": {"type": "string", "description": "Maven group ID"},
                            "artifactId": {"type": "string", "description": "Maven artifact ID"},
                            "fromVersion": {"type": "string", "description": "Version selected before the upgrade"},
                            "toVersion": {"type": "string", "description": "Candidate version"},
                        },
                        "required": ["groupId", "artifactId", "fromVersion", "toVersion"],
                    },
                },
                "projectPath": {
                    "type": "string",
                    "description": (
                        "Project root used to choose and run Gradle. "
                        "Defaults to the current working directory."
                    ),
                },
                "graphSource": {
                    "type": "string",
                    "enum": ["auto", "gradle", "pom"],
                    "description": (
                        "auto (default) uses Gradle when gradlew exists, otherwise "
                        "the POM graph. gradle never falls back to the POM graph. "
                        "pom rejects more than one upgrade."
                    ),
                },
                "substitution": {
                    "type": "string",
                    "enum": ["exact", "module"],
                    "description": (
                        "Gradle only, default exact. exact rewrites fromVersion and "
                        "versionless requests. module rewrites every request for that "
                        "coordinate. Ignored on the POM graph. exact is not retried as module."
                    ),
                },
                "includeLicenses": {
                    "type": "boolean",
                    "description": "License the changed coordinates. Default true. Targets are not licensed.",
                },
                "projectLicense": {
                    "type": "string",
                    "description": "SPDX id or name. Same posture rules as check_license_compliance.",
                },
                "disallow": {
                    "type": "array",
                    "description": "SPDX ids and/or category names. Replaces the default disallow set.",
                    "items": {"type": "string"},
                },
            },
            "required": ["upgrades"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocations": _RELOCATIONS_SCHEMA,
                "graphSource": {"type": "string", "enum": ["gradle", "pom"]},
                "advisory": {
                    "type": "string",
                    "enum": ["stop", "review", "info", "none", "unknown"],
                },
                "partial": {"type": "boolean"},
                "diffReliable": {"type": "boolean"},
                "upgrades": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "fromVersion": {"type": "string"},
                            "toVersion": {"type": "string"},
                            "graphSource": {"type": "string"},
                            "fromResolvedImplementation": _GAV_SCHEMA,
                            "resolvedImplementation": _GAV_SCHEMA,
                            "implementationStatus": _IMPLEMENTATION_STATUS_SCHEMA,
                            "capabilityUnavailable": {"type": "string"},
                            "error": {"type": "string"},
                        },
                        "required": ["groupId", "artifactId", "fromVersion", "toVersion"],
                    },
                },
                "summary": {
                    "type": "object",
                    "properties": {
                        "added": {"type": "integer"},
                        "changed": {"type": "integer"},
                        "removed": {"type": "integer"},
                        "unchanged": {"type": "integer"},
                    },
                    "required": ["added", "changed", "removed", "unchanged"],
                },
                "dependencies": {
                    "type": "object",
                    "properties": {
                        "added": {"type": "array", "items": {"type": "object"}},
                        "changed": {"type": "array", "items": {"type": "object"}},
                        "removed": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["added", "changed", "removed"],
                },
                "vulnerabilities": {
                    "type": "object",
                    "properties": {
                        "introduced": {"type": "array", "items": {"type": "object"}},
                        "remaining": {"type": "array", "items": {"type": "object"}},
                        "fixed": {"type": "array", "items": {"type": "object"}},
                        "uncompared": {"type": "array", "items": {"type": "object"}},
                    },
                    "required": ["introduced", "remaining", "fixed", "uncompared"],
                },
                "targets": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "fromVersion": {"type": "string"},
                            "toVersion": {"type": "string"},
                            "graphSource": {"type": "string"},
                            "fromResolvedImplementation": _GAV_SCHEMA,
                            "resolvedImplementation": _GAV_SCHEMA,
                            "implementationStatus": _IMPLEMENTATION_STATUS_SCHEMA,
                            "error": {"type": "string"},
                            "selectedVersions": {"type": "array", "items": {"type": "string"}},
                            "landed": {"type": "boolean"},
                            "substitutionMatched": {"type": "integer"},
                            "rewroteVersionless": {"type": "boolean"},
                            "targetPresent": {"type": "boolean"},
                            "vulnerabilities": {"type": "array", "items": {"type": "object"}},
                            "vulnerabilityDelta": {"type": "array", "items": {"type": "object"}},
                            "capabilityUnavailable": {"type": "string"},
                            "safeUpgrade": _SAFE_UPGRADE_SCHEMA,
                        },
                        "required": ["groupId", "artifactId", "fromVersion", "toVersion"],
                    },
                },
                "notes": {"type": "array", "items": {"type": "string"}},
                "license": {"type": "object"},
                "capabilityUnavailable": {"type": "string"},
                "error": {"type": "string"},
                "fixesIncomplete": {"type": "boolean"},
                "dependenciesTruncated": {"type": "boolean"},
                "truncated": {"type": "boolean"},
                "inputTruncated": {"type": "boolean"},
                "requests": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "groupId": {"type": "string"},
                            "artifactId": {"type": "string"},
                            "requestedVersion": {"type": "string"},
                            "rewritten": {"type": "integer"},
                        },
                    },
                },
            },
            "required": [
                "graphSource", "advisory", "partial", "diffReliable", "upgrades",
                "summary", "dependencies", "vulnerabilities", "targets", "notes",
            ],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
    {
        "name": "get_aar_sdk_requirements",
        "description": (
            "Read minCompileSdk and android:minSdkVersion from a candidate AAR "
            "without downloading the whole archive. Sets requiresCompileSdk or "
            "requiresMinSdk only when that AAR value is a parsed integer strictly "
            "above the project's literal compileSdk or minSdk on an application "
            "module (com.android.application). Omits a floor when packaging is not "
            "aar, the entry is missing, the project SDK is not a literal, or the "
            "bounded range read cannot be completed. Does not edit the project."
        ),
        "inputSchema": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "groupId": {"type": "string", "description": "Maven group ID"},
                "artifactId": {"type": "string", "description": "Maven artifact ID"},
                "version": {
                    "type": "string",
                    "description": "Candidate pin the user confirmed, not the current version",
                },
                "projectPath": {
                    "type": "string",
                    "description": "Project root. Defaults to the current working directory.",
                },
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "outputSchema": {
            "type": "object",
            "properties": {
                "observedAt": _OBSERVED_AT_SCHEMA,
                "relocatedTo": _GAV_SCHEMA,
                "groupId": {"type": "string"},
                "artifactId": {"type": "string"},
                "version": {"type": "string"},
                "requiresCompileSdk": {"type": "integer"},
                "requiresMinSdk": {"type": "integer"},
                "projectCompileSdk": {"type": "integer"},
                "projectMinSdk": {"type": "integer"},
                "note": {"type": "string"},
            },
            "required": ["groupId", "artifactId", "version"],
        },
        "annotations": {"readOnlyHint": True, "openWorldHint": True},
    },
]

TOOL_HANDLERS = {
    "get_latest_version": handle_get_latest_version,
    "check_version_exists": handle_check_version_exists,
    "check_multiple_dependencies": handle_check_multiple_dependencies,
    "compare_dependency_versions": handle_compare_dependency_versions,
    "get_dependency_changes": handle_get_dependency_changes,
    "scan_project_dependencies": handle_scan_project_dependencies,
    "expand_bom": handle_expand_bom,
    "get_transitive_graph": handle_get_transitive_graph,
    "get_vulnerability_paths": handle_get_vulnerability_paths,
    "detect_dependency_conflicts": handle_detect_dependency_conflicts,
    "check_version_compatibility": handle_check_version_compatibility,
    "get_dependency_vulnerabilities": handle_get_dependency_vulnerabilities,
    "get_dependency_health": handle_get_dependency_health,
    "get_dependency_license": handle_get_dependency_license,
    "check_license_compliance": handle_check_license_compliance,
    "search_artifacts": handle_search_artifacts,
    "audit_project_dependencies": handle_audit_project_dependencies,
    "catalog_entry": handle_catalog_entry,
    "verify_coordinates": handle_verify_coordinates,
    "get_eol_status": handle_get_eol_status,
    "compare_upgrade_closure": handle_compare_upgrade_closure,
    "get_aar_sdk_requirements": handle_get_aar_sdk_requirements,
}

# Validate against the same schemas we publish through tools/list.
TOOL_SCHEMAS = {t["name"]: t["inputSchema"] for t in TOOLS}

# Tool names that declared an outputSchema (#398) — derived from TOOLS so the
# two can never drift: a tool gets structuredContent in _handle_tools_call's
# success path if and only if it appears here.
TOOLS_WITH_OUTPUT_SCHEMA = {t["name"] for t in TOOLS if "outputSchema" in t}


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 dispatcher
# ---------------------------------------------------------------------------

def _write_response(response: Any) -> None:
    sys.stdout.write(json.dumps(response) + "\n")
    sys.stdout.flush()


def _handle_initialize(msg_id: Any, params: Dict) -> Dict:
    # Version negotiation (#398): echo back the client's requested version when
    # we're willing to speak it, otherwise fall back to our own latest -- see
    # MCP_SUPPORTED_PROTOCOL_VERSIONS above for why this isn't just a hardcoded
    # constant. `protocolVersion` is a plain string field on `params`; a missing
    # or non-string value simply misses the `in` check below and falls through
    # to the latest, same as an unrecognized version.
    requested = params.get("protocolVersion")
    negotiated = (
        requested if requested in MCP_SUPPORTED_PROTOCOL_VERSIONS else MCP_LATEST_PROTOCOL_VERSION
    )
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {
            "protocolVersion": negotiated,
            "capabilities": {"tools": {}},
            "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
        },
    }


def _handle_tools_list(msg_id: Any, params: Dict) -> Dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": {"tools": TOOLS},
    }


def _input_error(value: Any, schema: Dict, path: str = "") -> Optional[str]:
    """Return the first violation of the JSON Schema subset used by TOOLS.

    Recursion follows the trusted schema. Unknown fields and mismatched types
    stop here, without traversing arbitrary client data or echoing its values.
    """
    kind = schema["type"]
    field = path or "arguments"
    if kind == "object":
        if not isinstance(value, dict):
            return f"{field} must be an object"
        prefix = path + "." if path else ""
        properties = schema["properties"]
        for key in schema.get("required", ()):
            if key not in value:
                return f"missing required field {prefix}{key}"
        for key, child in value.items():
            if key not in properties:
                if schema.get("additionalProperties") is False:
                    return f"unexpected field {prefix}{key}"
                continue
            error = _input_error(child, properties[key], prefix + key)
            if error:
                return error
    elif kind == "array":
        if not isinstance(value, list):
            return f"{field} must be an array"
        if "maxItems" in schema and len(value) > schema["maxItems"]:
            return f"{field} must have at most {schema['maxItems']} items"
        for index, item in enumerate(value):
            error = _input_error(item, schema["items"], f"{path}[{index}]")
            if error:
                return error
    elif kind == "string":
        if not isinstance(value, str):
            return f"{field} must be a string"
        if len(value) < schema.get("minLength", 0):
            return f"{field} is too short (minimum length {schema['minLength']})"
    elif kind == "boolean":
        if not isinstance(value, bool):
            return f"{field} must be a boolean"
    elif kind == "integer":
        # JSON Schema treats 1.0 as integral. Python also treats True as 1.
        if not (type(value) is int or (isinstance(value, float) and value.is_integer())):
            return f"{field} must be an integer"
        if "minimum" in schema and value < schema["minimum"]:
            return f"{field} must be at least {schema['minimum']}"
        if "maximum" in schema and value > schema["maximum"]:
            return f"{field} must be at most {schema['maximum']}"
    if "enum" in schema and value not in schema["enum"]:
        return f"{field} must be one of {', '.join(schema['enum'])}"
    return None


def _invalid_params(msg_id: Any, reason: str) -> Dict:
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32602, "message": f"Invalid params: {reason}"},
    }


def _handle_tools_call(msg_id: Any, params: Dict) -> Dict:
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name:
        return _invalid_params(msg_id, "name must be a non-empty string")
    arguments = params.get("arguments", {})
    handler = TOOL_HANDLERS.get(tool_name)
    if not handler:
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Unknown tool: {tool_name}"},
        }
    # Validate before dispatch. A KeyError raised inside the handler is still
    # a tool execution error, even if its key happens to be an argument name.
    error = _input_error(arguments, TOOL_SCHEMAS[tool_name])
    if error:
        return _invalid_params(msg_id, error)
    try:
        result = handler(arguments)
    except Exception as e:
        # MCP spec: a TOOL execution failure (handler raised while doing its
        # job — resolution failure, ValueError, network error, an internal
        # KeyError unrelated to the arguments the client sent, etc.) is
        # reported as a successful response with isError:true, not a
        # JSON-RPC protocol error, so the model can see it and self-correct
        # (#397). No structuredContent on this path — outputSchema describes
        # the tool's SUCCESS shape only; an error result has nothing typed to
        # offer, and the content[] text already carries the error message.
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "result": {
                "content": [{"type": "text", "text": str(e)}],
                "isError": True,
            },
        }
    call_result: Dict[str, Any] = {"content": [{"type": "text", "text": json.dumps(result)}]}
    # structuredContent (#398): only for tools that declared an outputSchema,
    # and only ever the EXACT SAME object serialized above into content[] —
    # never a separately-built dict — so the two can never drift apart, and a
    # tool without a declared outputSchema is never given one implicitly.
    if tool_name in TOOLS_WITH_OUTPUT_SCHEMA and isinstance(result, dict):
        call_result["structuredContent"] = result
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "result": call_result,
    }


def _handle_ping(msg_id: Any, params: Dict) -> Dict:
    return {"jsonrpc": "2.0", "id": msg_id, "result": {}}


def _dispatch_message(msg: Any) -> Optional[Dict]:
    """Dispatch one JSON-RPC message; return the response object, or None.

    None means "no response" (a notification). A non-dict message (string,
    number, boolean, null, or an array) gets a -32600 Invalid Request response
    instead of crashing the server (#343). A top-level JSON-RPC batch (array)
    falls into this same branch deliberately (#398): the target MCP protocol
    revision removed batching support entirely, so there is no separate batch
    dispatcher any more — an array is simply an invalid top-level message,
    like any other non-object one.
    """
    if not isinstance(msg, dict):
        return {
            "jsonrpc": "2.0",
            "id": None,
            "error": {"code": -32600, "message": "Invalid Request: expected a JSON object"},
        }

    method = msg.get("method", "")
    msg_id = msg.get("id")  # None for notifications
    params = msg.get("params", {})

    # Notifications — no response
    if msg_id is None:
        return None

    if not isinstance(params, dict):
        return _invalid_params(msg_id, "params must be an object")

    if method == "initialize":
        return _handle_initialize(msg_id, params)
    if method == "tools/list":
        return _handle_tools_list(msg_id, params)
    if method == "tools/call":
        return _handle_tools_call(msg_id, params)
    if method == "ping":
        return _handle_ping(msg_id, params)
    return {
        "jsonrpc": "2.0",
        "id": msg_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def dispatch(msg: Any) -> None:
    response = _dispatch_message(msg)
    if response is not None:
        _write_response(response)


# ---------------------------------------------------------------------------
# Streamable HTTP transport (stateless; MCP spec 2025-03-26 compatible)
# ---------------------------------------------------------------------------

HTTP_TRANSPORT_DEFAULT_HOST = "127.0.0.1"
HTTP_TRANSPORT_DEFAULT_PORT = 8765
HTTP_TRANSPORT_PATH = "/mcp"

# Origin-header hostnames treated as local (DNS-rebinding hardening); urlsplit
# lowercases and strips IPv6 brackets before the comparison below.
_HTTP_LOCAL_ORIGIN_HOSTS = ("localhost", "127.0.0.1", "::1")


def _http_port_from_env() -> int:
    """``MAVEN_MCP_HTTP_PORT`` — override for the HTTP transport listen port.
    Read fresh on every call (not memoized) so tests can override via
    ``unittest.mock.patch.dict``. Missing, non-integer, or out-of-range values
    fall back to ``HTTP_TRANSPORT_DEFAULT_PORT`` with a warning rather than
    raising — a malformed override must degrade, not prevent startup."""
    raw = (os.environ.get("MAVEN_MCP_HTTP_PORT") or "").strip()
    if not raw:
        return HTTP_TRANSPORT_DEFAULT_PORT
    try:
        value = int(raw)
    except ValueError:
        value = -1
    if not 0 < value < 65536:
        _logger.warning(
            "Ignoring invalid MAVEN_MCP_HTTP_PORT %r; using default port %d",
            raw,
            HTTP_TRANSPORT_DEFAULT_PORT,
        )
        return HTTP_TRANSPORT_DEFAULT_PORT
    return value


def _http_origin_allowed(origin: str) -> bool:
    """True when an Origin header value denotes a loopback host. A value that
    does not parse to a hostname at all is not allowed."""
    try:
        hostname = urllib.parse.urlsplit(origin).hostname
    except ValueError:
        return False
    return hostname is not None and hostname.lower() in _HTTP_LOCAL_ORIGIN_HOSTS


def _is_loopback_host(host: str) -> bool:
    """True for localhost / 127.0.0.1 / ::1 — used only to decide whether the
    no-authentication bind warning fires, not to restrict anything."""
    stripped = host.strip("[]").lower()
    if stripped == "localhost":
        return True
    try:
        return ipaddress.ip_address(stripped).is_loopback
    except ValueError:
        return False


class _MCPHTTPRequestHandler(http.server.BaseHTTPRequestHandler):
    """One JSON-RPC message per POST; no sessions, no SSE streams."""

    def log_message(self, format: str, *args: Any) -> None:
        # Route the per-request access log through the module logger at DEBUG
        # (dropped at the default WARNING level) instead of stderr directly.
        _logger.debug("http transport: " + format, *args)

    def _send_json(self, status: int, payload: Dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_empty(self, status: int, extra_headers: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _reject_method(self) -> None:
        self._send_empty(405, {"Allow": "POST"})

    # Stateless JSON responses only — the streamable-HTTP spec's GET (SSE
    # stream) and DELETE (session teardown) verbs are not implemented.
    def do_GET(self) -> None:
        self._reject_method()

    def do_HEAD(self) -> None:
        self._reject_method()

    def do_DELETE(self) -> None:
        self._reject_method()

    def do_PUT(self) -> None:
        self._reject_method()

    def do_PATCH(self) -> None:
        self._reject_method()

    def do_OPTIONS(self) -> None:
        self._reject_method()

    def do_POST(self) -> None:
        if self.path != HTTP_TRANSPORT_PATH:
            self._send_empty(404)
            return
        origin = self.headers.get("Origin")
        if origin is not None and not _http_origin_allowed(origin):
            self._send_empty(403)
            return
        length_raw = self.headers.get("Content-Length")
        try:
            length = int(length_raw) if length_raw is not None else -1
        except ValueError:
            length = -1
        if length < 0:
            self._send_empty(400)
            return
        try:
            body = self.rfile.read(length)
        except OSError:
            self._send_empty(400)
            return
        try:
            msg = json.loads(body)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_json(400, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": "Parse error: body is not valid JSON"},
            })
            return
        if isinstance(msg, list):
            # JSON-RPC batching was removed from the target MCP protocol
            # revision (#398) — a top-level array is an Invalid Request, not a
            # batch (mirrors _dispatch_message's non-dict branch).
            self._send_json(400, {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request: expected a JSON object"},
            })
            return
        try:
            response = _dispatch_message(msg)
        except Exception as e:
            self._send_json(500, {
                "jsonrpc": "2.0",
                "id": msg.get("id") if isinstance(msg, dict) else None,
                "error": {"code": -32603, "message": f"Internal error: {e}"},
            })
            return
        if response is None:
            # Notification — accepted, no response body.
            self._send_empty(202)
            return
        self._send_json(200, response)


def _make_http_server(host: str, port: int) -> http.server.ThreadingHTTPServer:
    """Build the HTTP transport server bound to (host, port). Pass port 0 for
    an ephemeral port (tests); the bound port is readable via ``server_port``.
    Handler threads call ``_dispatch_message`` directly — handlers are already
    thread-tolerant, so no extra locking lives here."""
    httpd = http.server.ThreadingHTTPServer((host, port), _MCPHTTPRequestHandler)
    httpd.daemon_threads = True
    return httpd


def run_http_server(host: str, port: int) -> None:
    """Serve the HTTP transport on (host, port) until interrupted."""
    if not _is_loopback_host(host):
        _logger.warning(
            "maven-mcp HTTP transport has no authentication; binding to "
            "non-loopback host %r is intended for trusted networks only",
            host,
        )
    httpd = _make_http_server(host, port)
    _logger.info(
        "maven-mcp HTTP transport listening on http://%s:%d%s",
        host, httpd.server_port, HTTP_TRANSPORT_PATH,
    )
    try:
        httpd.serve_forever()
    finally:
        httpd.server_close()


def main() -> None:
    transport = (os.environ.get("MAVEN_MCP_TRANSPORT") or "stdio").strip().lower()
    if transport == "http":
        host = (os.environ.get("MAVEN_MCP_HTTP_HOST") or "").strip() or HTTP_TRANSPORT_DEFAULT_HOST
        run_http_server(host, _http_port_from_env())
        return
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError as e:
            _write_response({
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32700, "message": f"Parse error: {e}"},
            })
            continue
        try:
            dispatch(msg)
        except Exception as e:
            msg_id = msg.get("id") if isinstance(msg, dict) else None
            if msg_id is not None:
                _write_response({
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32603, "message": f"Internal error: {e}"},
                })


if __name__ == "__main__":
    main()
