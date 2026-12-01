#!/usr/bin/env python3
"""Zero-dependency TLS 1.3 Firefox-burst, Keep-Alive, ETag/304, and 429 verifier.

Diagnoses and guards against PR_CONNECT_RESET_ERROR regressions caused by
Connection: close bursts or pre-TLS connection/rate drops.
Uses Python 3 standard library only (0 external packages).
"""

import argparse
import concurrent.futures
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
from typing import Dict, List, Optional, Tuple


FIREFOX_UA = (
    "Mozilla/5.0 (X11; Linux x86_64; rv:128.0) Gecko/20100101 Firefox/128.0"
)
MAX_HEADER_BYTES = 65536
LAWFUL_STATUSES = {200, 304, 429}


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def default_binary_path() -> Path:
    return repo_root() / "target" / "release" / "zero-proxy"


def build_tls_context(
    ca_file: Optional[str] = None,
    insecure: bool = False,
    require_tls13: bool = True,
) -> ssl.SSLContext:
    if insecure:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif ca_file:
        ctx = ssl.create_default_context(cafile=ca_file)
    else:
        ctx = ssl.create_default_context()
    if require_tls13:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    else:
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


def _read_exact(sock: ssl.SSLSocket, buf: bytearray, n: int) -> bytes:
    while len(buf) < n:
        chunk = sock.recv(max(4096, n - len(buf)))
        if not chunk:
            raise EOFError("unexpected EOF while reading HTTP body")
        buf.extend(chunk)
    out = bytes(buf[:n])
    del buf[:n]
    return out


def _read_line(sock: ssl.SSLSocket, buf: bytearray) -> bytes:
    while True:
        idx = buf.find(b"\r\n")
        if idx != -1:
            line = bytes(buf[:idx])
            del buf[: idx + 2]
            return line
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError("unexpected EOF while reading chunk line")
        buf.extend(chunk)
        if len(buf) > MAX_HEADER_BYTES:
            raise ValueError("HTTP chunk line exceeded buffer limit")


def _read_chunked_body(sock: ssl.SSLSocket, buf: bytearray) -> bytes:
    parts: List[bytes] = []
    while True:
        size_line = _read_line(sock, buf)
        size_token = size_line.split(b";", 1)[0].strip()
        chunk_len = int(size_token, 16)
        if chunk_len == 0:
            while True:
                trailer = _read_line(sock, buf)
                if trailer == b"":
                    break
            break
        parts.append(_read_exact(sock, buf, chunk_len))
        crlf = _read_exact(sock, buf, 2)
        if crlf != b"\r\n":
            raise ValueError("malformed chunk terminator")
    return b"".join(parts)


def send_and_read_http(
    sock: ssl.SSLSocket,
    buf: bytearray,
    method: str,
    path: str,
    host_header: str,
    connection: str = "keep-alive",
    extra_headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, str, Dict[str, List[str]], bytes]:
    lines = [
        f"{method} {path} HTTP/1.1",
        f"Host: {host_header}",
        f"User-Agent: {FIREFOX_UA}",
        f"Accept: text/html,application/xhtml+xml,*/*;q=0.8",
        f"Connection: {connection}",
    ]
    if extra_headers:
        for k, v in extra_headers.items():
            lines.append(f"{k}: {v}")
    raw_req = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    sock.sendall(raw_req)

    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(8192)
        if not chunk:
            if not buf:
                raise EOFError("connection closed before HTTP response headers")
            raise EOFError("truncated HTTP response headers")
        buf.extend(chunk)
        if len(buf) > MAX_HEADER_BYTES:
            raise ValueError("HTTP response headers exceeded limit")

    sep = buf.index(b"\r\n\r\n")
    head_bytes = bytes(buf[:sep])
    del buf[: sep + 4]

    head_lines = head_bytes.decode("iso-8859-1", errors="replace").split("\r\n")
    status_line = head_lines[0]
    m = re.match(r"^HTTP/\d\.\d\s+(\d{3})(?:\s+(.*))?$", status_line)
    if not m:
        raise ValueError(f"invalid HTTP status line: {status_line!r}")
    status_code = int(m.group(1))
    reason = (m.group(2) or "").strip()

    headers: Dict[str, List[str]] = {}
    for line in head_lines[1:]:
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        headers.setdefault(k.strip().lower(), []).append(v.strip())

    te_vals = [v.lower() for v in headers.get("transfer-encoding", [])]
    is_chunked = any("chunked" in v for v in te_vals)
    cl_vals = headers.get("content-length", [])

    if method.upper() == "HEAD" or status_code in (204, 304) or (100 <= status_code < 200):
        body = b""
    elif is_chunked:
        body = _read_chunked_body(sock, buf)
    elif cl_vals:
        content_len = int(cl_vals[0])
        body = _read_exact(sock, buf, content_len) if content_len > 0 else b""
    else:
        chunks = [bytes(buf)]
        buf.clear()
        while True:
            try:
                chunk = sock.recv(16384)
            except ssl.SSLZeroReturnError:
                break
            if not chunk:
                break
            chunks.append(chunk)
        body = b"".join(chunks)

    return status_code, reason, headers, body


def validate_lawful_response(
    status: int,
    headers: Dict[str, List[str]],
    require_hsts: bool,
) -> Optional[str]:
    if status not in LAWFUL_STATUSES:
        return f"unexpected HTTP status {status} (expected one of {sorted(LAWFUL_STATUSES)})"
    if require_hsts and not headers.get("strict-transport-security"):
        return f"HTTP {status} missing Strict-Transport-Security header"
    if status == 429:
        ra_vals = headers.get("retry-after", [])
        if not ra_vals:
            return "HTTP 429 missing Retry-After header"
        try:
            ra_int = int(ra_vals[0].strip())
        except ValueError:
            return f"HTTP 429 invalid Retry-After header: {ra_vals[0]!r}"
        if ra_int < 1:
            return f"HTTP 429 Retry-After must be >= 1, got {ra_int}"
    return None


def probe_single_burst_worker(
    idx: int,
    host: str,
    port: int,
    sni: str,
    path: str,
    ctx: ssl.SSLContext,
    timeout: float,
    require_tls13: bool,
) -> Dict[str, object]:
    t0 = time.monotonic()
    raw_sock: Optional[socket.socket] = None
    tls_sock: Optional[ssl.SSLSocket] = None
    phase = "tcp_connect"
    try:
        raw_sock = socket.create_connection((host, port), timeout=timeout)
        raw_sock.settimeout(timeout)
        phase = "tls_handshake"
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni)
        tls_ver = tls_sock.version() or ""
        if require_tls13 and tls_ver != "TLSv1.3":
            raise ssl.SSLError(f"negotiated {tls_ver!r} instead of TLSv1.3")
        phase = "http_exchange"
        buf = bytearray()
        host_hdr = sni if port == 443 else f"{sni}:{port}"
        status, _reason, headers, body = send_and_read_http(
            tls_sock, buf, "GET", path, host_hdr, connection="keep-alive"
        )
        err_msg = validate_lawful_response(status, headers, require_hsts=True)
        conn_vals = [v.lower() for v in headers.get("connection", [])]
        return {
            "idx": idx,
            "ok": err_msg is None,
            "kind": "lawful" if err_msg is None else "bad_response",
            "status": status,
            "tls_version": tls_ver,
            "connection": ",".join(conn_vals),
            "has_hsts": bool(headers.get("strict-transport-security")),
            "retry_after": headers.get("retry-after", [""])[0],
            "etag": headers.get("etag", [""])[0],
            "body_bytes": len(body),
            "error": err_msg or "",
            "ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except (
        ConnectionResetError,
        BrokenPipeError,
        ConnectionAbortedError,
        ConnectionRefusedError,
        ssl.SSLEOFError,
        ssl.SSLZeroReturnError,
        ssl.SSLError,
        EOFError,
        TimeoutError,
        OSError,
        ValueError,
    ) as exc:
        kind = "pre_tls_reset" if phase in ("tcp_connect", "tls_handshake") else "post_tls_reset"
        return {
            "idx": idx,
            "ok": False,
            "kind": kind,
            "phase": phase,
            "status": 0,
            "tls_version": "",
            "connection": "",
            "has_hsts": False,
            "retry_after": "",
            "etag": "",
            "body_bytes": 0,
            "error": f"{type(exc).__name__}: {exc}",
            "ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    finally:
        if tls_sock is not None:
            try:
                tls_sock.close()
            except OSError:
                pass
        elif raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def run_parallel_burst(
    host: str,
    port: int,
    sni: str,
    path: str,
    concurrency: int,
    ctx: ssl.SSLContext,
    timeout: float,
    require_tls13: bool,
) -> Dict[str, object]:
    results: List[Dict[str, object]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=concurrency) as pool:
        futs = [
            pool.submit(
                probe_single_burst_worker,
                i,
                host,
                port,
                sni,
                path,
                ctx,
                timeout,
                require_tls13,
            )
            for i in range(concurrency)
        ]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())
    results.sort(key=lambda r: int(r["idx"]))

    pre_resets = sum(1 for r in results if r["kind"] == "pre_tls_reset")
    post_resets = sum(1 for r in results if r["kind"] == "post_tls_reset")
    bad_responses = sum(1 for r in results if r["kind"] == "bad_response")
    status_counts: Dict[int, int] = {}
    for r in results:
        st = int(r["status"])
        status_counts[st] = status_counts.get(st, 0) + 1

    return {
        "concurrency": concurrency,
        "pre_tls_resets": pre_resets,
        "post_tls_resets": post_resets,
        "bad_responses": bad_responses,
        "status_counts": status_counts,
        "results": results,
    }


def verify_keepalive_and_etag(
    host: str,
    port: int,
    sni: str,
    path: str,
    static_path: str,
    ctx: ssl.SSLContext,
    timeout: float,
    require_tls13: bool,
) -> Dict[str, object]:
    host_hdr = sni if port == 443 else f"{sni}:{port}"
    with socket.create_connection((host, port), timeout=timeout) as raw_sock:
        raw_sock.settimeout(timeout)
        with ctx.wrap_socket(raw_sock, server_hostname=sni) as tls_sock:
            tls_ver = tls_sock.version() or ""
            if require_tls13 and tls_ver != "TLSv1.3":
                raise RuntimeError(f"keep-alive probe negotiated {tls_ver!r} != TLSv1.3")
            fd_before = tls_sock.fileno()
            buf = bytearray()

            # Request 1 on socket: primary path with Connection: keep-alive
            st1, _r1, h1, b1 = send_and_read_http(
                tls_sock, buf, "GET", path, host_hdr, connection="keep-alive"
            )
            if st1 != 200:
                raise RuntimeError(f"keep-alive request #1 {path} returned HTTP {st1}")
            conn1 = ",".join(v.lower() for v in h1.get("connection", []))
            if "close" in conn1:
                raise RuntimeError(
                    f"server forced Connection: {conn1} on keep-alive request #1 (prevents socket reuse)"
                )
            if not h1.get("strict-transport-security"):
                raise RuntimeError("keep-alive request #1 missing Strict-Transport-Security")

            # Request 2 on the EXACT SAME TLS socket: static_path
            st2, _r2, h2, b2 = send_and_read_http(
                tls_sock, buf, "GET", static_path, host_hdr, connection="keep-alive"
            )
            fd_after_2 = tls_sock.fileno()
            if fd_before != fd_after_2:
                raise RuntimeError("socket file descriptor changed during keep-alive")
            if st2 != 200:
                raise RuntimeError(f"keep-alive request #2 {static_path} returned HTTP {st2}")
            conn2 = ",".join(v.lower() for v in h2.get("connection", []))
            if "close" in conn2:
                raise RuntimeError(
                    f"server forced Connection: {conn2} on keep-alive request #2"
                )
            etag_vals = h2.get("etag", [])
            if not etag_vals:
                raise RuntimeError(f"static asset {static_path} missing ETag header")
            etag = etag_vals[0]

            # Request 3 on the EXACT SAME TLS socket: conditional If-None-Match -> 304 Not Modified
            st3, _r3, h3, b3 = send_and_read_http(
                tls_sock,
                buf,
                "GET",
                static_path,
                host_hdr,
                connection="keep-alive",
                extra_headers={"If-None-Match": etag},
            )
            if st3 != 304:
                raise RuntimeError(
                    f"conditional If-None-Match={etag} on {static_path} returned HTTP {st3}, expected 304"
                )
            if b3:
                raise RuntimeError(f"HTTP 304 returned unexpected {len(b3)} body bytes")
            if not h3.get("strict-transport-security"):
                raise RuntimeError("HTTP 304 missing Strict-Transport-Security")
            etag3 = h3.get("etag", [""])[0]
            if etag3 != etag:
                raise RuntimeError(f"HTTP 304 ETag mismatch: {etag3!r} != {etag!r}")

            return {
                "tls_version": tls_ver,
                "reused_requests_on_1_socket": 3,
                "req1_status": st1,
                "req1_bytes": len(b1),
                "req1_connection": conn1,
                "req2_status": st2,
                "req2_bytes": len(b2),
                "etag": etag,
                "req3_status": st3,
            }


def run_target_verification(
    host: str,
    port: int,
    sni: str,
    path: str,
    static_path: str,
    concurrency: int,
    ctx: ssl.SSLContext,
    timeout: float,
    require_tls13: bool,
    expect_rate_limit: bool = False,
    check_keepalive_etag: bool = True,
) -> Tuple[bool, Dict[str, object]]:
    failures: List[str] = []
    report: Dict[str, object] = {
        "host": host,
        "port": port,
        "sni": sni,
        "path": path,
        "static_path": static_path,
    }

    if check_keepalive_etag:
        try:
            ka_res = verify_keepalive_and_etag(
                host, port, sni, path, static_path, ctx, timeout, require_tls13
            )
            report["keepalive_and_etag"] = ka_res
            print(
                f"[PASS] Keep-Alive + 304: {ka_res['reused_requests_on_1_socket']} sequential "
                f"requests on 1 {ka_res['tls_version']} socket (Connection: {ka_res['req1_connection']}), "
                f"ETag={ka_res['etag']} -> HTTP 304 Not Modified"
            )
        except Exception as exc:  # noqa: BLE001
            failures.append(f"Keep-Alive/ETag check failed: {exc}")
            print(f"[FAIL] Keep-Alive/ETag: {exc}")

    burst = run_parallel_burst(
        host, port, sni, path, concurrency, ctx, timeout, require_tls13
    )
    report["burst"] = {
        "concurrency": burst["concurrency"],
        "pre_tls_resets": burst["pre_tls_resets"],
        "post_tls_resets": burst["post_tls_resets"],
        "bad_responses": burst["bad_responses"],
        "status_counts": burst["status_counts"],
    }

    if burst["pre_tls_resets"] != 0 or burst["post_tls_resets"] != 0:
        sample_errs = [
            f"#{r['idx']}({r['kind']}): {r['error']}"
            for r in burst["results"]
            if r["kind"] in ("pre_tls_reset", "post_tls_reset")
        ][:4]
        failures.append(
            f"TLS resets observed: pre_tls={burst['pre_tls_resets']}, "
            f"post_tls={burst['post_tls_resets']} ({'; '.join(sample_errs)})"
        )
        print(
            f"[FAIL] {concurrency}-conn TLS 1.3 burst: pre_tls_resets={burst['pre_tls_resets']}, "
            f"post_tls_resets={burst['post_tls_resets']} -> {sample_errs}"
        )
    elif burst["bad_responses"] != 0:
        sample_bad = [
            f"#{r['idx']}: status={r['status']} {r['error']}"
            for r in burst["results"]
            if r["kind"] == "bad_response"
        ][:4]
        failures.append(f"Non-lawful HTTP responses in burst: {sample_bad}")
        print(f"[FAIL] {concurrency}-conn TLS 1.3 burst: {sample_bad}")
    else:
        status_counts = burst["status_counts"]
        count_200 = status_counts.get(200, 0)
        count_429 = status_counts.get(429, 0)
        if expect_rate_limit and (count_429 == 0 or count_200 == 0):
            failures.append(
                f"expected mixed 200 and post-TLS 429 Retry-After, got {status_counts}"
            )
            print(
                f"[FAIL] {concurrency}-conn burst rate-limit check: status_counts={status_counts}"
            )
        else:
            print(
                f"[PASS] {concurrency}-conn TLS 1.3 Firefox burst: "
                f"0 pre-TLS resets, 0 post-TLS resets, statuses={status_counts} (all lawful + HSTS/Retry-After)"
            )

    report["failures"] = failures
    report["passed"] = len(failures) == 0
    return (len(failures) == 0), report


def generate_self_signed_cert(cert_path: Path, key_path: Path) -> None:
    cmd = [
        "openssl",
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-sha256",
        "-days",
        "2",
        "-subj",
        "/CN=localhost",
        "-addext",
        "subjectAltName=DNS:localhost,IP:127.0.0.1",
        "-keyout",
        str(key_path),
        "-out",
        str(cert_path),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"openssl cert generation failed: {proc.stderr.strip()}")


def wait_for_readyz(admin_port: int, timeout_s: float = 10.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        conn: Optional[http.client.HTTPConnection] = None
        try:
            conn = http.client.HTTPConnection("127.0.0.1", admin_port, timeout=1.0)
            conn.request("GET", "/readyz")
            resp = conn.getresponse()
            body = resp.read().decode("utf-8", errors="replace")
            if resp.status == 200 and '"ready":true' in body:
                return
            last_err = f"HTTP {resp.status}: {body.strip()}"
        except Exception as exc:  # noqa: BLE001
            last_err = f"{type(exc).__name__}: {exc}"
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:  # noqa: BLE001
                    pass
        time.sleep(0.05)
    raise RuntimeError(f"/readyz did not become ready in {timeout_s}s ({last_err})")


def launch_ephemeral_proxy(
    binary_path: Path,
    conf_path: Path,
    timeout_s: float = 10.0,
) -> Tuple[subprocess.Popen, int, int, List[str]]:
    proc = subprocess.Popen(
        [str(binary_path), "--config", str(conf_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    stderr_lines: List[str] = []
    ports: Dict[str, int] = {}
    lock = threading.Lock()

    def _drain_stderr() -> None:
        assert proc.stderr is not None
        for raw in proc.stderr:
            line = raw.rstrip("\n")
            with lock:
                stderr_lines.append(line)
                m_tls = re.search(r"zero-proxy listening on 127\.0\.0\.1:(\d+)", line)
                if m_tls:
                    ports["tls"] = int(m_tls.group(1))
                m_adm = re.search(
                    r"admin /healthz /readyz /metrics listener on 127\.0\.0\.1:(\d+)",
                    line,
                )
                if m_adm:
                    ports["admin"] = int(m_adm.group(1))

    t = threading.Thread(target=_drain_stderr, daemon=True)
    t.start()

    try:
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                t.join(timeout=1.0)
                raise RuntimeError(
                    f"zero-proxy exited early (rc={proc.returncode}): {' | '.join(stderr_lines)}"
                )
            with lock:
                if "tls" in ports and "admin" in ports:
                    tls_port = ports["tls"]
                    admin_port = ports["admin"]
                    break
            time.sleep(0.02)
        else:
            raise RuntimeError(f"timed out waiting for ephemeral ports: {stderr_lines}")

        wait_for_readyz(admin_port, timeout_s=timeout_s)
        return proc, tls_port, admin_port, stderr_lines
    except Exception:
        stop_child(proc)
        raise


def stop_child(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


def run_self_test(
    binary_path: Path,
    concurrency: int,
    timeout: float,
) -> int:
    if not binary_path.is_file():
        print(f"[FAIL] zero-proxy binary not found at {binary_path}", file=sys.stderr)
        return 1

    print(f"Running self-test against binary: {binary_path}")
    with tempfile.TemporaryDirectory(prefix="zp_tls_reset_selftest_") as tmp:
        tmp_dir = Path(tmp)
        cert_path = tmp_dir / "cert.pem"
        key_path = tmp_dir / "key.pem"
        index_html = tmp_dir / "index.html"
        app_js = tmp_dir / "app.js"
        generate_self_signed_cert(cert_path, key_path)
        index_html.write_text(
            "<!doctype html><html><head><script src=\"/app.js\"></script></head><body>ok</body></html>\n",
            encoding="ascii",
        )
        app_js.write_text("console.log('zero-proxy-keepalive-ok');\n", encoding="ascii")

        ctx = build_tls_context(ca_file=str(cert_path), require_tls13=True)

        # Phase A: Normal burst + Keep-Alive socket reuse + Static ETag -> 304 Not Modified
        conf_a = tmp_dir / "phase_a.conf"
        conf_a.write_text(
            "\n".join(
                [
                    "listen = 127.0.0.1:0",
                    "admin_listen = 127.0.0.1:0",
                    f"tls_cert = {cert_path}",
                    f"tls_key = {key_path}",
                    "tls_min_version = 1.3",
                    "keepalive_idle_ms = 15000",
                    "keepalive_max_requests = 100",
                    "drain_timeout_ms = 500",
                    "rps = 200",
                    "burst = 200",
                    "max_connections = 512",
                    "max_conns_per_ip = 64",
                    f"static /={index_html}",
                    f"static /app.js={app_js}",
                ]
            )
            + "\n",
            encoding="ascii",
        )
        proc_a: Optional[subprocess.Popen] = None
        try:
            proc_a, tls_port_a, admin_port_a, _ = launch_ephemeral_proxy(binary_path, conf_a)
            print(
                f"Phase A (Keep-Alive + ETag/304 + {concurrency}-conn burst): "
                f"tls=127.0.0.1:{tls_port_a} admin=127.0.0.1:{admin_port_a}"
            )
            ok_a, _ = run_target_verification(
                host="127.0.0.1",
                port=tls_port_a,
                sni="localhost",
                path="/",
                static_path="/app.js",
                concurrency=concurrency,
                ctx=ctx,
                timeout=timeout,
                require_tls13=True,
                expect_rate_limit=False,
                check_keepalive_etag=True,
            )
        finally:
            stop_child(proc_a)

        if not ok_a:
            return 1

        # Phase B: Saturated rate-limit burst proving post-TLS 429 Retry-After with 0 TCP resets
        conf_b = tmp_dir / "phase_b.conf"
        conf_b.write_text(
            "\n".join(
                [
                    "listen = 127.0.0.1:0",
                    "admin_listen = 127.0.0.1:0",
                    f"tls_cert = {cert_path}",
                    f"tls_key = {key_path}",
                    "tls_min_version = 1.3",
                    "keepalive_idle_ms = 15000",
                    "keepalive_max_requests = 100",
                    "drain_timeout_ms = 500",
                    "rps = 6",
                    "burst = 6",
                    "max_connections = 512",
                    "max_conns_per_ip = 64",
                    f"static /={index_html}",
                ]
            )
            + "\n",
            encoding="ascii",
        )
        proc_b: Optional[subprocess.Popen] = None
        try:
            proc_b, tls_port_b, admin_port_b, _ = launch_ephemeral_proxy(binary_path, conf_b)
            print(
                f"Phase B (Post-TLS 429 Retry-After burst, rps=6/burst=6): "
                f"tls=127.0.0.1:{tls_port_b} admin=127.0.0.1:{admin_port_b}"
            )
            ok_b, _ = run_target_verification(
                host="127.0.0.1",
                port=tls_port_b,
                sni="localhost",
                path="/",
                static_path="/",
                concurrency=concurrency,
                ctx=ctx,
                timeout=timeout,
                require_tls13=True,
                expect_rate_limit=True,
                check_keepalive_etag=False,
            )
        finally:
            stop_child(proc_b)

        if not ok_b:
            return 1

    print("SELF-TEST RESULT: ALL CHECKS PASSED (0 PR_CONNECT_RESET_ERROR)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Verify zero pre-TLS PR_CONNECT_RESET_ERROR across a 24-parallel TLS 1.3 "
            "Firefox-style burst, Keep-Alive socket reuse, and ETag -> 304 Not Modified."
        )
    )
    parser.add_argument("--host", default="blindlabs.ai", help="Target host or IP")
    parser.add_argument("--port", type=int, default=443, help="Target TLS port")
    parser.add_argument("--sni", default=None, help="TLS SNI and HTTP Host (defaults to --host)")
    parser.add_argument("--path", default="/", help="Primary HTTP GET path")
    parser.add_argument(
        "--static-path",
        default=None,
        help="Static asset path for ETag/304 check (defaults to --path)",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=24,
        help="Parallel TLS 1.3 connections in burst (default: 24)",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="Socket timeout in seconds")
    parser.add_argument("--ca-file", default=None, help="Optional CA/cert PEM for verification")
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable TLS certificate verification (lab use only)",
    )
    parser.add_argument(
        "--allow-tls12",
        action="store_true",
        help="Allow TLS 1.2 in addition to TLS 1.3",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON report after checks",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Spin up local zero-proxy release binary on ephemeral ports and verify all checks",
    )
    parser.add_argument(
        "--binary",
        default=str(default_binary_path()),
        help="Path to zero-proxy binary for --self-test",
    )

    args = parser.parse_args()
    if args.concurrency < 1:
        print("error: --concurrency must be >= 1", file=sys.stderr)
        return 2

    if args.self_test:
        return run_self_test(Path(args.binary), args.concurrency, args.timeout)

    sni = args.sni or args.host
    static_path = args.static_path or args.path
    require_tls13 = not args.allow_tls12
    ctx = build_tls_context(
        ca_file=args.ca_file,
        insecure=args.insecure,
        require_tls13=require_tls13,
    )
    ok, report = run_target_verification(
        host=args.host,
        port=args.port,
        sni=sni,
        path=args.path,
        static_path=static_path,
        concurrency=args.concurrency,
        ctx=ctx,
        timeout=args.timeout,
        require_tls13=require_tls13,
        expect_rate_limit=False,
        check_keepalive_etag=True,
    )
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
