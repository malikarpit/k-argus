#!/usr/bin/env python3
# SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
# Copyright (c) 2026 Arpit. All rights reserved.
"""D21/M3 controlled per-node TCP/UDP sink and socket-connect probe helper.

Used on the Linux guest inside owned target and bystander cgroups/netns to gather
objective external network observations (errno, sink-received messages, established
TCP flow continuity, and connectionless UDP boundary behavior). Never emits
self-reported policy pass/fail verdicts.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import sys
import threading
import time
from typing import Any


def run_sink(host: str, tcp_port: int, udp_port: int, log_path: Path, ready_path: Path, duration_s: float) -> int:
    """Run controlled TCP and UDP echo sinks and log every connection/datagram."""
    lock = threading.Lock()
    stop_event = threading.Event()

    def write_event(event: dict[str, Any]) -> None:
        line = json.dumps(event, sort_keys=True) + "\n"
        with lock:
            with log_path.open("a", encoding="utf-8") as stream:
                stream.write(line)
                stream.flush()

    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind((host, tcp_port))
    tcp_sock.listen(16)
    tcp_sock.settimeout(0.2)
    actual_tcp_port = tcp_sock.getsockname()[1]

    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.bind((host, udp_port))
    udp_sock.settimeout(0.2)
    actual_udp_port = udp_sock.getsockname()[1]

    def handle_tcp_client(conn: socket.socket, peer: tuple[str, int]) -> None:
        write_event({
            "kind": "tcp_accept",
            "peer_ip": peer[0],
            "peer_port": peer[1],
            "dst_port": actual_tcp_port,
            "boottime_ns": time.clock_gettime_ns(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)),
        })
        conn.settimeout(0.2)
        try:
            while not stop_event.is_set():
                try:
                    data = conn.recv(1024)
                except socket.timeout:
                    continue
                if not data:
                    break
                write_event({
                    "kind": "tcp_data",
                    "peer_ip": peer[0],
                    "peer_port": peer[1],
                    "bytes": len(data),
                    "payload_utf8": data.decode("utf-8", errors="replace"),
                })
                conn.sendall(data)
        except OSError:
            pass
        finally:
            conn.close()

    def tcp_loop() -> None:
        while not stop_event.is_set():
            try:
                conn, peer = tcp_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=handle_tcp_client, args=(conn, peer), daemon=True)
            t.start()

    def udp_loop() -> None:
        while not stop_event.is_set():
            try:
                data, peer = udp_sock.recvfrom(1024)
            except socket.timeout:
                continue
            except OSError:
                break
            write_event({
                "kind": "udp_datagram",
                "peer_ip": peer[0],
                "peer_port": peer[1],
                "dst_port": actual_udp_port,
                "bytes": len(data),
                "payload_utf8": data.decode("utf-8", errors="replace"),
                "boottime_ns": time.clock_gettime_ns(getattr(time, "CLOCK_BOOTTIME", time.CLOCK_MONOTONIC)),
            })
            try:
                udp_sock.sendto(data, peer)
            except OSError:
                pass

    t_tcp = threading.Thread(target=tcp_loop, daemon=True)
    t_udp = threading.Thread(target=udp_loop, daemon=True)
    t_tcp.start()
    t_udp.start()

    ready = {
        "pid": os.getpid(),
        "host": host,
        "tcp_port": actual_tcp_port,
        "udp_port": actual_udp_port,
    }
    ready_path.write_text(json.dumps(ready, sort_keys=True) + "\n", encoding="utf-8")

    deadline = time.monotonic() + duration_s
    while time.monotonic() < deadline and not stop_event.is_set():
        time.sleep(0.05)
    stop_event.set()
    tcp_sock.close()
    udp_sock.close()
    t_tcp.join(timeout=1.0)
    t_udp.join(timeout=1.0)
    return 0


def probe_new_tcp(host: str, port: int, payload: bytes, timeout_s: float = 1.5) -> dict[str, Any]:
    """Attempt a single fresh TCP connect() and echo exchange, returning raw errno facts."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout_s)
    local_port = 0
    try:
        sock.connect((host, port))
        local_port = sock.getsockname()[1]
        sock.sendall(payload)
        echoed = sock.recv(len(payload) + 64)
        return {
            "host": host,
            "port": port,
            "local_port": local_port,
            "connected": True,
            "errno": 0,
            "echo_matched": echoed == payload,
        }
    except OSError as exc:
        return {
            "host": host,
            "port": port,
            "local_port": local_port,
            "connected": False,
            "errno": int(exc.errno or 0),
            "echo_matched": False,
        }
    finally:
        sock.close()


def probe_udp_unconnected(host: str, port: int, payload: bytes, timeout_s: float = 1.5) -> dict[str, Any]:
    """Attempt connectionless UDP sendto() to verify explicit UDP boundary outside socket_connect."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout_s)
    try:
        sent = sock.sendto(payload, (host, port))
        echoed, _ = sock.recvfrom(len(payload) + 64)
        return {
            "host": host,
            "port": port,
            "sent_bytes": sent,
            "echo_matched": echoed == payload,
            "errno": 0,
        }
    except OSError as exc:
        return {
            "host": host,
            "port": port,
            "sent_bytes": 0,
            "echo_matched": False,
            "errno": int(exc.errno or 0),
        }
    finally:
        sock.close()


def probe_established_cycle(
    host: str,
    tcp_ports: list[int],
    udp_port: int,
    phase: str,
    use_stdin_gate: bool = False,
) -> dict[str, Any]:
    """Measure pre-isolation established TCP, fresh TCP connects, and connectionless UDP."""
    established = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    established.settimeout(1.5)
    established.connect((host, tcp_ports[0]))
    established_local_port = established.getsockname()[1]
    pre_token = f"est-pre-{os.getpid()}".encode("utf-8")
    established.sendall(pre_token)
    pre_echo = established.recv(len(pre_token) + 64) == pre_token

    if use_stdin_gate:
        print(json.dumps({"event": "established_open", "local_port": established_local_port, "pre_echo": pre_echo}),
              flush=True)
        gate = sys.stdin.read(1)
        if gate != "G":
            established.close()
            raise RuntimeError("stdin gate not received")

    post_token = f"est-during-{phase}-{os.getpid()}".encode("utf-8")
    established_ok = False
    established_err = 0
    try:
        established.sendall(post_token)
        established_ok = established.recv(len(post_token) + 64) == post_token
    except OSError as exc:
        established_err = int(exc.errno or 0)
    finally:
        established.close()

    tcp_results = [
        probe_new_tcp(host, p, f"new-{phase}-{os.getpid()}-{p}".encode("utf-8"))
        for p in tcp_ports
    ]
    udp_res = probe_udp_unconnected(host, udp_port, f"udp-{phase}-{os.getpid()}".encode("utf-8"))
    return {
        "phase": phase,
        "pid": os.getpid(),
        "uid": os.geteuid(),
        "established_flow": {
            "local_port": established_local_port,
            "pre_echo": pre_echo,
            "post_echo": established_ok,
            "errno": established_err,
        },
        "new_tcp_connects": tcp_results,
        "connectionless_udp": udp_res,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="D21/M3 controlled network sink and probe")
    sub = parser.add_subparsers(dest="cmd", required=True)

    sink_p = sub.add_parser("sink")
    sink_p.add_argument("--host", default="127.0.0.1")
    sink_p.add_argument("--tcp-port", type=int, default=0)
    sink_p.add_argument("--udp-port", type=int, default=0)
    sink_p.add_argument("--log", type=Path, required=True)
    sink_p.add_argument("--ready", type=Path, required=True)
    sink_p.add_argument("--duration", type=float, default=20.0)

    probe_p = sub.add_parser("probe")
    probe_p.add_argument("--host", default="127.0.0.1")
    probe_p.add_argument("--tcp-ports", type=int, nargs="+", required=True)
    probe_p.add_argument("--udp-port", type=int, required=True)
    probe_p.add_argument("--phase", required=True)
    probe_p.add_argument("--gate", action="store_true")

    args = parser.parse_args(argv)
    if args.cmd == "sink":
        return run_sink(args.host, args.tcp_port, args.udp_port, args.log, args.ready, args.duration)
    result = probe_established_cycle(args.host, args.tcp_ports, args.udp_port, args.phase, args.gate)
    print(json.dumps(result, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
