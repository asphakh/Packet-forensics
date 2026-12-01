"""
analyzer.py
Dual-engine (Scapy and PyShark) offline PCAP/PCAPNG forensic analyzer.

Responsibilities:
- Parse IP/IPv6, TCP, and UDP layers
- Group packets into bidirectional endpoint-pair sessions
- Estimate TCP 3-way handshakes (SYN, SYN-ACK, ACK)
- Detect observable plaintext HTTP traffic
- Flag sensitive field names WITHOUT retaining or storing their values
- Record elapsed time, throughput (packets/sec), and Python peak memory (tracemalloc)
"""

import asyncio
import os
import re
import shutil
import time
import tracemalloc
from datetime import datetime, timezone
from typing import Any, Dict, List, Set, Tuple

from scapy.all import IP, IPv6, PcapReader, Raw, TCP, UDP

# Common unencrypted HTTP ports
HTTP_PORTS = {80, 8080, 8000, 8008, 8888}

# Observable HTTP request/response prefixes
HTTP_SIGNATURES = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"HEAD ",
    b"OPTIONS ",
    b"HTTP/1.",
)

# Defensive pattern: matches sensitive field names followed by '=' or ':' and a non-empty value.
# IMPORTANT: Only the matched field NAME is recorded; the value is NEVER retained or stored.
SENSITIVE_FIELD_PATTERN = re.compile(
    rb"(?P<field>password|passwd|pwd|username|user_name|email|token|authorization)\s*[:=]\s*[^&\r\n\s]+",
    re.IGNORECASE,
)


def _canonical_session_key(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> Tuple[str, str, int, str, int]:
    """Create a bidirectional key so client->server and server->client share one session record."""
    ep1 = (src_ip, src_port)
    ep2 = (dst_ip, dst_port)
    if ep1 <= ep2:
        return (protocol, ep1[0], ep1[1], ep2[0], ep2[1])
    return (protocol, ep2[0], ep2[1], ep1[0], ep1[1])


def _is_observable_http(src_port: int, dst_port: int, payload: bytes) -> bool:
    """Determine whether a TCP packet carries observable plaintext HTTP data."""
    if not payload:
        return False
    if any(payload.startswith(sig) for sig in HTTP_SIGNATURES):
        return True
    if src_port in HTTP_PORTS or dst_port in HTTP_PORTS:
        if b"HTTP/" in payload[:200] or b"Host:" in payload[:300] or b"Content-Type:" in payload[:300]:
            return True
    return False


def _extract_sensitive_field_names(payload: bytes) -> Set[str]:
    """
    Scan visible payload bytes for sensitive field names.
    Returns ONLY normalized field names (e.g., {'username', 'password'})—never values.
    """
    found: Set[str] = set()
    if not payload:
        return found
    for match in SENSITIVE_FIELD_PATTERN.finditer(payload):
        field_name = match.group("field").decode("ascii", errors="ignore").lower()
        if field_name:
            found.add(field_name)
    return found


def _init_session_record(
    src_ip: str, src_port: int, dst_ip: str, dst_port: int, protocol: str
) -> Dict[str, Any]:
    """Initialize a dictionary tracking packet counts, handshake flags, and indicators for one session."""
    return {
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_ip": dst_ip,
        "dst_port": dst_port,
        "protocol": protocol,
        "packet_count": 0,
        "seen_syn": False,
        "seen_syn_ack": False,
        "seen_ack": False,
        "http_observed": False,
        "indicator_fields": set(),
    }


def _update_tcp_handshake(session: Dict[str, Any], flags_int: int) -> None:
    """
    Approximate TCP 3-way handshake tracking using SYN (0x02) and ACK (0x10) flags.
    """
    syn = bool(flags_int & 0x02)
    ack = bool(flags_int & 0x10)

    if syn and not ack:
        session["seen_syn"] = True
    elif syn and ack:
        session["seen_syn_ack"] = True
    elif ack and not syn and session["seen_syn_ack"]:
        session["seen_ack"] = True


def _finalize_results(
    filename: str,
    engine: str,
    counts: Dict[str, int],
    sessions_map: Dict[Tuple[str, str, int, str, int], Dict[str, Any]],
    elapsed_sec: float,
    peak_memory_bytes: int,
) -> Dict[str, Any]:
    """Compute handshake status, risk levels, redacted findings, and benchmark metrics."""
    sessions_list: List[Dict[str, Any]] = []
    findings_list: List[Dict[str, Any]] = []

    handshakes_observed = 0
    high_risk = 0
    medium_risk = 0
    low_risk = 0

    for sess in sessions_map.values():
        if sess["protocol"] == "TCP":
            if sess["seen_syn"] and sess["seen_syn_ack"] and sess["seen_ack"]:
                handshake_status = "Complete (Approx.)"
                handshakes_observed += 1
            elif sess["seen_syn"] or sess["seen_syn_ack"]:
                handshake_status = "Partial"
            else:
                handshake_status = "Not Observed"
        else:
            handshake_status = "N/A (UDP)"

        indicators = sorted(sess["indicator_fields"])
        session_label = (
            f"{sess['src_ip']}:{sess['src_port']} <-> "
            f"{sess['dst_ip']}:{sess['dst_port']} ({sess['protocol']})"
        )

        if sess["http_observed"] and indicators:
            risk_level = "High"
            high_risk += 1
            findings_list.append(
                {
                    "session_key": session_label,
                    "severity": "High",
                    "category": "Possible Plaintext Sensitive Field Exposure",
                    "description": (
                        f"Observable HTTP traffic contained sensitive field name indicator(s): "
                        f"{', '.join(indicators)}. Values were redacted and not stored. "
                        f"Verify in an authorized test environment and migrate to HTTPS/TLS."
                    ),
                }
            )
        elif sess["http_observed"]:
            risk_level = "Medium"
            medium_risk += 1
            findings_list.append(
                {
                    "session_key": session_label,
                    "severity": "Medium",
                    "category": "Unencrypted HTTP Traffic Observed",
                    "description": (
                        "Plaintext HTTP communication was observed without TLS encryption. "
                        "No sensitive field names were matched, but unencrypted traffic can be inspected in transit."
                    ),
                }
            )
        else:
            risk_level = "Low"
            low_risk += 1

        sessions_list.append(
            {
                "src_ip": sess["src_ip"],
                "src_port": sess["src_port"],
                "dst_ip": sess["dst_ip"],
                "dst_port": sess["dst_port"],
                "protocol": sess["protocol"],
                "packet_count": sess["packet_count"],
                "handshake_status": handshake_status,
                "http_observed": sess["http_observed"],
                "risk_level": risk_level,
                "indicator_fields": indicators,
            }
        )

    total_packets = counts["total_packets"]
    safe_elapsed = max(elapsed_sec, 1e-6)
    packets_per_sec = round(total_packets / safe_elapsed, 2)

    summary = {
        "filename": filename,
        "engine": engine,
        "created_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "total_packets": total_packets,
        "tcp_packets": counts["tcp_packets"],
        "udp_packets": counts["udp_packets"],
        "other_packets": counts["other_packets"],
        "http_packets": counts["http_packets"],
        "total_sessions": len(sessions_list),
        "handshakes_observed": handshakes_observed,
        "high_risk_count": high_risk,
        "medium_risk_count": medium_risk,
        "low_risk_count": low_risk,
        "parse_time_sec": round(elapsed_sec, 4),
        "packets_per_sec": packets_per_sec,
        "peak_memory_kb": round(peak_memory_bytes / 1024.0, 2),
    }

    return {
        "summary": summary,
        "sessions": sessions_list,
        "findings": findings_list,
    }


def _parse_with_scapy(
    pcap_path: str,
) -> Tuple[Dict[str, int], Dict[Tuple[str, str, int, str, int], Dict[str, Any]]]:
    """Stream and analyze packets one by one using Scapy's PcapReader."""
    counts = {
        "total_packets": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "other_packets": 0,
        "http_packets": 0,
    }
    sessions_map: Dict[Tuple[str, str, int, str, int], Dict[str, Any]] = {}

    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            counts["total_packets"] += 1

            # Extract IPv4 or IPv6 addresses
            if IP in pkt:
                src_ip = str(pkt[IP].src)
                dst_ip = str(pkt[IP].dst)
            elif IPv6 in pkt:
                src_ip = str(pkt[IPv6].src)
                dst_ip = str(pkt[IPv6].dst)
            else:
                counts["other_packets"] += 1
                continue

            if TCP in pkt:
                counts["tcp_packets"] += 1
                tcp = pkt[TCP]
                src_port = int(tcp.sport)
                dst_port = int(tcp.dport)
                key = _canonical_session_key(src_ip, src_port, dst_ip, dst_port, "TCP")

                if key not in sessions_map:
                    sessions_map[key] = _init_session_record(src_ip, src_port, dst_ip, dst_port, "TCP")

                sess = sessions_map[key]
                sess["packet_count"] += 1
                _update_tcp_handshake(sess, int(tcp.flags))

                payload = bytes(pkt[Raw].load) if Raw in pkt else b""
                if _is_observable_http(src_port, dst_port, payload):
                    counts["http_packets"] += 1
                    sess["http_observed"] = True
                    sess["indicator_fields"].update(_extract_sensitive_field_names(payload))

            elif UDP in pkt:
                counts["udp_packets"] += 1
                udp = pkt[UDP]
                src_port = int(udp.sport)
                dst_port = int(udp.dport)
                key = _canonical_session_key(src_ip, src_port, dst_ip, dst_port, "UDP")

                if key not in sessions_map:
                    sessions_map[key] = _init_session_record(src_ip, src_port, dst_ip, dst_port, "UDP")
                sessions_map[key]["packet_count"] += 1
            else:
                counts["other_packets"] += 1

    return counts, sessions_map


def _find_tshark() -> str:
    """Locate TShark executable on PATH or common Windows/macOS/Linux install locations."""
    found = shutil.which("tshark")
    if found:
        return found

    common_paths = [
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
        "/Applications/Wireshark.app/Contents/MacOS/tshark",
        "/usr/bin/tshark",
        "/usr/local/bin/tshark",
    ]
    for path in common_paths:
        if os.path.isfile(path):
            return path
    return ""


def _parse_with_pyshark(
    pcap_path: str,
) -> Tuple[Dict[str, int], Dict[Tuple[str, str, int, str, int], Dict[str, Any]]]:
    """Parse packets using PyShark (Wireshark/TShark dissector backend)."""
    try:
        import pyshark
    except ImportError as exc:
        raise RuntimeError("PyShark is not installed. Run: pip install pyshark") from exc

    tshark_path = _find_tshark()
    if not tshark_path:
        raise RuntimeError(
            "TShark (Wireshark CLI) was not found on your system PATH. "
            "Please install Wireshark from https://www.wireshark.org/download.html "
            "or select the Scapy engine."
        )

    counts = {
        "total_packets": 0,
        "tcp_packets": 0,
        "udp_packets": 0,
        "other_packets": 0,
        "http_packets": 0,
    }
    sessions_map: Dict[Tuple[str, str, int, str, int], Dict[str, Any]] = {}

    # Flask handles requests in worker threads that may not have an asyncio event loop
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    capture = pyshark.FileCapture(
        pcap_path,
        tshark_path=tshark_path,
        keep_packets=False,
        eventloop=loop,
    )

    try:
        for pkt in capture:
            counts["total_packets"] += 1

            if hasattr(pkt, "ip"):
                src_ip = str(pkt.ip.src)
                dst_ip = str(pkt.ip.dst)
            elif hasattr(pkt, "ipv6"):
                src_ip = str(pkt.ipv6.src)
                dst_ip = str(pkt.ipv6.dst)
            else:
                counts["other_packets"] += 1
                continue

            if hasattr(pkt, "tcp"):
                counts["tcp_packets"] += 1
                src_port = int(pkt.tcp.srcport)
                dst_port = int(pkt.tcp.dstport)
                key = _canonical_session_key(src_ip, src_port, dst_ip, dst_port, "TCP")

                if key not in sessions_map:
                    sessions_map[key] = _init_session_record(src_ip, src_port, dst_ip, dst_port, "TCP")

                sess = sessions_map[key]
                sess["packet_count"] += 1

                # Parse hex TCP flags from TShark (e.g., "0x0012")
                try:
                    flags_int = int(str(pkt.tcp.flags), 16)
                    _update_tcp_handshake(sess, flags_int)
                except (ValueError, AttributeError):
                    pass

                # Collect observable HTTP text from TShark HTTP layer or raw TCP payload
                payload_chunks: List[bytes] = []
                is_http = hasattr(pkt, "http")

                if is_http:
                    http_layer = pkt.http
                    for field_name in getattr(http_layer, "field_names", []):
                        val = getattr(http_layer, field_name, "")
                        if val:
                            payload_chunks.append(f"{field_name}={val}".encode("utf-8", errors="ignore"))

                if hasattr(pkt.tcp, "payload"):
                    try:
                        raw_hex = str(pkt.tcp.payload).replace(":", "")
                        raw_bytes = bytes.fromhex(raw_hex)
                        payload_chunks.append(raw_bytes)
                        if not is_http and _is_observable_http(src_port, dst_port, raw_bytes):
                            is_http = True
                    except ValueError:
                        pass

                if is_http:
                    counts["http_packets"] += 1
                    sess["http_observed"] = True
                    combined_payload = b"\n".join(payload_chunks)
                    sess["indicator_fields"].update(_extract_sensitive_field_names(combined_payload))

            elif hasattr(pkt, "udp"):
                counts["udp_packets"] += 1
                src_port = int(pkt.udp.srcport)
                dst_port = int(pkt.udp.dstport)
                key = _canonical_session_key(src_ip, src_port, dst_ip, dst_port, "UDP")

                if key not in sessions_map:
                    sessions_map[key] = _init_session_record(src_ip, src_port, dst_ip, dst_port, "UDP")
                sessions_map[key]["packet_count"] += 1
            else:
                counts["other_packets"] += 1
    finally:
        capture.close()
        loop.close()

    return counts, sessions_map


def analyze_pcap(pcap_path: str, original_filename: str, engine: str = "scapy") -> Dict[str, Any]:
    """
    Run offline packet analysis using either 'scapy' or 'pyshark' and capture
    benchmark metrics (elapsed time, throughput, and Python peak memory via tracemalloc).
    """
    engine_clean = engine.strip().lower()
    if engine_clean not in {"scapy", "pyshark"}:
        raise ValueError(f"Unsupported engine '{engine}'. Choose 'scapy' or 'pyshark'.")

    tracemalloc.start()
    start_time = time.perf_counter()

    try:
        if engine_clean == "scapy":
            counts, sessions_map = _parse_with_scapy(pcap_path)
        else:
            counts, sessions_map = _parse_with_pyshark(pcap_path)
    finally:
        elapsed_sec = time.perf_counter() - start_time
        _, peak_bytes = tracemalloc.get_traced_memory()
        tracemalloc.stop()

    return _finalize_results(
        filename=original_filename,
        engine=engine_clean,
        counts=counts,
        sessions_map=sessions_map,
        elapsed_sec=elapsed_sec,
        peak_memory_bytes=peak_bytes,
    )