"""
generate_test_pcap.py
Creates a safe, authorized synthetic PCAP file ('sample_ground_truth.pcap')
with dummy values so your group can test the analyzer and calculate Recall/Precision.

Run: python generate_test_pcap.py
"""

from scapy.all import DNS, DNSQR, Ether, IP, Raw, TCP, UDP, wrpcap


def build_tcp_session(client_ip: str, server_ip: str, sport: int, dport: int, payload_bytes: bytes = None):
    """Build a synthetic TCP 3-way handshake plus an optional PSH-ACK data packet."""
    packets = [
        # 1. SYN (Client -> Server)
        Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="S", seq=1000),
        # 2. SYN-ACK (Server -> Client)
        Ether() / IP(src=server_ip, dst=client_ip) / TCP(sport=dport, dport=sport, flags="SA", seq=2000, ack=1001),
        # 3. ACK (Client -> Server)
        Ether() / IP(src=client_ip, dst=server_ip) / TCP(sport=sport, dport=dport, flags="A", seq=1001, ack=2001),
    ]
    if payload_bytes:
        packets.append(
            Ether()
            / IP(src=client_ip, dst=server_ip)
            / TCP(sport=sport, dport=dport, flags="PA", seq=1001, ack=2001)
            / Raw(load=payload_bytes)
        )
    return packets


def main():
    """Generate 5 labeled test sessions and write them to sample_ground_truth.pcap."""
    all_packets = []

    # Case 1 (HIGH RISK - True Positive): HTTP POST with dummy sensitive field names
    http_post_dummy = (
        b"POST /login HTTP/1.1\r\n"
        b"Host: demo.local\r\n"
        b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
        b"username=demo_student&password=dummy_value_123"
    )
    all_packets.extend(build_tcp_session("192.168.10.5", "192.168.10.50", 51001, 80, http_post_dummy))

    # Case 2 (HIGH RISK - True Positive): HTTP GET with dummy Authorization header
    http_auth_dummy = (
        b"GET /api/profile HTTP/1.1\r\n"
        b"Host: api.demo.local\r\n"
        b"Authorization: Bearer dummy_token_abc987\r\n\r\n"
    )
    all_packets.extend(build_tcp_session("192.168.10.6", "192.168.10.50", 51002, 8080, http_auth_dummy))

    # Case 3 (MEDIUM RISK - Plaintext HTTP without sensitive fields)
    http_get_normal = (
        b"GET /index.html HTTP/1.1\r\n"
        b"Host: news.demo.local\r\n"
        b"User-Agent: ForensicTestClient/1.0\r\n\r\n"
    )
    all_packets.extend(build_tcp_session("192.168.10.7", "192.168.10.60", 51003, 80, http_get_normal))

    # Case 4 (LOW RISK - Simulated encrypted HTTPS traffic on port 443)
    simulated_tls_bytes = b"\x16\x03\x01\x00\x20" + b"\xab\xcd\xef\x01" * 8
    all_packets.extend(build_tcp_session("192.168.10.8", "192.168.10.70", 51004, 443, simulated_tls_bytes))

    # Case 5 (LOW RISK - UDP DNS query)
    dns_pkt = (
        Ether()
        / IP(src="192.168.10.5", dst="8.8.8.8")
        / UDP(sport=53000, dport=53)
        / DNS(rd=1, qd=DNSQR(qname="example.com"))
    )
    all_packets.append(dns_pkt)

    output_file = "sample_ground_truth.pcap"
    wrpcap(output_file, all_packets)

    print(f"Generated '{output_file}' with {len(all_packets)} packets.")
    print("Expected Ground-Truth Summary:")
    print("  - Total Sessions: 5 (4 TCP, 1 UDP)")
    print("  - Complete TCP Handshakes: 4")
    print("  - High Risk (Sensitive Field Indicators): 2 sessions")
    print("  - Medium Risk (Plaintext HTTP, no sensitive fields): 1 session")
    print("  - Low Risk (HTTPS / UDP): 2 sessions")


if __name__ == "__main__":
    main()