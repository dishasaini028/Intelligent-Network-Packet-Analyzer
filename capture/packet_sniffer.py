from scapy.all import sniff, IP, TCP, UDP, ICMP
from datetime import datetime
import socket

# -------- GLOBAL STOP FLAG --------
STOP_CAPTURE = False


def get_domain(ip):
    """
    Reverse DNS lookup — converts IP to domain name.
    Example: 142.250.77.46 → dns.google
    Returns 'Unknown' if lookup fails.
    """
    try:
        return socket.gethostbyaddr(ip)[0]
    except:
        return "Unknown"


def capture_window(duration=5):
    """
    Capture packets for a fixed time window (seconds).
    Stops immediately if STOP_CAPTURE becomes True.
    """

    # If stop flag already set, return empty immediately
    if STOP_CAPTURE:
        return []

    packets = []

    def handler(pkt):
        if STOP_CAPTURE:
            return  # just return, don't append

        if IP in pkt:
            proto = "OTHER"
            sport = dport = 0

            if TCP in pkt:
                proto = "TCP"
                sport = pkt[TCP].sport
                dport = pkt[TCP].dport
            elif UDP in pkt:
                proto = "UDP"
                sport = pkt[UDP].sport
                dport = pkt[UDP].dport
            elif ICMP in pkt:
                proto = "ICMP"

            src_ip = pkt[IP].src

            packets.append({
                "time":     datetime.now().strftime("%H:%M:%S"),
                "src_ip":   src_ip,
                "dst_ip":   pkt[IP].dst,
                "protocol": proto,
                "src_port": sport,
                "dst_port": dport,
                "length":   len(pkt),
                "domain":   get_domain(src_ip)
            })

    try:
        sniff(
            prn=handler,
            timeout=duration,
            stop_filter=lambda pkt: STOP_CAPTURE
        )
    except Exception:
        pass  # silently ignore scapy errors on forced stop

    return packets