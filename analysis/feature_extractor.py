from collections import defaultdict
import socket


def get_service(port, proto):
    """
    Returns the well-known service name for a port + protocol.
    Example: port 80, TCP  → 'http'
             port 443, TCP → 'https'
             port 53, UDP  → 'domain'
    Returns 'Unknown' if no match found.
    """
    try:
        return socket.getservbyport(port, proto.lower())
    except:
        return "Unknown"


def extract_features(packets):
    data = defaultdict(lambda: {
        "count":     0,
        "ports":     set(),
        "protocols": set(),
        "services":  set(),   # <-- NEW: service names
        "domain":    "Unknown"  # <-- NEW: domain name from sniffer
    })

    for p in packets:
        ip = p["src_ip"]
        data[ip]["count"] += 1
        data[ip]["ports"].add(p["dst_port"])
        data[ip]["protocols"].add(p["protocol"])

        # Get service name for this port + protocol
        service = get_service(p["dst_port"], p["protocol"])
        data[ip]["services"].add(service)

        # Store domain name captured during sniffing
        if p.get("domain"):
            data[ip]["domain"] = p["domain"]

    return data