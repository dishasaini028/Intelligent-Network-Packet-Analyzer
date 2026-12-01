def build_baseline(packets):
    """
    Build a baseline from the current window of packets.
    avg_rate = average packets per unique source IP
    
    """
    if not packets:
        return {
            "avg_rate": 1,
            "protocols": set(),
            "ports": set()
        }

    # Count packets per source IP
    from collections import Counter
    ip_counts = Counter(p["src_ip"] for p in packets)

    # avg_rate = average packets per IP in this window
    avg_rate = len(packets) / max(len(ip_counts), 1)

    return {
        "avg_rate":  avg_rate,
        "protocols": {p["protocol"] for p in packets},
        "ports":     {p["dst_port"] for p in packets}
    }