import socket

# Well known safe ports
COMMON_PORTS = {80, 443, 53, 8080, 8443, 22, 21, 25, 110, 143}


def get_local_ips():

    local_ips = {"127.0.0.1", "localhost"}
    try:
        hostname = socket.gethostname()
        ip = socket.gethostbyname(hostname)
        local_ips.add(ip)
    except:
        pass
    return local_ips


LOCAL_IPS = get_local_ips()

def detect_events(features, baseline):
    events = {}

    threshold = baseline["avg_rate"] * 1.2

    for ip, d in features.items():

        if ip in LOCAL_IPS or ip.startswith("192.168.0.10"):
            events[ip] = []
            continue

        ip_events = []

        # HIGH PACKET RATE
        if d["count"] > threshold:
            ip_events.append("HIGH_PACKET_RATE")

        # PORT SCAN 
        uncommon_ports = d["ports"] - COMMON_PORTS
        if len(uncommon_ports) > 5:
            ip_events.append("PORT_SCAN")

        # PROTOCOL ANOMALY
        new_protocols = d["protocols"] - baseline["protocols"]
        if new_protocols:
            ip_events.append("PROTOCOL_ANOMALY")

        # SUSPICIOUS PORT — known malicious ports
        SUSPICIOUS_PORTS = {4444, 1337, 31337, 6667, 9001, 8888}
        if d["ports"] & SUSPICIOUS_PORTS:
            ip_events.append("SUSPICIOUS_PORT")

        # HIGH PORT VARIETY
        if len(d["ports"]) > 8:
            ip_events.append("HIGH_PORT_VARIETY")

        events[ip] = ip_events

    return events