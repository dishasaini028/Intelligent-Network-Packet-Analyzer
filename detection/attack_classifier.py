def classify(events, correlated):
    attacks = {}
    for ip, evs in events.items():
        if correlated.get(ip):
            attacks[ip] = correlated[ip]
        elif "PORT_SCAN" in evs:
            attacks[ip] = "PORT_SCAN"
        elif "HIGH_PACKET_RATE" in evs:
            attacks[ip] = "FLOOD"
        else:
            attacks[ip] = "NORMAL"
    return attacks
