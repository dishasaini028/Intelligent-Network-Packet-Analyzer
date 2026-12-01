def correlate(history):
    correlated = {}

    for ip, events in history.items():
        if len(events) < 2:
            continue

        if "PORT_SCAN" in events and "HIGH_PACKET_RATE" in events:
            correlated[ip] = "SCAN_THEN_FLOOD"
        elif events.count("HIGH_PACKET_RATE") >= 3:
            correlated[ip] = "SUSTAINED_FLOOD"
        else:
            correlated[ip] = None

    return correlated
