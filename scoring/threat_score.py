def update_scores(state, events, ml_flags):
    for ip, evs in events.items():
        if ip not in state:
            state[ip] = {"score": 0, "confidence": 0}

        # Decay — purana score thoda kam hota hai har window mein
        state[ip]["score"]      *= 0.8
        state[ip]["confidence"] *= 0.7

        for e in evs:
            if e == "HIGH_PACKET_RATE":
                state[ip]["score"]      += 40
                state[ip]["confidence"] += 20
            elif e == "PORT_SCAN":
                state[ip]["score"]      += 35
                state[ip]["confidence"] += 25
            elif e == "PROTOCOL_ANOMALY":
                state[ip]["score"]      += 15
                state[ip]["confidence"] += 10
            elif e == "SUSPICIOUS_PORT":
                state[ip]["score"]      += 45
                state[ip]["confidence"] += 35
            elif e == "HIGH_PORT_VARIETY":
                state[ip]["score"]      += 20
                state[ip]["confidence"] += 15

        # ML ne bhi flag kiya toh extra score
        if ml_flags.get(ip):
            state[ip]["score"]      += 20
            state[ip]["confidence"] += 20

        # Cap at 100
        state[ip]["score"]      = min(state[ip]["score"], 100)
        state[ip]["confidence"] = min(state[ip]["confidence"], 100)

    return state