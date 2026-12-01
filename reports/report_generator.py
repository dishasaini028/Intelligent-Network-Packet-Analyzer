def generate_report(state, attacks):
    print("\n====== FINAL THREAT REPORT ======\n")

    for ip, d in state.items():

        # Determine threat level based on score
        if d["score"] <= 30:
            level = "SAFE"
        elif d["score"] <= 60:
            level = "SUSPICIOUS"
        else:
            level = "MALICIOUS"

        # Safely get new fields (with fallback defaults)
        domain    = d.get("domain",    "Unknown")
        ports     = d.get("ports",     set())
        services  = d.get("services",  set())
        protocols = d.get("protocols", set())

        # Format sets as comma-separated strings for clean display
        ports_str     = ", ".join(str(p) for p in ports)     or "N/A"
        services_str  = ", ".join(str(s) for s in services)  or "Unknown"
        protocols_str = ", ".join(str(p) for p in protocols) or "Unknown"

        print(f"IP Address : {ip}")
        print(f"Domain     : {domain}")
        print(f"Ports      : {ports_str}")
        print(f"Services   : {services_str}")
        print(f"Protocols  : {protocols_str}")
        print(f"Score      : {int(d['score'])}")
        print(f"Confidence : {int(d['confidence'])}%")
        print(f"Level      : {level}")
        print(f"Attack     : {attacks.get(ip, 'NONE')}")
        print("-" * 45)