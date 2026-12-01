import signal
import os
import time

import capture.packet_sniffer as sniffer

from reports.run_context       import create_run_directory
from reports.traffic_logger    import log_traffic_csv
from reports.forensic_logger   import forensic_log
from reports.graph_generator   import generate_graphs
from reports.pdf_report        import generate_pdf_report
from reports.report_generator  import generate_report

from analysis.baseline          import build_baseline
from analysis.feature_extractor import extract_features
from analysis.ml_anomaly        import ml_detect

from detection.threat_rules       import detect_events
from detection.event_correlation  import correlate
from detection.attack_classifier  import classify

from scoring.threat_score import update_scores


WINDOW_SIZE = 5

state          = {}
event_history  = {}
latest_attacks = {}

RUN_DIR = create_run_directory()

print(f"[+] Logs will be stored in: {RUN_DIR}")
print("[+] Monitoring started (Press Ctrl+C to stop)")


def graceful_exit(sig=None, frame=None):
    print("\n[!] Stopping monitoring...")
    sniffer.STOP_CAPTURE = True

    time.sleep(1)

    try:
        generate_graphs(state, RUN_DIR)
        generate_pdf_report(state, RUN_DIR)
        forensic_log(state, RUN_DIR)
        generate_report(state, latest_attacks)
        print("[+] Reports generated successfully")
    except Exception as e:
        print(f"[!] Error generating reports: {e}")

    os._exit(0)


signal.signal(signal.SIGINT, graceful_exit)


while True:

    if sniffer.STOP_CAPTURE:
        break

    packets = sniffer.capture_window(WINDOW_SIZE)

    if not packets:
        continue

    log_traffic_csv(packets, RUN_DIR)

    baseline       = build_baseline(packets)
    features       = extract_features(packets)
    events         = detect_events(features, baseline)
    ml_flags       = ml_detect(features)

    for ip, evs in events.items():
        event_history.setdefault(ip, []).extend(evs)

    correlated     = correlate(event_history)
    state          = update_scores(state, events, ml_flags)
    latest_attacks = classify(events, correlated)

    # Store ALL extra info into state for PDF + reports
    for ip, feat in features.items():
        if ip in state:
            state[ip]["domain"]    = feat.get("domain",    "Unknown")
            state[ip]["ports"]     = feat.get("ports",     set())
            state[ip]["services"]  = feat.get("services",  set())
            state[ip]["protocols"] = feat.get("protocols", set())

    # Store attack type into state for PDF
    for ip, attack in latest_attacks.items():
        if ip in state:
            state[ip]["attack"] = attack

    # Live console output every window
    print(f"\n[Window Update] {len(packets)} packets captured")
    for ip, d in state.items():
        level = "SAFE"       if d["score"] <= 30 else \
                "SUSPICIOUS" if d["score"] <= 60 else "MALICIOUS"

        ports_str    = ", ".join(str(p) for p in d.get("ports",     set())) or "N/A"
        services_str = ", ".join(str(s) for s in d.get("services",  set())) or "Unknown"
        proto_str    = ", ".join(str(p) for p in d.get("protocols", set())) or "Unknown"

        print(
            f"  {ip:<18} | Domain: {d.get('domain','Unknown'):<30} "
            f"| Ports: {ports_str:<20} "
            f"| Services: {services_str:<25} "
            f"| Protocol: {proto_str:<10} "
            f"| Score: {int(d['score']):<4} | {level}"
        )