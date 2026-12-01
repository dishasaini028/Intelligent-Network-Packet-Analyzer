import csv
import os

def log_traffic_csv(packets, run_dir):

    file_path = os.path.join(run_dir, "traffic_log.csv")

    file_exists = os.path.isfile(file_path)

    with open(file_path, "a", newline="") as f:

        writer = csv.DictWriter(
            f,
            fieldnames=[
                "time",
                "src_ip",
                "dst_ip",
                "protocol",
                "src_port",
                "dst_port",
                "length",
                "domain"    
            ]
        )

        if not file_exists:
            writer.writeheader()

        for p in packets:
            writer.writerow(p)