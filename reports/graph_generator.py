import matplotlib.pyplot as plt
import os

def generate_graphs(state, run_dir):

    ips = list(state.keys())

    scores = [state[ip]["score"] for ip in ips]

    if not ips:
        return

    plt.figure()

    plt.bar(ips, scores)

    plt.xlabel("Source IP")

    plt.ylabel("Threat Score")

    plt.title("Threat Score per IP")

    plt.xticks(rotation=45)

    plt.tight_layout()

    file_path = os.path.join(run_dir, "threat_scores.png")

    plt.savefig(file_path)

    plt.close()