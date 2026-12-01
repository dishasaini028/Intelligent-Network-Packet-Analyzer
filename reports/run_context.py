import os
from datetime import datetime

def create_run_directory():
    timestamp = datetime.now().strftime("run_%Y-%m-%d_%H-%M-%S")
    run_dir = os.path.join("logs", timestamp)

    os.makedirs(run_dir, exist_ok=True)

    return run_dir