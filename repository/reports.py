import pandas as pd
from pathlib import Path

def create_csv_report(rows, output_path):
    path = Path(output_path)
    columns = ["created_at", "source_ip", "destination_ip", "protocol", "label", "severity", "risk_score"]
    pd.DataFrame(rows, columns=columns).to_csv(path, index=False)
    return path
