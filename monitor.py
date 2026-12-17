from datetime import datetime, timezone
_monitoring = False
_started_at = None

def monitor_status():
    return {"running": _monitoring, "started_at": _started_at,
            "mode": "Dataset/API analysis; live packet capture is not enabled by default."}

def start_monitor():
    global _monitoring, _started_at
    _monitoring = True
    _started_at = datetime.now(timezone.utc).isoformat()
    return {"message": "Monitoring session marked as started.", **monitor_status()}

def stop_monitor():
    global _monitoring
    _monitoring = False
    return {"message": "Monitoring session stopped.", **monitor_status()}
