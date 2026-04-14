import time, json, logging, threading
from datetime import datetime
from collections import deque
from plyer import notification
logger = logging.getLogger(__name__)

class AlertEngine:
    RATE_LIMIT_SECS = 60
    MAX_HISTORY     = 500

    def __init__(self, log_path="alerts.log"):
        self._log_path = log_path
        self._last_toast = 0
        self._history = deque(maxlen=self.MAX_HISTORY)
        self._lock = threading.Lock()

    def fire(self, result):
        alert = {
            "time":     datetime.now().isoformat(),
            "rf_prob":  round(result["rf_prob"], 4),
            "if_score": round(result["if_score"], 4),
            "rf_fired": result["rf_fired"],
            "if_fired": result["if_fired"],
        }
        with self._lock: self._history.append(alert)
        try:
            with open(self._log_path, "a") as f:
                f.write(json.dumps(alert) + "")
        except Exception as e: logger.error(f"Log write failed: {e}")
        now = time.time()
        if now - self._last_toast >= self.RATE_LIMIT_SECS:
            self._last_toast = now
            try:
                notification.notify(
                    title="IDS Alert — Intrusion Detected",
                    message=f"RF:{alert['rf_prob']:.0%} IF:{alert['if_score']:.3f}",
                    timeout=10, app_name="IDS")
            except Exception as e: logger.warning(f"Toast failed: {e}")

    @property
    def history(self):
        with self._lock: return list(self._history)