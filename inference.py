import joblib, threading, logging
logger = logging.getLogger(__name__)

class InferenceEngine:
    RF_THRESHOLD = 0.70
    IF_THRESHOLD = -0.10

    def __init__(self, model_dir="."):
        self.rf     = joblib.load(f"{model_dir}/model_rf.joblib")
        self.iso    = joblib.load(f"{model_dir}/model_if.joblib")
        self.scaler = joblib.load(f"{model_dir}/scaler.joblib")
        self._stop  = threading.Event()

    def predict(self, vector):
        x = vector.to_numpy().reshape(1, -1)
        x_s = self.scaler.transform(x)
        rf_prob  = self.rf.predict_proba(x_s)[0, 1]
        if_score = self.iso.decision_function(x_s)[0]
        rf_alert = rf_prob  >  self.RF_THRESHOLD
        if_alert = if_score <  self.IF_THRESHOLD
        return {"is_attack": rf_alert or if_alert,
                "rf_prob": rf_prob, "if_score": if_score,
                "rf_fired": rf_alert, "if_fired": if_alert}

    def run_loop(self, ext_loop, alert_cb, interval=30.0):
        last_ts = None
        while not self._stop.is_set():
            vec = ext_loop.latest
            if vec is not None and vec.timestamp != last_ts:
                last_ts = vec.timestamp
                try:
                    result = self.predict(vec)
                    result["timestamp"] = vec.timestamp
                    result["features"]  = vec.__dict__
                    if result["is_attack"]: alert_cb(result)
                except Exception as e: logger.error(e)
            self._stop.wait(interval)

    def stop(self): self._stop.set()