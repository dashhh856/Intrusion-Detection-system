import time, signal, sys, threading, logging, json
from collector         import DataCollector
from feature_extractor import FeatureExtractor, FeatureExtractorLoop
from inference         import InferenceEngine
from alert             import AlertEngine

logging.basicConfig(level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

def main():
    with open("C:/Users/daksh/code/Intrusion_detection/configs.json") as f: cfg = json.load(f)

    collector = DataCollector(process_interval=cfg["process_interval"])
    extractor = FeatureExtractor(collector, window_seconds=cfg["window_seconds"])
    ext_loop  = FeatureExtractorLoop(extractor, interval=cfg["window_seconds"])
    engine    = InferenceEngine(model_dir=cfg["model_dir"])
    alerter   = AlertEngine(log_path=cfg["log_path"])

    engine.RF_THRESHOLD = cfg["rf_threshold"]
    engine.IF_THRESHOLD = cfg["if_threshold"]

    collector.start()
    logger.info("Collector running — warming up 35s...")
    time.sleep(35)

    ext_loop.start()
    logger.info("Feature extraction running.")

    inf_thread = threading.Thread(
        target=engine.run_loop,
        args=(ext_loop, alerter.fire, cfg["window_seconds"]),
        daemon=True)
    inf_thread.start()
    logger.info("IDS is LIVE. Monitoring for intrusions.")

    def shutdown(sig, frame):
        logger.info("Shutting down...")
        engine.stop(); ext_loop.stop(); collector.stop()
        logger.info("IDS stopped cleanly."); sys.exit(0)

    signal.signal(signal.SIGINT,  shutdown)
    signal.signal(signal.SIGTERM, shutdown)
    logger.info("Press Ctrl+C to stop.")
    threading.Event().wait()

if __name__ == "__main__":
    main()