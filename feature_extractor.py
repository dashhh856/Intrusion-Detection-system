import time
import math
import numpy as np
import pandas as pd
from collections import Counter
from dataclasses import dataclass
from typing import List
from collector import DataCollector, ProcessSnapshot, NetworkSnapshot
import threading 
import logging


logger = logging.getLogger(__name__)

@dataclass
class FeatureVector:
   
    avg_cpu: float          
    max_cpu: float          
    std_cpu: float          
    avg_mem: float          
    new_pid_count: int      
    avg_threads: float      
    max_threads: int    
    suspicious_path_count: int  


    packet_rate: float      
    bytes_per_packet: float
    tcp_ratio: float        
    unique_dst_ips: int     
    unique_dst_ports: int   
    port_entropy: float     
    syn_ratio: float        

 
    networked_process_ratio: float  
    window_duration: float          
    timestamp: float                

    def to_numpy(self) -> np.ndarray:
        """Return the 16 ML-relevant features as a numpy array (excludes metadata)."""
        return np.array([
            self.avg_cpu, self.max_cpu, self.std_cpu, self.avg_mem,
            self.new_pid_count, self.avg_threads, self.max_threads,
            self.suspicious_path_count, self.packet_rate, self.bytes_per_packet,
            self.tcp_ratio, self.unique_dst_ips, self.unique_dst_ports,
            self.port_entropy, self.syn_ratio, self.networked_process_ratio
        ], dtype=np.float32)
    
def shannon_entropy(values: list) -> float:
    """
    Compute Shannon entropy of a list of values.
    
    High entropy = values are spread across many unique items (e.g. scanning many ports)
    Low entropy  = values are concentrated on a few items (e.g. normal browsing, just port 443)
    
    Returns 0.0 if the list is empty.
    """
    if not values:
        return 0.0

    counts = Counter(values)           
    total = len(values)
    entropy = 0.0

    for count in counts.values():
        probability = count / total    
        entropy -= probability * math.log2(probability)  

    return entropy


SUSPICIOUS_PATH_FRAGMENTS = [
    "\\appdata\\roaming",
    "\\appdata\\local\\temp",
    "\\temp\\",
    "\\tmp\\",
    "\\users\\public\\",
    "\\programdata\\",   
]

def is_suspicious_path(exe_path: str) -> bool:
    """
    Returns True if the executable path looks like a malware drop location.
    Legitimate software installs to Program Files or Windows system dirs.
    """
    if exe_path is None:
        return False
    path_lower = exe_path.lower()
    return any(fragment in path_lower for fragment in SUSPICIOUS_PATH_FRAGMENTS)

class FeatureExtractor:

    def __init__(self, collector: DataCollector, window_seconds: float = 30.0):
        self.collector = collector
        self.window_seconds = window_seconds
        self._previous_pids: set = set()   # PIDs seen in last window, for new_pid_count

    def extract(self) -> FeatureVector:
        """
        Pull the latest snapshots from the collector buffer,
        filter to the last `window_seconds`, and compute all features.
        """
        now = time.time()
        cutoff = now - self.window_seconds

        # Pull snapshots and filter to the time window
        all_procs = self.collector.process_data
        all_nets  = self.collector.network_data

        procs = [p for p in all_procs if p.timestamp >= cutoff]
        nets  = [n for n in all_nets  if n.timestamp >= cutoff]

        return FeatureVector(
            **self._process_features(procs),
            **self._network_features(nets),
            **self._combined_features(procs, nets),
            window_duration=self.window_seconds,
            timestamp=now
        )
    
    def _process_features(self, procs: List[ProcessSnapshot]) -> dict:
        if not procs:
            return {
                'avg_cpu': 0.0, 'max_cpu': 0.0, 'std_cpu': 0.0,
                'avg_mem': 0.0, 'new_pid_count': 0,
                'avg_threads': 0.0, 'max_threads': 0,
                'suspicious_path_count': 0
            }

        cpus    = [p.cpu_percent for p in procs]
        mems    = [p.mem_percent for p in procs]
        threads = [p.num_threads for p in procs]
        paths   = [p.exe_path    for p in procs]

        current_pids = {p.pid for p in procs}
        new_pids = current_pids - self._previous_pids   
        self._previous_pids = current_pids              
        return {
            'avg_cpu':               float(np.mean(cpus)),
            'max_cpu':               float(np.max(cpus)),
            'std_cpu':               float(np.std(cpus)),
            'avg_mem':               float(np.mean(mems)),
            'new_pid_count':         len(new_pids),
            'avg_threads':           float(np.mean(threads)),
            'max_threads':           int(np.max(threads)),
            'suspicious_path_count': sum(1 for p in paths if is_suspicious_path(p))
        }

    def _network_features(self, nets: List[NetworkSnapshot]) -> dict:
        if not nets:
            return {
                'packet_rate': 0.0, 'bytes_per_packet': 0.0,
                'tcp_ratio': 0.0, 'unique_dst_ips': 0,
                'unique_dst_ports': 0, 'port_entropy': 0.0, 'syn_ratio': 0.0
            }

        total_packets = len(nets)
        duration = max(
            (max(n.timestamp for n in nets) - min(n.timestamp for n in nets)),
            1.0   
        )

        dst_ports   = [n.dst_port  for n in nets]
        dst_ips     = [n.dst_ip    for n in nets]
        protocols   = [n.protocol  for n in nets]
        sizes       = [n.packet_size for n in nets]

        tcp_count = protocols.count("TCP")

        return {
            'packet_rate':      total_packets / duration,
            'bytes_per_packet': float(np.mean(sizes)),
            'tcp_ratio':        tcp_count / total_packets,
            'unique_dst_ips':   len(set(dst_ips)),
            'unique_dst_ports': len(set(dst_ports)),
            'port_entropy':     shannon_entropy(dst_ports),
            'syn_ratio':        0.0   # placeholder — we'll add TCP flag parsing in v2
        }

    def _combined_features(self, procs, nets) -> dict:
        if not procs:
            return {'networked_process_ratio': 0.0}
        
        # Fraction of processes that have at least one open connection
        networked = sum(1 for p in procs if p.connections > 0)
        return {'networked_process_ratio': networked / len(procs)}


class FeatureExtractorLoop:
    """
    Runs extract() on a timer and returns the latest FeatureVector
    for the inference engine to consume.
    """
    def __init__(self, extractor: FeatureExtractor, interval: float = 30.0):
        self.extractor = extractor
        self.interval  = interval
        self.latest: FeatureVector = None
        self._stop_event = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop_event.set()

    def _run(self):
        while not self._stop_event.is_set():
            try:
                self.latest = self.extractor.extract()
            except Exception as e:
                logger.error(f"Feature extraction error: {e}")
            self._stop_event.wait(self.interval)   # interruptible sleep

if __name__ == "__main__":
    from collector import DataCollector

    collector = DataCollector(process_interval=5.0)
    collector.start()

    print("Collecting data for 35 seconds before extracting features...")
    time.sleep(35)   # let the buffer fill with at least one full window

    extractor = FeatureExtractor(collector, window_seconds=30.0)
    vector = extractor.extract()

    print("\n--- Feature Vector ---")
    print(f"avg_cpu:               {vector.avg_cpu:.4f}")
    print(f"max_cpu:               {vector.max_cpu:.4f}")
    print(f"new_pid_count:         {vector.new_pid_count}")
    print(f"suspicious_path_count: {vector.suspicious_path_count}")
    print(f"packet_rate:           {vector.packet_rate:.2f} pkt/s")
    print(f"unique_dst_ports:      {vector.unique_dst_ports}")
    print(f"port_entropy:          {vector.port_entropy:.4f}")
    print(f"\nnumpy array shape:     {vector.to_numpy().shape}")
    print(f"numpy array:           {vector.to_numpy()}")

    collector.stop()