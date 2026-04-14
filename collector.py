import psutil
import threading
import time
import logging
from collections import deque
from dataclasses import dataclass, field
from typing import Optional
from scapy.all import sniff, IP, TCP, UDP

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

@dataclass
class ProcessSnapshot:
    timestamp: float
    pid: int
    name: str
    cpu_percent: float
    mem_percent: float
    num_threads: int
    status: str
    parent_pid: Optional[int]
    exe_path: Optional[str]
    connections: int          

@dataclass
class NetworkSnapshot:
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str             # "TCP" or "UDP"
    packet_size: int

class DataBuffer:
    """
    Thread-safe ring buffer shared between collector threads
    and the feature extractor.
    """
    def __init__(self, maxlen: int = 1000):
        self._process_buf = deque(maxlen=maxlen)
        self._network_buf = deque(maxlen=maxlen)
        self._lock = threading.Lock()   # prevents race conditions

    def push_process(self, snapshot: ProcessSnapshot):
        with self._lock:
            self._process_buf.append(snapshot)

    def push_network(self, snapshot: NetworkSnapshot):
        with self._lock:
            self._network_buf.append(snapshot)

    def get_process_snapshots(self) -> list:
        with self._lock:
            return list(self._process_buf)   # copy so caller gets a stable list

    def get_network_snapshots(self) -> list:
        with self._lock:
            return list(self._network_buf)
        


class ProcessMonitor(threading.Thread):
    """
    Polls all running processes every `interval` seconds
    and pushes snapshots into the shared buffer.
    """
    def __init__(self, buffer: DataBuffer, interval: float = 5.0):
        super().__init__(daemon=True)   # daemon=True: auto-dies when main exits
        self.buffer = buffer
        self.interval = interval
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        logger.info("Process monitor started.")
        while not self._stop_event.is_set():
            self._collect()
            time.sleep(self.interval)

    def _collect(self):
       for proc in psutil.process_iter(attrs=[
        'pid', 'name', 'cpu_percent', 'memory_percent',
        'num_threads', 'status', 'ppid', 'exe'
    ]):
        try:
            info = proc.info


            try:
               connections = len(proc.net_connections())
            except (psutil.AccessDenied, psutil.NoSuchProcess):
              connections = 0

            snapshot = ProcessSnapshot(
                timestamp=time.time(),
                pid=info['pid'],
                name=info['name'] or "unknown",
                cpu_percent=info['cpu_percent'] or 0.0,
                mem_percent=info['memory_percent'] or 0.0,
                num_threads=info['num_threads'] or 0,
                status=info['status'] or "unknown",
                parent_pid=info['ppid'],
                exe_path=info['exe'],
                connections=connections   # ✅ correct
            )

            self.buffer.push_process(snapshot)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

class NetworkSniffer(threading.Thread):
    """
    Captures live packets using scapy and pushes
    IP/TCP/UDP metadata into the shared buffer.
    """
    def __init__(self, buffer: DataBuffer, iface: Optional[str] = None):
        super().__init__(daemon=True)
        self.buffer = buffer
        self.iface = iface          # None = scapy picks default interface
        self._stop_event = threading.Event()

    def stop(self):
        self._stop_event.set()

    def run(self):
        logger.info("Network sniffer started.")
        sniff(
            iface=self.iface,
            prn=self._packet_handler,    # called for every packet
            store=False,                 # don't store packets in memory
            stop_filter=lambda _: self._stop_event.is_set()
        )

    def _packet_handler(self, pkt):
        """Called by scapy for each captured packet."""
        if not pkt.haslayer(IP):
            return   # skip non-IP packets (ARP, etc.)

        ip = pkt[IP]
        protocol = "OTHER"
        src_port, dst_port = 0, 0

        if pkt.haslayer(TCP):
            protocol = "TCP"
            src_port = pkt[TCP].sport
            dst_port = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            protocol = "UDP"
            src_port = pkt[UDP].sport
            dst_port = pkt[UDP].dport

        snapshot = NetworkSnapshot(
            timestamp=time.time(),
            src_ip=ip.src,
            dst_ip=ip.dst,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            packet_size=len(pkt)
        )
        self.buffer.push_network(snapshot)

class DataCollector:
    """
    Top-level class that starts/stops all collector threads
    and exposes the shared buffer to the rest of the system.
    """
    def __init__(self, process_interval: float = 5.0, iface: Optional[str] = None):
        self.buffer = DataBuffer(maxlen=1000)
        self._process_monitor = ProcessMonitor(self.buffer, interval=process_interval)
        self._network_sniffer = NetworkSniffer(self.buffer, iface=iface)

    def start(self):
        logger.info("Starting data collector...")
        self._process_monitor.start()
        self._network_sniffer.start()

    def stop(self):
        logger.info("Stopping data collector...")
        self._process_monitor.stop()
        self._network_sniffer.stop()

    @property
    def process_data(self) -> list:
        return self.buffer.get_process_snapshots()

    @property
    def network_data(self) -> list:
        return self.buffer.get_network_snapshots()
    

if __name__ == "__main__":
    collector = DataCollector(process_interval=5.0)
    collector.start()

    try:
        for i in range(3):
            time.sleep(6)
            procs = collector.process_data
            nets = collector.network_data
            logger.info(f"Cycle {i+1}: {len(procs)} process snapshots, {len(nets)} network packets buffered")
    except KeyboardInterrupt:
        pass
    finally:
        collector.stop()
        logger.info("Collector stopped cleanly.")