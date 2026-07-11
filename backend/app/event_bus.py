import queue
import threading
import time
import logging
from typing import Dict, Any, List, Callable
from app.models import SiemEvent
from app.audit_trail import log_audit_entry

# Configure logger
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("EventBus")

class EventBus:
    def __init__(self):
        self.queues: Dict[str, queue.Queue] = {
            "siem.telemetry": queue.Queue(),
            "sdn.actions": queue.Queue(),
            "audit.compliance": queue.Queue()
        }
        self.subscribers: Dict[str, List[Callable]] = {
            "siem.telemetry": [],
            "sdn.actions": [],
            "audit.compliance": []
        }
        self.running = False
        self.worker_thread = None

    def publish(self, topic: str, data: Any):
        """Publishes an event to a topic."""
        if topic in self.queues:
            self.queues[topic].put(data)
            logger.info(f"Published event to topic: '{topic}'")
        else:
            logger.warning(f"Attempted to publish to unknown topic: '{topic}'")

    def subscribe(self, topic: str, callback: Callable):
        """Subscribes a callback to a topic."""
        if topic in self.subscribers:
            self.subscribers[topic].append(callback)
            logger.info(f"Subscribed callback to topic: '{topic}'")

    def start(self):
        """Starts background worker threads."""
        self.running = True
        self.worker_thread = threading.Thread(target=self._process_queues, daemon=True)
        self.worker_thread.start()
        logger.info("Event Bus worker threads started.")

    def stop(self):
        """Stops background workers."""
        self.running = False
        if self.worker_thread:
            self.worker_thread.join(timeout=1.0)
            logger.info("Event Bus worker threads stopped.")

    def _process_queues(self):
        """Worker loop reading events from topics and dispatching them to subscribers."""
        while self.running:
            processed_any = False
            for topic, q in self.queues.items():
                if not q.empty():
                    try:
                        data = q.get_nowait()
                        # Notify subscribers
                        for callback in self.subscribers[topic]:
                            try:
                                # Dispatch in separate thread or call synchronously
                                callback(data)
                            except Exception as cb_err:
                                logger.error(f"Error in subscriber callback for {topic}: {cb_err}")
                        q.task_done()
                        processed_any = True
                    except queue.Empty:
                        pass
            if not processed_any:
                time.sleep(0.1) # Avoid tight loop spinning when queues are empty

# Singleton instance of the Event Bus
event_bus_instance = EventBus()
