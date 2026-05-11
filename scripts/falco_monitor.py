import subprocess
import json
import threading
import time
from queue import Empty, Queue
from datetime import datetime, timezone

class FalcoMonitor:
    """
    Мониторинг алертов Falco в реальном времени через kubectl logs.
    Позволяет сопоставлять сигнатурные алерты с поведенческими (GAT).
    """
    def __init__(self, namespace="default", pod_label="app.kubernetes.io/name=falco", container="falco"):
        self.namespace = namespace
        self.pod_label = pod_label
        self.container = container
        self.alerts = []
        self.running = False
        self._thread = None
        self._workers = []
        self._queue: Queue[dict] = Queue()
        self._falco_pods: list[str] = []

    def start(self):
        self.running = True
        self._thread = threading.Thread(target=self._listen, daemon=True)
        self._thread.start()
        print("[*] Falco Monitor started. Waiting for alerts...")

    def stop(self):
        self.running = False
        for process in self._workers:
            try:
                process.terminate()
            except Exception:
                pass
        if self._thread:
            self._thread.join()

    def _listen(self):
        try:
            falco_pods = self.list_falco_pods()

            if not falco_pods:
                 print(f"[!] Falco pod not found in namespace {self.namespace}.")
                 return

            self._falco_pods = falco_pods[:]
            print(f"[*] Monitoring Falco pods: {', '.join(falco_pods)}")

            processes = []
            for falco_pod in falco_pods:
                process = subprocess.Popen([
                    "kubectl", "logs", "-f", falco_pod, "-n", self.namespace, "-c", self.container
                ], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                processes.append(process)
                threading.Thread(
                    target=self._pump_logs,
                    args=(falco_pod, process),
                    daemon=True,
                ).start()
            self._workers = processes

            # Ключевые слова уровней важности Falco в текстовом выводе
            priority_keywords = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"]

            while self.running:
                try:
                    item = self._queue.get(timeout=0.5)
                except Empty:
                    continue

                line = item["line"].strip()
                is_alert = any(keyword in line for keyword in priority_keywords) or "Priority" in line
                
                if is_alert:
                    self.alerts.append({
                        "timestamp": time.time(),
                        "raw": line,
                        "pod": item["pod"],
                    })
                    # Ограничиваем очередь последних алертов для предотвращения OOM
                    if len(self.alerts) > 1000:
                        self.alerts.pop(0)
        except Exception as e:
            print(f"[ERROR] Falco listening error: {e}")

    def _pump_logs(self, falco_pod: str, process: subprocess.Popen) -> None:
        while self.running and process.stdout:
            line = process.stdout.readline()
            if not line:
                break
            self._queue.put({"pod": falco_pod, "line": line})

    def get_new_alerts(self, since=None):
        """Возвращает алерты за последние N секунд"""
        now = time.time()
        start_time = since if since else (now - 10)
        return [a for a in self.alerts if a["timestamp"] >= start_time]

    def list_falco_pods(self) -> list[str]:
        get_pods = subprocess.run([
            "kubectl", "get", "pods", "-n", self.namespace, "-l", self.pod_label,
            "-o", "json"
        ], capture_output=True, text=True, check=False)
        payload = json.loads(get_pods.stdout or "{}")
        return [
            item.get("metadata", {}).get("name", "").strip()
            for item in payload.get("items", [])
            if item.get("metadata", {}).get("name", "").strip()
        ]

    def query_alerts_since(self, since: float) -> list[dict]:
        since_time = datetime.fromtimestamp(since, tz=timezone.utc).isoformat().replace("+00:00", "Z")
        priority_keywords = ["Emergency", "Alert", "Critical", "Error", "Warning", "Notice", "Info", "Debug"]
        alerts: list[dict] = []
        for falco_pod in self._falco_pods or self.list_falco_pods():
            try:
                result = subprocess.run(
                    [
                        "kubectl",
                        "logs",
                        falco_pod,
                        "-n",
                        self.namespace,
                        "-c",
                        self.container,
                        "--since-time",
                        since_time,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=True,
                )
            except Exception:
                continue
            for line in result.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                is_alert = any(keyword in line for keyword in priority_keywords) or "Priority" in line
                if not is_alert:
                    continue
                alerts.append(
                    {
                        "timestamp": time.time(),
                        "raw": line,
                        "pod": falco_pod,
                        "source": "log-query",
                    }
                )
        return alerts
