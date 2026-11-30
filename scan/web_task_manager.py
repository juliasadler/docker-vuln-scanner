import threading
from concurrent.futures import ThreadPoolExecutor
from queue import Queue, Empty
from typing import Dict, Optional, Callable

from .web_task_models import WebScanTask, WebTaskStatus
from .web_scanner_core import WebCompositeScanner, load_builtin_web_probes


class WebTaskManager:
    """
    Web 扫描任务管理器：
    - 内存队列 + 线程池执行
    - 与服务器漏洞扫描的 TaskManager 类似，但面向 Web 场景
    """

    def __init__(self, max_workers: int = 3):
        self._queue: "Queue[WebScanTask]" = Queue()
        self._tasks: Dict[str, WebScanTask] = {}
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._scanner = WebCompositeScanner(probes=load_builtin_web_probes())
        self._stop_event = threading.Event()
        self._dispatcher_thread: Optional[threading.Thread] = None
        self._on_result: Optional[Callable] = None  # handler(task, result)

    def set_result_handler(self, handler: Callable) -> None:
        self._on_result = handler

    def submit(self, task: WebScanTask) -> None:
        self._tasks[task.id] = task
        self._queue.put(task)

    def get_task(self, task_id: str) -> Optional[WebScanTask]:
        return self._tasks.get(task_id)

    def start(self) -> None:
        if self._dispatcher_thread and self._dispatcher_thread.is_alive():
            return
        self._stop_event.clear()
        self._dispatcher_thread = threading.Thread(target=self._dispatcher_loop, daemon=True)
        self._dispatcher_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._dispatcher_thread:
            self._dispatcher_thread.join(timeout=5)
        self._executor.shutdown(wait=False)

    def _dispatcher_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                task = self._queue.get(timeout=1)
            except Empty:
                continue
            self._executor.submit(self._run_task, task)

    def _run_task(self, task: WebScanTask) -> None:
        task.status = WebTaskStatus.RUNNING
        try:
            result = self._scanner.scan(task)
            task.status = WebTaskStatus.SUCCESS
            task.progress = 100
            if self._on_result:
                self._on_result(task, result)
        except Exception as exc:  # noqa: BLE001
            task.status = WebTaskStatus.FAILED
            task.errors.append(str(exc))


global_web_task_manager = WebTaskManager()


