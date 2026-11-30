import threading
from concurrent.futures import ThreadPoolExecutor
from queue import Queue, Empty
from typing import Dict, Optional, Callable

from .task_models import ScanTask, TaskStatus
from .scanner_core import CompositeScanner, load_builtin_probes


class TaskManager:
    """
    简单任务管理器：内存队列 + 线程池执行。
    后续可替换为与数据库结合的持久化实现。
    """

    def __init__(self, max_workers: int = 3):
        self._queue: "Queue[ScanTask]" = Queue()
        self._tasks: Dict[str, ScanTask] = {}
        self._executor = ThreadPoolExecutor(max_workers=max_workers)
        self._scanner = CompositeScanner(probes=load_builtin_probes())
        self._stop_event = threading.Event()
        self._dispatcher_thread: Optional[threading.Thread] = None
        self._on_result: Optional[Callable] = None  # result 回调，便于写库/生成报告

    def set_result_handler(self, handler: Callable) -> None:
        """设置结果处理回调：handler(task: ScanTask, result: ScanResult)"""
        self._on_result = handler

    def submit(self, task: ScanTask) -> None:
        self._tasks[task.id] = task
        self._queue.put(task)

    def get_task(self, task_id: str) -> Optional[ScanTask]:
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

    def _run_task(self, task: ScanTask) -> None:
        task.status = TaskStatus.RUNNING
        try:
            result = self._scanner.scan(task)
            task.status = TaskStatus.SUCCESS
            task.progress = 100
            if self._on_result:
                self._on_result(task, result)
        except Exception as exc:  # noqa: BLE001
            task.status = TaskStatus.FAILED
            task.errors.append(str(exc))


global_task_manager = TaskManager()


