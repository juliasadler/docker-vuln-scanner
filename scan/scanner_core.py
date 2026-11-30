import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List, Dict, Any, Type

from .task_models import ScanTask, ScanResult
from .probe_base import BaseProbe, ProbeContext
from .probes import RuijieStaticConvertProbe


class CompositeScanner:
    """组合扫描器：负责基础探测 + 调用各 Probe 完成漏洞检测"""

    def __init__(self, probes: List[BaseProbe] | None = None, max_workers: int = 10):
        self._probes = probes or []
        self._max_workers = max_workers

    def register_probe(self, probe: BaseProbe) -> None:
        self._probes.append(probe)

    def scan(self, task: ScanTask) -> ScanResult:
        result = ScanResult(task_id=task.id, target=task.target)
        context = ProbeContext(task.target, task.credentials)

        # TODO: 这里可以增加基础端口扫描、服务识别逻辑

        matched_probes = [p for p in self._probes if p.match(context)]
        futures = []
        lock = threading.Lock()

        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            for probe in matched_probes:
                futures.append(executor.submit(self._run_probe_safe, probe, context))

            for future in as_completed(futures):
                probe_result = future.result()
                if probe_result is not None:
                    with lock:
                        result.add_result(probe_result)

        return result

    @staticmethod
    def _run_probe_safe(probe: BaseProbe, context: ProbeContext):
        try:
            return probe.run(context)
        except Exception as exc:  # noqa: BLE001
            # 这里不抛出异常，避免单个插件导致整个任务失败，改为日志记录（后续接 logger）
            print(f"[ProbeError] {probe.__class__.__name__}: {exc}")
            return None


def load_builtin_probes() -> List[BaseProbe]:
    """
    预留：从 scan/poc 目录加载现有 PoC，或将其逐步改造成 BaseProbe 子类后自动发现。
    """
    return [
        RuijieStaticConvertProbe(),
    ]


