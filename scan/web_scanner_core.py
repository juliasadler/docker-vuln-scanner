import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import List

from .web_task_models import WebScanTask, WebScanResult
from .web_crawler import SimpleWebCrawler
from .web_probe_base import BaseWebProbe, WebProbeContext
from .web_probes import CailsoftDownloadBuilderProbe, H3CFileReadProbe


class WebCompositeScanner:
    """
    Web 组合扫描器：
    - 负责调用爬虫进行站点测绘
    - 根据策略选择 WebProbe 进行漏洞检测
    """

    def __init__(self, probes: List[BaseWebProbe] | None = None, max_workers: int = 10):
        self._probes = probes or []
        self._max_workers = max_workers
        self._crawler = SimpleWebCrawler()

    def register_probe(self, probe: BaseWebProbe) -> None:
        self._probes.append(probe)

    def scan(self, task: WebScanTask) -> WebScanResult:
        # 1. 爬行与站点测绘
        urls = self._crawler.crawl(task.target)
        task.urls = urls
        task.pages_crawled = len(urls)

        result = WebScanResult(task_id=task.id, target=task.target, urls=urls)
        context = WebProbeContext(task.target, urls)

        # 2. 选择适用的 Probe（可按 profile 过滤）
        matched_probes = [p for p in self._probes if p.match(context)]

        futures = []
        lock = threading.Lock()
        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            for probe in matched_probes:
                futures.append(executor.submit(self._run_probe_safe, probe, context))

            for future in as_completed(futures):
                vulns = future.result()
                if not vulns:
                    continue
                with lock:
                    for v in vulns:
                        result.add_vuln(v)

        return result

    @staticmethod
    def _run_probe_safe(probe: BaseWebProbe, context: WebProbeContext):
        try:
            return probe.run(context)
        except Exception as exc:  # noqa: BLE001
            print(f"[WebProbeError] {probe.__class__.__name__}: {exc}")
            return []


def load_builtin_web_probes() -> List[BaseWebProbe]:
    """
    预留入口：
    - 后续可将 scan/poc 下的 Web POC 逐步改造为 BaseWebProbe 子类，并在此统一加载。
    """
    return [
        CailsoftDownloadBuilderProbe(),
        H3CFileReadProbe(),
    ]


