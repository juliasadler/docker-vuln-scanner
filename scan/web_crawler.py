"""
Web 爬虫骨架：
- 负责根据目标 URL 和范围（站点 / 目录 / 单页）进行链接发现与站点测绘
- 可逐步替换爬虫（如 requests+BeautifulSoup / aiohttp 等）
"""

from typing import List, Set
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup  # 若后续不希望依赖，可替换为简化版解析

from .web_task_models import WebTarget


class SimpleWebCrawler:
    def __init__(self, max_depth: int = 2, timeout: int = 5):
        self.max_depth = max_depth
        self.timeout = timeout

    def crawl(self, target: WebTarget) -> List[str]:
        """简单爬虫：从入口 URL 进行有限深度的链接抓取"""
        start_url = target.url
        visited: Set[str] = set()
        to_visit = [(start_url, 0)]

        parsed_start = urlparse(start_url)
        base_netloc = parsed_start.netloc

        while to_visit:
            url, depth = to_visit.pop(0)
            if url in visited or depth > self.max_depth:
                continue
            visited.add(url)

            try:
                resp = requests.get(url, timeout=self.timeout, verify=False)
            except Exception:
                continue

            if "text/html" not in resp.headers.get("Content-Type", ""):
                continue

            try:
                soup = BeautifulSoup(resp.text, "html.parser")
            except Exception:
                continue

            for a in soup.find_all("a", href=True):
                href = a["href"]
                next_url = urljoin(url, href)
                parsed_next = urlparse(next_url)

                # 限制在同站点内
                if parsed_next.netloc != base_netloc:
                    continue

                if next_url not in visited:
                    to_visit.append((next_url, depth + 1))

        return list(visited)


