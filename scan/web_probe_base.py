import abc
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import requests

from .web_task_models import WebTarget, WebVulnResult


class WebProbeContext:
    """Web 漏洞检测上下文信息"""

    def __init__(self, target: WebTarget, urls: list[str]):
        self.target = target
        self.urls = urls


class BaseWebProbe(abc.ABC):
    """
    Web 漏洞检测插件基类
    - 对应“专项检测模块”，如 SQL 注入、XSS、文件下载等
    """

    vuln_id: str = ""
    name: str = ""
    severity: str = "medium"

    @abc.abstractmethod
    def match(self, context: WebProbeContext) -> bool:
        """是否适用于当前目标（如按域名、路径关键字、端口等筛选）"""
        raise NotImplementedError

    @abc.abstractmethod
    def run(self, context: WebProbeContext) -> list[WebVulnResult]:
        """执行检测，返回一个或多个漏洞结果"""
        raise NotImplementedError

    # 可选辅助方法：向 Web 发送 HTTP 请求
    def _get(self, url: str, **kwargs) -> Optional[requests.Response]:
        try:
            return requests.get(url, timeout=kwargs.get("timeout", 5), verify=False)
        except Exception:
            return None


