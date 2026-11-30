import abc
from typing import Any, Dict

from .task_models import ScanTarget, ProbeResult


class ProbeContext:
    """执行单个漏洞检测时的上下文信息"""

    def __init__(self, target: ScanTarget, credentials: Dict[str, Any]):
        self.target = target
        self.credentials = credentials


class BaseProbe(abc.ABC):
    """漏洞检测插件基类，所有自定义 POC 插件应继承该类"""

    #: 插件元数据
    vuln_id: str = ""
    name: str = ""
    severity: str = "medium"

    @abc.abstractmethod
    def match(self, context: ProbeContext) -> bool:
        """判断当前 Probe 是否适用于指定目标（根据端口、服务指纹等）"""
        raise NotImplementedError

    @abc.abstractmethod
    def run(self, context: ProbeContext) -> ProbeResult | None:
        """执行漏洞检测，返回 ProbeResult，未命中则返回 None"""
        raise NotImplementedError


