import enum
import uuid
import datetime
from dataclasses import dataclass, field
from typing import Dict, Any, List, Optional


class WebTaskStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    STOPPED = "STOPPED"


@dataclass
class WebTarget:
    """Web 扫描目标配置"""

    url: str
    scope: str = "site"  # site / directory / url
    tags: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WebScanTask:
    """Web 漏洞扫描任务模型"""

    target: WebTarget
    profile: str = "full"  # full / high_risk / custom
    options: Dict[str, Any] = field(default_factory=dict)

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: WebTaskStatus = WebTaskStatus.PENDING
    created_at: datetime.datetime = field(default_factory=datetime.datetime.utcnow)
    started_at: Optional[datetime.datetime] = None
    finished_at: Optional[datetime.datetime] = None

    progress: int = 0  # 0-100
    pages_crawled: int = 0
    urls: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)


@dataclass
class WebVulnResult:
    vuln_id: str
    name: str
    severity: str
    url: str
    param: Optional[str]
    description: str
    payload: Optional[str] = None
    request_raw: Optional[str] = None
    response_raw: Optional[str] = None
    remediation: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class WebScanResult:
    task_id: str
    target: WebTarget
    created_at: datetime.datetime = field(default_factory=datetime.datetime.utcnow)
    urls: List[str] = field(default_factory=list)
    vulns: List[WebVulnResult] = field(default_factory=list)

    def add_vuln(self, vuln: WebVulnResult) -> None:
        self.vulns.append(vuln)


