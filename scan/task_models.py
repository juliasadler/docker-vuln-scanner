import enum
import uuid
import datetime
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Any


class TaskStatus(str, enum.Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    SUCCESS = "SUCCESS"
    FAILED = "FAILED"
    STOPPED = "STOPPED"


@dataclass
class ScanTarget:
    ip_or_host: str
    ports: str = "1-65535"
    tags: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanTask:
    """服务器漏洞扫描任务模型（独立于现有代码，可由视图层调用创建/查询）"""

    target: ScanTarget
    strategy: str = "full"  # full / fast / custom
    credentials: Dict[str, Any] = field(default_factory=dict)
    options: Dict[str, Any] = field(default_factory=dict)

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    status: TaskStatus = TaskStatus.PENDING
    created_at: datetime.datetime = field(default_factory=datetime.datetime.utcnow)
    started_at: Optional[datetime.datetime] = None
    finished_at: Optional[datetime.datetime] = None

    progress: int = 0  # 0-100
    summary: Dict[str, Any] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)


@dataclass
class ProbeResult:
    vuln_id: str
    name: str
    severity: str
    description: str
    reproduce: str
    request_example: Optional[str] = None
    response_example: Optional[str] = None
    remediation: Optional[str] = None
    extra: Dict[str, Any] = field(default_factory=dict)


@dataclass
class ScanResult:
    task_id: str
    target: ScanTarget
    created_at: datetime.datetime = field(default_factory=datetime.datetime.utcnow)
    probe_results: List[ProbeResult] = field(default_factory=list)

    def add_result(self, result: ProbeResult) -> None:
        self.probe_results.append(result)


