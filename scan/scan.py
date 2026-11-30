#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
基于Docker的自动化漏洞扫描器 - 扫描功能核心模块
=================================================
实现了服务器漏洞扫描和Web应用漏洞扫描功能。

架构设计理念：
1. 分层架构：协议层 → 业务逻辑层 → 数据访问层 → 存储层
2. 状态机模式：管理扫描任务的生命周期状态转换
3. 策略模式：支持多种扫描引擎的统一接口
4. 工厂模式：动态创建不同类型的扫描任务

对应项目模块：
- 系统级扫描：check_gvm/gvmcheck.py
- Web应用扫描：check_webscan/disweb.py
- 报告生成：Exportword.py

作者: 
创建时间: 2025-09-10
版本: 1.0.0
"""

import abc
import enum
import json
import time
import base64
import logging
import threading
from typing import Dict, List, Optional, Tuple, Callable
from datetime import datetime
from dataclasses import dataclass, field
from pathlib import Path

from scan_service import (
    start_background_worker as start_system_worker,
    create_scan_task as create_system_async_task,
    get_task_status as get_system_async_status,
    attach_report_handler as attach_system_report_handler,
)
from web_scan_service import (
    start_web_background_worker,
    create_web_scan_task,
    get_web_task_status,
    attach_web_report_handler,
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


# ============================================================================
# 第一部分：核心数据结构定义
# ============================================================================

class ScanStatus(enum.Enum):
    """扫描任务状态枚举"""
    NEW = "新增"
    QUEUED = "队列中"
    RUNNING = "扫描中"
    DONE = "完成"
    ERROR = "状态异常"


class VulnerabilityLevel(enum.Enum):
    """漏洞风险等级枚举"""
    CRITICAL = "严重风险"
    HIGH = "高风险"
    MEDIUM = "中风险"
    LOW = "低风险"
    INFO = "信息性"
    NONE = "未发现风险"


class ScanType(enum.Enum):
    """扫描类型枚举"""
    SYSTEM_SCAN = "系统级扫描"
    WEB_SCAN = "Web应用扫描"


@dataclass
class ScanTarget:
    """扫描目标数据类"""
    name: str
    address: str
    target_id: str = ""
    description: str = ""
    created_time: datetime = field(default_factory=datetime.now)


@dataclass
class ScanTask:
    """扫描任务数据类"""
    task_id: str
    task_name: str
    target: ScanTarget
    scan_type: ScanType
    status: ScanStatus = ScanStatus.NEW
    vulnerability_level: VulnerabilityLevel = VulnerabilityLevel.NONE
    created_time: datetime = field(default_factory=datetime.now)
    start_time: Optional[datetime] = None
    end_time: Optional[datetime] = None
    progress: int = 0


@dataclass
class ScanReport:
    """扫描报告数据类"""
    report_id: str
    task_id: str
    target_address: str
    scan_type: str
    start_time: datetime
    end_time: datetime
    duration: str
    vulnerability_count: Dict[str, int] = field(default_factory=dict)
    vulnerabilities: List[Dict] = field(default_factory=list)
    txt_report: Optional[str] = None
    pdf_report: Optional[str] = None


# ============================================================================
# 第二部分：扫描引擎抽象接口（策略模式）
# ============================================================================

class ScannerInterface(abc.ABC):
    """扫描器抽象基类"""
    
    @abc.abstractmethod
    def create_target(self, name: str, address: str, **kwargs) -> str:
        """创建扫描目标"""
        pass
    
    @abc.abstractmethod
    def create_task(self, target_id: str, task_name: str, **kwargs) -> str:
        """创建扫描任务"""
        pass
    
    @abc.abstractmethod
    def start_task(self, task_id: str) -> bool:
        """启动扫描任务"""
        pass
    
    @abc.abstractmethod
    def get_task_status(self, task_id: str) -> Tuple[ScanStatus, int]:
        """获取任务状态"""
        pass
    
    @abc.abstractmethod
    def get_report(self, task_id: str) -> ScanReport:
        """获取扫描报告"""
        pass
    
    @abc.abstractmethod
    def delete_task(self, task_id: str, target_id: str) -> bool:
        """删除扫描任务"""
        pass


# ============================================================================
# 第三部分：系统级扫描实现
# ============================================================================

class SystemScanner(ScannerInterface):
    """
    系统级漏洞扫描器
    独立实现的系统漏洞扫描功能，不依赖外部服务
    
    功能说明：
    1. 端口扫描和服务识别
    2. 操作系统指纹识别
    3. 常见漏洞检测（弱密码、未授权访问等）
    4. 生成扫描报告
    """
    
    def __init__(self, scan_config: Optional[Dict[str, str]] = None):
        self.scan_config = scan_config or {}
        # 任务与目标缓存（仅在本扫描器内部使用）
        self.scan_tasks: Dict[str, Dict] = {}
        self.targets: Dict[str, str] = {}
        logger.info("SystemScanner initialized")
    
    def create_target(self, name: str, address: str, **kwargs) -> str:
        """创建扫描目标"""
        logger.info(f"Creating target: {name} ({address})")
        target_id = f"sys_target_{int(time.time())}_{hash(address) % 10000}"
        # 缓存目标地址，供后续扫描使用
        self.targets[target_id] = address
        return target_id
    
    def create_task(self, target_id: str, task_name: str, **kwargs) -> str:
        """创建扫描任务"""
        logger.info(f"Task auto-created for target: {target_id}")
        task_id = f"sys_task_{int(time.time())}_{hash(task_name) % 10000}"
        self.scan_tasks[task_id] = {
            'target_id': target_id,
            'task_name': task_name,
            'status': 'NEW',
            'progress': 0,
            'created_time': datetime.now()
        }
        return task_id
    
    def start_task(self, task_id: str) -> bool:
        """启动扫描任务"""
        logger.info(f"Starting task: {task_id}")
        if task_id in self.scan_tasks:
            self.scan_tasks[task_id]['status'] = 'RUNNING'
            self.scan_tasks[task_id]['start_time'] = datetime.now()
            # 在后台线程中执行实际扫描，避免阻塞调用方
            thread = threading.Thread(target=self._run_scan, args=(task_id,), daemon=True)
            thread.start()
            return True
        return False

    def _run_scan(self, task_id: str) -> None:
        """内部方法：执行系统级漏洞扫描并更新任务结果"""
        from system_scanner_impl import execute_system_vulnerability_scan

        task = self.scan_tasks.get(task_id)
        if not task:
            return

        target_id = task.get('target_id')
        target_address = self.targets.get(target_id, "")

        try:
            logger.info(f"Executing system vulnerability scan for task {task_id}")
            scan_result = execute_system_vulnerability_scan(
                target_address,
                scan_config=self.scan_config
            )
            task['status'] = 'DONE' if scan_result.get('success') else 'ERROR'
            task['progress'] = 100
            task['end_time'] = datetime.now()
            task['target_address'] = target_address
            task['vulnerability_count'] = scan_result.get('vulnerability_count', {})
            task['vulnerabilities'] = scan_result.get('vulnerabilities', [])
            task['raw_result'] = scan_result
        except Exception as exc:  # noqa: BLE001
            logger.error(f"System scan failed for task {task_id}: {exc}")
            task['status'] = 'ERROR'
            task['progress'] = 100
    
    def get_task_status(self, task_id: str) -> Tuple[ScanStatus, int]:
        """获取任务状态"""
        if task_id not in self.scan_tasks:
            return (ScanStatus.ERROR, 0)
        
        task = self.scan_tasks[task_id]
        status_map = {
            'NEW': ScanStatus.NEW,
            'RUNNING': ScanStatus.RUNNING,
            'DONE': ScanStatus.DONE,
            'ERROR': ScanStatus.ERROR
        }
        return (status_map.get(task['status'], ScanStatus.ERROR), task.get('progress', 0))
    
    def get_report(self, task_id: str) -> ScanReport:
        """获取扫描报告"""
        logger.info(f"Getting report for task: {task_id}")
        
        if task_id not in self.scan_tasks:
            raise ValueError(f"Task not found: {task_id}")
        
        task = self.scan_tasks[task_id]
        start_time = task.get('start_time', datetime.now())
        end_time = task.get('end_time', datetime.now())
        duration = str(end_time - start_time)
        vuln_count = task.get('vulnerability_count', {})
        vulns = task.get('vulnerabilities', [])

        return ScanReport(
            report_id=f"sys_report_{task_id}",
            task_id=task_id,
            target_address=task.get('target_address', ''),
            scan_type="系统级扫描",
            start_time=start_time,
            end_time=end_time,
            duration=duration,
            vulnerability_count=vuln_count,
            vulnerabilities=vulns
        )
    
    def delete_task(self, task_id: str, target_id: str) -> bool:
        """删除任务和目标"""
        logger.info(f"Deleting task: {task_id}")
        return True


# ============================================================================
# 第四部分：Web应用扫描实现
# ============================================================================

class WebScanner(ScannerInterface):
    """
    Web应用漏洞扫描器
    独立实现的Web漏洞扫描功能，不依赖外部服务
    
    功能说明：
    1. URL爬取和页面发现
    2. SQL注入检测
    3. XSS漏洞检测
    4. 敏感信息泄露检测
    """
    
    def __init__(self, scan_config: Optional[Dict[str, str]] = None):
        self.scan_config = scan_config or {}
        self.scan_tasks: Dict[str, Dict] = {}
        self.targets: Dict[str, str] = {}
        logger.info("WebScanner initialized")
    
    def create_target(self, name: str, address: str, **kwargs) -> str:
        """创建扫描目标"""
        logger.info(f"Creating target: {name} ({address})")
        target_id = f"web_target_{int(time.time())}_{hash(address) % 10000}"
        self.targets[target_id] = address
        return target_id
    
    def create_task(self, target_id: str, task_name: str, **kwargs) -> str:
        """创建扫描任务"""
        logger.info(f"Creating scan for target: {target_id}")
        task_id = f"web_task_{int(time.time())}_{hash(task_name) % 10000}"
        self.scan_tasks[task_id] = {
            'target_id': target_id,
            'task_name': task_name,
            'status': 'NEW',
            'progress': 0,
            'created_time': datetime.now()
        }
        return task_id
    
    def start_task(self, task_id: str) -> bool:
        """启动扫描任务（自动启动）"""
        logger.info(f"Scan auto-started: {task_id}")
        if task_id in self.scan_tasks:
            self.scan_tasks[task_id]['status'] = 'RUNNING'
            self.scan_tasks[task_id]['start_time'] = datetime.now()
            thread = threading.Thread(target=self._run_scan, args=(task_id,), daemon=True)
            thread.start()
            return True
        return False

    def _run_scan(self, task_id: str) -> None:
        """内部方法：执行 Web 应用漏洞扫描并更新任务结果"""
        from web_scanner_impl import execute_web_vulnerability_scan

        task = self.scan_tasks.get(task_id)
        if not task:
            return

        target_id = task.get('target_id')
        target_url = self.targets.get(target_id, "")

        try:
            logger.info(f"Executing web vulnerability scan for task {task_id}")
            scan_result = execute_web_vulnerability_scan(
                target_url,
                scan_config=self.scan_config
            )
            task['status'] = 'DONE' if scan_result.get('success') else 'ERROR'
            task['progress'] = 100
            task['end_time'] = datetime.now()
            task['target_address'] = target_url
            task['vulnerability_count'] = scan_result.get('vulnerability_count', {})
            task['vulnerabilities'] = scan_result.get('vulnerabilities', [])
            task['raw_result'] = scan_result
        except Exception as exc:  # noqa: BLE001
            logger.error(f"Web scan failed for task {task_id}: {exc}")
            task['status'] = 'ERROR'
            task['progress'] = 100
    
    def get_task_status(self, task_id: str) -> Tuple[ScanStatus, int]:
        """获取扫描状态"""
        if task_id not in self.scan_tasks:
            return (ScanStatus.ERROR, 0)
        
        task = self.scan_tasks[task_id]
        status_map = {
            'NEW': ScanStatus.NEW,
            'RUNNING': ScanStatus.RUNNING,
            'DONE': ScanStatus.DONE,
            'ERROR': ScanStatus.ERROR
        }
        return (status_map.get(task['status'], ScanStatus.ERROR), task.get('progress', 0))
    
    def get_report(self, task_id: str) -> ScanReport:
        """获取扫描报告"""
        logger.info(f"Getting report for scan: {task_id}")
        
        if task_id not in self.scan_tasks:
            raise ValueError(f"Task not found: {task_id}")
        
        task = self.scan_tasks[task_id]
        start_time = task.get('start_time', datetime.now())
        end_time = task.get('end_time', datetime.now())
        duration = str(end_time - start_time)
        vuln_count = task.get('vulnerability_count', {})
        vulns = task.get('vulnerabilities', [])

        return ScanReport(
            report_id=f"web_report_{task_id}",
            task_id=task_id,
            target_address=task.get('target_address', ''),
            scan_type="Web应用扫描",
            start_time=start_time,
            end_time=end_time,
            duration=duration,
            vulnerability_count=vuln_count,
            vulnerabilities=vulns
        )
    
    def delete_task(self, task_id: str, target_id: str) -> bool:
        """删除任务和目标"""
        logger.info(f"Deleting target: {target_id}")
        return True


# ============================================================================
# 第五部分：扫描管理器（工厂模式）
# ============================================================================

class ScanManager:
    """
    扫描管理器
    统一管理不同类型的扫描任务
    
    职责：
    1. 创建和管理扫描任务
    2. 协调不同扫描引擎
    3. 任务状态跟踪
    4. 报告生成和导出
    """
    
    def __init__(self):
        self.scanners: Dict[ScanType, ScannerInterface] = {}
        self.tasks: Dict[str, ScanTask] = {}
        logger.info("ScanManager initialized")
    
    def register_scanner(self, scan_type: ScanType, scanner: ScannerInterface):
        """注册扫描器"""
        self.scanners[scan_type] = scanner
        logger.info(f"Scanner registered: {scan_type.value}")
    
    def create_scan_task(
        self,
        name: str,
        address: str,
        scan_type: ScanType,
        **kwargs
    ) -> ScanTask:
        """创建扫描任务"""
        scanner = self.scanners.get(scan_type)
        if not scanner:
            raise ValueError(f"Scanner not found for type: {scan_type}")
        
        # 创建目标
        target_id = scanner.create_target(name, address, **kwargs)
        target = ScanTarget(name=name, address=address, target_id=target_id)
        
        # 创建任务
        task_name = f"{scan_type.value} - {name}"
        task_id = scanner.create_task(target_id, task_name, **kwargs)
        
        task = ScanTask(
            task_id=task_id,
            task_name=task_name,
            target=target,
            scan_type=scan_type
        )
        
        self.tasks[task_id] = task
        logger.info(f"Scan task created: {task_id}")
        
        return task
    
    def start_scan(self, task_id: str) -> bool:
        """启动扫描"""
        task = self.tasks.get(task_id)
        if not task:
            raise ValueError(f"Task not found: {task_id}")
        
        scanner = self.scanners.get(task.scan_type)
        if scanner.start_task(task_id):
            task.status = ScanStatus.RUNNING
            task.start_time = datetime.now()
            logger.info(f"Scan started: {task_id}")
            return True
        return False
    
    def get_scan_status(self, task_id: str) -> Dict:
        """获取扫描状态"""
        task = self.tasks.get(task_id)
        if not task:
            raise ValueError(f"Task not found: {task_id}")
        
        scanner = self.scanners.get(task.scan_type)
        status, progress = scanner.get_task_status(task_id)
        
        task.status = status
        task.progress = progress
        
        if status == ScanStatus.DONE and not task.end_time:
            task.end_time = datetime.now()
        
        return {
            'task_id': task_id,
            'task_name': task.task_name,
            'status': status.value,
            'progress': progress,
            'scan_type': task.scan_type.value,
            'target': task.target.address
        }
    
    def get_scan_report(self, task_id: str) -> ScanReport:
        """获取扫描报告"""
        task = self.tasks.get(task_id)
        if not task:
            raise ValueError(f"Task not found: {task_id}")
        
        scanner = self.scanners.get(task.scan_type)
        report = scanner.get_report(task_id)
        
        # 更新任务漏洞等级
        task.vulnerability_level = report.get_risk_level() if hasattr(report, 'get_risk_level') else VulnerabilityLevel.NONE
        
        logger.info(f"Report generated: {report.report_id}")
        return report
    
    def delete_scan(self, task_id: str) -> bool:
        """删除扫描任务"""
        task = self.tasks.get(task_id)
        if not task:
            raise ValueError(f"Task not found: {task_id}")
        
        scanner = self.scanners.get(task.scan_type)
        if scanner.delete_task(task_id, task.target.target_id):
            del self.tasks[task_id]
            logger.info(f"Scan deleted: {task_id}")
            return True
        return False


# ============================================================================
# 第六部分：使用示例
# ============================================================================

def main():
    """
    使用示例
    演示如何使用扫描管理器进行系统级扫描和Web应用扫描
    """
    
    print("=" * 70)
    print("基于Docker的自动化漏洞扫描器 - 扫描功能演示")
    print("=" * 70)
    print()
    
    # 初始化扫描管理器
    manager = ScanManager()
    
    # 配置系统级扫描器
    system_scanner = SystemScanner()
    manager.register_scanner(ScanType.SYSTEM_SCAN, system_scanner)
    
    # 配置Web应用扫描器
    web_scanner = WebScanner()
    manager.register_scanner(ScanType.WEB_SCAN, web_scanner)
    
    print("✓ 扫描器初始化完成")
    print()
    
    # 示例1：创建系统级扫描任务
    print("【示例1】系统级漏洞扫描")
    print("-" * 70)
    task1 = manager.create_scan_task(
        name="服务器A",
        address="127.0.0.1",
        scan_type=ScanType.SYSTEM_SCAN
    )
    print(f"任务ID: {task1.task_id}")
    print(f"任务名称: {task1.task_name}")
    print(f"目标地址: {task1.target.address}")
    print(f"扫描类型: {task1.scan_type.value}")
    print()
    
    # 示例2：创建Web应用扫描任务
    print("【示例2】Web应用漏洞扫描")
    print("-" * 70)
    task2 = manager.create_scan_task(
        name="公司官网",
        address="http://www.example.com",
        scan_type=ScanType.WEB_SCAN,
        profile_id="11111111-1111-1111-1111-111111111111"
    )
    print(f"任务ID: {task2.task_id}")
    print(f"任务名称: {task2.task_name}")
    print(f"目标地址: {task2.target.address}")
    print(f"扫描类型: {task2.scan_type.value}")
    print()
    
    # 示例3：启动扫描
    print("【示例3】启动扫描任务")
    print("-" * 70)
    manager.start_scan(task1.task_id)
    print(f"✓ 系统级扫描已启动: {task1.task_id}")
    manager.start_scan(task2.task_id)
    print(f"✓ Web应用扫描已启动: {task2.task_id}")
    print()
    
    # 示例4：查询扫描状态
    print("【示例4】查询扫描状态")
    print("-" * 70)
    status1 = manager.get_scan_status(task1.task_id)
    print(f"任务: {status1['task_name']}")
    print(f"状态: {status1['status']}")
    print(f"进度: {status1['progress']}%")
    print()
    
    # 示例5：获取扫描报告
    print("【示例5】获取扫描报告")
    print("-" * 70)
    print("注意：实际使用时需等待扫描完成后再获取报告")
    print("报告包含：")
    print("  - 漏洞统计（严重/高危/中危/低危）")
    print("  - 漏洞详情列表")
    print("  - TXT/PDF格式报告")
    print()
    
    print("=" * 70)
    print("演示完成")
    print("=" * 70)

    # 新增：演示异步扫描任务调度框架
    demo_async_engine()


def _ensure_report_dir() -> str:
    report_dir = Path.cwd() / "dumpfiles"
    report_dir.mkdir(parents=True, exist_ok=True)
    return str(report_dir)


def _poll_async_task(
    label: str,
    task_id: str,
    getter: Callable[[str], Dict],
    wait_seconds: int = 2,
    max_rounds: int = 20,
) -> None:
    for _ in range(max_rounds):
        status = getter(task_id)
        if not status.get("exists"):
            print(f"[{label}] 任务 {task_id} 不存在或已被删除")
            return
        print(
            f"[{label}] 任务 {task_id} 状态：{status['status']} "
            f"进度：{status.get('progress', 0)}%"
        )
        if status["status"] in {"SUCCESS", "FAILED", "STOPPED"}:
            return
        time.sleep(wait_seconds)
    print(f"[{label}] 任务 {task_id} 仍在执行，可稍后在页面继续查看")


def demo_async_engine():
    """
    演示 scan_service / web_scan_service 的任务调度能力
    """
    print()
    print("【示例6】异步扫描调度框架")
    print("-" * 70)
    report_dir = _ensure_report_dir()

    attach_system_report_handler(report_dir)
    attach_web_report_handler(report_dir)
    start_system_worker()
    start_web_background_worker()

    system_task_id = create_system_async_task("127.0.0.1", ports="1-200")
    web_task_id = create_web_scan_task("http://example.com", scope="site")

    print(f"系统异步任务：{system_task_id}")
    print(f"Web 异步任务：{web_task_id}")
    print("开始轮询任务状态（示意）...")

    _poll_async_task("系统扫描", system_task_id, get_system_async_status)
    _poll_async_task("Web扫描", web_task_id, get_web_task_status)

    print("异步扫描演示结束，可在 dumpfiles 目录查看生成的报告占位文件。")


# ============================================================================
# 第七部分：导入扫描实现函数
# ============================================================================

# 从独立模块导入扫描函数
from system_scanner_impl import execute_system_vulnerability_scan
from web_scanner_impl import execute_web_vulnerability_scan


if __name__ == "__main__":
    main()
