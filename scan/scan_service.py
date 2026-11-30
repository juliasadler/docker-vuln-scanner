"""
服务器漏洞扫描核心服务。

注意：
- 本模块只新增在 scan 目录下，不修改现有 Flask 视图和业务代码。
- 未来可在视图中按需调用这里提供的接口函数完成集成：
  - create_scan_task(...) -> task_id
  - get_task_status(task_id) -> dict
  - start_background_worker() 启动后台任务调度
"""

from typing import Dict, Any, Optional

from .task_models import ScanTarget, ScanTask
from .task_manager import global_task_manager
from .report_generator import generate_word_report


def start_background_worker() -> None:
    """启动任务调度线程（建议在主程序初始化时调用一次）"""
    global_task_manager.start()


def create_scan_task(
    ip_or_host: str,
    ports: str = "1-65535",
    strategy: str = "full",
    credentials: Optional[Dict[str, Any]] = None,
    options: Optional[Dict[str, Any]] = None,
) -> str:
    """
    供现有界面调用的创建任务函数。
    对应“用户在页面添加扫描设备并输入 IP”这一流程。
    """
    target = ScanTarget(ip_or_host=ip_or_host, ports=ports)
    task = ScanTask(
        target=target,
        strategy=strategy,
        credentials=credentials or {},
        options=options or {},
    )
    global_task_manager.submit(task)
    return task.id


def get_task_status(task_id: str) -> Dict[str, Any]:
    """
    查询任务状态，用于“用户刷新任务列表查看状态”。
    只返回与前端展示相关的简要字段。
    """
    task = global_task_manager.get_task(task_id)
    if not task:
        return {"exists": False}
    return {
        "exists": True,
        "task_id": task.id,
        "status": task.status.value,
        "progress": task.progress,
        "created_at": task.created_at.isoformat(),
        "errors": task.errors,
    }


def attach_report_handler(report_output_dir: str) -> None:
    """
    设置全局结果处理回调：
    - 扫描完成后生成漏洞报告（Word，可再由现有导出流程转成 PDF）
    - 这里预留写数据库的逻辑（由调用方实现）
    """

    def _handler(task: ScanTask, result):
        # 生成报告文件
        report_path = generate_word_report(result, report_output_dir)
        # TODO: 在这里插入写数据库逻辑，保存 result.probe_results 及 report_path
        print(f"[Report] task={task.id} report={report_path}")

    global_task_manager.set_result_handler(_handler)


