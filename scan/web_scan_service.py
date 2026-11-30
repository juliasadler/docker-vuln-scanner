"""
Web 漏洞扫描核心服务（Web 扫描模块）。

注意：
- 仅在 scan 目录下新增，不修改现有 Flask 视图与业务代码。
- 未来可在视图中按需调用：
  - create_web_scan_task(url, ...) -> web_task_id
  - get_web_task_status(web_task_id) -> dict
  - start_web_background_worker()
"""

from typing import Dict, Any, Optional
from pathlib import Path

from .web_task_models import WebTarget, WebScanTask
from .web_task_manager import global_web_task_manager
from .web_task_models import WebScanResult
from .report_generator import generate_word_report


def start_web_background_worker() -> None:
    """启动 Web 扫描任务调度线程"""
    global_web_task_manager.start()


def create_web_scan_task(
    url: str,
    scope: str = "site",
    profile: str = "full",
    options: Optional[Dict[str, Any]] = None,
) -> str:
    """
    创建 Web 扫描任务：
    - 对应“用户在 Web 扫描页面输入 URL、选择扫描策略，点击开始扫描”
    """
    target = WebTarget(url=url, scope=scope)
    task = WebScanTask(target=target, profile=profile, options=options or {})
    global_web_task_manager.submit(task)
    return task.id


def get_web_task_status(task_id: str) -> Dict[str, Any]:
    """查询 Web 扫描任务状态，用于前端轮询显示进度和结果摘要"""
    task = global_web_task_manager.get_task(task_id)
    if not task:
        return {"exists": False}
    return {
        "exists": True,
        "task_id": task.id,
        "status": task.status.value,
        "progress": task.progress,
        "created_at": task.created_at.isoformat(),
        "pages_crawled": task.pages_crawled,
        "url_count": len(task.urls),
        "errors": task.errors,
    }


def attach_web_report_handler(report_output_dir: str) -> None:
    """
    设置 Web 扫描结果处理回调：
    - 扫描完成后自动生成 Web 漏洞报告（Word，可由现有流程转 PDF）
    - 预留写数据库逻辑，保存漏洞详情和报告路径
    """
    output_dir = Path(report_output_dir)

    def _handler(task: WebScanTask, result: WebScanResult):
        report_path = generate_word_report(result, str(output_dir))
        # TODO: 写入数据库，将 result.vulns 和 report_path 存储起来
        print(f"[WebReport] task={task.id} report={report_path}")

    global_web_task_manager.set_result_handler(_handler)


