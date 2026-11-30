from pathlib import Path
from typing import Union

from docx import Document  # 依赖在项目 requirements 已存在 Exportword.py，可复用

from task_models import ScanResult
from web_task_models import WebScanResult


def _render_server_results(doc: Document, result: ScanResult) -> None:
    doc.add_heading("服务器漏洞扫描报告", level=1)
    doc.add_paragraph(f"目标：{result.target.ip_or_host}")

    if not result.probe_results:
        doc.add_paragraph("未发现漏洞或未启用相关插件。")
        return

    for pr in result.probe_results:
        doc.add_heading(f"{pr.vuln_id or pr.name} - {pr.name}", level=2)
        doc.add_paragraph(f"危险等级：{pr.severity}")
        doc.add_paragraph(f"描述：{pr.description}")
        doc.add_paragraph(f"复现步骤：{pr.reproduce}")
        if pr.request_example:
            doc.add_paragraph(f"请求示例：{pr.request_example}")
        if pr.response_example:
            doc.add_paragraph(f"响应示例：{pr.response_example}")
        if pr.remediation:
            doc.add_paragraph(f"修复建议：{pr.remediation}")


def _render_web_results(doc: Document, result: WebScanResult) -> None:
    doc.add_heading("Web 应用漏洞扫描报告", level=1)
    doc.add_paragraph(f"目标：{result.target.url}")
    doc.add_paragraph(f"发现 URL 数量：{len(result.urls)}")

    if not result.vulns:
        doc.add_paragraph("未检测到漏洞。")
        return

    for vuln in result.vulns:
        doc.add_heading(f"{vuln.vuln_id or vuln.name} - {vuln.name}", level=2)
        doc.add_paragraph(f"危险等级：{vuln.severity}")
        doc.add_paragraph(f"URL：{vuln.url}")
        if vuln.param:
            doc.add_paragraph(f"参数：{vuln.param}")
        doc.add_paragraph(f"描述：{vuln.description}")
        if vuln.payload:
            doc.add_paragraph(f"Payload：{vuln.payload}")
        if vuln.request_raw:
            doc.add_paragraph(f"请求示例：{vuln.request_raw[:400]}")
        if vuln.response_raw:
            doc.add_paragraph(f"响应示例：{vuln.response_raw[:400]}")
        if vuln.remediation:
            doc.add_paragraph(f"修复建议：{vuln.remediation}")


def generate_word_report(result: Union[ScanResult, WebScanResult], output_dir: str) -> Path:
    """
    生成基础漏洞报告，供现有导出流程参考或后续转换为 PDF。
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    doc = Document()
    if isinstance(result, WebScanResult):
        _render_web_results(doc, result)
    else:
        _render_server_results(doc, result)

    report_type = "web" if isinstance(result, WebScanResult) else "server"
    file_name = f"{result.task_id}_{report_type}_scan_report.docx"
    full_path = output_path / file_name
    doc.save(full_path)
    return full_path


