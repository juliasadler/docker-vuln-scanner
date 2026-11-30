from docx import Document
from docx.shared import Pt, RGBColor, Inches
from docx.enum.text import WD_PARAGRAPH_ALIGNMENT
from datetime import datetime, timedelta
from docx2pdf import convert
import os

def create_vulnerability_report(output_file, vulnerabilities, scan_details):
    """
    创建漏洞报告Word文档
    
    参数:
        output_file: 输出文件路径(.docx)
        vulnerabilities: 漏洞列表，每个漏洞是一个字典
        scan_details: 扫描详情字典，包含目标、类型等信息
    """
    # 创建新文档
    doc = Document()
    
    # 设置默认字体
    doc.styles['Normal'].font.name = '微软雅黑'
    doc.styles['Normal'].font.size = Pt(10.5)
    
    # 添加标题
    title = doc.add_heading('WEB漏洞扫描报告', level=0)
    title.alignment = WD_PARAGRAPH_ALIGNMENT.CENTER
    title.runs[0].font.size = Pt(16)
    title.runs[0].font.bold = True
    
    # 添加报告日期
    report_date = doc.add_paragraph(f"报告生成日期: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_date.alignment = WD_PARAGRAPH_ALIGNMENT.RIGHT
    report_date.runs[0].font.size = Pt(9)
    
    # 添加扫描详情部分
    doc.add_heading('扫描详情', level=1)
    
    # 创建扫描详情表格
    details_table = doc.add_table(rows=4, cols=2)
    details_table.style = 'Light Shading Accent 1'
    
    # 设置表格列宽
    details_table.columns[0].width = Inches(1.5)
    details_table.columns[1].width = Inches(4.5)
    
    # 填充扫描详情数据
    details_rows = details_table.rows
    details_rows[0].cells[0].text = "扫描目标"
    details_rows[0].cells[1].text = scan_details.get('target', '未指定')
    
    details_rows[1].cells[0].text = "扫描类型"
    details_rows[1].cells[1].text = scan_details.get('scan_type', '未指定')
    
    details_rows[2].cells[0].text = "开始时间"
    details_rows[2].cells[1].text = scan_details.get('start_time', '未记录')
    
    details_rows[3].cells[0].text = "扫描持续时间"
    details_rows[3].cells[1].text = scan_details.get('duration', '未记录')
    
    # 添加漏洞列表标题
    doc.add_heading('漏洞列表', level=1)
    
    # 添加漏洞表格
    table = doc.add_table(rows=1, cols=5)
    table.style = 'Light Shading Accent 1'
    
    # 设置表格标题行
    hdr_cells = table.rows[0].cells
    hdr_cells[0].text = '漏洞名称'
    hdr_cells[1].text = '发现时间'
    hdr_cells[2].text = '风险等级'
    hdr_cells[3].text = '漏洞描述'
    hdr_cells[4].text = '修复建议'
    
    # 设置表头样式
    for cell in hdr_cells:
        for paragraph in cell.paragraphs:
            for run in paragraph.runs:
                run.font.bold = True
    
    # 添加漏洞数据
    for vuln in vulnerabilities:
        row_cells = table.add_row().cells
        row_cells[0].text = vuln.get('漏洞名称', '')
        row_cells[1].text = vuln.get('发现时间', '')
        
        # 根据风险等级设置颜色
        risk_level = vuln.get('风险等级', '')
        row_cells[2].text = risk_level
        if risk_level == '严重':
            set_cell_color(row_cells[2], RGBColor(255, 0, 0))  # 红色
        elif risk_level == '高危':
            set_cell_color(row_cells[2], RGBColor(255, 133, 102))  # 半红色
        elif risk_level == '中危':
            set_cell_color(row_cells[2], RGBColor(255, 165, 0))  # 橙色
        elif risk_level == '低危':
            set_cell_color(row_cells[2], RGBColor(0, 128, 0))  # 绿色
        else:
            set_cell_color(row_cells[2], RGBColor(102, 163, 255))  # 蓝色
        
        row_cells[3].text = vuln.get('漏洞描述', '')
        row_cells[4].text = vuln.get('修复建议', '')
    
    # 添加总结
    doc.add_heading('总结', level=1)
    summary = doc.add_paragraph()
    summary.add_run("扫描结果概述:\n").bold = True
    summary.add_run(f"本次扫描共发现{len(vulnerabilities)}个漏洞，其中")
    summary.add_run(f"严重{sum(1 for v in vulnerabilities if v.get('风险等级') == '严重')}个").bold = True
    summary.add_run("，")
    summary.add_run(f"高危{sum(1 for v in vulnerabilities if v.get('风险等级') == '高危')}个").bold = True
    summary.add_run("，")
    summary.add_run(f"中危{sum(1 for v in vulnerabilities if v.get('风险等级') == '中危')}个").bold = True
    summary.add_run("，")
    summary.add_run(f"低危{sum(1 for v in vulnerabilities if v.get('风险等级') == '低危')}个").bold = True
    summary.add_run("，")
    summary.add_run(f"信息性{sum(1 for v in vulnerabilities if v.get('风险等级') == '信息性')}个").bold = True
    summary.add_run("。")
    
    # 添加风险评估
    doc.add_paragraph("\n风险评估:", style='Heading 5')
    risk_assessment = doc.add_paragraph()
    risk_assessment.add_run("• 严重漏洞: ").bold = True
    risk_assessment.add_run("需要马上修复，可能直接导致系统被入侵或数据泄露\n")
    risk_assessment.add_run("• 高危漏洞: ").bold = True
    risk_assessment.add_run("需要立即修复，可能直接导致系统被入侵或数据泄露\n")
    risk_assessment.add_run("• 中危漏洞: ").bold = True
    risk_assessment.add_run("建议尽快修复，可能在一定条件下被利用\n")
    risk_assessment.add_run("• 低危漏洞: ").bold = True
    risk_assessment.add_run("建议修复，风险较低但可能成为攻击入口\n")
    risk_assessment.add_run("• 信息性漏洞: ").bold = True
    risk_assessment.add_run("不用修复，风险较低可供了解系统信息")
    
    # 保存文档
    doc.save(output_file)
    print(f"Word报告已生成: {output_file}")
    
    return output_file

def set_cell_color(cell, color):
    """设置单元格文本颜色"""
    for paragraph in cell.paragraphs:
        for run in paragraph.runs:
            run.font.color.rgb = color

def convert_to_pdf(input_docx, output_pdf=None):
    """
    将Word文档转换为PDF
    
    参数:
        input_docx: 输入的Word文件路径
        output_pdf: 输出的PDF文件路径(可选)
    """
    if output_pdf is None:
        output_pdf_true = os.path.join(os.getcwd(), 'WEB漏洞扫描报告_report.pdf')
    else:
        output_pdf = 'dumpfiles\\' +  output_pdf + '_report.pdf'
        output_pdf_true = os.path.join(os.getcwd(), output_pdf)
    
    convert(input_docx, output_pdf_true)
    print(f"PDF报告已生成: {output_pdf_true}")
    
    return output_pdf_true

'''
# 示例扫描详情
sample_scan_details = {
    "target": "https://example.com",
    "scan_type": "全面扫描(Web应用+API)",
    "start_time": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
    "duration": "2小时15分钟"
}

# 示例漏洞数据
sample_vulnerabilities = [
    {
        "漏洞名称": "SQL注入漏洞",
        "发现时间": "2023-05-10 14:30",
        "风险等级": "高危",
        "漏洞描述": "在用户登录接口发现SQL注入漏洞，攻击者可通过构造特殊输入获取数据库敏感信息。",
        "修复建议": "1. 使用参数化查询\n2. 对输入进行严格验证\n3. 使用ORM框架\n4. 实施最小权限原则"
    },
    {
        "漏洞名称": "跨站脚本(XSS)",
        "发现时间": "2023-05-10 15:45",
        "风险等级": "中危",
        "漏洞描述": "在用户评论功能中发现存储型XSS漏洞，攻击者可注入恶意脚本影响其他用户。",
        "修复建议": "1. 对用户输入进行HTML编码\n2. 设置Content Security Policy\n3. 使用XSS过滤库\n4. 实施输出编码"
    },
    {
        "漏洞名称": "过时的软件版本",
        "发现时间": "2023-05-11 09:15",
        "风险等级": "低危",
        "漏洞描述": "检测到使用的Apache Tomcat版本为8.5.30，存在已知漏洞(CVE-2020-1938等)。",
        "修复建议": "1. 更新到最新版本\n2. 应用所有安全补丁\n3. 定期检查组件更新"
    }
]
'''

def exportword(sample_scan_details,sample_vulnerabilities,output_pdf):

    tmpname = 'dumpfiles\\' + output_pdf + '_report.docx'

    # 生成报告
    word_file = create_vulnerability_report(
        tmpname,
        sample_vulnerabilities,
        sample_scan_details
    )

    # 转换为PDF
    pdf_file = convert_to_pdf(word_file,output_pdf)