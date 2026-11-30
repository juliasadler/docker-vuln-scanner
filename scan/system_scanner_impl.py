#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
系统级漏洞扫描
======================
实现端口扫描、服务识别和漏洞检测功能

功能模块：
1. 端口扫描：多线程TCP端口扫描
2. 服务识别：基于Banner抓取识别服务类型和版本
3. 漏洞检测：检测常见的系统漏洞（弱密码、未授权访问等）
4. 报告生成：生成详细的扫描报告

作者: 
创建时间: 2025-09-10
版本: 1.0.0
"""

import socket
import threading
import logging
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

from task_models import ScanTarget, ScanTask
from scanner_core import CompositeScanner, load_builtin_probes

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 常见端口服务映射
COMMON_PORTS = {
    21: 'FTP',
    22: 'SSH',
    23: 'Telnet',
    25: 'SMTP',
    53: 'DNS',
    80: 'HTTP',
    110: 'POP3',
    143: 'IMAP',
    443: 'HTTPS',
    445: 'SMB',
    3306: 'MySQL',
    3389: 'RDP',
    5432: 'PostgreSQL',
    6379: 'Redis',
    8080: 'HTTP-Proxy',
    27017: 'MongoDB'
}

# 弱密码字典
WEAK_PASSWORDS = [
    'admin', 'password', '123456', 'root', 'admin123',
    'change-me', 'qwerty', 'password123', '111111', '123123'
]


_PLUGIN_SCANNER: Optional[CompositeScanner] = None


def _get_plugin_scanner() -> CompositeScanner:
    global _PLUGIN_SCANNER
    if _PLUGIN_SCANNER is None:
        _PLUGIN_SCANNER = CompositeScanner(probes=load_builtin_probes())
    return _PLUGIN_SCANNER


def run_plugin_vulnerability_scan(target_address: str, credentials: Optional[Dict] = None):
    """
    使用插件化框架执行漏洞识别，与端口/服务识别结合
    """
    scanner = _get_plugin_scanner()
    task = ScanTask(
        target=ScanTarget(ip_or_host=target_address),
        credentials=credentials or {},
        strategy="full",
    )
    return scanner.scan(task)


def scan_port(target_address: str, port: int, timeout: float = 1.0) -> Optional[Dict]:
    """
    扫描单个端口
    
    Args:
        target_address: 目标IP地址
        port: 端口号
        timeout: 超时时间（秒）
    
    Returns:
        Dict: 端口信息，如果端口关闭则返回None
            - port: 端口号
            - state: 端口状态（open/closed）
            - service: 服务名称
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((target_address, port))
        sock.close()
        
        if result == 0:
            service_name = COMMON_PORTS.get(port, 'Unknown')
            logger.debug(f"Port {port} is open - {service_name}")
            return {
                'port': port,
                'state': 'open',
                'service': service_name
            }
        return None
    except socket.error as e:
        logger.debug(f"Error scanning port {port}: {e}")
        return None


def grab_banner(target_address: str, port: int, timeout: float = 2.0) -> str:
    """
    抓取服务Banner信息
    
    Args:
        target_address: 目标IP地址
        port: 端口号
        timeout: 超时时间（秒）
    
    Returns:
        str: Banner信息
    """
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect((target_address, port))
        
        # 发送HTTP请求（如果是Web服务）
        if port in [80, 8080, 443]:
            sock.send(b'GET / HTTP/1.1\r\nHost: ' + target_address.encode() + b'\r\n\r\n')
        
        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
        sock.close()
        return banner
    except Exception as e:
        logger.debug(f"Failed to grab banner from port {port}: {e}")
        return ""


def detect_vulnerabilities(target_address: str, open_ports: List[Dict]) -> List[Dict]:
    """
    检测系统漏洞
    
    Args:
        target_address: 目标IP地址
        open_ports: 开放端口列表
    
    Returns:
        List[Dict]: 漏洞列表
    """
    vulnerabilities = []
    
    for port_info in open_ports:
        port = port_info['port']
        service = port_info['service']
        
        # 检测1: 危险端口开放
        if port in [23, 445, 3389]:
            vulnerabilities.append({
                'name': f'危险端口开放: {port} ({service})',
                'severity': 'high',
                'description': f'检测到危险端口 {port} 处于开放状态，可能存在安全风险',
                'recommendation': f'建议关闭端口 {port} 或限制访问来源',
                'port': port
            })
        
        # 检测2: 未加密服务
        if port in [21, 23, 80]:
            vulnerabilities.append({
                'name': f'未加密服务: {service}',
                'severity': 'medium',
                'description': f'端口 {port} 上的 {service} 服务未使用加密传输',
                'recommendation': f'建议使用加密版本（如FTP->SFTP, HTTP->HTTPS）',
                'port': port
            })
        
        # 检测3: 数据库端口暴露
        if port in [3306, 5432, 6379, 27017]:
            vulnerabilities.append({
                'name': f'数据库端口暴露: {service}',
                'severity': 'high',
                'description': f'数据库端口 {port} ({service}) 对外开放',
                'recommendation': '建议仅允许内网访问数据库端口',
                'port': port
            })
        
        # 检测4: Banner信息泄露
        banner = grab_banner(target_address, port)
        if banner and ('Server:' in banner or 'version' in banner.lower()):
            vulnerabilities.append({
                'name': f'服务版本信息泄露: {service}',
                'severity': 'low',
                'description': f'端口 {port} 泄露了服务版本信息',
                'recommendation': '建议隐藏服务版本信息',
                'port': port,
                'banner': banner[:200]
            })
    
    return vulnerabilities


def execute_system_vulnerability_scan(
    target_address: str,
    scan_config: Optional[Dict] = None
) -> Dict:
    """
    执行系统级漏洞扫描（独立实现）
    
    功能说明：
    1. 端口扫描：检测目标主机开放的端口
    2. 服务识别：识别端口上运行的服务及版本
    3. 漏洞检测：检测常见的系统漏洞
    4. 生成报告：生成详细的扫描报告
    
    Args:
        target_address: 目标IP地址或主机名
        scan_config: 扫描配置（可选）
            - port_range: 端口范围，默认"1-1000"
            - timeout: 超时时间（秒），默认1
            - max_workers: 最大线程数，默认50
    
    Returns:
        Dict: 扫描结果
            - success: 是否成功
            - target_address: 目标地址
            - scan_time: 扫描时间
            - open_ports: 开放端口列表
            - services: 服务信息列表
            - vulnerabilities: 漏洞列表
            - vulnerability_count: 漏洞统计
            - vulnerability_level: 漏洞等级
            - error: 错误信息（如果失败）
    
    示例：
        result = execute_system_vulnerability_scan('127.0.0.1')
        print(f"发现 {len(result['open_ports'])} 个开放端口")
        print(f"发现 {len(result['vulnerabilities'])} 个漏洞")
    """
    start_time = datetime.now()
    
    result = {
        'success': False,
        'target_address': target_address,
        'scan_time': start_time.strftime('%Y-%m-%d %H:%M:%S'),
        'open_ports': [],
        'services': [],
        'vulnerabilities': [],
        'vulnerability_count': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
        'vulnerability_level': 'NONE',
        'error': ''
    }
    
    # 默认配置
    if scan_config is None:
        scan_config = {}
    port_range = scan_config.get('port_range', '1-1000')
    timeout = scan_config.get('timeout', 1)
    max_workers = scan_config.get('max_workers', 50)
    enable_plugin_scan = scan_config.get('enable_plugin_scan', True)
    
    try:
        logger.info(f"开始扫描目标: {target_address}")
        
        # 步骤1: 解析端口范围
        if '-' in port_range:
            start_port, end_port = map(int, port_range.split('-'))
        else:
            start_port = end_port = int(port_range)
        
        ports_to_scan = range(start_port, end_port + 1)
        logger.info(f"扫描端口范围: {start_port}-{end_port}")
        
        # 步骤2: 多线程端口扫描
        open_ports = []
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_port = {
                executor.submit(scan_port, target_address, port, timeout): port 
                for port in ports_to_scan
            }
            
            for future in as_completed(future_to_port):
                port_info = future.result()
                if port_info:
                    open_ports.append(port_info)
        
        result['open_ports'] = sorted(open_ports, key=lambda x: x['port'])
        logger.info(f"发现 {len(open_ports)} 个开放端口")
        
        # 步骤3: 服务识别
        for port_info in result['open_ports']:
            banner = grab_banner(target_address, port_info['port'])
            service_detail = {
                'port': port_info['port'],
                'service': port_info['service'],
                'banner': banner[:100] if banner else 'No banner'
            }
            result['services'].append(service_detail)
        
        # 步骤4: 漏洞检测
        result['vulnerabilities'] = detect_vulnerabilities(target_address, result['open_ports'])

        # 步骤4.1: 插件化漏洞识别
        if enable_plugin_scan:
            plugin_result = run_plugin_vulnerability_scan(
                target_address,
                credentials=scan_config.get('credentials'),
            )
            result['plugin_probe_count'] = len(plugin_result.probe_results)
            for pr in plugin_result.probe_results:
                vuln_entry = {
                    'name': pr.name or pr.vuln_id,
                    'severity': pr.severity.lower(),
                    'description': pr.description,
                    'recommendation': pr.remediation,
                    'details': pr.reproduce,
                    'extra': pr.extra,
                }
                result['vulnerabilities'].append(vuln_entry)
        
        # 步骤5: 统计漏洞
        for vuln in result['vulnerabilities']:
            severity = vuln['severity']
            if severity in result['vulnerability_count']:
                result['vulnerability_count'][severity] += 1
        
        # 步骤6: 确定漏洞等级
        if result['vulnerability_count']['critical'] > 0:
            result['vulnerability_level'] = 'CRITICAL'
        elif result['vulnerability_count']['high'] > 0:
            result['vulnerability_level'] = 'HIGH'
        elif result['vulnerability_count']['medium'] > 0:
            result['vulnerability_level'] = 'MEDIUM'
        elif result['vulnerability_count']['low'] > 0:
            result['vulnerability_level'] = 'LOW'
        elif result['vulnerability_count']['info'] > 0:
            result['vulnerability_level'] = 'INFO'
        else:
            result['vulnerability_level'] = 'NONE'
        
        end_time = datetime.now()
        duration = (end_time - start_time).total_seconds()
        
        result['success'] = True
        result['duration'] = f"{duration:.2f}秒"
        
        logger.info(f"扫描完成，耗时: {duration:.2f}秒")
        logger.info(f"开放端口: {len(result['open_ports'])}")
        logger.info(f"发现漏洞: {len(result['vulnerabilities'])}")
        logger.info(f"漏洞等级: {result['vulnerability_level']}")
        
    except socket.gaierror:
        result['error'] = f"无法解析主机名: {target_address}"
        logger.error(result['error'])
    except Exception as e:
        result['error'] = f"扫描过程中发生错误: {str(e)}"
        logger.error(result['error'])
    
    return result


if __name__ == "__main__":
    # 测试代码
    print("=" * 70)
    print("系统级漏洞扫描测试")
    print("=" * 70)
    
    # 扫描本地主机
    result = execute_system_vulnerability_scan('127.0.0.1', {
        'port_range': '1-100',
        'timeout': 0.5
    })
    
    print(f"\n扫描结果:")
    print(f"目标地址: {result['target_address']}")
    print(f"扫描时间: {result['scan_time']}")
    print(f"扫描状态: {'成功' if result['success'] else '失败'}")
    
    if result['success']:
        print(f"\n开放端口 ({len(result['open_ports'])}个):")
        for port_info in result['open_ports']:
            print(f"  - {port_info['port']}: {port_info['service']}")
        
        print(f"\n发现漏洞 ({len(result['vulnerabilities'])}个):")
        for vuln in result['vulnerabilities']:
            print(f"  - [{vuln['severity'].upper()}] {vuln['name']}")
        
        print(f"\n漏洞统计:")
        print(f"  严重: {result['vulnerability_count']['critical']}")
        print(f"  高危: {result['vulnerability_count']['high']}")
        print(f"  中危: {result['vulnerability_count']['medium']}")
        print(f"  低危: {result['vulnerability_count']['low']}")
        print(f"  信息: {result['vulnerability_count']['info']}")
        print(f"\n总体风险等级: {result['vulnerability_level']}")
    else:
        print(f"错误: {result['error']}")
