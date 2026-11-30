#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web应用漏洞扫描
=======================
实现Web爬虫、漏洞检测功能

功能模块：
1. URL爬取：自动发现Web应用的URL结构
2. SQL注入检测：检测SQL注入漏洞
3. XSS检测：检测跨站脚本漏洞
4. 敏感信息泄露：检测敏感文件和信息泄露

作者: 
创建时间: 2025-09-10
版本: 1.0.0
"""

import re
import logging
import urllib.parse
from typing import Dict, List, Optional, Set
from datetime import datetime
from urllib.parse import urljoin, urlparse

from web_task_models import WebTarget, WebScanTask
from web_scanner_core import WebCompositeScanner, load_builtin_web_probes

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# SQL注入测试payload
SQL_INJECTION_PAYLOADS = [
    "' OR '1'='1",
    "' OR '1'='1' --",
    "' OR '1'='1' /*",
    "admin' --",
    "1' AND '1'='1",
    "' UNION SELECT NULL--",
]

# XSS测试payload
XSS_PAYLOADS = [
    "<script>alert('XSS')</script>",
    "<img src=x onerror=alert('XSS')>",
    "javascript:alert('XSS')",
    "<svg/onload=alert('XSS')>",
]

# 敏感文件列表
SENSITIVE_FILES = [
    '/robots.txt',
    '/.git/config',
    '/.env',
    '/config.php',
    '/phpinfo.php',
    '/admin/',
    '/backup/',
    '/test/',
    '/.DS_Store',
    '/web.config',
]

# SQL注入错误特征
SQL_ERROR_PATTERNS = [
    r"SQL syntax.*MySQL",
    r"Warning.*mysql_.*",
    r"MySQLSyntaxErrorException",
    r"valid MySQL result",
    r"PostgreSQL.*ERROR",
    r"Warning.*pg_.*",
    r"valid PostgreSQL result",
    r"SQLServer.*Driver",
    r"OLE DB.*SQL Server",
    r"Microsoft SQL Native Client error",
]

_WEB_PLUGIN_SCANNER: Optional[WebCompositeScanner] = None


def _get_web_plugin_scanner() -> WebCompositeScanner:
    global _WEB_PLUGIN_SCANNER
    if _WEB_PLUGIN_SCANNER is None:
        _WEB_PLUGIN_SCANNER = WebCompositeScanner(probes=load_builtin_web_probes())
    return _WEB_PLUGIN_SCANNER


def run_web_plugin_scan(target_url: str, options: Optional[Dict] = None):
    scanner = _get_web_plugin_scanner()
    task = WebScanTask(
        target=WebTarget(url=target_url, scope=options.get('scope', 'site') if options else 'site'),
        profile=options.get('profile', 'full') if options else 'full',
        options=options or {},
    )
    return scanner.scan(task)


def crawl_urls(base_url: str, max_depth: int = 2, max_urls: int = 50) -> Set[str]:
    """
    爬取网站URL
    
    Args:
        base_url: 基础URL
        max_depth: 最大爬取深度
        max_urls: 最大URL数量
    
    Returns:
        Set[str]: URL集合
    """
    try:
        import requests
        from bs4 import BeautifulSoup
    except ImportError:
        logger.warning("requests或beautifulsoup4未安装，URL爬取功能受限")
        return {base_url}
    
    visited = set()
    to_visit = [(base_url, 0)]
    found_urls = set()
    
    parsed_base = urlparse(base_url)
    base_domain = f"{parsed_base.scheme}://{parsed_base.netloc}"
    
    while to_visit and len(found_urls) < max_urls:
        current_url, depth = to_visit.pop(0)
        
        if current_url in visited or depth > max_depth:
            continue
        
        visited.add(current_url)
        found_urls.add(current_url)
        
        try:
            response = requests.get(current_url, timeout=5, verify=False)
            soup = BeautifulSoup(response.text, 'html.parser')
            
            # 提取所有链接
            for link in soup.find_all('a', href=True):
                href = link['href']
                full_url = urljoin(current_url, href)
                
                # 只爬取同域名下的链接
                if urlparse(full_url).netloc == parsed_base.netloc:
                    if full_url not in visited:
                        to_visit.append((full_url, depth + 1))
        
        except Exception as e:
            logger.debug(f"爬取URL失败 {current_url}: {e}")
            continue
    
    logger.info(f"爬取到 {len(found_urls)} 个URL")
    return found_urls


def check_sql_injection(url: str) -> List[Dict]:
    """
    检测SQL注入漏洞
    
    Args:
        url: 目标URL
    
    Returns:
        List[Dict]: 发现的SQL注入漏洞列表
    """
    vulnerabilities = []
    
    try:
        import requests
    except ImportError:
        logger.warning("requests未安装，SQL注入检测功能不可用")
        return vulnerabilities
    
    # 解析URL参数
    parsed = urlparse(url)
    if not parsed.query:
        return vulnerabilities
    
    params = urllib.parse.parse_qs(parsed.query)
    
    for param_name in params.keys():
        for payload in SQL_INJECTION_PAYLOADS:
            test_params = params.copy()
            test_params[param_name] = [payload]
            
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urllib.parse.urlencode(test_params, doseq=True)}"
            
            try:
                response = requests.get(test_url, timeout=5, verify=False)
                
                # 检查响应中是否包含SQL错误信息
                for pattern in SQL_ERROR_PATTERNS:
                    if re.search(pattern, response.text, re.IGNORECASE):
                        vulnerabilities.append({
                            'name': f'SQL注入漏洞: {param_name}',
                            'severity': 'critical',
                            'description': f'参数 {param_name} 可能存在SQL注入漏洞',
                            'url': url,
                            'parameter': param_name,
                            'payload': payload,
                            'recommendation': '使用参数化查询或ORM框架，避免直接拼接SQL语句'
                        })
                        break
            
            except Exception as e:
                logger.debug(f"SQL注入测试失败: {e}")
                continue
    
    return vulnerabilities


def check_xss(url: str) -> List[Dict]:
    """
    检测XSS漏洞
    
    Args:
        url: 目标URL
    
    Returns:
        List[Dict]: 发现的XSS漏洞列表
    """
    vulnerabilities = []
    
    try:
        import requests
    except ImportError:
        logger.warning("requests未安装，XSS检测功能不可用")
        return vulnerabilities
    
    # 解析URL参数
    parsed = urlparse(url)
    if not parsed.query:
        return vulnerabilities
    
    params = urllib.parse.parse_qs(parsed.query)
    
    for param_name in params.keys():
        for payload in XSS_PAYLOADS:
            test_params = params.copy()
            test_params[param_name] = [payload]
            
            test_url = f"{parsed.scheme}://{parsed.netloc}{parsed.path}?{urllib.parse.urlencode(test_params, doseq=True)}"
            
            try:
                response = requests.get(test_url, timeout=5, verify=False)
                
                # 检查payload是否被反射到响应中
                if payload in response.text:
                    vulnerabilities.append({
                        'name': f'XSS漏洞: {param_name}',
                        'severity': 'high',
                        'description': f'参数 {param_name} 可能存在反射型XSS漏洞',
                        'url': url,
                        'parameter': param_name,
                        'payload': payload,
                        'recommendation': '对用户输入进行HTML实体编码，使用CSP策略'
                    })
                    break
            
            except Exception as e:
                logger.debug(f"XSS测试失败: {e}")
                continue
    
    return vulnerabilities


def check_sensitive_files(base_url: str) -> List[Dict]:
    """
    检测敏感文件泄露
    
    Args:
        base_url: 基础URL
    
    Returns:
        List[Dict]: 发现的敏感文件列表
    """
    vulnerabilities = []
    
    try:
        import requests
    except ImportError:
        logger.warning("requests未安装，敏感文件检测功能不可用")
        return vulnerabilities
    
    parsed = urlparse(base_url)
    base_domain = f"{parsed.scheme}://{parsed.netloc}"
    
    for file_path in SENSITIVE_FILES:
        test_url = base_domain + file_path
        
        try:
            response = requests.get(test_url, timeout=5, verify=False, allow_redirects=False)
            
            # 200状态码表示文件存在
            if response.status_code == 200:
                vulnerabilities.append({
                    'name': f'敏感文件泄露: {file_path}',
                    'severity': 'medium',
                    'description': f'发现可访问的敏感文件或目录: {file_path}',
                    'url': test_url,
                    'recommendation': '删除或限制敏感文件的访问权限'
                })
        
        except Exception as e:
            logger.debug(f"敏感文件检测失败 {test_url}: {e}")
            continue
    
    return vulnerabilities


def check_security_headers(url: str) -> List[Dict]:
    """
    检查安全响应头
    
    Args:
        url: 目标URL
    
    Returns:
        List[Dict]: 缺失的安全头列表
    """
    vulnerabilities = []
    
    try:
        import requests
    except ImportError:
        return vulnerabilities
    
    try:
        response = requests.get(url, timeout=5, verify=False)
        headers = response.headers
        
        # 检查重要的安全响应头
        security_headers = {
            'X-Frame-Options': '防止点击劫持',
            'X-Content-Type-Options': '防止MIME类型嗅探',
            'X-XSS-Protection': '启用XSS过滤',
            'Strict-Transport-Security': '强制HTTPS',
            'Content-Security-Policy': '内容安全策略',
        }
        
        for header, description in security_headers.items():
            if header not in headers:
                vulnerabilities.append({
                    'name': f'缺少安全响应头: {header}',
                    'severity': 'low',
                    'description': f'响应头中缺少 {header}，{description}',
                    'url': url,
                    'recommendation': f'在服务器配置中添加 {header} 响应头'
                })
    
    except Exception as e:
        logger.debug(f"安全头检测失败: {e}")
    
    return vulnerabilities


def execute_web_vulnerability_scan(
    target_url: str,
    scan_config: Optional[Dict] = None
) -> Dict:
    """
    执行Web应用漏洞扫描
    
    功能说明：
    1. URL爬取：自动发现Web应用结构
    2. SQL注入检测：检测SQL注入漏洞
    3. XSS检测：检测跨站脚本漏洞
    4. 敏感文件检测：检测敏感文件泄露
    5. 安全头检测：检查HTTP安全响应头
    
    Args:
        target_url: 目标URL（必须包含协议，如http://或https://）
        scan_config: 扫描配置（可选）
            - max_depth: 爬取深度，默认2
            - max_urls: 最大URL数量，默认50
            - check_sql_injection: 是否检测SQL注入，默认True
            - check_xss: 是否检测XSS，默认True
            - check_sensitive: 是否检测敏感文件，默认True
    
    Returns:
        Dict: 扫描结果
            - success: 是否成功
            - target_url: 目标URL
            - scan_time: 扫描时间
            - crawled_urls: 爬取到的URL列表
            - vulnerabilities: 漏洞列表
            - vulnerability_count: 漏洞统计
            - vulnerability_level: 漏洞等级
            - error: 错误信息（如果失败）
    
    示例：
        result = execute_web_vulnerability_scan('http://example.com')
        print(f"爬取到 {len(result['crawled_urls'])} 个URL")
        print(f"发现 {len(result['vulnerabilities'])} 个漏洞")
    """
    start_time = datetime.now()
    
    result = {
        'success': False,
        'target_url': target_url,
        'scan_time': start_time.strftime('%Y-%m-%d %H:%M:%S'),
        'crawled_urls': [],
        'vulnerabilities': [],
        'vulnerability_count': {'critical': 0, 'high': 0, 'medium': 0, 'low': 0, 'info': 0},
        'vulnerability_level': 'NONE',
        'error': ''
    }
    
    # 默认配置
    if scan_config is None:
        scan_config = {}
    max_depth = scan_config.get('max_depth', 2)
    max_urls = scan_config.get('max_urls', 50)
    check_sql = scan_config.get('check_sql_injection', True)
    check_xss_flag = scan_config.get('check_xss', True)
    check_sensitive = scan_config.get('check_sensitive', True)
    enable_plugin_scan = scan_config.get('enable_plugin_scan', True)
    
    try:
        logger.info(f"开始扫描Web应用: {target_url}")
        
        # 步骤1: URL爬取
        logger.info("步骤1: 爬取URL...")
        crawled_urls = crawl_urls(target_url, max_depth, max_urls)
        result['crawled_urls'] = list(crawled_urls)
        logger.info(f"爬取到 {len(crawled_urls)} 个URL")
        
        # 步骤2: 敏感文件检测
        if check_sensitive:
            logger.info("步骤2: 检测敏感文件...")
            sensitive_vulns = check_sensitive_files(target_url)
            result['vulnerabilities'].extend(sensitive_vulns)
            logger.info(f"发现 {len(sensitive_vulns)} 个敏感文件")
        
        # 步骤3: 安全响应头检测
        logger.info("步骤3: 检测安全响应头...")
        header_vulns = check_security_headers(target_url)
        result['vulnerabilities'].extend(header_vulns)
        logger.info(f"发现 {len(header_vulns)} 个安全头问题")
        
        # 步骤4: SQL注入检测
        if check_sql:
            logger.info("步骤4: 检测SQL注入漏洞...")
            sql_count = 0
            for url in list(crawled_urls)[:20]:  # 限制检测数量
                sql_vulns = check_sql_injection(url)
                result['vulnerabilities'].extend(sql_vulns)
                sql_count += len(sql_vulns)
            logger.info(f"发现 {sql_count} 个SQL注入漏洞")
        
        # 步骤5: XSS检测
        if check_xss_flag:
            logger.info("步骤5: 检测XSS漏洞...")
            xss_count = 0
            for url in list(crawled_urls)[:20]:  # 限制检测数量
                xss_vulns = check_xss(url)
                result['vulnerabilities'].extend(xss_vulns)
                xss_count += len(xss_vulns)
            logger.info(f"发现 {xss_count} 个XSS漏洞")
        
        # 步骤5.1: 插件化检测（可选）
        if enable_plugin_scan:
            plugin_result = run_web_plugin_scan(target_url, options=scan_config)
            result['plugin_vuln_count'] = len(plugin_result.vulns)
            for vuln in plugin_result.vulns:
                result['vulnerabilities'].append({
                    'name': vuln.name or vuln.vuln_id,
                    'severity': vuln.severity,
                    'description': vuln.description,
                    'url': vuln.url,
                    'parameter': vuln.param,
                    'payload': vuln.payload,
                    'recommendation': vuln.remediation,
                })

        # 步骤6: 统计漏洞
        for vuln in result['vulnerabilities']:
            severity = vuln['severity']
            if severity in result['vulnerability_count']:
                result['vulnerability_count'][severity] += 1
        
        # 步骤7: 确定漏洞等级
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
        logger.info(f"爬取URL: {len(result['crawled_urls'])}")
        logger.info(f"发现漏洞: {len(result['vulnerabilities'])}")
        logger.info(f"漏洞等级: {result['vulnerability_level']}")
        
    except Exception as e:
        result['error'] = f"扫描过程中发生错误: {str(e)}"
        logger.error(result['error'])
    
    return result


if __name__ == "__main__":
    # 测试代码
    print("=" * 70)
    print("Web应用漏洞扫描测试")
    print("=" * 70)
    
    # 扫描示例网站
    result = execute_web_vulnerability_scan('http://testphp.vulnweb.com', {
        'max_depth': 1,
        'max_urls': 10
    })
    
    print(f"\n扫描结果:")
    print(f"目标URL: {result['target_url']}")
    print(f"扫描时间: {result['scan_time']}")
    print(f"扫描状态: {'成功' if result['success'] else '失败'}")
    
    if result['success']:
        print(f"\n爬取URL ({len(result['crawled_urls'])}个):")
        for url in result['crawled_urls'][:5]:
            print(f"  - {url}")
        if len(result['crawled_urls']) > 5:
            print(f"  ... 还有 {len(result['crawled_urls']) - 5} 个URL")
        
        print(f"\n发现漏洞 ({len(result['vulnerabilities'])}个):")
        for vuln in result['vulnerabilities'][:10]:
            print(f"  - [{vuln['severity'].upper()}] {vuln['name']}")
        if len(result['vulnerabilities']) > 10:
            print(f"  ... 还有 {len(result['vulnerabilities']) - 10} 个漏洞")
        
        print(f"\n漏洞统计:")
        print(f"  严重: {result['vulnerability_count']['critical']}")
        print(f"  高危: {result['vulnerability_count']['high']}")
        print(f"  中危: {result['vulnerability_count']['medium']}")
        print(f"  低危: {result['vulnerability_count']['low']}")
        print(f"  信息: {result['vulnerability_count']['info']}")
        print(f"\n总体风险等级: {result['vulnerability_level']}")
    else:
        print(f"错误: {result['error']}")
