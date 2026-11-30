#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试扫描功能
测试system_scanner_impl和web_scanner_impl的独立扫描功能
"""

from system_scanner_impl import execute_system_vulnerability_scan
from web_scanner_impl import execute_web_vulnerability_scan

print("=" * 70)
print("测试独立扫描实现")
print("=" * 70)
print()

# 测试1: 系统级漏洞扫描
print("【测试1】系统级漏洞扫描")
print("-" * 70)
result1 = execute_system_vulnerability_scan('127.0.0.1', {
    'port_range': '1-100',
    'timeout': 0.5
})

print(f"扫描状态: {'成功' if result1['success'] else '失败'}")
if result1['success']:
    print(f"开放端口: {len(result1['open_ports'])}个")
    print(f"发现漏洞: {len(result1['vulnerabilities'])}个")
    print(f"风险等级: {result1['vulnerability_level']}")
else:
    print(f"错误: {result1['error']}")
print()

# 测试2: Web应用漏洞扫描
print("【测试2】Web应用漏洞扫描")
print("-" * 70)
print("注意: 需要安装requests和beautifulsoup4库")
print("pip install requests beautifulsoup4")
print()

# 取消注释以下代码进行Web扫描测试
# result2 = execute_web_vulnerability_scan('http://testphp.vulnweb.com', {
#     'max_depth': 1,
#     'max_urls': 10
# })
# 
# print(f"扫描状态: {'成功' if result2['success'] else '失败'}")
# if result2['success']:
#     print(f"爬取URL: {len(result2['crawled_urls'])}个")
#     print(f"发现漏洞: {len(result2['vulnerabilities'])}个")
#     print(f"风险等级: {result2['vulnerability_level']}")
# else:
#     print(f"错误: {result2['error']}")

print("=" * 70)
print("测试完成")
print("=" * 70)
