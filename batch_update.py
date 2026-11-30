#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
批量修改模板文件标题
"""

import os
import re

def update_titles():
    """批量更新所有模板文件的标题"""
    
    # 需要修改的模板文件列表
    template_files = [
        'templates/users.html', 'templates/svr_webscan.html', 'templates/svr_gvm.html',
        'templates/svr.html', 'templates/scan_webscan.html', 'templates/scan_gvm.html',
        'templates/scan_add_webscan.html', 'templates/scan_add_gvm.html', 'templates/scan_add.html',
        'templates/scan.html', 'templates/resource.html', 'templates/port_add.html',
        'templates/port.html', 'templates/middleware.html', 'templates/logs.html',
        'templates/login.html', 'templates/info_add.html', 'templates/index.html',
        'templates/domainpage.html', 'templates/dirsearch_add.html', 'templates/dirsearchresule.html',
        'templates/dirsearch.html', 'templates/console.html', 'templates/alarmsetting.html',
        'templates/alarminfo.html', 'templates/500.html', 'templates/404.html'
    ]
    
    modified_count = 0
    
    for file_path in template_files:
        if os.path.exists(file_path):
            try:
                with open(file_path, 'r', encoding='utf-8') as f:
                    content = f.read()
                
                # 替换标题
                new_content = re.sub(r'<title>网络安全管理系统</title>', '<title>JJUScan</title>', content)
                
                if new_content != content:
                    with open(file_path, 'w', encoding='utf-8') as f:
                        f.write(new_content)
                    modified_count += 1
                    print(f'✓ 已修改: {file_path}')
                else:
                    print(f'- 无需修改: {file_path}')
            except Exception as e:
                print(f'✗ 修改失败 {file_path}: {e}')
    
    print(f'\n总共修改了 {modified_count} 个文件')

if __name__ == "__main__":
    update_titles() 