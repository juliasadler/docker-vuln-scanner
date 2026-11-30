#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
检查并安装 dirsearch 依赖包
确保目录扫描功能正常运行
"""

import os
import sys
import subprocess

def check_and_install_dependencies():
    """检查并安装 dirsearch 依赖"""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    requirements_file = os.path.join(script_dir, 'dirsearch', 'requirements.txt')
    
    print("=" * 70)
    print("检查 dirsearch 依赖包")
    print("=" * 70)
    print()
    
    if not os.path.exists(requirements_file):
        print(f"错误: 未找到依赖文件 {requirements_file}")
        return False
    
    print(f"找到依赖文件: {requirements_file}")
    print()
    
    # 读取依赖列表
    with open(requirements_file, 'r', encoding='utf-8') as f:
        requirements = [line.strip() for line in f if line.strip() and not line.startswith('#')]
    
    print(f"需要安装 {len(requirements)} 个依赖包:")
    for req in requirements:
        print(f"  - {req}")
    print()
    
    # 安装依赖
    print("开始安装依赖包...")
    print("-" * 70)
    
    try:
        result = subprocess.run(
            [sys.executable, '-m', 'pip', 'install', '-r', requirements_file],
            cwd=script_dir,
            capture_output=True,
            text=True,
            timeout=600  # 10分钟超时
        )
        
        if result.returncode == 0:
            print("[OK] 依赖包安装成功！")
            if result.stdout:
                print("\n安装输出:")
                print(result.stdout)
            return True
        else:
            print("[ERROR] 依赖包安装失败")
            if result.stderr:
                print("\n错误信息:")
                print(result.stderr)
            if result.stdout:
                print("\n输出信息:")
                print(result.stdout)
            return False
            
    except subprocess.TimeoutExpired:
        print("[ERROR] 安装超时（超过10分钟）")
        return False
    except Exception as e:
        print(f"[ERROR] 安装过程出错: {str(e)}")
        import traceback
        traceback.print_exc()
        return False

def verify_dependencies():
    """验证依赖是否已正确安装"""
    print()
    print("=" * 70)
    print("验证依赖安装情况")
    print("=" * 70)
    print()
    
    # 尝试导入 dirsearch 的核心模块
    script_dir = os.path.dirname(os.path.abspath(__file__))
    dirsearch_path = os.path.join(script_dir, 'dirsearch')
    
    if dirsearch_path not in sys.path:
        sys.path.insert(0, dirsearch_path)
    
    try:
        # 尝试导入依赖检查模块
        from lib.core.installation import check_dependencies
        print("正在检查依赖...")
        check_dependencies()
        print(" 所有依赖已正确安装！")
        return True
    except Exception as e:
        print(f"⚠️  依赖检查失败: {str(e)}")
        print("这可能是正常的，如果依赖已经安装但检查机制有问题")
        return False
    finally:
        # 清理 sys.path
        if dirsearch_path in sys.path:
            sys.path.remove(dirsearch_path)

def main():
    """主函数"""
    print("\n")
    print("=" * 70)
    print("Dirsearch 依赖包检查和安装工具")
    print("=" * 70)
    print()
    
    # 1. 检查并安装依赖
    success = check_and_install_dependencies()
    
    if success:
        # 2. 验证依赖
        verify_dependencies()
        
        print()
        print("=" * 70)
        print("[OK] 依赖安装完成！")
        print("=" * 70)
        print()
        print("现在可以尝试运行目录扫描功能了。")
        print("如果仍然遇到依赖问题，请检查 Python 环境和 pip 配置。")
    else:
        print()
        print("=" * 70)
        print("[ERROR] 依赖安装失败")
        print("=" * 70)
        print()
        print("请手动安装依赖:")
        print(f"  python3.9 -m pip install -r dirsearch/requirements.txt")
        print()
        print("或使用以下命令:")
        print(f"  cd {os.path.dirname(os.path.abspath(__file__))}")
        print(f"  python3.9 -m pip install -r dirsearch/requirements.txt")
    
    return 0 if success else 1

if __name__ == "__main__":
    sys.exit(main())

