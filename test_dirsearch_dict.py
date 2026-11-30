#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""
验证 dirsearch 字典文件功能
用于测试字典文件是否正确加载和使用
"""

import os
import sys
from pathlib import Path

# 添加项目路径
SCRIPT_PATH = Path(__file__).parent
DIRSEARCH_PATH = SCRIPT_PATH / "dirsearch"

def check_dict_file():
    """检查字典文件是否存在"""
    dict_file = DIRSEARCH_PATH / "db" / "dicc.txt"
    
    print("=" * 60)
    print("字典文件验证")
    print("=" * 60)
    
    if not dict_file.exists():
        print(f"❌ 字典文件不存在: {dict_file}")
        return False
    
    print(f"✅ 字典文件存在: {dict_file}")
    
    # 检查文件大小和行数
    file_size = dict_file.stat().st_size
    print(f"📁 文件大小: {file_size / 1024:.2f} KB")
    
    with open(dict_file, 'r', encoding='utf-8', errors='ignore') as f:
        lines = f.readlines()
        total_lines = len(lines)
        non_empty_lines = len([line for line in lines if line.strip()])
        comment_lines = len([line for line in lines if line.strip().startswith('#')])
        ext_lines = len([line for line in lines if '%EXT%' in line])
    
    print(f"📄 总行数: {total_lines}")
    print(f"📝 非空行数: {non_empty_lines}")
    print(f"💬 注释行数: {comment_lines}")
    print(f"🔧 包含 %EXT% 的行数: {ext_lines}")
    
    # 显示前20行示例
    print("\n" + "=" * 60)
    print("字典文件前20行示例:")
    print("=" * 60)
    with open(dict_file, 'r', encoding='utf-8', errors='ignore') as f:
        for i, line in enumerate(f, 1):
            if i <= 20:
                print(f"{i:4d}: {line.rstrip()}")
            else:
                break
    
    return True

def check_default_config():
    """检查默认配置文件"""
    config_file = DIRSEARCH_PATH / "default.conf"
    
    print("\n" + "=" * 60)
    print("配置文件验证")
    print("=" * 60)
    
    if not config_file.exists():
        print(f"❌ 配置文件不存在: {config_file}")
        return False
    
    print(f"✅ 配置文件存在: {config_file}")
    
    # 读取配置中的字典设置
    with open(config_file, 'r', encoding='utf-8') as f:
        content = f.read()
        
        if 'wordlists' in content:
            print("📋 配置文件中包含 wordlists 设置")
            # 提取相关行
            for line in content.split('\n'):
                if 'wordlist' in line.lower() and not line.strip().startswith('#'):
                    print(f"   {line.strip()}")
        else:
            print("ℹ️  配置文件中未显式指定 wordlists，将使用默认值")
    
    return True

def test_dict_loading():
    """测试字典文件是否能被正确加载"""
    print("\n" + "=" * 60)
    print("字典加载测试")
    print("=" * 60)
    
    sys.path.insert(0, str(DIRSEARCH_PATH))
    
    try:
        from lib.core.dictionary import Dictionary
        from lib.utils.file import FileUtils
        from lib.core.settings import SCRIPT_PATH as DIRSEARCH_SCRIPT_PATH
        
        dict_file_path = FileUtils.build_path(DIRSEARCH_SCRIPT_PATH, "db", "dicc.txt")
        
        if not os.path.exists(dict_file_path):
            print(f"❌ 默认字典文件路径不存在: {dict_file_path}")
            return False
        
        print(f"✅ 找到默认字典文件: {dict_file_path}")
        
        # 创建字典对象
        dictionary = Dictionary(
            paths=[dict_file_path],
            extensions=['php', 'html', 'txt'],  # 测试扩展名
        )
        
        print(f"✅ 字典对象创建成功")
        print(f"📊 字典条目总数: {dictionary.index}")
        
        # 显示一些生成的条目示例
        print("\n生成的字典条目示例 (前20个):")
        count = 0
        for entry in dictionary:
            if count < 20:
                print(f"  {count+1:3d}. {entry}")
                count += 1
            else:
                break
        
        return True
        
    except Exception as e:
        print(f"❌ 字典加载失败: {str(e)}")
        import traceback
        traceback.print_exc()
        return False

def test_command_generation():
    """测试命令生成（不实际执行）"""
    print("\n" + "=" * 60)
    print("命令生成测试")
    print("=" * 60)
    
    test_url = "http://127.0.0.1"
    test_output = "dirsearch/reports/test_output.json"
    
    # 当前使用的命令（不指定字典文件）
    current_cmd = f'python3.9 dirsearch/dirsearch.py -u {test_url} -e * --format json -o {test_output}'
    print("当前命令（未指定字典文件）:")
    print(f"  {current_cmd}")
    print("ℹ️  说明: 未指定 -w 参数，dirsearch 将使用默认字典文件 db/dicc.txt")
    
    # 明确指定字典文件的命令
    dict_file = "dirsearch/db/dicc.txt"
    explicit_cmd = f'python3.9 dirsearch/dirsearch.py -u {test_url} -w {dict_file} -e * --format json -o {test_output}'
    print("\n明确指定字典文件的命令:")
    print(f"  {explicit_cmd}")
    print("ℹ️  说明: 使用 -w 参数明确指定字典文件")
    
    # 使用自定义字典文件的命令
    custom_dict = "dirsearch/db/custom_dict.txt"
    custom_cmd = f'python3.9 dirsearch/dirsearch.py -u {test_url} -w {custom_dict} -e * --format json -o {test_output}'
    print("\n使用自定义字典文件的命令:")
    print(f"  {custom_cmd}")
    print("ℹ️  说明: 可以指定自定义字典文件")

def main():
    """主函数"""
    print("\n" + "🔍 " * 20)
    print("Dirsearch 字典文件验证工具")
    print("🔍 " * 20 + "\n")
    
    results = []
    
    # 1. 检查字典文件
    results.append(("字典文件检查", check_dict_file()))
    
    # 2. 检查配置文件
    results.append(("配置文件检查", check_default_config()))
    
    # 3. 测试字典加载
    results.append(("字典加载测试", test_dict_loading()))
    
    # 4. 测试命令生成
    test_command_generation()
    
    # 总结
    print("\n" + "=" * 60)
    print("验证结果总结")
    print("=" * 60)
    
    for name, result in results:
        status = "✅ 通过" if result else "❌ 失败"
        print(f"{name}: {status}")
    
    all_passed = all(result for _, result in results)
    
    print("\n" + "=" * 60)
    if all_passed:
        print("✅ 所有验证通过！字典文件配置正确。")
    else:
        print("⚠️  部分验证失败，请检查上述错误信息。")
    print("=" * 60)
    
    return 0 if all_passed else 1

if __name__ == "__main__":
    sys.exit(main())

