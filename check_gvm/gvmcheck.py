import gevent
import base64
import re
import paramiko
import os
import uuid
import time
import json
from urllib.parse import urlparse

# 解析配置文件使用
import configparser

from config.settings import mongo_clinet, mongo_name, mongo_password

from check_gvm.disweb import insert_gvm, update_gvm_status, find_gvm_all, update_gvm_report_status, remove_gvm


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["gvm"]


config = configparser.ConfigParser()
config.read('config/config.ini',encoding='utf-8')
ssh_hostname = config.get('Gvm','ssh_hostname')
ssh_port = config.get('Gvm','ssh_port')
ssh_username = config.get('Gvm','ssh_username')
ssh_password = config.get('Gvm','ssh_password')

# 本地缓存文件用于存储待添加的设备
PENDING_DEVICES_CACHE = 'check_gvm/pending_devices.json'

def extract_ip_from_address(address):
    """
    从地址中提取纯IP地址
    支持以下格式：
    - 127.0.0.1 -> 127.0.0.1
    - http://127.0.0.1 -> 127.0.0.1
    - http://127.0.0.1:8080 -> 127.0.0.1
    - https://example.com -> example.com
    """
    if not address:
        return address
    
    # 移除协议前缀和路径
    if '://' in address:
        parsed = urlparse(address)
        # 如果有hostname，使用hostname；否则使用netloc
        clean_address = parsed.hostname or parsed.netloc.split(':')[0]
    else:
        # 纯IP地址，直接返回
        clean_address = address.split(':')[0]  # 移除可能的端口号
    
    return clean_address

def load_pending_devices():
    """加载待添加设备的缓存"""
    if os.path.exists(PENDING_DEVICES_CACHE):
        try:
            with open(PENDING_DEVICES_CACHE, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception:
            return {}
    return {}

def save_pending_devices(devices):
    """保存待添加设备的缓存"""
    try:
        os.makedirs(os.path.dirname(PENDING_DEVICES_CACHE), exist_ok=True)
        with open(PENDING_DEVICES_CACHE, 'w', encoding='utf-8') as f:
            json.dump(devices, f, ensure_ascii=False, indent=2)
    except Exception:
        pass

def add_to_pending_devices(hostname, hostip):
    """添加设备到待处理队列"""
    devices = load_pending_devices()
    devices[hostip] = {
        'name': hostname,
        'address': hostip,
        'timestamp': time.time(),
        'retry_count': 0
    }
    save_pending_devices(devices)

def remove_from_pending_devices(hostip):
    """从待处理队列中移除设备"""
    devices = load_pending_devices()
    if hostip in devices:
        del devices[hostip]
        save_pending_devices(devices)


def connect_ssh(common):
    try:
        # 连接gvm服务器，添加扫描主机任务
        ssh_client = paramiko.SSHClient()
        ssh_client.load_system_host_keys()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh_client.connect(hostname=ssh_hostname, port=ssh_port,
                           username=ssh_username, password=ssh_password, timeout=10,allow_agent=False)
        std_in, std_out, std_err = ssh_client.exec_command(
            f'{common}', timeout=10)
        res, err = std_out.read(), std_err.read()
        cmd_back_b = res if res else err
        cmd_back = cmd_back_b.decode('utf-8')
        ssh_client.close()
        return cmd_back
    except Exception:
        return "connect_error"

# 生成随机ID
def generate_random_id():
    return str(uuid.uuid4())

# 生成PDF文件
def pdf_report_gvm(hostip):
    all_hosts = find_gvm_all()
    pdfreport_base64 = ""
    for i in all_hosts:
        if hostip == i['address']:
            pdfreport_base64 = i['pdfreport']
    
    report_filepath = "static/file/report_" + hostip + "_" + str(generate_random_id()) + ".pdf"
    if pdfreport_base64 != '':
        with open(report_filepath,'wb') as f:
            f.write(base64.b64decode(str(pdfreport_base64)))
    else:
        return 1
    return report_filepath


# 删除扫描设备
def del_ssh_gvm(hostip):
    # 获取主机的targetid和taskid
    all_hosts = find_gvm_all()
    targetid = ''
    taskid = ''
    for i in all_hosts:
        if hostip == i['address']:
            targetid = i['target_id']
            taskid = i['task_id']
            taskstatus = i['task_status']
    if taskstatus == '扫描中':
        return 2

    common = f'python3 /root/openvas_python/gvm_openvas.py delhost {targetid} {taskid}'
    cmd_back = connect_ssh(common)

    if "success" in cmd_back:
        remove_gvm(hostip)
        print('扫描设备已删除:' + hostip)
        return 0
    else:
        return 1

# 刷新扫描状态
def refresh_ssh_gvm(hostip,task_id, task_name):
    common = f'python3 /root/openvas_python/gvm_openvas.py getstatus {task_id}'
    cmd_back = connect_ssh(common)

    for i in cmd_back.splitlines():
        backtmp_refresh = i.split(':')[1]
        break

    # 漏洞情况
    gvmstatus = "待扫描"

    # 重构状态描述
    if backtmp_refresh == 'New' and backtmp_refresh != 'Done':
        newstatus = '新增'
        gvmstatus = "待扫描"
    elif backtmp_refresh == 'Running' or backtmp_refresh == 'Queued' or backtmp_refresh == 'Requested':
        newstatus = '扫描中'
        gvmstatus = "待扫描完成"
    elif backtmp_refresh == 'Done':
        newstatus = '完成'
    else:
        newstatus = '状态异常'


    update_gvm_status(hostip,newstatus,gvmstatus)

    # 如果状态为已完成，则获取扫描报告
    if backtmp_refresh == 'Done':
        common = f'python3 /root/openvas_python/gvm_openvas.py getreport "{task_name}"'
        cmd_back = connect_ssh(common)
        backlist = []
        for i in cmd_back.splitlines():
            backtmp = i.split(':')[1]
            backlist.append(backtmp)

        # 刷新漏洞情况
        try:
            # 优先显式匹配远端输出中的txt/pdf base64行
            txt_b64 = ''
            pdf_b64 = ''
            for line in cmd_back.splitlines():
                l = line.strip()
                ll = l.lower()
                if ll.startswith('txt report base64:'):
                    txt_b64 = l.split(':', 1)[1].strip()
                elif ll.startswith('pdf report base64:'):
                    pdf_b64 = l.split(':', 1)[1].strip()
            # 回退逻辑：沿用历史 backlist 顺序
            if not txt_b64 and len(backlist) >= 1:
                txt_b64 = str(backlist[0]).strip()
            if not pdf_b64 and len(backlist) >= 2:
                pdf_b64 = str(backlist[1]).strip()

            raw_bytes = base64.b64decode(txt_b64)
            try:
                txtreport = raw_bytes.decode('utf-8')
            except Exception:
                try:
                    txtreport = raw_bytes.decode('utf-8', errors='ignore')
                except Exception:
                    try:
                        txtreport = raw_bytes.decode('gbk', errors='ignore')
                    except Exception:
                        txtreport = raw_bytes.decode('latin-1', errors='ignore')
            critical = 0
            high = 0
            medium = 0
            low = 0
            # A. 先尝试从"Total/总计/合计"所在行解析（优先级高，最稳定）
            total_lines = []
            for line in txtreport.splitlines():
                if re.search(r"\b(Total|总计|合计)\b", line, flags=re.IGNORECASE):
                    total_lines.append(line)
            for tl in total_lines:
                # 尝试解析"Total: X Y Z W"格式（常见格式：Total: High Medium Low Log 或类似）
                # 也支持"Total: Critical: X High: Y ..."格式
                for k, v in re.findall(r"(Critical|High|Medium|Low|严重|高危|中危|低危)\s*[^0-9]{0,6}\s*(\d+)", tl, flags=re.IGNORECASE):
                    try:
                        n = int(v)
                    except Exception:
                        n = 0
                    lk = k.lower()
                    if lk == 'critical' or k == '严重':
                        critical = max(critical, n)
                    elif lk == 'high' or k == '高危':
                        high = max(high, n)
                    elif lk == 'medium' or k == '中危':
                        medium = max(medium, n)
                    elif lk == 'low' or k == '低危':
                        low = max(low, n)
            m = re.search(r"Critical\s*[:：]?\s*(\d+)", txtreport, re.IGNORECASE)
            if m:
                critical = int(m.group(1))
            m = re.search(r"High\s*[:：]?\s*(\d+)", txtreport, re.IGNORECASE)
            if m:
                high = int(m.group(1))
            m = re.search(r"Medium\s*[:：]?\s*(\d+)", txtreport, re.IGNORECASE)
            if m:
                medium = int(m.group(1))
            m = re.search(r"Low\s*[:：]?\s*(\d+)", txtreport, re.IGNORECASE)
            if m:
                low = int(m.group(1))
            if critical == 0:
                m = re.search(r"严重\s*[:：]?\s*(\d+)", txtreport)
                if m:
                    critical = int(m.group(1))
            if high == 0:
                m = re.search(r"高危\s*[:：]?\s*(\d+)", txtreport)
                if m:
                    high = int(m.group(1))
            if medium == 0:
                m = re.search(r"中危\s*[:：]?\s*(\d+)", txtreport)
                if m:
                    medium = int(m.group(1))
            if low == 0:
                m = re.search(r"低危\s*[:：]?\s*(\d+)", txtreport)
                if m:
                    low = int(m.group(1))
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                for k, v in re.findall(r"(Critical|High|Medium|Low|严重|高危|中危|低危)\s*(?:[:：]|\()\s*(\d+)", txtreport, flags=re.IGNORECASE):
                    try:
                        n = int(v)
                    except Exception:
                        n = 0
                    lk = k.lower()
                    if lk == 'critical' or k == '严重':
                        critical = max(critical, n)
                    elif lk == 'high' or k == '高危':
                        high = max(high, n)
                    elif lk == 'medium' or k == '中危':
                        medium = max(medium, n)
                    elif lk == 'low' or k == '低危':
                        low = max(low, n)
            # 再次兜底：按“Severity/风险等级: <级别>”出现次数统计（允许数值与括号穿插）
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                tags = re.findall(r"(?:Severity|严重度|风险等级)\s*[:：]?\s*(?:[0-9.]+\s*)?(?:\(|（)?\s*(Critical|High|Medium|Low|严重|高危|中危|低危)", txtreport, flags=re.IGNORECASE)
                if tags:
                    c_count = h_count = m_count = l_count = 0
                    for t in tags:
                        tl = t.lower()
                        if tl == 'critical' or t == '严重':
                            c_count += 1
                        elif tl == 'high' or t == '高危':
                            h_count += 1
                        elif tl == 'medium' or t == '中危':
                            m_count += 1
                        elif tl == 'low' or t == '低危':
                            l_count += 1
                    critical, high, medium, low = c_count, h_count, m_count, l_count
            # Threat/威胁 标签计数兜底
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                th_tags = re.findall(r"(?:Threat|威胁(?:等级|级别)?)\s*[:：]?\s*(High|Medium|Low|None|Log|高|中|低|无|信息)", txtreport, flags=re.IGNORECASE)
                if th_tags:
                    h_count = m_count = l_count = 0
                    for t in th_tags:
                        tl = t.lower()
                        if tl in ('high','高'):
                            h_count += 1
                        elif tl in ('medium','中'):
                            m_count += 1
                        elif tl in ('low','低'):
                            l_count += 1
                        else:
                            # None/Log/无/信息 不计入风险统计
                            pass
                    high, medium, low = h_count, m_count, l_count
            # 关键词兜底：若仍未获得数值计数，则基于风险关键词存在性判定（避免误判为“无危险”）
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                # 避免将“Medium: 0/中危：0”等识别为存在风险
                if re.search(r"(Critical|严重)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    high = 1
                elif re.search(r"(High|高危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    high = 1
                elif re.search(r"(Medium|中危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    medium = 1
                elif re.search(r"(Low|低危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    low = 1
            # 中文通用"风险/严重度/等级"标签提取（高/中/低/无）
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                lvl_tags = re.findall(r"(?:风险(?:等级|级别)?|严重度|等级)\s*[:：]?\s*(高危|中危|低危|高|中|低|无)", txtreport)
                if lvl_tags:
                    h_count = m_count = l_count = 0
                    for t in lvl_tags:
                        if t in ('高危','高'):
                            h_count += 1
                        elif t in ('中危','中'):
                            m_count += 1
                        elif t in ('低危','低'):
                            l_count += 1
                    if h_count > 0:
                        high = max(high, h_count)
                    elif m_count > 0:
                        medium = max(medium, m_count)
                    elif l_count > 0:
                        low = max(low, l_count)
            # 在执行最后兜底逻辑之前，先检查是否有明确的"无漏洞"表述
            # 如果明确为无漏洞，且之前所有解析都没有找到数值>0的风险，则直接设为"无危险"
            has_explicit_no_vuln = False
            if critical == 0 and high == 0 and medium == 0 and low == 0:
                # 检查明确的"无漏洞"表述（中文和英文）
                no_vuln_patterns = [
                    r"无.*(?:高危|中危|低危|严重).*漏洞",
                    r"无.*漏洞.*发现",
                    r"(?:未|没有|不存在).*漏洞",
                    r"No.*vulnerabilit.*found",
                    r"No.*(?:high|medium|low|critical).*risk",
                    r"0\s*vulnerabilit",
                    r"Total.*:\s*0\s+0\s+0\s+0",  # Total: 0 0 0 0
                ]
                for pattern in no_vuln_patterns:
                    if re.search(pattern, txtreport, re.IGNORECASE):
                        has_explicit_no_vuln = True
                        break
            # 最后兜底逻辑：仅在未明确表述为"无漏洞"时执行
            if critical == 0 and high == 0 and medium == 0 and low == 0 and not has_explicit_no_vuln:
                # 改进的正则：必须确保关键词后面跟的是非0数字，且不在否定语境中
                # 检查Critical/Critical: N（N>0）
                if re.search(r"(Critical|严重)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    # 进一步确认不在否定语境中（如"无Critical"、"No Critical"）
                    if not re.search(r"(?:无|没有|No|None|Not)\s+(?:Critical|严重)", txtreport, re.IGNORECASE):
                        high = 1
                # 检查High/High: N（N>0）
                elif re.search(r"\b(High|高危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    # 进一步确认不在否定语境中
                    if not re.search(r"(?:无|没有|No|None|Not)\s+(?:High|高危)", txtreport, re.IGNORECASE):
                        high = 1
                # 检查单独出现的"高"字，但需排除否定语境
                elif re.search(r"\b(高)\b", txtreport, re.IGNORECASE):
                    # 只在明确是风险等级标签时匹配，排除否定语境
                    if re.search(r"(?:风险|严重度|等级|级别)\s*[:：]?\s*(?:为|是)?\s*高", txtreport, re.IGNORECASE):
                        if not re.search(r"(?:无|没有|No|None|Not).*高", txtreport, re.IGNORECASE):
                            high = 1
                # 检查Medium/Medium: N（N>0）
                elif re.search(r"(Medium|中危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    if not re.search(r"(?:无|没有|No|None|Not)\s+(?:Medium|中危)", txtreport, re.IGNORECASE):
                        medium = 1
                # 检查Low/Low: N（N>0）
                elif re.search(r"(Low|低危)\s*(?:[:：=]|\(|（)?\s*(?!0\b)\d+", txtreport, re.IGNORECASE):
                    if not re.search(r"(?:无|没有|No|None|Not)\s+(?:Low|低危)", txtreport, re.IGNORECASE):
                        low = 1
            if critical > 0 or high > 0:
                gvmstatus = "高危"
            elif medium > 0:
                gvmstatus = "中危"
            elif low > 0:
                gvmstatus = "低危"
            else:
                gvmstatus = "无危险"
            update_gvm_status(hostip,newstatus,gvmstatus)
        except Exception:
            pass

        # 将报告base64 写入数据库，包括txt格式，Pdf格式
        try:
            update_gvm_report_status(hostip, txt_b64, pdf_b64)
        except Exception:
            # 回退到历史方式，避免入库失败
            if len(backlist) >= 2:
                update_gvm_report_status(hostip, backlist[0], backlist[1])


def start_ssh_gvm(hostip):
    # 首先返回主机的task id，才能启动任务
    db_all = list(coll.find({"address":hostip}))
    for i in db_all:
        taskid = i['task_id']
        taskstatus = i['task_status']

    # 如果任务正在进行扫描，则不能重复启动任务
    if taskstatus == '扫描中':
        return 2

    common = f'python3 /root/openvas_python/gvm_openvas.py start {taskid}'
    cmd_back = connect_ssh(common)

    # 获取返回的数据，并写入数据库
    reback = 'task id started'
    backtmp = ''
    if reback in cmd_back:
        for i in cmd_back.splitlines():
            backtmp = i.split(':')[1]
            break
    else:
        return 1

    # 重构状态描述
    if backtmp != 'New' and backtmp != 'Done':
        newstatus = '扫描中'
        gvmstatus = "待扫描完成"
    elif backtmp == 'Done':
        newstatus = '完成'
        gvmstatus = "待扫描完成"
    else:
        newstatus = '新增'
        gvmstatus = "待扫描"

    update_gvm_status(hostip,newstatus,gvmstatus)

    return 0

def add_ssh_gvm(hostname, hostip):
    """
    添加GVM扫描设备
    
    流程：
    1. 尝试通过SSH连接到GVM服务器
    2. 执行远程命令创建扫描任务
    3. 解析返回数据并写入数据库
    4. 如果SSH连接失败，将设备信息保存到本地缓存，待后续重试
    
    返回值：
    - 0: 成功
    - "connect_error": SSH连接失败（已保存到缓存）
    - "parse_error": 数据解析失败
    - "get_error": 返回数据不完整
    - "write_error": 数据库写入失败
    """
    # 格式化IP地址，移除协议前缀等
    clean_ip = extract_ip_from_address(hostip)
    common = f'python3 /root/openvas_python/gvm_openvas.py new {clean_ip}'
    cmd_back = connect_ssh(common)

    # 获取返回的数据，并写入数据库
    if cmd_back == "connect_error":
        # 将设备信息保存到本地缓存，等待SSH恢复后重试
        add_to_pending_devices(hostname, hostip)
        return "pending"
    
    backlist = []
    try:
        for i in cmd_back.splitlines():
            if ':' in i:
                backtmp = i.split(':')[1]
                backlist.append(backtmp)
    except Exception:
        # 解析失败也保存到缓存，可能是临时问题
        add_to_pending_devices(hostname, hostip)
        return "parse_error"
    
    if len(backlist) < 5:
        # 返回数据不完整也保存到缓存
        add_to_pending_devices(hostname, hostip)
        return "get_error"
    else:
        if backlist[4] == 'New':
            gvmstatus = "新增"
        elif backlist[4] == 'Done':
            gvmstatus = "完成"
        else:
            gvmstatus = "任务扫描中"
        try:
            insert_gvm(hostname, hostip, backlist[0], backlist[1], backlist[2], backlist[3], gvmstatus)
            # 如果之前在缓存中，现在成功了就移除
            remove_from_pending_devices(hostip)
        except Exception:
            # 数据库写入失败也保存到缓存
            add_to_pending_devices(hostname, hostip)
            return "write_error"    

    return 0


def find_gvm_ssh():
    '''为run_statuscheck_gvm()提供主机名，任务ID'''
    hostip = []
    taskid = []
    taskname = []
    for i in coll.find({}):
        hostip.append(i["address"])
        taskid.append(i["task_id"])
        taskname.append(i["task_name"])
    alls = zip(hostip,taskid,taskname)
    return alls

def run_statuscheck_gvm():
    '''/scangvm/页面刷新任务状态的启动函数'''
    temp_list = []
    for hostip,taskid,taskname in find_gvm_ssh():
        temp_list.append(gevent.spawn(refresh_ssh_gvm, hostip, taskid, taskname))
    gevent.joinall(temp_list)

