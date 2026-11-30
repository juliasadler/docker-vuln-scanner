import gevent
import base64
import re
import paramiko

# 解析配置文件使用
import configparser

from config.settings import mongo_clinet, mongo_name, mongo_password

from check_info.sshcheck import find_info_ssh


clinet = mongo_clinet()
db = clinet["inspection"]

coll = db["logs"]
db.authenticate(mongo_name(), mongo_password())
try:
    from bson import ObjectId
except Exception:
    ObjectId = None

def find_all_logs():
    db_all = coll.find().sort('logstime',-1)
    return db_all

def find_logs_filtered(filters: dict):
    """根据可选的多选过滤条件获取日志列表。
    filters 示例：{
        'address': ['127.0.0.1', '127.0.0.1'],
        'logslevel': ['Scan-WebCVE', 'Scan-serverCVE'],
        'logsname': ['张三'],
        'logsdate': ['Aug  8']
    }
    返回值与 find_all_logs 保持一致（可迭代游标，按时间倒序）。
    """
    try:
        query = {}
        for key in ('address', 'logslevel', 'logsname', 'logsdate'):
            vals = filters.get(key) or []
            # 仅当为非空列表时才加入 $in 过滤
            if isinstance(vals, (list, tuple)):
                vals = [v for v in vals if v not in (None, '', '-')]
            if vals:
                query[key] = {'$in': list(set(vals))}
        return coll.find(query).sort('_id', -1)
    except Exception:
        # 兜底返回全部，避免前端中断
        return coll.find({}).sort('_id', -1)

def _build_filter_query(filters: dict):
    """内部工具：将筛选字典转换为 Mongo 查询。"""
    query = {}
    try:
        for key in ('address', 'logslevel', 'logsname', 'logsdate'):
            vals = filters.get(key) or []
            if isinstance(vals, (list, tuple)):
                vals = [v for v in vals if v not in (None, '', '-')]
            if vals:
                query[key] = {'$in': list(set(vals))}
    except Exception:
        pass
    return query

def delete_logs_by_ids(ids):
    """按 _id 批量删除日志。ids 为字符串列表。返回删除数量。"""
    if not ids:
        return 0
    if ObjectId is None:
        return 0
    obj_ids = []
    for s in ids:
        try:
            obj_ids.append(ObjectId(s))
        except Exception:
            continue
    if not obj_ids:
        return 0
    res = coll.delete_many({'_id': {'$in': obj_ids}})
    return getattr(res, 'deleted_count', 0)

def delete_logs_by_filter(filters: dict):
    """按筛选条件批量删除。返回删除数量。"""
    query = _build_filter_query(filters)
    if not query:
        # 未提供任何筛选条件时，为安全起见不进行删除
        return 0
    res = coll.delete_many(query)
    return getattr(res, 'deleted_count', 0)

def count_logs_filtered(filters: dict) -> int:
    """统计满足筛选条件的日志数量。"""
    try:
        query = _build_filter_query(filters)
        return int(coll.count_documents(query))
    except Exception:
        return 0

def count_all_logs() -> int:
    """统计全部日志数量。"""
    try:
        return int(coll.count_documents({}))
    except Exception:
        return 0

def distinct_logs_fields():
    """获取日志集合的字段枚举，用于前端渲染复选框。
    返回字典：{'address': [...], 'logslevel': [...], 'logsname': [...], 'logsdate': [...]}。
    """
    try:
        addrs = sorted([str(x) for x in coll.distinct('address') if x not in (None, '')])
        levels = sorted([str(x) for x in coll.distinct('logslevel') if x not in (None, '')])
        names = sorted([str(x) for x in coll.distinct('logsname') if x not in (None, '')])
        dates = sorted([str(x) for x in coll.distinct('logsdate') if x not in (None, '')])
        return {
            'address': addrs,
            'logslevel': levels,
            'logsname': names,
            'logsdate': dates,
        }
    except Exception:
        return {'address': [], 'logslevel': [], 'logsname': [], 'logsdate': []}

def password_decode(password):
    '''密码解码使用'''
    return base64.b64decode(password.encode()).decode()[:-6]


def change_logs_status(address, loginfo):
    # 如果是第一次就新增
    l_all = coll.find()
    if l_all.count() == 0:
        for i in loginfo:
            coll.insert_one({"address": address,'logsdate':str(i['logsdate']),'logstime':str(i['logstime']),'logsname':str(i['logsname']),'logslevel':str(i['logslevel']),'logsinfo':str(i['logsinfo'])})
        return 'normal'
    for i in l_all:
        # 如果已经存在，就先删除，再更新
        if address in i['address']:
            coll.remove({"address": address})
            for i in loginfo:
                coll.insert_one({"address": address,'logsdate':str(i['logsdate']),'logstime':str(i['logstime']),'logsname':str(i['logsname']),'logslevel':str(i['logslevel']),'logsinfo':str(i['logsinfo'])})
            return 'normal'

    # 既不是第一条记录，又不存在，就新增
    for i in loginfo:
        coll.insert_one({"address": address,'logsdate':str(i['logsdate']),'logstime':str(i['logstime']),'logsname':str(i['logsname']),'logslevel':str(i['logslevel']),'logsinfo':str(i['logsinfo'])})


def check_ssh_logs(password, user, port, address):
    '''info设备巡检核心函数'''
    try:
        # 解析config.ini配置文件,获取日志抓取数量
        config = configparser.ConfigParser()
        config.read('config/config.ini',encoding='utf-8')
        logs_check_limit = config.get('General','logs_check_limit')

        ssh_client = paramiko.SSHClient()
        ssh_client.load_system_host_keys()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh_client.connect(hostname=address, port=port,
                           username=user, password=password, timeout=10,allow_agent=False)
        # 优先读取 CentOS/RHEL 常见日志文件
        std_in, std_out, std_err = ssh_client.exec_command(
            f'LANG=C LC_ALL=C tail -n {logs_check_limit} /var/log/messages', timeout=10)
        res, err = std_out.read(), std_err.read()

        # 当 /var/log/messages 不存在、无输出或权限不足时，回退到 Ubuntu 常见日志文件 /var/log/syslog
        err_low = (err or b'').lower()
        if (not res) or (b'no such file' in err_low) or (b'permission denied' in err_low):
            std_in2, std_out2, std_err2 = ssh_client.exec_command(
                f'LANG=C LC_ALL=C tail -n {logs_check_limit} /var/log/syslog', timeout=10)
            res2, err2 = std_out2.read(), std_err2.read()
            # 仅当回退读取到内容时才替换；否则保持原始结果以便统一错误处理
            if res2 or err2:
                res, err = res2, err2

        # 当 syslog 仍无内容或权限不足时，最后尝试 journalctl（在部分系统上可读）
        if not res:
            err_low2 = (err or b'').lower()
            if (b'permission denied' in err_low) or (b'permission denied' in err_low2) or (b'no such file' in err_low2):
                std_in3, std_out3, std_err3 = ssh_client.exec_command(
                    f'LANG=C LC_ALL=C journalctl -n {logs_check_limit} --no-pager --no-hostname --output=short', timeout=10)
                res3, err3 = std_out3.read(), std_err3.read()
                if res3:
                    res, err = res3, err3

        cmd_back_b = res if res else err
        cmd_back = cmd_back_b.decode('utf-8', errors='ignore')
        ssh_client.close()
    except Exception as e:
        # 连接或执行命令阶段异常：仍然落库占位，便于前端可见问题
        loginfoall = []
        loginfoall.append({'logsdate':'timeout','logstime':'timeout','logsname':'timeout','logslevel':'timeout','logsinfo':'connect_error'})
        try:
            change_logs_status(address, loginfoall)
        except Exception:
            pass
        print('check_ssh_logs exception:', e)
        return "connect_error"

    loginfoall = []
    # 逐行解析，兼容 syslog/messages，不因单行异常而失败
    for i in cmd_back.splitlines():
        line = i.strip()
        if not line:
            continue
        try:
            # 去除可能存在的 syslog PRI 标记，例如 "<13>Aug  8 12:34:56 ..."
            line = re.sub(r'^<\d+>\s*', '', line)
            # 优先匹配 syslog 常见格式: "Mon  8 12:34:56 host TAG: message"
            m = re.match(r'^([A-Za-z]{3}\s+\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:]+):\s*(.*)$', line)
            if m:
                logsdate = m.group(1)
                logstime = m.group(2)
                # 将 TAG 作为 "类型"(logslevel) 展示；主机名放入 logsname，保持兼容
                logslevel = m.group(4)  # TAG，例如 systemd[1]
                logsname = m.group(3)   # 主机名
                logsinfo = m.group(5)
            else:
                # 兼容无主机名场景（如 journalctl --no-hostname）："Mon  8 12:34:56 TAG: message"
                m2 = re.match(r'^([A-Za-z]{3}\s+\d{1,2})\s+(\d{2}:\d{2}:\d{2})\s+([^:]+):\s*(.*)$', line)
                if m2:
                    logsdate = m2.group(1)
                    logstime = m2.group(2)
                    # 无主机名时，类型显示 TAG，logsname 用 "-"
                    logslevel = m2.group(3)  # TAG
                    logsname = '-'
                    logsinfo = m2.group(4)
                else:
                    # 回退到原有按空格分段的解析，兼容 messages
                    parts = line.split()
                    if len(parts) < 5:
                        continue
                    logsdate = ' '.join(parts[:2])
                    logstime = parts[2]
                    logsname = parts[3]                 # 主机名
                    logslevel = parts[4].strip(':')     # TAG
                    logsinfo = ' '.join(parts[5:])

            loginfoall.append({'logsdate': logsdate, 'logstime': logstime, 'logsname': logsname, 'logslevel': logslevel, 'logsinfo': logsinfo})
        except Exception:
            # 跳过异常行，尽量保留更多可用数据
            continue

    # 如果没有任何有效行，写入占位数据，提示前端连接/权限问题
    if not loginfoall:
        # 尝试识别权限问题并给出明确提示
        # 由于 err 在上方已被覆盖为最终一次读取的 stderr，这里仅作为弱提示
        perm_hint = 'timeout'
        try:
            if 'permission denied' in cmd_back.lower():
                perm_hint = 'permission denied (目标主机读取系统日志需要 root 或 adm 组权限)'
            elif 'no such file' in cmd_back.lower():
                perm_hint = 'log file not found (/var/log/messages 与 /var/log/syslog 均不可用)'
        except Exception:
            pass
        loginfoall.append({'logsdate':'timeout','logstime':'timeout','logsname':'timeout','logslevel':'timeout','logsinfo':perm_hint})

    change_logs_status(address, loginfoall)

    return "normal"


def run_infocheck_logs():
    '''/logs/页面检测巡检设备的启动函数'''
    temp_list = []
    for password, user, port, address in find_info_ssh():
        temp_list.append(gevent.spawn(check_ssh_logs, password, user, port, address))
    gevent.joinall(temp_list)

