from pymongo import DeleteOne
from config.settings import (logs_find_limit, mongo_clinet, mongo_name,
                             mongo_password)
from datetime import datetime
import calendar


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["logs"]
db.authenticate(mongo_name(), mongo_password())


def find_all(page_num=1, find_limit=logs_find_limit):
    '''为/logs/页面提供全部log信息'''
    num = (page_num - 1) * logs_find_limit
    db_all = list(coll.find({}).sort("_id", -1).skip(num).limit(find_limit))
    return db_all


def find_logs_num():
    '''为/console/后台提供log数量'''
    return coll.count_documents({})


def del_logs(logs_num, logs_del_keepnum):
    '''为/console/后台删除log'''
    arr = []
    if logs_del_keepnum < 0:
        logs_del_keepnum = 0
    logs_num -= logs_del_keepnum
    if logs_num > 0:
        for _ in range(logs_num):
            arr.append(DeleteOne({}))
        coll.bulk_write(arr)


def _format_syslog_datetime(now: datetime):
    """返回 (logsdate, logstime)，格式与 syslog 一致，例如 ('Aug  3', '00:00:07')
    使用英文月份缩写，避免受系统 locale 影响。
    """
    mon = calendar.month_abbr[now.month]
    day = f"{now.day:2d}"  # 宽度2，左侧空格填充
    logsdate = f"{mon} {day}"
    logstime = now.strftime('%H:%M:%S')
    return logsdate, logstime


def insert_user_event(address: str, user_name: str, info_msg: str):
    """插入一条用户事件日志（登录/登出）。

    字段规范：
    - address: 用户IP
    - logsdate/logstime: syslog 风格时间
    - logslevel: 固定 'user-info'
    - logsname: 用户名称
    - logsinfo: 事件文本，例如 '用户登录了JJUScan'、'用户登出了JJUScan'
    """
    try:
        now = datetime.now()
        logsdate, logstime = _format_syslog_datetime(now)
        coll.insert_one({
            'address': str(address or '-'),
            'logsdate': str(logsdate),
            'logstime': str(logstime),
            'logsname': str(user_name or '-'),
            'logslevel': 'user-info',
            'logsinfo': str(info_msg or '')
        })
    except Exception:
        # 静默失败，避免影响主流程
        pass


def insert_event(address: str, user_name: str, level: str, info_msg: str):
    """通用事件日志写入，支持自定义 level 与 info_msg。

    字段规范保持与系统/用户日志一致：
    - address: 客户端或设备 IP
    - logsdate/logstime: syslog 风格时间
    - logslevel: 事件类型（自定义）
    - logsname: 用户名称或来源名称
    - logsinfo: 事件描述
    """
    try:
        now = datetime.now()
        logsdate, logstime = _format_syslog_datetime(now)
        coll.insert_one({
            'address': str(address or '-'),
            'logsdate': str(logsdate),
            'logstime': str(logstime),
            'logsname': str(user_name or '-'),
            'logslevel': str(level or '-'),
            'logsinfo': str(info_msg or '')
        })
    except Exception:
        # 静默失败，避免影响主流程
        pass
