
from config.settings import mongo_clinet, mongo_name, mongo_password
from datetime import datetime


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["alarmsetting"]
threshold_coll = db["alarmthreshold"]



def insert_alarm_setting(alarmemail):
    '''添加告警邮箱'''
    now = datetime.now()
    formatted = now.strftime("%Y-%m-%d %H:%M:%S")

    coll.insert_one({
        "email": alarmemail,
        "status": '启用',
        "addtime": formatted
    })


def update_alarm_setting(alarmemail,alarmstatus):
    '''后台修改告警邮箱状态'''
    coll.update_one({"email": alarmemail},{"$set":{"status": alarmstatus}})

def remove_alarm_setting(alarmemail):
    '''删除告警邮箱'''
    coll.remove({"email": alarmemail})


def find_alarm_setting():
    '''为/alarminfo/页面提供告警信息'''
    db_all = list(coll.find({}))

    return db_all


def find_resource_threshold():
    """查询资源告警阈值设置，若不存在则返回默认值"""
    default_conf = {
        "cpu_load": 2.0,
        "mem_usage": 80.0,
        "disk_usage": 80.0,
        "updated_at": None,
        "updated_by": None,
    }
    db_one = threshold_coll.find_one({}) or {}
    default_conf.update({
        "cpu_load": float(db_one.get("cpu_load", default_conf["cpu_load"])),
        "mem_usage": float(db_one.get("mem_usage", default_conf["mem_usage"])),
        "disk_usage": float(db_one.get("disk_usage", default_conf["disk_usage"])),
        "updated_at": db_one.get("updated_at"),
        "updated_by": db_one.get("updated_by"),
    })
    return default_conf


def save_resource_threshold(cpu_load, mem_usage, disk_usage, updated_by="-"):
    """新增或更新资源告警阈值设置"""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    threshold_coll.update_one(
        {},
        {
            "$set": {
                "cpu_load": float(cpu_load),
                "mem_usage": float(mem_usage),
                "disk_usage": float(disk_usage),
                "updated_at": now,
                "updated_by": updated_by,
            }
        },
        upsert=True,
    )
