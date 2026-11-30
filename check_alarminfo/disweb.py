import base64
import random
from passlib.hash import pbkdf2_sha256

from config.settings import mongo_clinet, mongo_name, mongo_password


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["alarminfo"]


def insert_alarm_info(typea,levela,emaila,contexta,sendtimea,sendstatusa):
    '''添加发送邮件记录'''

    coll.insert_one({
        "type": typea,
        "level": levela,
        "email": emaila,
        "context": contexta,
        "sendtime": sendtimea,
        "sendstatus": sendstatusa
    })


def find_alarm_info():
    '''为/alarminfo/页面提供告警信息'''
    db_all = list(coll.find({}).sort("sendtime",-1))

    return db_all
