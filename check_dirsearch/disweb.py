import base64
import random

from config.settings import mongo_clinet, mongo_name, mongo_password


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["dirsearch"]



def password_encode(password):
    '''服务密码简单加密使用'''
    randnum = str(random.randint(100000, 999999))
    passrand = "".join([password, randnum])
    return base64.b64encode(passrand.encode()).decode()


def insert_dirsearch(dirurl, dirjson, dirstatus,dirtime):
    '''后台/dirsearch/增加info设备使用'''
    coll.insert_one({
        "dirurl": dirurl,
        "dirjson": dirjson,
        "dirstatus": dirstatus,
        "dirtime": dirtime
    })

def update_dirsearch_status(dirurl,dirjson,dirstatus):
    coll.update_one({"dirjson": dirjson},{"$set":{"dirurl":dirurl,"dirstatus":dirstatus}})


def remove_dirsearch(dirurl,dirjson,):
    '''后台/console/删除info设备使用'''
    coll.remove({"dirurl": dirurl,"dirjson":dirjson})


def find_dirsearch_all():
    '''为/dirsearch/页面提供info设备全部信息'''
    db_all = list(coll.find({}))
    return db_all
