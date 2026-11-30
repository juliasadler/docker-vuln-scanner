import os
import base64
import random
from passlib.hash import pbkdf2_sha256

from config.settings import mongo_clinet, mongo_name, mongo_password


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["user"]



def add_hash(str):
    """sha256加密处理"""
    hash_pwd = pbkdf2_sha256.hash(str)
    return hash_pwd


def insert_user_info(username,password,uname):
    '''添加用户'''

    password_info = add_hash(password)

    # UUID加1
    userinfo = list(coll.find({}))
    uuid = []
    if len(userinfo) != 0:
        for info in userinfo:
            infoid = info['uuid']
            uuid.append(int(infoid))
    else:
        pid = 102403080001
        uuid.append(int(pid))
    max_id = max(uuid)
    uid = max_id + 1

    # 如果是超级管理员，角色就是管理员
    if username == 'admin':
        role = "0"
    else:
        role = '1'

    # 默认权限列表：管理员不依赖该字段渲染，普通用户默认无权限，由管理员分配
    default_perms = []

    coll.insert_one({
        "username": username,
        "password": password_info,
        "role": role,
        "perms": default_perms,
        "uuid": uid,
        "name": uname,
        "status": 'open'
    })


def remove_user_info(username):
    '''后台/user/删除账户'''
    res = coll.delete_one({"username": username})
    if getattr(res, 'deleted_count', 0) == 0:
        raise Exception('user_not_found')

def update_user_info(username,password,uname):
    '''修改用户信息'''
    password_info = add_hash(password)
    coll.update_one({"username": username},{"$set":{"password":password_info}})
    coll.update_one({"username": username},{"$set":{"name":uname}})

def update_userpassword_info(username,password):
    '''修改用户密码'''
    password_info = add_hash(password)
    coll.update_one({"username": username},{"$set":{"password":password_info}})


def find_user_info():
    '''为/user/页面提供用户全部信息'''
    db_all = list(coll.find({}))

    # 如果是第一次初始化数据，则新增admin用户
    if len(db_all) == 0:
        username = 'admin'
        password = os.environ.get("ADMIN_INIT_PASSWORD", "")
        uname = '超级管理员'
        try:
            if password:
                insert_user_info(username,password,uname)
        except Exception:
            pass
        db_all = list(coll.find({}))

    return db_all

def find_user_by_username(username: str):
    """按用户名查询单个用户信息，不返回敏感字段明文。
    返回示例：{"username":..., "role":..., "perms":..., "name":..., "status":..., "uuid":...}
    未找到返回 None
    """
    if not username:
        return None
    doc = coll.find_one({"username": username})
    if not doc:
        return None
    # 原样返回Mongo文档（密码为hash，不含明文）
    return doc

def update_user_perms(username, perms_list):
    """更新指定用户的权限列表
    :param username: str
    :param perms_list: list[str]
    """
    if not isinstance(perms_list, list):
        perms_list = []
    # 仅允许八个受控权限键
    allow = {"info","port","gvm","webscan","domain","dirsearch","middleware","alarm"}
    clean_list = [p for p in perms_list if p in allow]
    coll.update_one({"username": username}, {"$set": {"perms": clean_list}})
