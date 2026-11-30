import gevent
import telnetlib

from config.settings import mongo_clinet, mongo_name, mongo_password


clinet = mongo_clinet()
db = clinet["inspection"]
coll = db["port"]
db.authenticate(mongo_name(), mongo_password())

arr = []


def find_add_port():
    '''为run_portcheck()提供port设备地址和端口'''
    db_all = []
    l_all = coll.aggregate([{
            '$unwind': {
                'path': '$ports'
            }
            }, {
            '$project': {
                'name': 1,
                'address': 1,
                'port': '$ports.port',
                'status': '$ports.status'
            }
            }, {
            '$group': {
                '_id': None,
                'address': {
                    '$push': '$address'
                },
                'port': {
                    '$push': '$port'
                }
            }
            }, {
            '$project': {
                '_id': 0
            }
            }
            ])
    for add in l_all:
        db_all = zip(add["address"], add["port"])
    return db_all


def change_port_stat(add, port, stat):
    '''为check_stat()提供更新port页面代码和状态更新，返回变更前信息'''
    doc = coll.find_one({"address": add, "ports.port": port},
                        {"name": 1, "address": 1, "ports.$": 1})
    prev_status = None
    dev_name = None
    if doc:
        dev_name = doc.get("name")
        ports = doc.get("ports") or []
        if ports:
            prev_status = ports[0].get("status")

    coll.update_one({"address": add,
                     "ports": {'$elemMatch': {"port":  port}}},
                    {"$set": {"ports.$.status": stat}})
    return {
        "name": dev_name,
        "address": add,
        "port": port,
        "previous_status": prev_status,
        "current_status": stat
    }


def check_stat(add, port):
    '''port页面端口巡检核心函数，返回需要告警的端口信息'''
    try:
        s = telnetlib.Telnet(host=add, port=port, timeout=1)
    except Exception:
        result = change_port_stat(add, port, "Closed")
        return {
            "name": result.get("name") or '-',
            "address": result.get("address") or add,
            "port": port,
            "status": "Closed"
        }
    s.close()
    change_port_stat(add, port, "Open")
    return None


def run_portcheck():
    '''/port/页面巡检端口的启动函数，返回需要告警的端口列表'''
    temp_list = []
    for add, port in find_add_port():
        temp_list.append(gevent.spawn(check_stat, add, port))
    gevent.joinall(temp_list)
    alerts = [task.value for task in temp_list if task.value]
    return alerts
