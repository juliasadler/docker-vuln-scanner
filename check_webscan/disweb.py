from config.settings import mongo_clinet, mongo_name, mongo_password
import datetime


clinet = mongo_clinet()
db = clinet["inspection"]

coll = db["webscan"]

now = datetime.datetime.now()
reportid = now.strftime("%Y%m%d%H%M%S")


def insert_webscan(target_name, target_url,target_id,scan_id,scan_type,scan_status):
    '''后台/scanweb/插入dev设备使用'''
    coll.insert_one({"address": target_url, "webstatus":"待扫描", "target_name": target_name, "target_id":target_id, "scan_id":scan_id, "scan_type": scan_type, "scan_status": scan_status, "report_id": reportid})

def remove_webscan(dev_del,target_name):
    '''后台/scanweb/删除dev设备使用'''
    coll.remove({"address": dev_del,"target_name":target_name})

def update_webscan_status(dev_host,target_name,scan_id,scan_status,webstatus):
    coll.update_one({"address": dev_host,"target_name":target_name},{"$set":{"scan_id":scan_id,"scan_status":scan_status,"webstatus":webstatus}})

def update_webscan_report_status(dev_host,report_id):
    coll.update_one({"address": dev_host},{"$set":{"report_id":report_id}})

def find_webscan_report(dev_add,target_name):
    '''为inspection_scan_gvm提供报告'''
    db_all = list(coll.find({"address": dev_add,"target_name":target_name}))
    return db_all

def find_webscan_all():
    '''为inspection_scangvm中gvm库所有数据使用'''
    db_all = list(coll.find({}))
    return db_all
