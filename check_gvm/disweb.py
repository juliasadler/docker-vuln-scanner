from config.settings import mongo_clinet, mongo_name, mongo_password



clinet = mongo_clinet()
db = clinet["inspection"]

coll = db["gvm"]



def insert_gvm(dev_name, dev_add,target_name,target_id,task_id,task_name,task_status):
    '''后台/scangvm/插入dev设备使用'''
    coll.insert_one({"name": dev_name, "address": dev_add, "gvmstatus":"待扫描", "target_name": target_name, "target_id":target_id, "task_id":task_id, "task_name": task_name, "task_status": task_status, "txtreport": "", "pdfreport":""})

def remove_gvm(dev_del):
    '''后台/scangvm/删除dev设备使用'''
    coll.remove({"address": dev_del})

def update_gvm_status(dev_host,task_status,gvmstatus):
    coll.update_one({"address": dev_host},{"$set":{"task_status":task_status,"gvmstatus":gvmstatus}})

def update_gvm_report_status(dev_host,txtreport,pdfreport):
    coll.update_one({"address": dev_host},{"$set":{"pdfreport":pdfreport,"txtreport":txtreport}})

def find_gvm_report(dev_add):
    '''为inspection_scan_gvm提供报告'''
    db_all = list(coll.find({"address": dev_add}))
    return db_all

def find_gvm_all():
    '''为inspection_scangvm中gvm库所有数据使用'''
    db_all = list(coll.find({}))
    return db_all
