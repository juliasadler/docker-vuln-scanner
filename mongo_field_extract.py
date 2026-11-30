from pymongo import MongoClient

# 连接MongoDB
client = MongoClient(host='127.0.0.1', port=27017, serverSelectionTimeoutMS=3000)
db = client['inspection']
# 如有认证，取消注释下一行并填写用户名密码
# db.authenticate('inspection', 'inspection')

# 获取所有集合名
collections = db.list_collection_names()

for coll_name in collections:
    print(f"\n集合: {coll_name}")
    coll = db[coll_name]
    sample = coll.find_one()
    if sample:
        print("字段列表:", list(sample.keys()))
        print("样例数据:", sample)
    else:
        print("该集合无数据样本")
