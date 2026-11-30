import pymongo
from docx import Document
from docx.shared import Pt
from config.settings import mongodb_add, mongodb_port, mongo_name, mongo_password

try:
    print(f"连接MongoDB: {mongodb_add}:{mongodb_port}")
    client = pymongo.MongoClient(host=mongodb_add, port=mongodb_port, serverSelectionTimeoutMS=3000)
    db = client['inspection']
    users = db['users']
    # 若有认证，解开下一行
    # db.authenticate(mongo_name(), mongo_password())
    # 测试连接
    client.server_info()
    print("MongoDB连接成功！")
    sample = users.find_one()
    if not sample:
        print("警告：users集合中没有数据！")
    else:
        print("users集合样例数据：", sample)
except Exception as e:
    print("MongoDB连接或数据获取失败：", e)
    exit(1)

fields = list(sample.keys()) if sample else []

field_desc = {
    'ID': ('varchar', '30', '主键', '代理主键，自增'),
    'adminName': ('varchar', '30', 'N/A', '管理员名字，不可修改'),
    'adminPassword': ('varchar', '30', 'N/A', '管理员密码'),
    'role': ('varchar', '20', 'N/A', '角色'),
    'create_time': ('datetime', '-', 'N/A', '创建时间'),
}

output_file = 'dumpfiles/users_export.docx'
doc = Document()
doc.styles['Normal'].font.name = '微软雅黑'
doc.styles['Normal'].font.size = Pt(10.5)
doc.add_heading('用户表结构与数据导出', level=0)

doc.add_heading('表结构', level=1)
table = doc.add_table(rows=1, cols=5)
hdr_cells = table.rows[0].cells
hdr_cells[0].text = '字段'
hdr_cells[1].text = '数据类型'
hdr_cells[2].text = '长度'
hdr_cells[3].text = '主键/外键'
hdr_cells[4].text = '备注'
for k in fields:
    desc = field_desc.get(k, ('-', '-', '-', '-'))
    row = table.add_row().cells
    row[0].text = k
    row[1].text = desc[0]
    row[2].text = desc[1]
    row[3].text = desc[2]
    row[4].text = desc[3]

doc.add_heading('部分数据样例', level=1)
data_table = doc.add_table(rows=1, cols=len(fields))
for i, k in enumerate(fields):
    data_table.rows[0].cells[i].text = k
count = 0
for docu in users.find().limit(20):
    row = data_table.add_row().cells
    for i, k in enumerate(fields):
        row[i].text = str(docu.get(k, ''))
    count += 1
print(f"实际导出数据条数: {count}")
doc.save(output_file)
print(f'用户表结构和数据已导出到: {output_file}')