import gevent
import base64
import re
import paramiko

from config.settings import mongo_clinet, mongo_name, mongo_password


clinet = mongo_clinet()
db = clinet["inspection"]

coll = db["info"]
reg_disk = re.compile(r"([\d\.]+)%")
reg_cpu = re.compile(r"load average: ([\d\., ]+)")
# 兼容 CentOS/Ubuntu 等发行版，统一用 LANG=C 英文输出，解析 free 的 Mem 行
# 例如：Mem:  your-phone  8451891200  788183040 ... （使用 free -b，单位为字节）
reg_mem_line = re.compile(r"^Mem:\s+(\d+)\s+(\d+)\s+(\d+)", re.M)
# 通用匹配网卡：ens*/enp*/eno*/eth<digits>，但更推荐下方的通用 /proc/net/dev 解析，不依赖接口名
reg_iface_name = re.compile(r"^(?!\s*lo:)([A-Za-z0-9_.-]+):\s*(.+)$")

# 自动适应kb，mb单位
def convert_bytes(bytes_num):
    """将字节转换为KB或MB"""
    KB = 1024
    MB = KB * 1024
    
    if bytes_num < KB:
        return f"{bytes_num} Byte"
    elif KB <= bytes_num < MB:
        return f"{bytes_num / KB:.1f} KB"
    else:
        return f"{bytes_num / MB:.1f} MB"

def password_decode(password):
    '''密码解码使用'''
    return base64.b64decode(password.encode()).decode()[:-6]


def find_info_ssh():
    '''为run_infocheck()提供info库设备密码、用户名、端口和地址信息'''
    pw = []
    usr = []
    po = []
    addr = []
    for i in coll.find({}):
        pw_decode = password_decode(i["password"])
        pw.append(pw_decode)
        usr.append(i["user"])
        po.append(i["port"])
        addr.append(i["address"])
    alls = zip(pw, usr, po, addr)
    return alls


def change_info_status(address, cpu, mem, disk, net):
    '''为check_ssh()提供数据库信息更新'''
    coll.update_one({"address": address},
                    {"$set": {
                        "cpu": cpu,
                        "mem": mem,
                        "disk": disk,
                        "net": net
                    }})


def check_ssh(password, user, port, address):
    '''info设备巡检核心函数'''
    try:
        ssh_client = paramiko.SSHClient()
        ssh_client.load_system_host_keys()
        ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh_client.connect(hostname=address, port=port,
                           username=user, password=password, timeout=10,allow_agent=False)
        # 统一为英文输出，避免本地化导致正则不匹配；同时扩大命令超时到10秒，兼容较慢环境
        cmd = 'LANG=C; df -h /; w; free -b; cat /proc/net/dev; sleep 1; cat /proc/net/dev'
        std_in, std_out, std_err = ssh_client.exec_command(cmd, timeout=10)
        res, err = std_out.read(), std_err.read()
        cmd_back_b = res if res else err
        cmd_back = cmd_back_b.decode('utf-8')
        print('cmd_back',cmd_back)
        ssh_client.close()
    except Exception as e:
        disk = "timeout"
        cpu = "timeout"
        mem = "timeout"
        net = "timeout"
        change_info_status(address, cpu, mem, disk, net)
        print(e)
        return "connect_error"
    try:
        disk = reg_disk.findall(cmd_back)[0].split()[-1]
    except Exception:
        disk = "timeout"

    try:
        cpu = reg_cpu.findall(cmd_back)[0].replace(",", "")
    except Exception:
        cpu = "timeout"

    try:
        # 解析 free -b 的 Mem 行（单位字节）
        m = reg_mem_line.search(cmd_back)
        if m:
            mem_total = int(m.group(1))
            mem_used = int(m.group(2))
            mem = round(mem_used / mem_total * 100, 2) if mem_total > 0 else 0
        else:
            mem = "timeout"
    except Exception:
        mem = "timeout"

    try:
        # 解析两次 /proc/net/dev 输出，计算字节差值，自动选择变化最大的非 lo 网卡
        parts = cmd_back.split('Inter-')
        if len(parts) < 3:
            raise ValueError('net table not found')

        def parse_net_table(table_text):
            rx = {}
            tx = {}
            lines = table_text.splitlines()
            for line in lines:
                line = line.strip()
                m = reg_iface_name.match(line)
                if not m:
                    continue
                iface = m.group(1)
                fields = m.group(2).split()
                # /proc/net/dev: 接收bytes在索引0，发送bytes在索引8
                if len(fields) >= 9 and iface != 'lo':
                    try:
                        rx[iface] = int(fields[0])
                        tx[iface] = int(fields[8])
                    except Exception:
                        continue
            return rx, tx

        tbl1 = 'Inter-' + parts[1]
        tbl2 = 'Inter-' + parts[2]
        rx1, tx1 = parse_net_table(tbl1)
        rx2, tx2 = parse_net_table(tbl2)

        best_iface = None
        best_delta = -1
        for iface in rx1.keys():
            if iface in rx2 and iface in tx1 and iface in tx2:
                dr = max(0, rx2[iface] - rx1[iface])
                dt = max(0, tx2[iface] - tx1[iface])
                total = dr + dt
                if total > best_delta:
                    best_delta = total
                    best_iface = iface

        if best_iface is None:
            raise ValueError('no iface delta')

        net_in = convert_bytes(rx2[best_iface] - rx1[best_iface])
        net_out = convert_bytes(tx2[best_iface] - tx1[best_iface])
        net = '下行：' + net_in + '，' + '上行：' + net_out
    except Exception:
        net = "timeout"

    # 如果网卡异常但其他正常，则修改网卡数据
    if(net == 'timeout' and mem != "timeout" and cpu != "timeout"):
        net = '下行：0 KB，上行：0 KB'

    change_info_status(address, cpu, mem, disk, net)
    return "normal"


def run_infocheck():
    '''/info/页面检测巡检设备的启动函数'''
    temp_list = []
    for password, user, port, address in find_info_ssh():
        temp_list.append(gevent.spawn(check_ssh, password, user, port, address))
    gevent.joinall(temp_list)
