import os
import pymongo
import platform

# 解析配置文件使用
import configparser
from configparser import NoOptionError, NoSectionError

ver = 'V1.0.0' 
mongodb_add = os.environ.get("MONGODB_HOST", "127.0.0.1")  # mongodb数据库地址
mongodb_port = 27017  # 数据库端口，默认27017
logs_find_limit = 30
charts_dis_num_limit = 12  
pageSizeChangeUpper = 105  
pageSizeChangelower = 95  
schedulerEnabled = False
reportSetTime = '0830'
crontabTime = 60
crondevTime = 5
portScanAutoEnabled = False
portScanInterval = 10  # seconds
infoScanAutoEnabled = False
infoScanInterval = 300  # seconds

# 解析config.ini配置文件
config = configparser.ConfigParser()
config.read('config/config.ini',encoding='utf-8')
logs_check_limit_ini = config.get('General','logs_check_limit')
config_mail_server_ini = config.get('Email','mail_server')
config_mail_port_ini = config.get('Email','mail_port')
config_mail_use_ssl_ini = config.get('Email','mail_use_ssl')
config_mail_username_ini = config.get('Email','mail_username')
config_mail_password_ini = config.get('Email','mail_password')
config_mail_default_sender_ini = config.get('Email','mail_default_sender')
config_mail_default_receivers_ini = config.get('Email','mail_default_receivers')

# 读取服务器日志时默认只读取的数量，防止数量太多系统卡死
logs_check_limit = logs_check_limit_ini

''' 邮箱配置 '''
# 发送邮件服务器
MAIL_SERVER = config_mail_server_ini
# 服务端口
MAIL_PORT = config_mail_port_ini
# 是否使用SSL传输
MAIL_USE_SSL = config_mail_use_ssl_ini
# 发送邮件服务器登录用户名
MAIL_USERNAME = config_mail_username_ini
# 登录密码
MAIL_PASSWORD = config_mail_password_ini
# 默认发件邮箱，默认同登录用户名
MAIL_DEFAULT_SENDER = config_mail_username_ini
# 默认收件邮箱，收取报警信息的邮箱
MAIL_DEFAULT_RECEIVERS = config_mail_default_receivers_ini
'''

try:
    port_scan_auto_enabled_ini = config.getboolean('PortScan', 'auto_enabled')
except (NoSectionError, NoOptionError, ValueError):
    port_scan_auto_enabled_ini = portScanAutoEnabled

try:
    port_scan_interval_ini = config.getint('PortScan', 'interval_seconds')
except (NoSectionError, NoOptionError, ValueError):
    port_scan_interval_ini = portScanInterval

try:
    info_scan_auto_enabled_ini = config.getboolean('InfoScan', 'auto_enabled')
except (NoSectionError, NoOptionError, ValueError):
    info_scan_auto_enabled_ini = infoScanAutoEnabled

try:
    info_scan_interval_ini = config.getint('InfoScan', 'interval_seconds')
except (NoSectionError, NoOptionError, ValueError):
    info_scan_interval_ini = infoScanInterval

portScanAutoEnabled = bool(port_scan_auto_enabled_ini)
portScanInterval = max(1, int(port_scan_interval_ini))
infoScanAutoEnabled = bool(info_scan_auto_enabled_ini)
infoScanInterval = max(1, int(info_scan_interval_ini))
多个邮箱请在send_mail函数内receivers参数列表内用逗号隔开
'''

def mongo_clinet():
    ''' inspection数据库接口函数'''
    return pymongo.MongoClient(host=mongodb_add,
                               port=mongodb_port,
                               connect=False)


def mongo_name():
    ''' inspection数据库用户名'''
    return os.environ.get("MONGODB_USER", "inspection")


def mongo_password():
    ''' inspection数据库密码，可修改为从环境变量读取用户名密码'''
    return os.environ.get("MONGODB_PASSWORD", "")


def get_platform():
    '''获取运行系统类型'''
    return platform.system()
