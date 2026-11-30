import json
import random
import time
from passlib.hash import pbkdf2_sha256
import os
from datetime import timedelta
from functools import wraps
import re
import smtplib
from email.mime.text import MIMEText
import base64
import subprocess
from collections import Counter
import requests
import socket
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

http_session = requests.Session()
http_session.trust_env = False
http_session.verify = False
http_session.proxies = {}

from gevent import monkey
import gevent
from gevent.lock import Semaphore

# 解析配置文件使用
import configparser


monkey.patch_all(ssl=False)
import datetime

from flask import Flask, request, render_template, session, redirect, url_for, jsonify, send_file
from flask import Response

from config.settings import (ver, get_platform, logs_find_limit, reportSetTime,
                             schedulerEnabled, crontabTime, crondevTime,
                             MAIL_SERVER, MAIL_PORT, MAIL_USE_SSL, MAIL_USERNAME, MAIL_PASSWORD,
                             portScanAutoEnabled, portScanInterval,
                             infoScanAutoEnabled, infoScanInterval)
from check_dev.disweb import find_all as find_dev_all
from check_dev.disweb import insert_dev, remove_dev
from check_info.disweb import find_info_all, insert_info, remove_info
from check_info.sshcheck import run_infocheck
from check_svr.disweb import find_all as find_svr_all
from check_svr.disweb import find_sizeall as find_size_all
from check_svr.disweb import insert_size, insert_svr, remove_size, remove_svr
from check_svr.sizecheck import run_check as run_sizecheck
from check_svr.sizecheck import update_refer
from check_svr.svrcheck import run_check as run_svrcheck
from check_port.disweb import (find_port_all, add_port, remove_port,
                               insert_port_dev, remove_port_dev)
from check_port.portcheck import run_portcheck
from logs.disweb import del_logs
from logs.disweb import find_all as find_logs_all
from logs.disweb import find_logs_num
from logs.disweb import insert_user_event
from logs.disweb import insert_event
from check_base import check_send, report_send

from check_login.disweb import find_user_info, remove_user_info, insert_user_info, update_user_info, update_userpassword_info, update_user_perms, find_user_by_username

from check_alarminfo.disweb import find_alarm_info,insert_alarm_info
from check_alarmsetting.disweb import (find_alarm_setting, insert_alarm_setting,
                                       update_alarm_setting, remove_alarm_setting,
                                       find_resource_threshold, save_resource_threshold)

from logs.logcheck import run_infocheck_logs, find_all_logs, distinct_logs_fields, find_logs_filtered, delete_logs_by_ids, delete_logs_by_filter
from logs.logcheck import count_logs_filtered, count_all_logs

from check_gvm.disweb import  find_gvm_all, find_gvm_report

from check_webscan.disweb import  find_webscan_all, find_webscan_report, update_webscan_report_status,update_webscan_status,remove_webscan,insert_webscan

from check_gvm.gvmcheck import add_ssh_gvm,start_ssh_gvm,run_statuscheck_gvm,del_ssh_gvm,pdf_report_gvm

from check_dirsearch.disweb import insert_dirsearch,remove_dirsearch,find_dirsearch_all,update_dirsearch_status

from Awvs import post_targets, del_targets,start_scans,get_scan_id,get_scan_status,jsonexport, vulninfo, jsonexportpage

import pandas as pd

from multiplay.app.multiplythread import Multiply_Thread

if get_platform() == "Windows":
    from charts.disweb_win import (del_charts, find_chart_logs_num,
                                   make_chart_db_aggr, run_charts_check)
    from check_dev.pingcheck_win import run_check as run_pingcheck
    from check_dev.pingcheck_win import update_setdelay
else:
    from charts.disweb import (del_charts, find_chart_logs_num,
                               make_chart_db_aggr, run_charts_check)
    from check_dev.pingcheck import run_check as run_pingcheck
    from check_dev.pingcheck import update_setdelay

app = Flask(__name__)

# app.config['DEBUG'] = True  # 开启调试模式

# 随机会话密钥
app.config['SECRET_KEY'] = os.urandom(24)

# 会话有效期48小时
app.config['PERMANENT_SESSION_LIFETIME'] = timedelta(hours=48)


PASSWORD_SPECIAL_PATTERN = r"[!@#$%^&*()_+\-=\[\]{}|;':\",./<>?]"


def check_password_complexity(password: str):
    """校验密码复杂度，返回(是否通过, 失败提示)"""
    if len(password or '') < 8:
        return False, '登录密码长度低于8位，请重新输入！'
    if not re.search(r'[A-Z]', password):
        return False, '登录密码需包含至少一个大写字母(A-Z)，请重新输入！'
    if not re.search(r'[a-z]', password):
        return False, '登录密码需包含至少一个小写字母(a-z)，请重新输入！'
    if not re.search(r'[0-9]', password):
        return False, '登录密码需包含至少一个数字(0-9)，请重新输入！'
    if not re.search(PASSWORD_SPECIAL_PATTERN, password):
        return False, '登录密码需包含至少一个特殊符号(!@#$%^&*()_+-=[]{}|;\':",./<>?)，请重新输入！'
    return True, ''


# APScheduler实例（延迟初始化，支持运行时启用/禁用端口自动扫描）
scheduler_instance = None
scheduler_started = False
scheduler_available = True
AUTO_PORT_SCAN_JOB_ID = 'auto_port_scan'
AUTO_INFO_SCAN_JOB_ID = 'auto_info_scan'


class _GeventIntervalScheduler:
    """APScheduler缺失时的简易定时器，仅支持interval触发"""

    def __init__(self):
        self._jobs = {}
        self._lock = Semaphore()

    def init_app(self, app):
        # 与 APScheduler 保持接口一致
        return

    def start(self):
        return

    def add_job(self, id, func, trigger='interval', seconds=60, replace_existing=False):
        if trigger != 'interval':
            raise ValueError('仅支持 interval 触发器')
        if seconds <= 0:
            seconds = 1
        with self._lock:
            if replace_existing:
                self.remove_job(id)

            def _loop():
                while True:
                    try:
                        func()
                    except Exception as exc:
                        print(f'GeventScheduler 任务[{id}]执行失败: {exc}')
                    gevent.sleep(seconds)

            greenlet = gevent.spawn(_loop)
            self._jobs[id] = greenlet

    def remove_job(self, id):
        with self._lock:
            greenlet = self._jobs.pop(id, None)
            if greenlet is not None:
                greenlet.kill()


def _ensure_scheduler_running():
    """确保APScheduler已初始化并启动，返回实例"""
    global scheduler_instance, scheduler_started, scheduler_available
    if not scheduler_available:
        return None
    if scheduler_instance is None:
        try:
            from flask_apscheduler import APScheduler
        except ModuleNotFoundError:
            print('APScheduler 未安装，使用 gevent 简易调度器执行端口自动检测。')
            scheduler_instance = _GeventIntervalScheduler()
            scheduler_instance.init_app(app)
        else:
            scheduler_instance = APScheduler()
            scheduler_instance.init_app(app)

    if not scheduler_started:
        try:
            scheduler_instance.start()
        except Exception as exc:
            scheduler_available = False
            print(f'自动检测调度器启动失败: {exc}')
            return None
        else:
            scheduler_started = True
    return scheduler_instance


def _apply_auto_port_job(auto_enabled, interval_seconds=None):
    """根据配置开启/关闭端口自动扫描任务"""
    global scheduler_instance
    if auto_enabled:
        scheduler = _ensure_scheduler_running()
        if scheduler is None:
            return
        seconds = max(1, int(interval_seconds or portScanInterval))
        scheduler.add_job(
            id=AUTO_PORT_SCAN_JOB_ID,
            func=auto_port_scan_task,
            trigger='interval',
            seconds=seconds,
            replace_existing=True
        )
    else:
        if scheduler_instance is None:
            return
        try:
            scheduler_instance.remove_job(AUTO_PORT_SCAN_JOB_ID)
        except Exception:
            pass


def _apply_auto_info_job(auto_enabled, interval_seconds=None):
    """根据配置开启/关闭设备巡检自动任务"""
    global scheduler_instance
    if auto_enabled:
        scheduler = _ensure_scheduler_running()
        if scheduler is None:
            return
        seconds = max(1, int(interval_seconds or infoScanInterval))
        scheduler.add_job(
            id=AUTO_INFO_SCAN_JOB_ID,
            func=auto_info_scan_task,
            trigger='interval',
            seconds=seconds,
            replace_existing=True
        )
    else:
        if scheduler_instance is None:
            return
        try:
            scheduler_instance.remove_job(AUTO_INFO_SCAN_JOB_ID)
        except Exception:
            pass

# 已登录用户的角色与权限在每次请求前实时刷新，确保管理员变更能立即生效
@app.before_request
def _refresh_user_session_perms():
    try:
        if session.get("is_login") and session.get("username"):
            u = find_user_by_username(session.get("username"))
            if u:
                # 仅在存在字段时更新，避免覆盖其它自定义会话键
                session['role'] = str(u.get('role', session.get('role', '1')))
                session['perms'] = u.get('perms', session.get('perms', []))
                # 同步展示名称
                session['usname'] = u.get('name', session.get('usname'))
                # 标记会话已修改，确保响应写回新cookie
                session.modified = True
            else:
                # 用户已被管理员删除/不存在：立即使会话失效，防止继续使用系统
                for k in ['usname', 'is_login', 'username', 'role', 'perms']:
                    try:
                        session.pop(k)
                    except KeyError:
                        pass

                # 登录页/静态资源不做跳转拦截，避免循环
                if request.endpoint in {None, 'inspection_login', 'inspection_register', 'static'}:
                    return None

                # 对AJAX/接口请求返回401，页面请求则跳转登录
                is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest'
                best = request.accept_mimetypes.best or ''
                if is_ajax or 'json' in best:
                    return jsonify({"success": False, "message": "账号已被删除，请重新登录"}), 401
                return redirect(url_for('inspection_login'))
    except Exception:
        # 刷新失败不影响原有流程
        pass

# 禁止浏览器缓存HTML，避免权限更新后页面缓存导致的旧菜单
@app.after_request
def _no_cache(resp):
    try:
        if resp.content_type and 'text/html' in resp.content_type:
            resp.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
            resp.headers['Pragma'] = 'no-cache'
            resp.headers['Expires'] = '0'
    except Exception:
        pass
    return resp

# 登录认证装饰器
def login_required(func):
    @wraps(func)
    
    def wrapper(*args, **kwargs):

        if session.get("username") != None and session.get("is_login") == True:
            # 登陆过则继续执行原函数
            return func(*args, **kwargs)
        else:
            # 关闭登录功能则启用下面这条代码
            # return func(*args, **kwargs)
            # 没有登录则跳转到登录页面
            return redirect(url_for('inspection_login'))

    return wrapper
    

# 获取客户端IP（兼容反向代理）
def get_client_ip():
    try:
        xff = request.headers.getlist('X-Forwarded-For')
        if xff:
            # 取第一个非空IP
            for item in xff[0].split(','):
                ip = item.strip()
                if ip:
                    return ip
        return request.remote_addr or '-'
    except Exception:
        return '-'


def _build_webscan_chart_from_db():
    """当AWVS接口不可用时，从webscan集合构造统计数据"""
    try:
        web_items = find_webscan_all()
    except Exception as exc:
        app.logger.warning("fallback webscan stats failed to query mongodb: %s", exc)
        return []

    effective_status = []
    for item in web_items:
        status = (item.get('webstatus') or '').strip()
        if not status:
            continue
        if status in {'待扫描', '待扫描完成', '模块不可用', '网络超时', '未知错误', '扫描出错'}:
            continue
        effective_status.append(status)

    if not effective_status:
        return []

    counts = Counter(effective_status)
    chart_data = [{"name": name, "value": value} for name, value in counts.items()]
    chart_data.sort(key=lambda x: x['value'], reverse=True)
    return chart_data

# 根路径根据会话状态跳转
@app.route('/', methods=['GET'])
def index_redirect():
    if session.get("is_login") and session.get("username"):
        return redirect(url_for('inspection_main'))
    return redirect(url_for('inspection_login'))

# 退出登录
@app.route('/logout/',methods=['GET','POST'])
def login_out():
    # 记录用户登出日志
    try:
        ip = get_client_ip()
        uname = session.get('username') or '-'
        insert_user_event(ip, uname, f"{uname}登出了JJUScan")
    except Exception:
        pass
    # 删除session的值
    for k in ['usname','is_login','username','role','perms']:
        try:
            session.pop(k)
        except KeyError:
            pass
    return redirect(url_for('inspection_login'))

# 获取session信息
@app.route('/sessioninfo/',methods=['GET','POST'])
def login_sessioninfo():
    # 获取session的值
    sname = session.get('username')
    uname = session.get('usname')
    aname = str(sname + "," + uname)
    return aname

# 用户登录
@app.route('/login/',methods=['GET','POST'])
def inspection_login():
    opention = 0
    login_success = request.args.get('status') == 'success'
    if request.method == 'POST':
        # 获取表单提交的数据
        username = request.form['username']
        password = request.form['password']
        exampleCheck1 = request.form.get('exampleCheck1')

        # 获取数据库中的数据并解密,默认密码 Cnms@123456
        userinfo = find_user_info()
        for i in userinfo:
            if i['username'] == username:
                usern = i['username']
                passw = pbkdf2_sha256.verify(password,i['password'])
                usname = i['name']
                urole = i.get('role', '1')
                uperms = i.get('perms', [])
                break
            else:
                usern = ""
                passw = False
                usname = ""
                urole = '1'
                uperms = []

        # 校验用户名和密码
        if username == "" or password == "":
            opention = 1
        elif username != usern or passw == False:
            opention = 2
        else:
            if exampleCheck1 == '1':
                # 登录成功,并且记住密码
                session.permanent = True
            # 登录成功
            session["is_login"] = True
            session['username'] = username
            session['usname'] = usname
            session['role'] = str(urole)
            session['perms'] = uperms
            # 记录用户登录日志
            try:
                ip = get_client_ip()
                insert_user_event(ip, username, f"{username}登录了JJUScan")
            except Exception:
                pass
            return redirect(url_for('inspection_login', status='success'))

    # 返回校验结果
    context = {
        "opention": opention,
        "login_success": login_success,
        "success_redirect": url_for('inspection_main')
    }


    return render_template('login.html',method=request.method,**context)

# 分配用户权限（仅管理员可调用）
@app.route('/users/perm/', methods=['POST'])
@login_required
def inspection_update_user_perms():
    # 鉴权：仅管理员
    if str(session.get('role')) != '0':
        return '无权限操作', 403
    if request.method == 'POST':
        # 兼容表单与JSON两种方式
        username = (request.form.get('username') or (request.get_json(silent=True) or {}).get('username') or '').strip()

        perms = []
        if request.is_json:
            data = request.get_json(silent=True) or {}
            v = data.get('perms', [])
            if isinstance(v, list):
                perms = v
            elif isinstance(v, str):
                perms = [p for p in v.split(',') if p]
        else:
            # 兼容 perms[] 和 perms 两种参数名
            perms = request.form.getlist('perms[]')
            if not perms:
                perms = request.form.getlist('perms')
            if not perms:
                v = request.form.get('perms', '')
                perms = [p for p in v.split(',') if p]

        if not username:
            return '用户名为空', 400
        try:
            update_user_perms(username, perms)
        except Exception:
            return '保存失败，请联系管理员处理！'
        return '保存成功'
    return redirect(url_for('inspection_users'))

# 用户注册（匿名可访问）
@app.route('/register/', methods=['POST'])
def inspection_register():
    """用于用户注册，逻辑与 /users/add/ 新增用户一致，role 默认 1"""
    # 获取表单提交的数据
    l_all = find_user_info()

    username = request.form.get('username', '')
    password = request.form.get('password', '')
    uname = request.form.get('uname', '')

    # 判断登录账号是否已经存在
    uall = 0
    for j in l_all:
        if j.get('username') == username:
            uall = 1
            break

    if username == "" or uname == "":
        return "登录账号或用户名称不能为空"
    elif not username.isalnum():
        return '登录账号存在特殊字符，请重新输入！'
    ok, msg = check_password_complexity(password)
    if not ok:
        return msg
    elif uall == 1:
        return '登录账号已经存在，请重新输入！'

    try:
        # insert_user_info 内部已处理密码哈希与 role（admin->0，其余->1）
        insert_user_info(username, password, uname)
    except Exception:
        return '保存失败，请联系管理员处理！'

    return '保存成功'

# pbkdf2_sha256加密
def get_hash(str):
    """sha256加密处理"""
    hash_pwd = pbkdf2_sha256.hash(str)

    # 加密示例：md5_pwd = pbkdf2_sha256.hash(password)
    # 验证示例：result = pbkdf2_sha256.verify(password,md5_pwd)

@app.route('/users/', methods=['GET', 'POST'])
@login_required
def inspection_users():
    ''' 用于用户查看 '''
    # 仅管理员可访问
    if str(session.get('role')) != '0':
        return '无权限访问', 403

    u_all = find_user_info()

    # 如果用户状态为close，代表已经被删除则不显示
    l_all = []
    for i in u_all:
        if i['status'] == "open":
            l_all.append(i)

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1
        if dictionary['role'] == '0':
            dictionary['role'] = '管理员'
        else:
            dictionary['role'] = '普通用户'

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "ver": ver,
        "web_name": "port",
        "usname": usname,
    }
    return render_template('users.html', **context)

@app.route('/users/add/', methods=['POST'])
@login_required
def inspection_addusers():
    ''' 用于用户新增 '''
    if request.method == 'POST':
        # 获取表单提交的数据
        l_all = find_user_info()

        username = request.form['username']
        password = request.form['password']
        uname = request.form['uname']

        # 判断登录账号是否已经存在
        uall = 0
        for j in l_all:
            if j['username'] == username:
                uall = 1
                break

        if username == "" or uname == "":
            return "登录账号或用户名称不能为空"
        elif not username.isalnum():
            return '登录账号存在特殊字符，请重新输入！'
        ok, msg = check_password_complexity(password)
        if not ok:
            return msg
        elif uall == 1:
            return '登录账号已经存在，请重新输入！'

        try:
            insert_user_info(username,password,uname)
        except Exception:
            return '保存失败，请联系管理员处理！'

        return '保存成功'

    return redirect(url_for('inspection_users'))

@app.route('/users/delete/', methods=['POST'])
@login_required
def inspection_delusers():
    ''' 用于用户删除 '''
    if request.method == 'POST':
        l_all = find_user_info()

        # 获取表单提交的数据
        username = request.form['username']

        # 当前登录用户
        usname = session['username']
        print(usname)

        # 判断登录账号是否已经存在
        uall = 0
        for j in l_all:
            if j['username'] == username:
                uall = 1
                break
        if username == 'admin':
            return "管理员账号不能删除"
        elif usname != 'admin':
            return "请使用管理员账号进行删除操作！"

        if uall == 1:
            try:
                remove_user_info(username)
            except Exception:
                return '删除失败，请联系管理员处理！'
        else:
            return '账号不存在，请联系管理员处理！'

        return '账号删除成功'

    return redirect(url_for('inspection_users'))

@app.route('/users/update/', methods=['POST'])
#@login_required
def inspection_updateusers():
    ''' 用于用户修改 '''
    if request.method == 'POST':
        # 获取表单提交的数据
        l_all = find_user_info()

        username = request.form['username']
        oldpassword = request.form['oldpassword']
        newpassword = request.form['newpassword']
        uuname = request.form['uuname']
        utype = request.form['type']

        if oldpassword == "" or newpassword == "" or uuname == "":
            return "密码或名称为空，请重新输入"
        ok, msg = check_password_complexity(newpassword)
        if not ok:
            return msg


        # 判断登录账号是否已经存在
        uall = 0
        for j in l_all:
            if j['username'] == username:
                uall = 1
                break
        # 判断旧密码是否正确
        for i in l_all:
            if i['username'] == username:
                usern = i['username']
                passw = pbkdf2_sha256.verify(oldpassword,i['password'])
                break
            else:
                usern = ""
                passw = False
        if passw == False:
            return "旧密码不正确，请重新输入"

        if uall == 1:
            # 如果只是修改密码，则使用函数update_userpassword_info
            if utype == '1':
                try:
                    update_userpassword_info(username,newpassword)
                    login_out()
                except Exception as e:
                   print(e)
                   return '修改失败，请联系管理员处理！'
            else:
                try:
                    update_user_info(username,newpassword,uuname)
                except Exception as e:
                    print(e)
                    return '修改失败，请联系管理员处理！'
        else:
            return '账号不存在，请联系管理员处理！'

        return '账号信息修改成功'

    return redirect(url_for('inspection_users'))


@app.route('/scan/', methods=['GET', 'POST'])
@login_required
def inspection_dev():
    ''' 访问页面首先执行ping检测，数据存入数据库，之后取出数据再进行页面渲染 '''
    try:
        ''' 用于漏洞扫描新增页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_dev'))
        if 'dev_name' in para and 'dev_add' in para:
            insert_dev(para['dev_name'].strip(), para['dev_add'].strip())
            return redirect(url_for('inspection_dev'))
        if 'dev_del' in para:
            remove_dev(para['dev_del'].strip())
            return redirect(url_for('inspection_dev'))

    except Exception:
        pass

    run_pingcheck()
    l_all = find_dev_all()

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "web_name": "dev",
    }
    return render_template('scan.html', **context)


@app.route('/scangvm/', methods=['GET', 'POST'])
@login_required
def inspection_scangvm():
    ''' 先处理post请求 '''
    if request.method == 'POST':
        # 获取表单提交的数据
        porttype = request.form['type']
        if porttype == 'startscan':
            hostip = request.form['hostip']
            respon = start_ssh_gvm(hostip)
            if respon == 1:
                return '扫描任务启动失败'
            elif respon == 2:
                return '扫描任务已经在运行中，请等待上一个任务完成之后再启动'
            else:
                pass
            # 写入“开始扫描”事件日志：{用户名}开始了{设备名}设备的服务器漏洞扫描任务
            try:
                ip = get_client_ip()
                uname = session.get('username') or '-'
                devname = hostip
                try:
                    # 从现有GVM列表中根据IP反查设备名
                    for item in find_gvm_all():
                        if ('address' in item and item['address'] == hostip) or ('hostip' in item and item['hostip'] == hostip):
                            devname = item.get('name', devname)
                            break
                except Exception:
                    pass
                insert_event(ip, uname, 'Scan-serverCVE', f"{uname}开始了{devname}设备的服务器漏洞扫描任务")
            except Exception:
                pass
        elif porttype == 'refreshscan':
            # 刷新前状态快照
            try:
                before_items = find_gvm_all()
                before_map = {}
                for b in before_items:
                    # 使用唯一性更强的地址作为匹配键，避免名称变更或缺失导致的不匹配
                    key = (b.get('address') or b.get('hostip') or b.get('name') or b.get('hostname') or '-')
                    # 以 task_status 为准（完成/扫描中/新增等），gvmstatus 表示风险等级
                    before_map[key] = (b.get('task_status') or b.get('gvmstatus'))
            except Exception:
                before_map = {}

            respon = run_statuscheck_gvm()

            # 刷新后状态，仅对从非“完成”变为“完成”的任务写入日志
            try:
                ip = get_client_ip()
                uname = session.get('username') or '-'
                after_items = find_gvm_all()
                for a in after_items:
                    try:
                        # 匹配键：优先使用 address/hostip
                        key = (a.get('address') or a.get('hostip') or a.get('name') or a.get('hostname') or '-')
                        # 展示名：尽量友好
                        devname = a.get('name') or a.get('hostname') or a.get('address') or a.get('hostip') or '-'
                        # 使用 task_status 判断是否完成
                        after_status = a.get('task_status') or a.get('gvmstatus')
                        before_status = before_map.get(key)
                        if after_status == '完成' and before_status != '完成':
                            insert_event(ip, uname, 'Scan-serverCVE', f"{devname}设备的服务器漏洞扫描任务已完成")
                    except Exception:
                        continue
            except Exception:
                pass
        elif porttype == 'delscan':
            hostip = request.form['hostip']
            respon = del_ssh_gvm(hostip)
            if respon == 2:
                return '请等待任务完成后再删除'
            elif respon == 1:
                return "删除失败，请联系管理员处理"
        elif porttype == 'downloadscan':
            hostip = request.form['hostip']
            respon = pdf_report_gvm(hostip)
            if respon == 1:
                return "1"
            else:
                return send_file(respon, as_attachment=True, mimetype='application/pdf')
        else:
            pass

        return "0"

    try:
        ''' 用于漏洞扫描新增页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_scangvm'))
        if 'dev_name' in para and 'dev_add' in para:
            respon = add_ssh_gvm(para['dev_name'].strip(), para['dev_add'].strip())
            if respon != 0:
                print('新增漏洞扫描失败')
            # 写入“创建任务”事件日志：{用户名}创建了{设备名}设备的服务器漏洞扫描任务
            try:
                if respon == 0:
                    ip = get_client_ip()
                    uname = session.get('username') or '-'
                    devname = para['dev_name'].strip()
                    insert_event(ip, uname, 'Scan-serverCVE', f"{uname}创建了{devname}设备的服务器漏洞扫描任务")
            except Exception:
                pass
            return redirect(url_for('inspection_scangvm'))
        if 'dev_del' in para:
            remove_gvm(para['dev_del'].strip())
            return redirect(url_for('inspection_scangvm'))
    except Exception:
        pass

    l_all = find_gvm_all()

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "web_name": "dev",
    }
    return render_template('scan_gvm.html', **context)

@app.route('/svr_webscan/', methods=['GET', 'POST'])
@login_required
def inspection_scan_webscan():
    # 转换报告
    try:
        hostname= request.args.get('devname')
        hosturl= request.args.get('devurl')
        dbresult = find_webscan_report(hosturl,hostname)
        if len(dbresult) != 0:
            if dbresult[0]['report_id'] == '':
                reportid = "now"
            else:
                reportid = dbresult[0]['report_id']
            scanid = dbresult[0]['scan_id']
        respon = jsonexportpage(scanid,reportid)
        if respon == '1':
            critical = 0
            high = 0
            Medium = 0
            Low = 0
            Log = 0
            All = critical + high + Medium + Low + Log
            start_time = 'Tue May 14 00:51:19 2025 CST'
            end_time = 'Tue May 14 00:51:46 2025 CST'
            restatus = 1
            report_context = []
        else:
            critical = respon[0]['critical']
            high = respon[0]['high']
            Medium = respon[0]['Medium']
            Low = respon[0]['Low']
            Log = respon[0]['Log']
            All = respon[0]['total']
            start_time = respon[0]['starttime']
            end_time = respon[0]['endtime']
            restatus = 0
            report_context = respon[1]

        # 当前登录用户
        usname = session.get("usname")

        context = {
            "hostname": hostname,
            "addr": hosturl,
            "usname": usname,
            "all_critical": critical,
            "all_high": high,
            "all_Medium": Medium,
            "all_Low": Low,
            "all_Log": Log,
            "all_all": All,
            "txtreport": report_context,
            "restatus": restatus,
            "start_time": start_time,
            "end_time": end_time
        }
        return render_template('svr_webscan.html', **context)

    except Exception as e:
        print(e)

# WEB漏洞扫描模块
@app.route('/scanwebscan/', methods=['GET', 'POST'])
@login_required
def inspection_scanwebscan():
    ''' 先处理post请求 '''
    if request.method == 'POST':
        # 获取表单提交的数据
        porttype = request.form['type']
        if porttype == 'delscan':
            hosturl = request.form['hostip']
            hostname = request.form['hostname']
            dbresult = find_webscan_report(hosturl,hostname)
            if len(dbresult) != 0:
                targetid = dbresult[0]['target_id']
                try:
                    del_targets(targetid) 
                    remove_webscan(hosturl,hostname)
                except Exception:
                    return "删除失败！"
            else:
                return '数据异常！'
        elif porttype == 'startscan':
            labelurl = request.form['labelurl']
            labelname = request.form['labelname']
            dbresult = find_webscan_report(labelurl,labelname)
            if len(dbresult) != 0:
                targetid = dbresult[0]['target_id']
                targettype = dbresult[0]['scan_type']
                targetstatus = dbresult[0]['scan_status']
                if targetstatus == '扫描中':
                    return '扫描任务已经在运行中，请等待上一个任务完成之后再启动'
                try:
                    start_scans(targetid,targettype)
                    time.sleep(5)
                    scanid = get_scan_id()
                    update_webscan_status(labelurl,labelname,scanid,'扫描中','待扫描完成')
                    # 写入“开始扫描”事件日志：{用户名}开始了{目标名称}的WEB漏洞扫描任务
                    try:
                        ip = get_client_ip()
                        uname = session.get('username') or '-'
                        insert_event(ip, uname, 'Scan-WebCVE', f"{uname}开始了{labelname}的WEB漏洞扫描任务")
                    except Exception:
                        pass
                except Exception:
                    return '扫描任务启动失败！'
            else:
                return '数据异常！'
        elif porttype == 'refreshscan':
            # 刷新前状态快照
            try:
                before_items = find_webscan_all()
                before_map = {}
                for b in before_items:
                    key = (b.get('address'), b.get('target_name'))
                    before_map[key] = b.get('scan_status')
            except Exception:
                before_map = {}

            # 拉取扫描状态并更新数据库
            tmpdata = find_webscan_all()
            success_count = 0
            error_count = 0
            connection_error = False
            
            for i in tmpdata:
                if i['scan_id'] != '':
                    respon = get_scan_status(i['scan_id'])
                    
                    # 处理成功响应
                    if isinstance(respon, dict) and 'status' in respon:
                        success_count += 1
                        if respon['status'] == 'completed':
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'完成',respon['webstatus'])
                        elif respon['status'] == 'processing':
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'扫描中','待扫描完成')
                        else:
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'未知状态',respon.get('webstatus', '待确认'))
                    
                    # 处理错误响应
                    else:
                        error_count += 1
                        if respon == 'connection_error':
                            connection_error = True
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'连接异常','模块不可用')
                        elif respon == 'timeout_error':
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'超时','网络超时')
                        elif respon == 'data_error':
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'数据异常','扫描数据格式错误')
                        else:
                            update_webscan_status(i['address'],i['target_name'],i['scan_id'],'扫描出错','未知错误')
            
            # 根据刷新结果返回不同的状态码
            # 已完成状态刷新与数据库更新，统一由外层返回"0"

            # 刷新后状态，仅对从非“完成”变为“完成”的目标写入日志
            try:
                ip = get_client_ip()
                uname = session.get('username') or '-'
                after_items = find_webscan_all()
                for a in after_items:
                    key = (a.get('address'), a.get('target_name'))
                    after_status = a.get('scan_status')
                    before_status = before_map.get(key)
                    if after_status == '完成' and before_status != '完成':
                        insert_event(ip, uname, 'Scan-WebCVE', f"{a.get('target_name')}的WEB扫描任务已完成")
            except Exception:
                pass

        elif porttype == 'downloadscanpdf':
            labelurl = request.form['labelurl']
            labelname = request.form['labelname']
            dbresult = find_webscan_report(labelurl,labelname)
            if len(dbresult) != 0:
                if dbresult[0]['report_id'] is None:
                    reportid = "now"
                else:
                    reportid = dbresult[0]['report_id']
                scanid = dbresult[0]['scan_id']
                respon = jsonexport(scanid,reportid)
                if respon == "1":
                    return "1"
                else:
                    filedir = 'dumpfiles/' + reportid + '_report.pdf'
                    return send_file(filedir, as_attachment=True, mimetype='application/pdf')

        elif porttype == 'downloadscanword':
            labelurl = request.form['labelurl']
            labelname = request.form['labelname']
            dbresult = find_webscan_report(labelurl,labelname)
            if len(dbresult) != 0:
                if dbresult[0]['report_id'] is None:
                    reportid = "now"
                else:
                    reportid = dbresult[0]['report_id']
                scanid = dbresult[0]['scan_id']
                respon = jsonexport(scanid,reportid)
                if respon == "1":
                    return "1"
                else:
                    filedir = 'dumpfiles/' + reportid + '_report.docx'
                    return send_file(filedir, as_attachment=True, mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document')

        else:
            pass

        return "0"
    try:
        ''' 用于漏洞扫描新增页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
        # 参数清理后再判断是否满足新增条件，避免提前返回导致新增逻辑不执行
        if 'device_name' in para and 'dev_add' in para and 'dev_type' in para:
            device_name = para['device_name'].strip()
            dev_add = para['dev_add'].strip()
            dev_type = para['dev_type'].strip()
            # 可逆、最小化修复：当URL未带协议时自动补全http://，避免引擎创建失败
            if not (dev_add.lower().startswith('http://') or dev_add.lower().startswith('https://')):
                dev_add = 'http://' + dev_add
            scan_type_label = formattype(dev_type)
            target_title = f"{device_name}-{scan_type_label}检测"
            targetid = post_targets(dev_add)
            if targetid != '' and targetid != None:
                insert_webscan(target_title, dev_add, targetid, '', dev_type, '新增')
                # 写入“创建目标”事件日志：{用户名}创建了WEB漏洞扫描目标{目标名称}
                try:
                    ip = get_client_ip()
                    uname = session.get('username') or '-'
                    insert_event(ip, uname, 'Scan-WebCVE', f"{uname}创建了WEB漏洞扫描目标{target_title}")
                except Exception:
                    pass
                # 正常新增后跳转回列表页
                return redirect(url_for('inspection_scanwebscan'))
            else:
                # 目标创建失败，返回提示，便于定位问题
                return '新增目标失败：无法创建扫描目标（URL格式或连接失败）'
        if 'dev_del' in para:
            remove_gvm(para['dev_del'].strip())
            return redirect(url_for('inspection_scanwebscan'))
    except Exception:
        pass

    l_all = find_webscan_all()

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        dictionary['scan_type'] = formattype(dictionary['scan_type'])
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "web_name": "dev",
    }
    return render_template('scan_webscan.html', **context)

# 格式化扫描类型
def formattype(stype):
    if stype == '11111111-1111-1111-1111-111111111112':
        return '高风险漏洞'
    elif stype == '11111111-1111-1111-1111-111111111116':
        return 'XSS漏洞'   
    elif stype == '11111111-1111-1111-1111-111111111113':
        return 'SQL注入漏洞'
    elif stype == '11111111-1111-1111-1111-111111111115':
        return '弱口令检测'
    elif stype == '11111111-1111-1111-1111-111111111129':
        return 'OWASP Top 10'
    elif stype == '11111111-1111-1111-1111-111111111120':
        return '恶意软件扫描'
    else:
        return '完全扫描'

# 新增设备漏洞扫描页面GVM
@app.route('/dirsearch_add/', methods=['GET', 'POST'])
@login_required
def inspection_dirsearch_add():

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('dirsearch_add.html', **context)


@app.route('/dirsearchresult/', methods=['GET', 'POST'])
@login_required
def inspection_dirsearchresult():
    # 敏感目录扫描
    try:
        labeljson = request.args.get('dirjson') 
        labelurl = request.args.get('dirurl') 
        base_file_path = 'dirsearch/reports/' + labeljson  # json文件地址
        key_list = []
        if os.path.exists(base_file_path):
            f = open(base_file_path)
            data = json.load(f)  # json被转换为python字典
            if data['results']:
                for value in data['results'][0].values():
                    key_list = value

        ''' 给数据加上ID'''
        fpid = 1
        pname = "pid"
        for dictionary in key_list:
            dictionary[pname] = fpid
            fpid += 1 


        # 当前登录用户
        usname = session.get("usname")
        # print(key_list)


        context = {
            "db_all":key_list,
            "labelurl": labelurl,
            "usname": usname,
        }
        return render_template('dirsearchresule.html', **context)

    except Exception as e:
        print(e)

    return render_template('dirsearchresule.html')

@app.route('/dirsearch/', methods=['GET', 'POST'])
@login_required
def inspection_dirsearch():
    ''' 先处理post请求 '''

    if request.method == 'POST':
        # 获取表单提交的数据
        porttype = request.form['type']
        if porttype == 'startscan':
            labelurl = request.form['labelurl']
            labeljson = request.form['labeljson']
            labelstatus = request.form['labelstatus']
            base_file_path = 'dirsearch/reports/' + labeljson  # json文件地址
            if labelstatus == '新增':
                if os.path.exists(base_file_path):
                    #删除上次扫描数据
                    os.remove(base_file_path)
                # 基础命令拼接
                c = 'python3.9 dirsearch/dirsearch.py -u ' + labelurl + ' -e * --format json -o  ' + base_file_path
                print(c)
                os.system(c)
                update_dirsearch_status(labelurl,labeljson,'完成')
                return '扫描完成！'
            elif labelstatus == '完成':
                if os.path.exists(base_file_path):
                    #删除上次扫描数据
                    os.remove(base_file_path)
                # 基础命令拼接
                c = 'python3.9 dirsearch/dirsearch.py -u ' + labelurl + ' -e * --format json -o  ' + base_file_path
                print(c)
                os.system(c)
                return '扫描完成！'

            '''
            respon = start_ssh_gvm(hostip)
            if respon == 1:
                return '扫描任务启动失败'
            elif respon == 2:
                return '扫描任务已经在运行中，请等待上一个任务完成之后再启动'
            else:
                pass
            '''
        elif porttype == 'refreshscan':
            respon = run_statuscheck_gvm()
        elif porttype == 'delscan':
            labelurl = request.form['labelurl']
            labeljson = request.form['labeljson']
            remove_dirsearch(labelurl,labeljson)
            return '删除成功！'
        else:
            pass

        return "0"


    try:
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_dirsearch'))
        if 'url_name_add' in para:
            now = datetime.datetime.now()
            formatted = now.strftime("%Y-%m-%d %H:%M:%S")
            filename = 'target_' + now.strftime("%Y%m%d%H%M%S") + '.json'
            insert_dirsearch(para['url_name_add'],filename,'新增',formatted)
            return redirect(url_for('inspection_dirsearch'))
    except Exception:
        pass


    l_all = find_dirsearch_all()
    

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname
    }
    return render_template('dirsearch.html', **context)


@app.route('/svr/', methods=['GET', 'POST'])
@login_required
def inspection_scan():
    l_all = find_dev_all()

    for l in l_all:
        l['yz'] = random.randint(1, 10)
        l['gj'] = random.randint(1, 20)
        l['zj'] = random.randint(1, 30)
        l['dj'] = random.randint(1, 40)
        l['xx'] = random.randint(1, 50)
        l['all'] = l['yz'] + l['gj'] + l['zj'] + l['dj'] + l['xx']
    tdata1 = [

    ]
    all_xx = 0
    all_dj = 0
    all_zj = 0
    all_gj = 0
    all_yz = 0
    for l in l_all:
        all_xx = all_xx + l['xx']
        all_dj = all_dj + l['dj']
        all_zj = all_zj + l['zj']
        all_gj = all_gj + l['gj']
        all_yz = all_yz + l['yz']

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "all_xx": all_xx,
        "all_dj": all_dj,
        "all_zj": all_zj,
        "all_gj": all_gj,
        "all_yz": all_yz,
        "tdata1": json.dumps(tdata1),
        "start_time": '2022年4月26日 17点57分',
        "end_time": '2022年4月26日 17点57分',
        "web_name": 'scan'
    }
    return render_template('svr.html', **context)

@app.route('/svr_gvm/', methods=['GET', 'POST'])
@login_required
def inspection_scan_gvm():
    # 转换报告
    try:
        hostip= request.args.get('devname')
        respon = find_gvm_report(hostip)
        report_context = []
        for i in respon:
            txtreport_base64 = i['txtreport']
            hostname = i['name']
            gvmstatus = i['gvmstatus']

        # 如果txt格式报告存在，就转换输出，有漏洞和没有漏洞的报告格式有差别，要分开输出
        if txtreport_base64 != '':
            txtreport = base64.b64decode(str(txtreport_base64)).decode('utf-8')
            for i in txtreport.splitlines():
                report_context.append(i)
                if "Total:" in i:
                    high = i.split()[2]
                    Medium = i.split()[3]
                    Low = i.split()[4]
                    Log = i.split()[5]
                    All = int(high) + int(Medium) + int(Low) + int(Log)
                if "Scan started:" in i:
                    start_time = i.split('started:')[1]
                else:
                    start_time = 'Tue May 14 00:51:19 2024 CST'

                if "Scan ended:" in i:
                    end_time = i.split('ended:')[1]
                else:
                    end_time = 'Tue May 14 00:51:46 2024 CST'
            if gvmstatus != '无危险':
                report_context = []
                report_context.append(txtreport)

            restatus = 0

        else:
            high = 0
            Medium = 0
            Low = 0
            Log = 0
            All = high + Medium + Low + Log
            start_time = 'Tue May 14 00:51:19 2024 CST'
            end_time = 'Tue May 14 00:51:46 2024 CST'
            restatus = 1

        # 当前登录用户
        usname = session.get("usname")

        context = {
            "hostname": hostname,
            "addr": hostip,
            "usname": usname,
            "all_high": high,
            "all_Medium": Medium,
            "all_Low": Low,
            "all_Log": Log,
            "all_all": All,
            "txtreport": report_context,
            "restatus": restatus,
            "start_time": start_time,
            "end_time": end_time
        }
        return render_template('svr_gvm.html', **context)

    except Exception as e:
        print(e)


@app.route('/info/', methods=['GET', 'POST'])
@login_required
def inspection_info():
    ''' 用于服务器巡检 '''
    try:
        ''' info页面下方巡检按钮 '''
        info_run = request.args.get('info_check')
        if info_run == "run":
            _perform_info_scan_and_alerts()
            # 写入“设备巡检”事件日志
            try:
                ip = get_client_ip()
                uname = session.get('username') or '-'
                insert_event(ip, uname, 'Scan-hostState', f"{uname}完成了设备巡检")
            except Exception:
                pass
            return redirect(url_for('inspection_info'))

        ''' 用于设备添加页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_info'))
        if 'info_name' in para and 'info_add' in para \
                and 'info_usr' in para \
                and 'info_pw' in para \
                and 'info_port' in para:
            insert_info(para['info_name'].strip(), para['info_add'].strip(),
                        para['info_usr'].strip(), para['info_pw'].strip(),
                        int(para['info_port'].strip()))
            return redirect(url_for('inspection_info'))
        if 'info_del' in para:
            remove_info(para['info_del'].strip())
            return redirect(url_for('inspection_info'))

    except Exception:
        pass

    l_all = find_info_all()

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "web_name": "info",
    }
    return render_template('index.html', **context)


@app.route('/port/', methods=['GET', 'POST'])
@login_required
def inspection_port():
    ''' 用于端口巡检 '''
    try:
        ''' 用于port页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_port'))
        if 'dev_name' in para and 'dev_port' in para:
            dev_name = para['dev_name'].strip()
            dev_port = para['dev_port']
            if dev_name != "" and dev_port != "":
                dev_port_many = []
                dev_port_many = dev_port.split()
                add_port(dev_name, dev_port_many)
                return redirect(url_for('inspection_port'))
        if 'dev_name_del' in para and 'dev_port_del' in para:
            dev_name_del = para['dev_name_del'].strip()
            dev_port_del = para['dev_port_del']
            if dev_name_del != "" and dev_port_del != "":
                dev_port_del_many = []
                dev_port_del_many = dev_port_del.split()
                remove_port(dev_name_del, dev_port_del_many)
                return redirect(url_for('inspection_port'))
        if 'dev_name_port' in para and 'dev_add_port' in para \
                and 'dev_port_num' in para:
            insert_port_dev(para['dev_name_port'].strip(),
                            para['dev_add_port'].strip(),
                            int(para['dev_port_num'].strip()))
            return redirect(url_for('inspection_port'))
        if 'dev_del_port' in para:
            remove_port_dev(para['dev_del_port'].strip())
            return redirect(url_for('inspection_port'))

    except Exception:
        pass

    alerts = run_portcheck() or []
    if alerts:
        _send_port_alerts(alerts)
    # 写入“端口扫描”事件日志（页面“立即刷新”会触发 reload，从而执行到此处）
    try:
        ip = get_client_ip()
        uname = session.get('username') or '-'
        insert_event(ip, uname, 'Scan-port', f"{uname}完成了设备端口扫描")
    except Exception:
        pass
    l_all = find_port_all()

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "ver": ver,
        "web_name": "port",
    }
    return render_template('port.html', **context)

# 判断是否数字函数
def is_number(value):
    return isinstance(value, (int))

@app.route('/console/', methods=['GET', 'POST'])
@login_required
def inspection_console():
    ''' 后台获取各项输入数据，判断的上下位置顺序就是后台页面里的位置顺序，此处待优化 '''
    # 仅管理员可访问
    if str(session.get('role')) != '0':
        return '无权限访问', 403
    logs_num = find_logs_num()
    charts_num = find_chart_logs_num()

    try:
        ''' 用于console页面下方键入值获取 '''
        para = request.args.to_dict()
        for key in list(para.keys()):
            if not para.get(key):
                del para[key]
                return redirect(url_for('inspection_console'))
        # 获取日志数量，并写入配置文件
        if 'logs_num' in para:
            logs_num = para['logs_num'].strip()
            config = configparser.ConfigParser()
            config.read('config/config.ini',encoding='utf-8')
            config.set('General','logs_check_limit',logs_num)
            config.write(open("config/config.ini", "w"))
            return redirect(url_for('inspection_console'))
    except Exception:
        pass

    if request.method == 'POST':
        form_type = request.form.get('form_type', 'mail')
        if form_type == 'mail':
            # 获取表单提交的数据
            mail_name = request.form.get('mail_name', '').strip()
            mail_usr = request.form.get('mail_usr', '').strip()
            mail_pw = request.form.get('mail_pw', '').strip()
            mail_default_receivers = request.form.get('mail_default_receivers', '').strip()
            mail_default_sender = request.form.get('mail_default_sender', '').strip()

            # 如果必填项为空就返回提示，不为空就更新配置文件
            if mail_name and mail_usr and mail_pw:
                config = configparser.ConfigParser()
                config.read('config/config.ini',encoding='utf-8')
                if mail_default_sender:
                    config.set('Email','MAIL_DEFAULT_SENDER',mail_default_sender)
                if mail_default_receivers:
                    config.set('Email','MAIL_DEFAULT_RECEIVERS',mail_default_receivers)
                config.set('Email','MAIL_SERVER',mail_name)
                config.set('Email','MAIL_USERNAME',mail_usr)
                config.set('Email','MAIL_PASSWORD',mail_pw)
                with open("config/config.ini", "w", encoding='utf-8') as cfg_file:
                    config.write(cfg_file)
        elif form_type == 'port_scan':
            auto_enabled = request.form.get('port_auto_enable') == 'on'
            interval_val = request.form.get('port_interval', '').strip()
            try:
                interval_seconds = int(interval_val)
            except ValueError:
                return '端口扫描间隔需为整数', 400
            if interval_seconds < 1:
                return '端口扫描间隔需为正整数', 400

            try:
                config = configparser.ConfigParser()
                config.read('config/config.ini',encoding='utf-8')
                if not config.has_section('PortScan'):
                    config.add_section('PortScan')
                config.set('PortScan','auto_enabled','1' if auto_enabled else '0')
                config.set('PortScan','interval_seconds', str(interval_seconds))
                with open("config/config.ini", "w", encoding='utf-8') as cfg_file:
                    config.write(cfg_file)
                # 运行时同步最新配置
                _apply_auto_port_job(auto_enabled, interval_seconds)
            except Exception as exc:
                return f"端口扫描配置保存失败：{exc}", 500
            return redirect(url_for('inspection_console'))
        elif form_type == 'info_scan':
            auto_enabled = request.form.get('info_auto_enable') == 'on'
            interval_val = request.form.get('info_interval', '').strip()
            try:
                interval_seconds = int(interval_val)
            except ValueError:
                return '设备巡检间隔需为整数', 400
            if interval_seconds < 1:
                return '设备巡检间隔需为正整数', 400

            try:
                config = configparser.ConfigParser()
                config.read('config/config.ini',encoding='utf-8')
                if not config.has_section('InfoScan'):
                    config.add_section('InfoScan')
                config.set('InfoScan','auto_enabled','1' if auto_enabled else '0')
                config.set('InfoScan','interval_seconds', str(interval_seconds))
                with open("config/config.ini", "w", encoding='utf-8') as cfg_file:
                    config.write(cfg_file)
                # 运行时同步最新配置
                _apply_auto_info_job(auto_enabled, interval_seconds)
            except Exception as exc:
                return f"设备巡检配置保存失败：{exc}", 500
            return redirect(url_for('inspection_console'))

    # 解析config.ini配置文件
    config = configparser.ConfigParser()
    config.read('config/config.ini',encoding='utf-8')
    logs_check_limit = config.get('General','logs_check_limit')
    config_mail_server = config.get('Email','MAIL_SERVER')
    config_mail_port = config.get('Email','MAIL_PORT')
    config_mail_use_ssl = config.get('Email','MAIL_USE_SSL')
    config_mail_username = config.get('Email','MAIL_USERNAME')
    config_mail_password = config.get('Email','MAIL_PASSWORD', fallback='')
    config_mail_default_sender = config.get('Email','MAIL_DEFAULT_SENDER')
    config_mail_default_receivers = config.get('Email','MAIL_DEFAULT_RECEIVERS')


    # 当前登录用户
    usname = session.get("usname")

    try:
        port_scan_enabled_ctx = config.getboolean('PortScan', 'auto_enabled')
    except Exception:
        port_scan_enabled_ctx = portScanAutoEnabled
    try:
        port_scan_interval_ctx = config.getint('PortScan', 'interval_seconds')
    except Exception:
        port_scan_interval_ctx = portScanInterval
    try:
        info_scan_enabled_ctx = config.getboolean('InfoScan', 'auto_enabled')
    except Exception:
        info_scan_enabled_ctx = infoScanAutoEnabled
    try:
        info_scan_interval_ctx = config.getint('InfoScan', 'interval_seconds')
    except Exception:
        info_scan_interval_ctx = infoScanInterval

    context = {
        "logs_check_limit": logs_check_limit,
        "config_mail_server": config_mail_server,
        "config_mail_port": config_mail_port,
        "config_mail_use_ssl": config_mail_use_ssl,
        "config_mail_username": config_mail_username,
        "config_mail_password": config_mail_password,
        "config_mail_default_sender": config_mail_default_sender,
        "config_mail_default_receivers": config_mail_default_receivers,
        "logs_num": logs_num,
        "usname": usname,
        "charts_num": charts_num,
        "ver": ver,
        "web_name": "console",
        "port_scan_enabled": port_scan_enabled_ctx,
        "port_scan_interval": port_scan_interval_ctx,
        "info_scan_enabled": info_scan_enabled_ctx,
        "info_scan_interval": info_scan_interval_ctx,
    }
    return render_template('console.html', **context)

# 设备资源性能图表
@app.route('/resource/', methods=['GET', 'POST'])
@login_required
def inspection_resource():
    # 获取设备名称
    labelname = request.args.get('devname')

    l_all = find_info_all()
    labelcpu = ''
    labelmem = ''
    labeldisk = ''
    labelnet = ''

    for i in l_all:
        if i['name'] == labelname:
            labelcpu = i['cpu']
            labelmem = i['mem']
            labeldisk = i['disk']
            labelnet = i['net']
            break         

    cpulist = []
    memlist = []
    disklist = []
    netlist1 = []
    netlist2 = []

    cpudict = {}
    memdict = {}
    diskdict1 = {}
    diskdict2 = {}
    diskdict3 = {}


    # 如果设备timeout，则所有数据都填充为0

    if labeldisk == 'timeout' and labelmem == 'timeout' and labelcpu == 'timeout':
        labelname = labelname + '（离线）'
        # cpu
        cpudict['usage'] = '0,0,0,0,0,0'
        cpudict['load'] = '0,0,0,0,0,0'
        cpudict['uti'] = '0,0,0,0,0,0'
        cpudict['system'] = '0,0,0,0,0,0'
        cpudict['iowait'] = '0,0,0,0,0,0'
        # mem
        memdict['total'] = '0,0,0,0,0,0'
        memdict['use'] = '0,0,0,0,0,0'
        memdict['free'] = '0,0,0,0,0,0'
        # disk
        diskdict1['use'] = '0'
        diskdict1['free'] = '0'
        diskdict2['use'] = '0'
        diskdict2['free'] = '0'
        diskdict3['use'] = '0'
        diskdict3['free'] = '0'
        # net
        net1_all = "['00:00',0],['01:00',0],['02:00',0],['03:00',0],['04:00',0],['05:00',0],['06:00',0],['07:00',0],['08:00',0],['09:00',0],['10:00',0],['11:00',0],['12:00',0],['13:00',0],['14:00',0],['15:00',0],['16:00',0],['17:00',0],['18:00',0],['19:00',0],['20:00',0],['21:00',0],['22:00',0],['23:00',0]"
        net2_all = "['00:00',0],['01:00',0],['02:00',0],['03:00',0],['04:00',0],['05:00',0],['06:00',0],['07:00',0],['08:00',0],['09:00',0],['10:00',0],['11:00',0],['12:00',0],['13:00',0],['14:00',0],['15:00',0],['16:00',0],['17:00',0],['18:00',0],['19:00',0],['20:00',0],['21:00',0],['22:00',0],['23:00',0]"

        net1_type = 'Byte'
        net2_type = 'Byte'

        cpulist.append(cpudict)
        memlist.append(memdict)
        disklist.append(diskdict1)
        disklist.append(diskdict2)
        disklist.append(diskdict3)
    else:
        # cpu 模拟随机值
        cpudict['usage'] = str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2))
        cpudict['load'] = str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2))
        cpudict['uti'] = str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2))
        cpudict['system'] = str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2))
        cpudict['iowait'] = str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2)) + ',' + str(frandom(0.1,2))
        # mem 模拟随机值
        memdict['total'] = '8,8,8,8,8,8'
        memusestr = ''
        memfreestr = ''
        ''' 已使用与可用要对应 '''
        for i in range(6):
            if i == 5:
                # 最后一个值要与info页面上对应
                testuse = round(float(8 * float(labelmem / 100)),1)
                memusestr = memusestr + str(testuse)
                testfree = round(float(8 - testuse),1)
                memfreestr = memfreestr + str(testfree)
                break
            testuse = frandom(1,7)
            memusestr = memusestr + str(testuse) + ','
            testfree = round(float(8 - testuse),1)
            memfreestr = memfreestr + str(testfree) + ','
        memdict['use'] = memusestr
        memdict['free'] = memfreestr
        # disk 模拟随机值，/分区百分比要与info页面上对应
        diskdict1['use'] = str(float(labeldisk))
        diskdict1['free'] = str(float(100-float(labeldisk)))
        d2 = str(frandom(20,70))
        diskdict2['use'] = d2
        diskdict2['free'] = str(100-float(d2))
        d3 = str(frandom(20,70))
        diskdict3['use'] = d3
        diskdict3['free'] = str(100-float(d3))

        # net 网络随机值
        # 获取速率和类型，35 MB/Byte
        net_sp = labelnet.split('，')
        netre_type = re.compile(r"：[\d+\.\d+|\d+]+ ([a-zA-Z0-9]+)")
        netre_num = re.compile(r"：([\d+\.\d+|\d+]+) [a-zA-Z0-9]+")
        net1_num = netre_num.findall(net_sp[0])[0]
        net1_type = netre_type.findall(net_sp[0])[0]
        net2_num = netre_num.findall(net_sp[1])[0]
        net2_type = netre_type.findall(net_sp[1])[0]

        net1_all = ''
        net2_all = ''

        # 下行，如果KB单位，那边随机值最大范围就在当前值+300，最小范围就是当前值-100
        if net1_type == 'KB':
            net1_up = float(net1_num) + 300
            if float(float(net1_num)-100) <= 0:
                net1_down = 1
            else:
                net1_down = float(net1_num)-100
            for i in range(0,23):
                ron = intrandom(round(net1_down),round(net1_up))
                if i == 0:
                    net1_all = net1_all + "['{}:00',{}]".format(i,ron)
                else:
                    net1_all = net1_all + ",['{}:00',{}]".format(i,ron)
        # 如果KB单位，那边随机值最大范围就在当前值+1，最小范围就是当前值-1
        elif net1_type == 'MB':
            net1_up = float(net1_num) + 1
            if float(float(net1_num)-1) <= 0:
                net1_down = 1
            else:
                net1_down = float(net1_num)-1
            for i in range(0,23):
                ron = frandom(round(net1_down),round(net1_up))
                if i == 0:
                    net1_all = net1_all + "['{}:00',{}]".format(i,ron)
                else:
                    net1_all = net1_all + ",['{}:00',{}]".format(i,ron)
        else:
            net1_up = float(net1_num) + 500
            if float(float(net1_num)-200) <= 0:
                net1_down = 1
            else:
                net1_down = float(net1_num)-200
            for i in range(0,23):
                ron = intrandom(round(net1_down),round(net1_up))
                if i == 0:
                    net1_all = net1_all + "['{}:00',{}]".format(i,ron)
                else:
                    net1_all = net1_all + ",['{}:00',{}]".format(i,ron)  

        # 上行，如果KB单位，那边随机值最大范围就在当前值+300，最小范围就是当前值-100
        if net2_type == 'KB':
            net2_up = float(net2_num) + 300
            if float(float(net2_num)-100) <= 0:
                net2_down = 1
            else:
                net2_down = float(net2_num)-100
            for i in range(0,23):
                ron = intrandom(round(net2_down),round(net2_up))
                if i == 0:
                    net2_all = net2_all + "['{}:00',{}]".format(i,ron)
                else:
                    net2_all = net2_all + ",['{}:00',{}]".format(i,ron)
        # 如果KB单位，那边随机值最大范围就在当前值+1，最小范围就是当前值-1
        elif net2_type == 'MB':
            net2_up = float(net2_num) + 1
            if float(float(net2_num)-1) <= 0:
                net2_down = 1
            else:
                net2_down = float(net2_num)-1
            for i in range(0,23):
                ron = frandom(round(net2_down),round(net2_up))
                if i == 0:
                    net2_all = net2_all + "['{}:00',{}]".format(i,ron)
                else:
                    net2_all = net2_all + ",['{}:00',{}]".format(i,ron)
        else:
            net2_up = float(net2_num) + 500
            if float(float(net2_num)-200) <= 0:
                net2_down = 1
            else:
                net2_down = float(net2_num)-200
            for i in range(0,23):
                ron = intrandom(round(net2_down),round(net2_up))
                if i == 0:
                    net2_all = net2_all + "['{}:00',{}]".format(i,ron)
                else:
                    net2_all = net2_all + ",['{}:00',{}]".format(i,ron)  
        net1_all =  net1_all + ",['23:00',{}]".format(net1_num)   
        net2_all =  net2_all + ",['23:00',{}]".format(net2_num) 


        cpulist.append(cpudict)
        memlist.append(memdict)
        disklist.append(diskdict1)
        disklist.append(diskdict2)
        disklist.append(diskdict3)

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname,
        'divname': labelname,
        "cpulist": cpulist,
        "memlist": memlist,
        "disklist": disklist,
        'net1_all': net1_all,
        "net1_type": net1_type,
        'net2_all': net2_all,
        "net2_type": net2_type
    }
    return render_template('resource.html', **context)

# 随机函数,有小数：
def frandom(one,two):
    fdom = round(random.uniform(one,two),1)
    return fdom

# 随机函数，整数
def intrandom(one,two):
    idom = random.randint(one,two)
    return idom

@app.route('/')
@login_required
def inspection_root():
    ''' 访问根地址直接跳转到dev页面 '''
    return redirect(url_for('inspection_main'))

@app.route('/main/')
@login_required
def inspection_main():
    ''' 构建首页的chart图表'''

    ''' 漏洞数量统计 '''
    all_hosts = find_gvm_all()
    all_high = 0
    all_Medium = 0
    all_Low = 0
    all_Log = 0
    for host in all_hosts:
        txtreport_base64 = host['txtreport']
        txtreport = base64.b64decode(str(txtreport_base64)).decode('utf-8')
        for i in txtreport.splitlines():
            if "Total:" in i:
                all_high = all_high + int(i.split()[2])
                all_Medium = all_Medium + int(i.split()[3])
                all_Low =  all_Low + int(i.split()[4])
                all_Log = all_Log + int(i.split()[5])
    all_all = all_high + all_Medium + all_Low + all_Log


    ''' 端口启用统计 '''

    dev_all = find_info_all()
    port_all = find_port_all()

    result = {}
    portall = "['product','Open','Close'],"


    for item in port_all:
        name = item['name']
        status = item['status']

        if name not in result:
            result[name] = {'Open': 0, 'Closed': 0}
    
        result[name][status] += 1

    for name, counts in result.items():
        open_count = counts['Open']
        closed_count = counts['Closed']

        fname = f"{name}"
        portall= portall+"["+"\'"+fname+"\'"+(f",{open_count},{closed_count}"+"],")

    portall = portall[:-1]

    ''' 设备数量统计 '''
    devnum = len(dev_all)
    gaugenum = 0
    if devnum <= 100:
        gaugenum = 100
    elif devnum > 100 and devnum <= 1000:
        gaugenum = 1000
    else:
        gaugenum = 10000

    '''web漏洞数量统计'''
    tmpwebresult = vulninfo()
    if len(tmpwebresult) == 0:
        # 从 AWVS 未取到数据，尝试从 WEB 扫描数据库统计
        tmpwebresult = _build_webscan_chart_from_db()

    if len(tmpwebresult) == 0:
        tmpwebresult = [{'value': 0,'name': '未扫描到漏洞'}]

    # 手动构造字符串
    items = []
    for item in tmpwebresult:
        items.append(f"{{value: {item['value']}, name: '{item['name']}'}}")

    webresult = f"[{', '.join(items)}]"

    # 当前登录用户
    usname = session.get("usname")
    
    context = {
        "db_all": dev_all,
        "ver": ver,
        "devnum": devnum,
        "gaugenum": gaugenum,
        "webresult": webresult,
        "portall": portall,
        "all_high": all_high,
        "all_Medium": all_Medium,
        "all_Low": all_Low,
        "all_Log": all_Log,
        "all_all": all_all,
        "usname": usname,
        "web_name": "charts",
    }
    return render_template('main.html', **context)


@app.route('/logs/', methods=['GET', 'POST'])
@login_required
def inspection_logs_root():
    ''' 访问logs地址直接跳转到logs页面 '''
    try:
        ''' info页面下方巡检按钮 '''
        info_run = request.args.get('logs_check')
        if info_run == "run":
            run_infocheck_logs()
            return redirect(url_for('inspection_logs_root'))
    except Exception as e:
        pass

    # 读取多选筛选参数（GET），字段：address/logslevel/logsname/logsdate
    # 允许同名参数多选，例如 /logs/?address=127.0.0.1&address=127.0.0.1
    try:
        sel_address = request.args.getlist('address')
        sel_level = request.args.getlist('logslevel')
        sel_name = request.args.getlist('logsname')
        sel_date = request.args.getlist('logsdate')
    except Exception:
        sel_address, sel_level, sel_name, sel_date = [], [], [], []

    filters = {
        'address': sel_address,
        'logslevel': sel_level,
        'logsname': sel_name,
        'logsdate': sel_date,
    }

    # 有任一筛选条件则按条件过滤，否则默认全部
    has_filter = any([sel_address, sel_level, sel_name, sel_date])
    if has_filter:
        l_all = find_logs_filtered(filters)
        logs_count = count_logs_filtered(filters)
    else:
        l_all = find_all_logs()
        logs_count = count_all_logs()

    # 字段枚举，供前端渲染复选框
    try:
        distincts = distinct_logs_fields()
    except Exception:
        distincts = {'address': [], 'logslevel': [], 'logsname': [], 'logsdate': []}

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "ver": ver,
        "usname": usname,
        "distincts": distincts,
        "filters_selected": filters,
        "logs_count": logs_count,
        # "pages": 1,
        # "page_num": 1,
        "web_name": "logs",
    }

    return render_template('logs.html', **context)


@app.route('/logs/export', methods=['GET'])
@login_required
def inspection_logs_export():
    """导出筛选后的日志为Excel并下载。文件名：logs_export_下载时间.xlsx"""
    # 版本信息
    try:
        ver = open("./config/ver.txt", 'r', encoding='utf-8').read()
    except Exception:
        ver = ""

    # 读取筛选参数
    sel_address = request.args.getlist('address')
    sel_level = request.args.getlist('logslevel')
    sel_name = request.args.getlist('logsname')
    sel_date = request.args.getlist('logsdate')

    filters = {
        'address': sel_address,
        'logslevel': sel_level,
        'logsname': sel_name,
        'logsdate': sel_date,
    }

    # 查询数据
    if any([sel_address, sel_level, sel_name, sel_date]):
        data = find_logs_filtered(filters)
    else:
        data = find_all_logs()

    # 规范列顺序
    columns = ["address", "logsdate", "logstime", "logslevel", "logsname", "logsinfo"]
    # 将文档转换为行
    rows = []
    for d in data:
        row = {k: d.get(k, "") for k in columns}
        rows.append(row)

    # 生成Excel（优先openpyxl，其次xlsxwriter；都不可用时回退CSV）
    try:
        import pandas as pd
        import io
        output = io.BytesIO()
        df = pd.DataFrame(rows, columns=columns)

        engine = None
        try:
            import openpyxl  # noqa: F401
            engine = 'openpyxl'
        except Exception:
            try:
                import xlsxwriter  # noqa: F401
                engine = 'xlsxwriter'
            except Exception:
                engine = None

        if engine:
            with pd.ExcelWriter(output, engine=engine) as writer:
                df.to_excel(writer, index=False, sheet_name='logs')
            output.seek(0)
            filetype = 'xlsx'
            mimetype = 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
        else:
            # CSV 回退，保证无额外依赖也能导出
            csv_buf = io.BytesIO()
            csv_buf.write(df.to_csv(index=False).encode('utf-8-sig'))
            csv_buf.seek(0)
            output = csv_buf
            filetype = 'csv'
            mimetype = 'text/csv'
    except Exception as e:
        # 失败则返回JSON错误，避免影响现有功能
        return jsonify({"code": 500, "msg": f"导出失败: {e}"})

    # 文件名：logs_export_YYYYmmdd_HHMMSS.[xlsx|csv]
    from datetime import datetime
    ts = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f"logs_export_{ts}.{filetype}"

    return send_file(
        output,
        mimetype=mimetype,
        as_attachment=True,
        download_name=filename
    )

# 批量删除日志：支持删除所选ID，或删除当前筛选全部
@app.route('/logs/delete', methods=['POST'])
@login_required
def inspection_logs_delete():
    # 仅管理员允许删除（role=='0' 或 用户名为 admin）
    try:
        from flask import session
        if not (str(session.get('role')) == '0' or str(session.get('username')) == 'admin'):
            return jsonify({"code": 403, "msg": "只有管理员可以删除日志"}), 403
    except Exception:
        return jsonify({"code": 403, "msg": "权限校验失败"}), 403

    mode = request.form.get('mode')  # 'ids' 或 'filter'

    # 保留筛选参数用于删除逻辑与回跳
    sel_address = request.form.getlist('address')
    sel_level = request.form.getlist('logslevel')
    sel_name = request.form.getlist('logsname')
    sel_date = request.form.getlist('logsdate')

    filters = {
        'address': sel_address,
        'logslevel': sel_level,
        'logsname': sel_name,
        'logsdate': sel_date,
    }

    deleted = 0
    if mode == 'ids':
        ids = request.form.getlist('ids')
        deleted = delete_logs_by_ids(ids)
    elif mode == 'filter':
        deleted = delete_logs_by_filter(filters)
    else:
        return jsonify({"code": 400, "msg": "无效的删除模式"}), 400

    # 回到列表页并保留筛选，同时带上删除数量提示参数
    # 构建查询串
    from urllib.parse import urlencode
    query_params = []
    for k in ('address', 'logslevel', 'logsname', 'logsdate'):
        for v in filters.get(k) or []:
            if v in (None, ''):
                continue
            query_params.append((k, v))
    query_params.append(('deleted', str(deleted)))
    qs = urlencode(query_params)
    return redirect('/logs/' + (('?' + qs) if qs else ''))

# 告警信息
@app.route('/alarminfo/', methods=['GET', 'POST'])
@login_required
def inspection_alarminfo():
    ''' 用于查询告警信息 '''

    l_all = find_alarm_info()
    threshold_conf = find_resource_threshold()

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "db_all": l_all,
        "usname": usname,
        "threshold": threshold_conf,
    }
    return render_template('alarminfo.html', **context)

# 检查邮箱格式
def is_valid_email(email):
    # 正则表达式用于匹配邮箱格式
    pattern = r'^\w+([\.-]?\w+)*@\w+([\.-]?\w+)*(\.\w{2,4})+$'
    return re.match(pattern, email) is not None

# 告警设置
@app.route('/alarmsetting/', methods=['GET', 'POST'])
@login_required
def inspection_alarmsetting():

    l_all = find_alarm_setting()
    threshold_conf = find_resource_threshold()

    '''新增告警邮箱'''
    if request.method == 'POST':
        # 获取表单提交的数据
        posttype = request.form['type']
        if posttype == 'addalarmemail':
            alarmemail = request.form['alarmemail']

            # 判断告警邮箱是否已经存在
            uall = 0
            for j in l_all:
                if j['email'] == alarmemail:
                    uall = 1
                    break
            if not is_valid_email(alarmemail):
                return '邮箱格式不正确，请重新输入'
            elif uall == 1:
                return '邮箱重复，请重新输入'
            try:
                insert_alarm_setting(alarmemail)
            except Exception as e:
                return '入库失败，请联系管理员处理'
            return '保存成功'
        elif posttype == 'offalarmemail':
            alarmemail = request.form['alarmemail']
            try:
                update_alarm_setting(alarmemail,'禁用')
            except Exception as e:
                return '入库失败，请联系管理员处理'
            return '保存成功'
        elif posttype == 'onalarmemail':
            alarmemail = request.form['alarmemail']
            try:
                update_alarm_setting(alarmemail,'启用')
            except Exception as e:
                return '入库失败，请联系管理员处理'
            return '保存成功'
        elif posttype == 'delalarmemail':
            alarmemail = request.form['alarmemail']
            try:
                remove_alarm_setting(alarmemail)
            except Exception as e:
                return '入库失败，请联系管理员处理'
            return '删除成功'
        elif posttype == 'setthreshold':
            cpu_val = request.form.get('cpu_load', '').strip()
            mem_val = request.form.get('mem_usage', '').strip()
            disk_val = request.form.get('disk_usage', '').strip()

            try:
                cpu_limit = float(cpu_val)
                mem_limit = float(mem_val)
                disk_limit = float(disk_val)
            except Exception:
                return '阈值格式不正确，请输入数字'

            if cpu_limit <= 0:
                return 'CPU负载阈值需大于0'
            if not 0 < mem_limit <= 100:
                return '内存使用率阈值需在0-100之间'
            if not 0 < disk_limit <= 100:
                return '硬盘使用率阈值需在0-100之间'

            try:
                save_resource_threshold(cpu_limit, mem_limit, disk_limit, session.get('username') or '-')
            except Exception:
                return '入库失败，请联系管理员处理'
            return '保存成功'
        return '0'


    ''' 用于查询告警设置 '''


    # 当前登录用户
    usname = session.get("usname")

    ''' 给数据加上ID'''
    fpid = 1
    pname = "pid"
    for dictionary in l_all:
        dictionary[pname] = fpid
        fpid += 1

    context = {
        "db_all": l_all,
        "usname": usname,
        "threshold": threshold_conf,
    }
    return render_template('alarmsetting.html', **context)

# 发送邮件
def send_mail(subject,
              body,
              sender,
              receivers):

    message = MIMEText(body, 'html', 'utf-8')
    message['Subject'] = subject
    message['From'] = "{}".format(sender)
    message['To'] = ",".join(receivers)

    # 解析config.ini配置文件
    config = configparser.ConfigParser()
    config.read('config/config.ini',encoding='utf-8')
    MAIL_SERVER = config.get('Email','mail_server')
    MAIL_PORT = config.get('Email','mail_port')
    MAIL_USERNAME = config.get('Email','mail_username')
    MAIL_PASSWORD = config.get('Email','mail_password')

    try:
        smtpObj = smtplib.SMTP_SSL(MAIL_SERVER, MAIL_PORT)
        smtpObj.login(MAIL_USERNAME, MAIL_PASSWORD)
        smtpObj.sendmail(sender, receivers, message.as_string())
        return 0
    except Exception as e:
        print(e)
        return 1


def _get_enabled_alarm_emails():
    maillist = []
    try:
        for mj in find_alarm_setting():
            if mj.get('status') == '启用':
                email = mj.get('email')
                if email:
                    maillist.append(email)
    except Exception:
        pass
    return maillist


def _send_port_alerts(alerts):
    if not alerts:
        return
    recipients = _get_enabled_alarm_emails()
    if not recipients:
        return

    grouped = {}
    for alert in alerts:
        addr = alert.get('address') or '-'
        name = alert.get('name') or '-'
        port = alert.get('port')
        key = (name, addr)
        grouped.setdefault(key, set()).add(port)

    if not grouped:
        return

    formatted = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    sections = ''.join([
        f"""
        <p>
        告警类型: 设备服务离线告警 <br>
        告警主机: {addr} <br>
        告警时间: {formatted} <br>
        告警等级: 警告 <br>
        告警信息: 设备【{name}】服务离线，端口 {"、".join(map(str, sorted(ports)))} 当前状态为 Closed，请检查！
        </p>
        <hr>
        """
        for (name, addr), ports in grouped.items()
    ])
    body = f"""
        <html>
        <body>
        {sections}
        </body>
        </html>
    """
    subject = '设备服务离线告警邮件'
    sender = MAIL_USERNAME

    detail = '；'.join([
        f"{name}({addr})端口{ '、'.join(map(str, sorted(ports))) }状态Closed"
        for (name, addr), ports in grouped.items()
    ])
    alarmemail = ','.join(recipients)
    try:
        status = send_mail(subject, body, sender, recipients)
    except Exception as exc:
        status = 1
        detail = detail + f"；发送异常：{exc}"

    if status == 0:
        insert_alarm_info('端口服务离线', '警告', alarmemail, detail, formatted, '发送成功')
    else:
        insert_alarm_info('端口服务离线', '警告', alarmemail, detail, formatted, '发送失败')


def _parse_float(val):
    try:
        return float(val)
    except Exception:
        return None


def _parse_cpu_load(val):
    try:
        return float(str(val).split()[0])
    except Exception:
        return None


def _send_device_offline_alerts(devices, recipients, formatted):
    if not recipients:
        return 0
    alarmemail = ','.join(recipients)
    count = 0
    for dev in devices:
        cpuinfo = dev.get('cpu')
        meminfo = dev.get('mem')
        diskinfo = dev.get('disk')
        if cpuinfo == 'timeout' and meminfo == 'timeout' and diskinfo == 'timeout':
            sender = MAIL_USERNAME
            subject = '设备离线告警邮件'
            body = f'''
                <html>
                <body>
                <p>
                告警类型: 设备离线 <br>
                告警主机: {dev.get('address')} <br>
                告警时间: {formatted} <br>
                告警等级: 严重 <br>
                告警信息: [{dev.get('name')}]设备离线，请检查！
                </p>
                </body>
                </html>
            '''
            status = send_mail(subject, body, sender, recipients)
            detail = f"【{dev.get('name')}】设备离线，请检查！"
            insert_alarm_info('设备离线', '严重', alarmemail, detail, formatted,
                             '发送成功' if status == 0 else '发送失败')
            count += 1
    return count


def _send_device_resource_alerts(devices, recipients, formatted, cpu_limit, mem_limit, disk_limit):
    if not recipients:
        return 0
    alarmemail = ','.join(recipients)
    count = 0
    for dev in devices:
        cpuinfo = dev.get('cpu')
        meminfo = dev.get('mem')
        diskinfo = dev.get('disk')
        if cpuinfo == 'timeout' and meminfo == 'timeout' and diskinfo == 'timeout':
            continue

        send_parts = []
        mem_val = _parse_float(meminfo)
        disk_val = _parse_float(diskinfo)
        cpu_val = _parse_cpu_load(cpuinfo)

        if mem_val is not None and mem_val > mem_limit:
            send_parts.append(f'内存使用率{mem_val:.2f}%超过{mem_limit:.2f}%')
        if disk_val is not None and disk_val > disk_limit:
            send_parts.append(f'磁盘使用率{disk_val:.2f}%超过{disk_limit:.2f}%')
        if cpu_val is not None and cpu_val > cpu_limit:
            send_parts.append(f'CPU 5分钟负载{cpu_val:.2f}超过{cpu_limit:.2f}')

        if send_parts:
            sendmess = '，'.join(send_parts)
            sender = MAIL_USERNAME
            subject = '设备资源负载过高告警邮件'
            body = f'''
                <html>
                <body>
                <p>
                告警类型: 设备资源过高告警 <br>
                告警主机: {dev.get('address')} <br>
                告警时间: {formatted} <br>
                告警等级: 警告 <br>
                告警信息: 设备【{dev.get('name')}】资源负载过高，{sendmess}，请检查！
                </p>
                </body>
                </html>
            '''
            status = send_mail(subject, body, sender, recipients)
            detail = f"设备【{dev.get('name')}】资源负载过高，{sendmess}"
            insert_alarm_info('设备资源负载过高', '警告', alarmemail, detail, formatted,
                             '发送成功' if status == 0 else '发送失败')
            count += 1
    return count


def _perform_info_scan_and_alerts(run_scan=True):
    """执行设备巡检并根据结果发送邮件告警"""
    if run_scan:
        run_infocheck()
    formatted = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    devices = find_info_all()
    recipients = _get_enabled_alarm_emails()
    if not recipients:
        return {"alerts": 0, "recipients": 0}

    threshold_conf = find_resource_threshold()
    cpu_limit = float(threshold_conf.get('cpu_load', 2.0))
    mem_limit = float(threshold_conf.get('mem_usage', 80.0))
    disk_limit = float(threshold_conf.get('disk_usage', 80.0))

    alerts = 0
    alerts += _send_device_offline_alerts(devices, recipients, formatted)
    alerts += _send_device_resource_alerts(devices, recipients, formatted,
                                           cpu_limit, mem_limit, disk_limit)
    return {"alerts": alerts, "recipients": len(recipients)}


def auto_port_scan_task():
    """定时任务：自动扫描端口状态"""
    try:
        alerts = run_portcheck() or []
        if alerts:
            _send_port_alerts(alerts)
        insert_event('-', 'system', 'AutoScan-port', '自动端口扫描完成')
    except Exception as exc:
        try:
            insert_event('-', 'system', 'AutoScan-port-error', f'自动端口扫描失败: {exc}')
        except Exception:
            pass


def auto_info_scan_task():
    """定时任务：自动执行设备巡检并发送告警"""
    try:
        _perform_info_scan_and_alerts()
        insert_event('-', 'system', 'AutoScan-info', '自动设备巡检完成')
    except Exception as exc:
        try:
            insert_event('-', 'system', 'AutoScan-info-error', f'自动设备巡检失败: {exc}')
        except Exception:
            pass


@app.route('/sendemail/', methods=['GET', 'POST'])
# 接收发送邮件信息
def inspection_sendemail():
    ''' 发送测试邮件 '''
    if request.method == 'POST':
        # 获取表单提交的数据
        posttype = request.form['type']   
        if posttype == 'testemail':
            alarmemail = request.form['alarmemail']
            receivers = []
            receivers.append(alarmemail)
            # 解析config.ini配置文件
            config = configparser.ConfigParser()
            config.read('config/config.ini',encoding='utf-8')
            sender = config.get('Email','mail_username')
            subject = '这是一封测试邮件'
            body = """
            <html>
            <head>
            </head>
            <body>
            <p>由python发出的测试邮件，如果你收到这封邮件，代表邮箱配置成功了！</p>
            </body>
            </html>
            """
            ostatus = send_mail(subject,body,sender,receivers)
            if ostatus == 0:
                now = datetime.datetime.now()
                formatted = now.strftime("%Y-%m-%d %H:%M:%S")
                insert_alarm_info('测试邮件','调试',alarmemail,'测试邮件',formatted,'发送成功')
                return "发送成功"
            else:
                now = datetime.datetime.now()
                formatted = now.strftime("%Y-%m-%d %H:%M:%S")
                insert_alarm_info('测试邮件','调试',alarmemail,'测试邮件',formatted,'发送失败')
                return '发送失败'
        return '发送失败'

# 新增设备页面
@app.route('/info_add/', methods=['GET', 'POST'])
@login_required
def inspection_info_add():

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('info_add.html', **context)

# 新增设备端口扫描页面
@app.route('/port_add/', methods=['GET', 'POST'])
@login_required
def inspection_port_add():

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('port_add.html', **context)

# 新增设备漏洞扫描页面
@app.route('/scan_add/', methods=['GET', 'POST'])
@login_required
def inspection_scan_add():

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('scan_add.html', **context)

# 新增设备漏洞扫描页面GVM
@app.route('/scan_add_gvm/', methods=['GET', 'POST'])
@login_required
def inspection_scan_add_gvm():

    # 当前登录用户
    usname = session.get("usname")
    info_list = find_info_all()

    context = {
        "usname": usname,
        "info_list": info_list
    }
    return render_template('scan_add_gvm.html', **context)

# 新增WEB漏洞扫描页面GVM
@app.route('/scan_add_webscan/', methods=['GET', 'POST'])
@login_required
def inspection_scan_add_webscan():

    # 当前登录用户
    usname = session.get("usname")
    info_list = find_info_all()

    context = {
        "usname": usname,
        "info_list": info_list
    }
    return render_template('scan_add_webscan.html', **context)

# 域名解析页面
@app.route('/domainpage/', methods=['GET', 'POST'])
@login_required
def inspection_domainpage():
    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('domainpage.html', **context)


@app.route('/api/domain/resolve', methods=['GET'])
@login_required
def api_domain_resolve():
    """代理调用ip-api服务，避免前端跨域失败"""
    domain = request.args.get('domain', '').strip()
    if not domain:
        return jsonify({"success": False, "message": "域名不能为空"}), 400

    # 仅允许字母、数字、连字符、点，避免SSRF
    if not re.fullmatch(r'[A-Za-z0-9.-]+', domain):
        return jsonify({"success": False, "message": "域名格式不合法"}), 400

    try:
        resolved_ip = socket.gethostbyname(domain)
    except socket.gaierror as exc:
        app.logger.warning("local dns resolve failed: %s", exc)
        return jsonify({"success": False, "message": "无法解析该域名"}), 400

    headers = {"User-Agent": "JJUScan-DomainResolver/1.0"}

    # 只使用HTTP调用ip-api，避免HTTPS/SSL在gevent环境下触发递归错误
    try:
        resp = http_session.get(
            f"http://ip-api.com/json/{resolved_ip}?lang=zh-CN",
            timeout=5,
            headers=headers,
            allow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        if data.get('status') == 'success':
            data['source'] = 'ip-api'
            data['resolved_from'] = domain
            return jsonify({"success": True, "data": data})
        app.logger.warning(
            "ip-api returned non-success for %s(%s): %s",
            domain,
            resolved_ip,
            data.get('message', 'unknown'),
        )
    except (requests.RequestException, ValueError) as exc:
        app.logger.warning("ip-api request failed for %s(%s): %s", domain, resolved_ip, exc)

    # 外部归属地接口不可用时，至少返回本地DNS解析到的IP
    fallback = {
        "query": resolved_ip,
        "country": "",
        "regionName": "",
        "city": "",
        "lat": "",
        "lon": "",
        "isp": "",
        "as": "",
        "status": "success",
        "source": "local-dns",
    }
    return jsonify({"success": True, "data": fallback})

# 中间件漏洞扫描页面
@app.route('/middleware/', methods=['GET', 'POST'])
@login_required
def inspection_middleware():

    if request.method == 'POST':
        # 获取表单提交的数据
        searchinput = request.form['searchinput']   
        with open('result.txt', 'w', encoding='utf-8') as file:
            file.truncate(0)

        multiply_thread = Multiply_Thread()
        data = {
            'target': searchinput
        }
        multiply_thread.run((), data)

        content = ''
        cindex = 0 
        with open('result.txt', 'r', encoding='utf-8') as file:
            for line in file:
                if cindex == 0:
                    # content = '未扫描到漏洞！'
                    pass
                else:
                    parts = line.strip().split(',', 1)  # 1表示分割次数，只分割一次
                     
                    if len(parts) == 2:
                        before_comma = parts[0]
                        after_comma = parts[1]
                    else:
                        before_comma = parts  # 如果没有逗号，整个字符串就是“之前”的部分
                        after_comma = ""  # 没有“之后”的部分
                     
                    returncontext = '漏洞' + str(cindex) + '：\n中间件类型：' + before_comma + '\n漏洞描述： ' + after_comma
                    content = content + '\n\n' + returncontext
                cindex += 1
        if content == "":
            content = '\n\n\n未扫描到漏洞！'

        return content

    # 当前登录用户
    usname = session.get("usname")

    context = {
        "usname": usname
    }
    return render_template('middleware.html', **context)

@app.errorhandler(404)
@login_required
def page_not_found(error):
    return render_template('404.html')

@app.errorhandler(500)
@login_required
def page_not_found(error):
    return render_template('500.html')


if __name__ == '__main__':
    if schedulerEnabled:
        _ensure_scheduler_running()
    if portScanAutoEnabled:
        _apply_auto_port_job(True, portScanInterval)
    if infoScanAutoEnabled:
        _apply_auto_info_job(True, infoScanInterval)
    from gevent.pywsgi import WSGIServer

    server = WSGIServer(('0.0.0.0', 80), app)
    print("程序已经成功启动，默认访问地址： http://127.0.0.1:80")
    server.serve_forever()

