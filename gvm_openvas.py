import os
from gvm.connections import UnixSocketConnection
from gvm.protocols.gmp import Gmp
from gvm.transforms import EtreeCheckCommandTransform
from gvm.errors import GvmError
import sys
import re
import time
import base64


# path to unix socket
path = '/tmp/gvm/gvmd/gvmd.sock'
connection = UnixSocketConnection(path=path)
transform = EtreeCheckCommandTransform()

username = os.environ.get("GVM_USERNAME", "admin")
password = os.environ.get("GVM_PASSWORD", "")

txt_report_formatid = "a3810a62-1f62-11e1-9219-406186ea4fc5"
pdf_report_formatid = "c402cc3e-b531-11e1-9163-406186ea4fc5"

def get_id(gettype,hostip,response):
    if gettype == 'target':
        # target id re
        idre = re.compile(r"<target id=\"([a-zA-Z0-9-]+)\"")
        # ip addr re
        ipre = re.compile(r"<hosts>([a-zA-Z0-9.]+)</hosts>")
        idfind = idre.findall(str(response))
        ipfind = ipre.findall(str(response))

        inum = 0
        for i in ipfind:
            if hostip == i:
                return idfind[inum]
            inum += 1

    if gettype == 'task':
        # task id and name re
        idre = re.compile(r"<task id=\"([a-zA-Z0-9-]+)\"")
        namere = re.compile(r"<name>(Immediate scan of IP [a-zA-Z0-9.]+)</name>")

        idfind = idre.findall(str(response))
        namefind = namere.findall(str(response))

        inum = 0
        for i in namefind:
            if hostip == i:
                return idfind[inum]
            inum += 1

    if gettype == 'report':
        # report id re
        idre = re.compile(r"<report id=\"([a-zA-Z0-9-]+)\"")
        # name id re
        namere = re.compile(r"<name>(Immediate scan of IP [a-zA-Z0-9.]+)</name>")

        idfind = idre.findall(str(response))
        namefind = namere.findall(str(response))
        
        # return report id
        inum = 0
        idlist = []
        for i in namefind:
            if hostip == i:
                idlist.append(idfind[inum])
            inum += 1
        return idlist[-1]

    if gettype == 'port_list':
        # get port_list re
        idre = re.compile(r"<port_list id=\"([a-zA-Z0-9-]+)\"")

        idfind = idre.findall(str(response))

        return idfind[0]

    if gettype == 'config':
        # get config id re
        idre = re.compile(r"<config id=\"([a-zA-Z0-9-]+)\"")

        idfind = idre.findall(str(response))

        return idfind[3]

    if gettype == 'scanner':
        # get config id re
        idre = re.compile(r"<scanner id=\"([a-zA-Z0-9-]+)\"")

        idfind = idre.findall(str(response))

        return idfind[1]

def New_gvm(ipaddr):
    try:
        with Gmp(connection=connection) as gmp:
            # login GSM
            gmp.authenticate(username,password) 

            hostip = []
            hostip.append(ipaddr)

            # get target
            response_target = gmp.get_targets(filter_string="rows=-1")
            tarip = []
        
            ipre = re.compile(r"<hosts>([a-zA-Z0-9.]+)</hosts>")
            ipfind = ipre.findall(str(response_target))

            # task name
            taskname = "Immediate scan of IP " + hostip[0]

            # first create scan ipaddr
            if hostip[0] in ipfind:
                print('This IP is already create scan target, please input other ipaddr or input other type.')
            else:
                # create target name
                tarname = "Target for immediate scan of IP " + hostip[0]
                print('target_name:' + tarname)
                # get port_list id
                response_port_re = gmp.get_port_lists()
                portid = get_id('port_list',taskname,response_port_re)

                # create target
                gmp.create_target(name=tarname,hosts=hostip,port_list_id=portid,asset_hosts_filter=None, comment=None, exclude_hosts=None, ssh_credential_id=None, ssh_credential_port=None, smb_credential_id=None, esxi_credential_id=None, snmp_credential_id=None, alive_test=None, allow_simultaneous_ips=None, reverse_lookup_only=None, reverse_lookup_unify=None, port_range=None)

                # get target id
                response_target = gmp.get_targets(filter_string="rows=-1")
                tarid = get_id('target',hostip[0],response_target)
                print('target_id:' + tarid)

                # get config id
                response_config_re = gmp.get_scan_configs(filter_string="rows=-1")
                configid = get_id('config',taskname,response_config_re)

                # get scanner id
                response_scanner_re = gmp.get_scanners(filter_string="rows=-1")
                scanid = get_id('scanner',taskname,response_scanner_re)

                # create task
                gmp.create_task(name=taskname, config_id=configid, target_id=tarid, scanner_id=scanid, alterable=None, hosts_ordering=None, schedule_id=None, alert_ids=None, comment=None, schedule_periods=None, observers=None, preferences=None)

                # get task id
                response_task = gmp.get_tasks(filter_string="rows=-1")
                taskid = get_id('task',taskname,response_task)
                print('task_id:' + taskid)
                print('task_name:' + taskname)

                # check status
                # status re
                response_task = gmp.get_task(taskid)
                taskstatusre = re.compile(r"<status>([a-zA-Z]+)</status>")
                taskstatus = taskstatusre.findall(str(response_task))
                print('task_status:'+ taskstatus[0])

    except Exception as e:
        print('An error occurred: ', e)

def start_task(taskid):
    try:
        with Gmp(connection=connection) as gmp:
            # login GSM
            gmp.authenticate(username,password)

            # start task
            gmp.start_task(taskid)

            # check status
            # status re
            response_task = gmp.get_task(taskid)
            taskstatusre = re.compile(r"<status>([a-zA-Z]+)</status>")
            taskstatus = taskstatusre.findall(str(response_task))
            print('task_status:'+ taskstatus[0])
            print("task id started.")
    except Exception as e:
        print('An error occurred: ', e)

def get_taskstatus(taskid):
    try:
        with Gmp(connection=connection) as gmp:
            # login GSM
            gmp.authenticate(username,password)

            # check status
            # status re
            response_task = gmp.get_task(taskid)
            taskstatusre = re.compile(r"<status>([a-zA-Z]+)</status>")
            taskstatus = taskstatusre.findall(str(response_task))
            print('task_status:'+ taskstatus[0])
    except Exception as e:
        print('An error occurred: ', e)

def get_report(taskname):
    try:
        with Gmp(connection=connection) as gmp:
            # login GSM
            gmp.authenticate(username,password)

            #get report id
            response_report_re = gmp.get_reports(filter_string="rows=-1")
            reportid = get_id('report',taskname,response_report_re)
            
            # get report txt type
            response_report_txt = gmp.get_report(report_id=reportid,report_format_id=txt_report_formatid,filter_string="apply_overrides=0 levels=hml rows=100 min_qod=70 first=1 sort-reverse=severity")
            reportre_txt = re.compile(r"</report_format>([a-zA-Z0-9].+)</report>")
            report_data_txt = reportre_txt.findall(str(response_report_txt))
            print("txt report base64:" + str(report_data_txt[0]))

            # get report pdf type
            response_report_pdf = gmp.get_report(report_id=reportid,report_format_id=pdf_report_formatid,filter_string="apply_overrides=0 levels=hml rows=100 min_qod=70 first=1 sort-reverse=severity")
            reportre_pdf = re.compile(r"</report_format>([a-zA-Z0-9].+)</report>")
            report_data_pdf = reportre_pdf.findall(str(response_report_pdf))
            print("pdf report base64:" + str(report_data_pdf[0]))

    except Exception as e:
        print('An error occurred: ', e)

def del_host(target_id,task_id):
    try:
        with Gmp(connection=connection) as gmp:
            # login GSM
            gmp.authenticate(username,password)

            # del host scan
            gmp.delete_task(task_id)
            gmp.delete_target(target_id)
            print('host delete success')
    except Exception as e:
        print('An error occurred: ', e)


if __name__ == '__main__':
    if len(sys.argv) < 3:
        print('请输入参数用于运行程序，参数包括 请求类型、主机IP等')
        exit(1)
    if sys.argv[1] == 'new':
        New_gvm(str(sys.argv[2]))
    elif sys.argv[1] == 'start':
        start_task(str(sys.argv[2]))
    elif sys.argv[1] == 'getstatus':
        get_taskstatus(str(sys.argv[2]))
    elif sys.argv[1] == 'getreport':
        get_report(str(sys.argv[2]))
    elif sys.argv[1] == 'delhost':
        if len(sys.argv) < 4:
            print('请输入参数用于运行程序，参数包括 请求类型、targetid、taskid')
            exit()
        del_host(str(sys.argv[2]),str(sys.argv[3]))
    else:
        print('请输入正确的请求类型')
     
