import json
import time
import os
from datetime import datetime

from Exportword import exportword

import requests

from requests.packages.urllib3.exceptions import InsecureRequestWarning

requests.packages.urllib3.disable_warnings(InsecureRequestWarning)

tarurl = os.environ.get("AWVS_URL", "https://127.0.0.1:3443")
apikey = os.environ.get("AWVS_API_KEY", "")
headers = {"X-Auth": apikey, "Content-type": "application/json;charset=utf8"}


# 查看所有目标结果
def targets():
    api_url = tarurl + '/api/v1/targets'
    r = requests.get(url=api_url, headers=headers, verify=False)
    print(r.json())


# 添加targets目标，获取target_id
def post_targets(url):
    api_url = tarurl + '/api/v1/targets'
    data = {
        "address": url,
        "description": "nsms_target",
        "criticality": "10"
    }
    data_json = json.dumps(data)
    
    # 禁用代理，直接连接
    proxies = {'http': None, 'https': None}
    
    try:
        r = requests.post(url=api_url, headers=headers, data=data_json, verify=False, timeout=15, proxies=proxies)
        
        # 检查HTTP状态码
        if r.status_code not in [200, 201]:
            return None
            
        target_id = r.json().get("target_id")
        return target_id
    except requests.exceptions.ConnectionError:
        return None
    except requests.exceptions.Timeout:
        return None
    except Exception:
        return None

# 删除target
def del_targets(url):
    api_url = tarurl + '/api/v1/targets/delete'
    data = {
        "target_id_list": [url]
    }
    data_json = json.dumps(data)
    proxies = {'http': None, 'https': None}
    r = requests.post(url=api_url, headers=headers, data=data_json, verify=False, proxies=proxies)
    return '0'

# 添加scans
def start_scans(url,proid):
    api_url = tarurl + '/api/v1/scans'
    data = {
        "target_id": url,
        "profile_id": proid,
        "schedule":
            {"disable": False,
             "start_date": None,
             "time_sensitive": False
             }
    }
    data_json = json.dumps(data)
    proxies = {'http': None, 'https': None}
    r = requests.post(url=api_url, headers=headers, data=data_json, verify=False, proxies=proxies)
    # target_id = r.json().get("target_id")
    # print(r.json)


# 获取scan_id，通过start_date可知，最新生成的为第一个
def get_scan_id():
    api_url = tarurl + '/api/v1/scans'
    # print(api_url)
    proxies = {'http': None, 'https': None}
    r = requests.get(url=api_url, headers=headers, verify=False, proxies=proxies)
    # print(r.json().get("scans")[0])
    # print(r.json().get("scans")[0].get("current_session").get('status'))
    scan_id = r.json().get("scans")[0].get("scan_id")
    scan_status = r.json().get("scans")[0].get("current_session").get('status')
    return scan_id

# 获取扫描状态
def get_scan_status(scan_id):
    """
    获取扫描状态
    
    返回值：
    - 成功时返回 {'status': 'completed/processing', 'webstatus': '风险等级'}
    - 连接失败时返回 'connection_error'
    - 超时时返回 'timeout_error' 
    - 其他错误返回 'unknown_error'
    """
    api_url = tarurl + '/api/v1/scans/'
    get_url = api_url + scan_id
    
    # 禁用代理，直接连接
    proxies = {'http': None, 'https': None}
    
    try:
        r = requests.get(url=get_url, headers=headers, verify=False, timeout=15, proxies=proxies)
        
        # 检查HTTP状态码
        if r.status_code != 200:
            return f'http_error_{r.status_code}'
        
        scan_status = r.json().get("current_session").get('status')
        scan_result = {'status': scan_status}
        scan_severity = r.json().get("current_session").get('severity_counts')
        
        if scan_severity['critical'] != 0:
            scan_result['webstatus'] = '严重风险'
        elif scan_severity['high'] != 0:
            scan_result['webstatus'] = '高风险'
        elif scan_severity['medium'] != 0:
            scan_result['webstatus'] = '中风险'
        elif scan_severity['info'] != 0:
            scan_result['webstatus'] = '低风险'
        else:
            scan_result['webstatus'] = '未发现风险'
            
        return scan_result
    except requests.exceptions.ConnectionError:
        return 'connection_error'
    except requests.exceptions.Timeout:
        return 'timeout_error'
    except KeyError:
        return 'data_error'
    except Exception:
        return 'unknown_error'




# 添加generate，并获取generate_id
def generate(url):
    api_url = tarurl + '/api/v1/reports'
    data = {
        "template_id": "11111111-1111-1111-1111-111111111126",
        "source": {
            "list_type": "scans",
            "id_list": [url]
        }
    }
    data_json = json.dumps(data)
    r = requests.post(url=api_url, headers=headers, data=data_json, verify=False)
    print(r.json().get('report_id'))


# 生成扫描报告,每次新生成的都在第一个
def html():
    api_url = tarurl + '/api/v1/reports'
    # print(api_url)
    r = requests.get(url=api_url, headers=headers, verify=False)
    print(r.json())
    html = r.json().get("reports")[0].get("download")[0]
    '''

    url_html = tarurl + html
    print('报告地址：', url_html)
    r_html = requests.get(url=url_html, headers=headers, verify=False)

    time_now = datetime.now().strftime('%Y-%m-%d %H%M%S')
    with open("report-" + time_now + ".html", "wb") as code:
        code.write(r_html.content)
        code.close()
    '''

# 生成导出json
def jsons(scan_id):
    api_url = tarurl + '/api/v1/exports'
    # print(api_url)
    data = {
        "export_id": "21111111-1111-1111-1111-111111111130",
        "source": {
            "list_type": "scans",
            "id_list": [scan_id]
        }
    }
    data_json = json.dumps(data)
    
    r = requests.post(url=api_url, headers=headers, data=data_json, verify=False)
    reportid = r.json().get('report_id')
    print('json report_id: ',reportid)
    return reportid


# 正式导出json
def jsonexport(scan_id,scan_name):
    
    try:
        api_url = tarurl + '/api/v1/exports/'
        url = jsons(scan_id)
        url_pdf = api_url + url
        time.sleep(5)
        r = requests.get(url=url_pdf, headers=headers, verify=False)
        html = r.json().get('download')[0]

        url_html = tarurl +  html
        r_html = requests.get(url=url_html, headers=headers, verify=False)
        # data_json = json.dumps(data)
        data = r_html.json()

        '''
        data = json.dumps(json_data, indent=2, ensure_ascii=False)
        with open('tmp.json', 'r') as file:
            data = json.load(file)
        '''

        tmpvuln = data.get('export').get('scans')[0].get('vulnerability_types')
        tmpstarttime = datetime.fromisoformat(data.get('export').get('scans')[0].get('info').get('start_date')).strftime("%Y-%m-%d %H:%M:%S")
        tmpendtime = datetime.fromisoformat(data.get('export').get('scans')[0].get('info').get('end_date')).strftime("%Y-%m-%d %H:%M:%S")
        tmptarget = data.get('export').get('scans')[0].get('info').get('start_url')
        tmpduration = data.get('export').get('scans')[0].get('info').get('duration')
        tmpprofile = data.get('export').get('scans')[0].get('info').get('profile')
        sample_vulnerabilities = []
        for item in tmpvuln:
            tmpdict = {}
            tmpdict['漏洞名称'] = item.get('name')
            tmpdict['风险等级'] = vulnlevel(item.get('severity'))
            tmpdict['发现时间'] = tmpstarttime
            tmpdict['漏洞描述'] = item.get('description')
            if item.get('recommendation') != '':
                tmpdict['修复建议'] = item.get('recommendation')
            else:
                tmpdict['修复建议'] = 'No suggestions at the moment.'
            sample_vulnerabilities.append(tmpdict)

        # 示例扫描详情
        sample_scan_details = {
            "target": tmptarget,
            "scan_type": tmpprofile,
            "start_time": tmpstarttime,
            "duration": tmpduration
        }

        # 导出word和pdf格式报告
        exportword(sample_scan_details,sample_vulnerabilities,scan_name)
        return '0'
    except Exception as e:
        return '1'

# 评估界面json
def jsonexportpage(scan_id,scan_name):
    
    try:
        # jsondir = 'dumpfiles\\' + scan_name + '.json'
        if 1==1:
            api_url = tarurl + '/api/v1/exports/'
            url = jsons(scan_id)
            url_pdf = api_url + url
            time.sleep(5)
            r = requests.get(url=url_pdf, headers=headers, verify=False)
            html = r.json().get('download')[0]

            url_html = tarurl +  html
            r_html = requests.get(url=url_html, headers=headers, verify=False)
            # data_json = json.dumps(data)
            data = r_html.json()

            '''
            data2 = json.dumps(data, indent=2, ensure_ascii=False)
            with open(jsondir, 'w') as file:
                json.dump(data2, file)
            '''

            tmpvuln = data.get('export').get('scans')[0].get('vulnerability_types')
            tmpstarttime = datetime.fromisoformat(data.get('export').get('scans')[0].get('info').get('start_date')).strftime("%Y-%m-%d %H:%M:%S")
            tmpendtime = datetime.fromisoformat(data.get('export').get('scans')[0].get('info').get('end_date')).strftime("%Y-%m-%d %H:%M:%S")
            tmptarget = data.get('export').get('scans')[0].get('info').get('start_url')
            tmpduration = data.get('export').get('scans')[0].get('info').get('duration')
            tmpprofile = data.get('export').get('scans')[0].get('info').get('profile')
            sample_vulnerabilities = []
            vlunnum = {'critical':0,'high':0,'Medium':0,'Low':0,'Log':0,'total':0,'starttime':tmpstarttime,'endtime':tmpendtime}
            for item in tmpvuln:
                tmpdict = {}
                tmpdict['漏洞名称'] = item.get('name')
                tmpdict['风险等级'] = vulnlevel(item.get('severity'))
                tmpdict['发现时间'] = tmpstarttime
                tmpdict['漏洞描述'] = item.get('description')
                if item.get('recommendation') != '':
                    tmpdict['修复建议'] = item.get('recommendation')
                else:
                    tmpdict['修复建议'] = 'No suggestions at the moment.'
                if item.get('severity') == 4:
                    vlunnum['critical'] = vlunnum['critical'] + 1
                    vlunnum['total'] = vlunnum['total'] + 1
                elif item.get('severity') == 3:
                    vlunnum['high'] = vlunnum['high'] + 1
                    vlunnum['total'] = vlunnum['total'] + 1
                elif item.get('severity') == 2:
                    vlunnum['Medium'] = vlunnum['Medium'] + 1
                    vlunnum['total'] = vlunnum['total'] + 1
                elif item.get('severity') == 1:
                    vlunnum['Low'] = vlunnum['Low'] + 1
                    vlunnum['total'] = vlunnum['total'] + 1
                elif item.get('severity') == 0:
                    vlunnum['Log'] = vlunnum['Log'] + 1
                    vlunnum['total'] = vlunnum['total'] + 1       
                sample_vulnerabilities.append(tmpdict)
            # print(vlunnum)
            # print(sample_vulnerabilities)
            result = [vlunnum,sample_vulnerabilities]   

            return result
    except Exception as e:
        return '1'


# 漏洞等级转换
def vulnlevel(severity):
    if severity == 4:
        return '严重'
    elif severity == 3:
        return '高危'
    elif severity == 2:
        return '中危'
    elif severity == 1:
        return '低危'
    else:
        return '信息性'


def pdf():
    api_url = tarurl + '/api/v1/reports'
    # print(api_url)
    r = requests.get(url=api_url, headers=headers, verify=False)
    pdf = r.json().get("reports")[0].get("download")[1]

    url_pdf = tarurl + pdf
    print('报告地址：', url_pdf)
    r_html = requests.get(url=url_pdf, headers=headers, verify=False)

    time_now = datetime.now().strftime('%Y-%m-%d %H%M%S')
    with open("report-" + time_now + ".pdf", "wb") as code:
        code.write(r_html.content)
        code.close()

# 获取漏洞信息
def vulninfo():
    result = []
    try:
        api_url = tarurl + '/api/v1/vulnerabilities'
        # print(api_url)
        proxies = {'http': None, 'https': None}

        r = requests.get(
            url=api_url,
            headers=headers,
            verify=False,
            timeout=15,
            proxies=proxies,
        )

        if r.status_code != 200:
            print('获取所有漏洞信息出错')
            print(f'http_error_{r.status_code}')
            return []

        payload = r.json() if r.content else {}
        info = payload.get('vulnerabilities')
        if not isinstance(info, list):
            return []

        tmpinfo = []
        for item in info:
            try:
                sev_raw = item.get('severity', 0)
                sev = int(sev_raw) if sev_raw is not None else 0
            except Exception:
                sev = 0

            if sev == 0:
                continue

            vt_name = item.get('vt_name') or item.get('name') or '未知漏洞类型'
            tmpinfo.append(vt_name)

        letter_counts = {}
        for letter in tmpinfo:
            if letter in letter_counts:
                letter_counts[letter] += 1
            else:
                letter_counts[letter] = 1

        # 转换为目标格式
        result = [{"name": letter, "value": count} for letter, count in letter_counts.items()]
        return result

    except Exception as e:
        print('获取所有漏洞信息出错')
        print(e)

    return result



if __name__ == '__main__':
    # jsons('11111111-1111-1111-1111-111111111111')
    jsonexportpage('11111111-1111-1111-1111-111111111111','sleeptest')
    # scans('11111111-1111-1111-1111-111111111111','11111111-1111-1111-1111-111111111111')
    # time.sleep(5)
    # scan_id = scan_id()
    # generate(scan_id)
    
    # 查看目标列表
    # targets()
    '''
    
    # 添加到targets队列
    target_id = post_targets("http://127.0.0.1/")
    time.sleep(5)

    
    # 添加到scans队列
    scans(target_id)
    time.sleep(5)

    # 获取scan_id,并生成generate
    scan_id = scan_id()
    generate(scan_id)
    time.sleep(5)
    '''

    # 生成扫描报告
    # pdf()
    # html()
    # get_scan_status('your-scan-id')
    # vulninfo()

