#/usr/bin/python3

import os
import time
import sched
import threading
import importlib

class Multiply_Thread():
    def __init__(self):
        self.plugin_path = os.path.join(os.path.dirname(os.path.realpath(__file__)),"plugins")
        if not os.path.isdir(self.plugin_path):
            raise EnvironmentError
        self.items = os.listdir(self.plugin_path)


    def async_exe(self, func, args = None, kwargs = None, delay = 0):
        """异步执行方法
        :param func: 待执行方法
        :param args: 方法args参数
        :param kwargs: 方法kwargs参数
        :param delay: 执行延迟时间
        :return: 执行线程对象
        """
        args = args or ()
        kwargs = kwargs or {}
        def tmp():
            self.run(*args, **kwargs)
        scheduler = sched.scheduler(time.time, time.sleep)
        scheduler.enter(delay, 10, tmp, ())
        thread = threading.Thread(target = scheduler.run)
        thread.start()
        return thread

    def run(self, *args, **kwargs):
        scan_list_tmp =args[1]['target']
        scan_list = [scan_list_tmp]
        # scan_list = ['127.0.0.1']
        for ip_port in scan_list:
            for item in self.items:
                poc_path = os.path.join(self.plugin_path, item)
                poc_items = os.listdir(poc_path)
                for poc_item in poc_items:
                    if poc_item.endswith(".py") and not poc_item.startswith('__'):
                        plugin_name = poc_item[:-3]
                        module = importlib.import_module('multiplay.app.plugins.' + item + '.' + plugin_name)
                        try:
                            class_name = plugin_name + '_BaseVerify'
                            url = ip_port
                            get_class = getattr(module, class_name)(url)
                            result = get_class.run()
                            # print(result)
                            if result:
                                pass
                                # print('重要： ',result, item ,plugin_name)
                            else:
                                pass
                        except:
                            pass
                    else:
                        continue
        # self.mysqldb.update_scan(kwargs['username'], kwargs['target'], '扫描结束')


if __name__ == '__main__':
    multiply_thread = Multiply_Thread()
    data = {
        'username': '127.0.0.1',
        'target': '127.0.0.1'
    }
    multiply_thread.async_exe(multiply_thread.run, (), data)