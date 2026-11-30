# -*- coding: utf-8 -*-

from lib.output.verbose import Output as _Output


class Output(_Output):
    def status_report(self, response, full_url):
        super().status_report(response, True)

    def last_path(self, *args):
        pass

    def new_directories(self, directories):
        pass

    def warning(self, reason, do_save=True):
        pass

    def header(self, message):
        pass

    def config(self, *args):
        pass

    def set_target(self, target):
        pass

    def output_file(self, file):
        pass

    def log_file(self, file):
        pass
