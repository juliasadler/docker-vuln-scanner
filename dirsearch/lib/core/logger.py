# -*- coding: utf-8 -*-

import time

from lib.core.decorators import locked
from lib.core.settings import NEW_LINE
from lib.utils.file import FileUtils


@locked
def log(file, tag, msg):
    if not file:
        return

    line = time.strftime("[%y-%m-%d %H:%M:%S]")
    line += f"[{tag.upper()}] {msg}"
    line += NEW_LINE
    FileUtils.write_lines(file, line)
