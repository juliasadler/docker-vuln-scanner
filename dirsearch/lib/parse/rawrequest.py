# -*- coding: utf-8 -*-

from lib.core.settings import NEW_LINE
from lib.parse.headers import HeadersParser
from lib.utils.file import File


def parse_raw(raw_file):
    with File(raw_file) as fd:
        raw_content = fd.read()

    head = raw_content.split(NEW_LINE * 2)[0].splitlines(0)
    method, path = head[0].split()[:2]

    try:
        headers = HeadersParser(head[1:])
        host = headers.get("host").strip()
    except KeyError:
        print("Can't find the Host header in the raw request")
        exit(1)
    except Exception:
        print("Invalid headers in the raw request")
        exit(1)

    try:
        body = raw_content.split(NEW_LINE * 2)[1]
    except IndexError:
        body = None

    return [host + path], method, dict(headers), body
