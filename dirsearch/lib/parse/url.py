# -*- coding: utf-8 -*-


# Remove parameters and fragment from the URL
def clean_path(path):
    return path.split("?")[0].split("#")[0]


def parse_full_path(url):
    if url.startswith("/") and not url.startswith("//"):
        return url
    elif "//" not in url:
        return "/" + url

    return "/" + "/".join(url.split("/")[3:])


def parse_path(url):
    return clean_path(parse_full_path(url))


def join_path(*components):
    result = ""

    for component in [*components]:
        if not component:
            continue

        if result:
            if result.endswith("/"):
                result = result[:-1]
            if not component.startswith("/"):
                result += "/"

        result += component

    return result
