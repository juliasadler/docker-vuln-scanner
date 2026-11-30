# -*- coding: utf-8 -*-


class FailedDependenciesInstallation(Exception):
    pass


class RequestException(Exception):
    pass


class InvalidURLException(Exception):
    pass


class SkipTargetInterrupt(Exception):
    pass


class QuitInterrupt(Exception):
    pass
