import os
import sys
import types
import pytest

# 确保可以从项目根部导入 myapp 模块
BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from inspection_main import app as flask_app  # noqa: E402


@pytest.fixture()
def app():
    # Flask 测试配置
    flask_app.config.update({
        'TESTING': True,
        'WTF_CSRF_ENABLED': False,
    })
    yield flask_app


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def admin_session(client):
    """以管理员身份登录的会话（session.role = '0'）。"""
    with client.session_transaction() as sess:
        sess['is_login'] = True
        sess['username'] = 'admin'
        sess['usname'] = '管理员'
        sess['role'] = '0'
    return client


@pytest.fixture()
def user_session(client):
    """普通用户会话。"""
    with client.session_transaction() as sess:
        sess['is_login'] = True
        sess['username'] = 'user1'
        sess['usname'] = '普通用户'
        sess['role'] = '1'
    return client
