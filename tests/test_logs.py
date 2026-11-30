import io
import re
import pytest


def test_logs_delete_permission_non_admin(user_session):
    resp = user_session.post('/logs/delete', data={'mode': 'ids', 'ids': ['1', '2']})
    assert resp.status_code == 403
    data = resp.get_json()
    assert data and data.get('code') == 403


def test_logs_delete_by_ids_admin_redirect(admin_session, monkeypatch):
    # 替换删除实现，避免真实DB
    import inspection_main as im
    monkeypatch.setattr(im, 'delete_logs_by_ids', lambda ids: 2)

    resp = admin_session.post('/logs/delete', data={'mode': 'ids', 'ids': ['64e7d3f1d4a1a4b3c2d1e0f9', '64e7d3f1d4a1a4b3c2d1e0f8']})
    assert resp.status_code == 302
    loc = resp.headers.get('Location', '')
    assert '/logs/' in loc
    assert 'deleted=2' in loc


def test_logs_delete_by_filter_admin_redirect(admin_session, monkeypatch):
    import inspection_main as im
    monkeypatch.setattr(im, 'delete_logs_by_filter', lambda filters: 5)

    form = {
        'mode': 'filter',
        'address': ['127.0.0.1', '127.0.0.1'],
        'logslevel': ['systemd[1]'],
        'logsname': ['host-a'],
        'logsdate': ['Aug  8'],
    }
    # Werkzeug TestClient 需多值使用列表传参
    resp = admin_session.post('/logs/delete', data=form)
    assert resp.status_code == 302
    loc = resp.headers.get('Location', '')
    assert '/logs/' in loc
    # 过滤条件应被透传到回跳URL
    assert 'address=127.0.0.1' in loc and 'address=127.0.0.1' in loc
    assert 'logslevel=systemd%5B1%5D' in loc  # URL 编码
    assert 'logsname=host-a' in loc
    assert 'logsdate=Aug+' in loc  # 月份空格被编码
    assert 'deleted=5' in loc


def test_logs_export_file_download(admin_session, monkeypatch):
    import inspection_main as im

    # 伪造数据行
    fake_rows = [
        {
            'address': '127.0.0.1',
            'logsdate': 'Aug  8',
            'logstime': '12:00:00',
            'logslevel': 'systemd[1]',
            'logsname': 'host-a',
            'logsinfo': 'boot OK',
        }
    ]

    monkeypatch.setattr(im, 'find_all_logs', lambda: fake_rows)

    resp = admin_session.get('/logs/export')
    assert resp.status_code == 200
    ctype = resp.headers.get('Content-Type', '')
    # 允许 xlsx 或 csv 回退
    assert ('application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' in ctype) or ('text/csv' in ctype)
    # 文件名格式
    disp = resp.headers.get('Content-Disposition', '')
    assert 'attachment;' in disp and re.search(r'logs_export_\d{8}_\d{6}\.(xlsx|csv)', disp) is not None


def test_logs_page_count_and_filters(admin_session, monkeypatch):
    import inspection_main as im

    # 使 /logs/ 使用过滤路径
    monkeypatch.setattr(im, 'find_logs_filtered', lambda f: [])
    monkeypatch.setattr(im, 'count_logs_filtered', lambda f: 123)
    monkeypatch.setattr(im, 'distinct_logs_fields', lambda: {
        'address': ['127.0.0.1'],
        'logslevel': ['systemd[1]'],
        'logsname': ['host-a'],
        'logsdate': ['Aug  8'],
    })

    resp = admin_session.get('/logs/?address=127.0.0.1&logslevel=systemd%5B1%5D')
    assert resp.status_code == 200
    html = resp.data.decode('utf-8', errors='ignore')
    # 页面应渲染成功并含有上下文线索
    assert '当前筛选结果' in html or 'logs' in html
