import os
from datetime import date, datetime
from pathlib import Path
import sys

from flask import Flask, request

# 设置项目根目录
project_root = Path(__file__).parent.parent.parent
sys.path.insert(0, str(project_root))

from src.utils.paths import setup_project_root
setup_project_root()

from src.utils.env import load_local_env
load_local_env()

from src.web.routes import bp


ROLE_LABELS = {
    "student": "学生",
    "teacher": "教师",
    "admin": "管理员"
}


def _coerce_datetime(value):
    if value in (None, ""):
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, date):
        return datetime.combine(value, datetime.min.time())
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(value)

    text = str(value).strip().replace("/", "-").replace("T", " ")
    text = " ".join(text.split())
    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%d"
    ):
        try:
            return datetime.strptime(text, fmt)
        except ValueError:
            continue
    return None


def format_datetime_display(value):
    dt = _coerce_datetime(value)
    if dt is None:
        return str(value or "").strip()
    if isinstance(value, str) and len(value.strip()) == 10:
        return dt.strftime("%Y年%m月%d日")
    return dt.strftime("%Y年%m月%d日 %H:%M")


def format_date_display(value):
    dt = _coerce_datetime(value)
    if dt is None:
        return str(value or "").strip()
    return dt.strftime("%Y年%m月%d日")


def format_date_input(value):
    dt = _coerce_datetime(value)
    if dt is None:
        return str(value or "").strip()
    return dt.strftime("%Y-%m-%d")


def format_datetime_input(value):
    dt = _coerce_datetime(value)
    if dt is None:
        return str(value or "").strip()
    return dt.strftime("%Y-%m-%dT%H:%M")


def format_role_label(value):
    text = str(value or "").strip()
    return ROLE_LABELS.get(text.lower(), text)


def create_app():
    app = Flask(__name__)
    app.secret_key = "labchain_secret_key"  # 实际项目中应从环境变量获取
    app.config["SEND_FILE_MAX_AGE_DEFAULT"] = 0
    app.config["SESSION_COOKIE_HTTPONLY"] = True
    app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    app.add_template_filter(format_datetime_display, "datetime_display")
    app.add_template_filter(format_date_display, "date_display")
    app.add_template_filter(format_date_input, "date_input")
    app.add_template_filter(format_datetime_input, "datetime_input")
    app.add_template_filter(format_role_label, "role_label")

    @app.after_request
    def add_no_cache_headers(response):
        if request.endpoint != "static":
            response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
            response.headers["Pragma"] = "no-cache"
            response.headers["Expires"] = "0"
        return response

    # 注册路由蓝图
    app.register_blueprint(bp)

    return app

if __name__ == "__main__":
    app = create_app()
    print("LabChain Web Server Started on http://127.0.0.1:5000")
    app.run(debug=True)
