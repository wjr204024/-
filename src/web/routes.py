import csv
import hashlib
import io
import secrets
from datetime import datetime

from flask import Blueprint, flash, g, redirect, render_template, request, send_file, url_for

from src.services.auth import STUDENT_ID_LENGTH, UserManager
from src.services.lab_system import get_lab_system


bp = Blueprint("main", __name__)
lab = get_lab_system()
user_manager = UserManager()
auth_sessions = {}


def _contains_date(value: str, date_filter: str) -> bool:
    return bool(value) and date_filter in value


def _leave_matches_date(data, date_filter: str) -> bool:
    return any([
        _contains_date(data.get("start_time", ""), date_filter),
        _contains_date(data.get("end_time", ""), date_filter),
        _contains_date(data.get("readable_time", ""), date_filter)
    ])


def _student_matches_keyword(group, keyword: str) -> bool:
    if not keyword:
        return True
    return any(
        keyword in str(value)
        for value in [group.get("student_id", ""), group.get("student_name", "")]
    )


def _group_research_logs(logs):
    result = {}
    for tx in logs:
        file_hash = tx.get("data", {}).get("file_hash", "")
        if not file_hash:
            continue
        result.setdefault(file_hash, []).append(tx)
    return result


def _build_teacher_pending_reminder_id(group) -> str:
    student_id = group.get("student_id", "")
    pending_tokens = []

    for tx in group.get("leaves", []):
        data = tx.get("data", {})
        if data.get("status") != "PENDING":
            continue
        pending_tokens.append(
            f"leave:{data.get('leave_id', '')}:{data.get('timestamp', '')}"
        )

    for tx in group.get("research", []):
        data = tx.get("data", {})
        if data.get("status") != "PENDING":
            continue
        pending_tokens.append(
            f"research:{data.get('file_hash', '')}:{data.get('timestamp', '')}"
        )

    pending_tokens.sort()
    digest = hashlib.sha256("|".join(pending_tokens).encode("utf-8")).hexdigest()[:16]
    return f"teacher-pending:{student_id}:{digest}"


def _build_admin_user_rows(keyword: str = "", role_filter: str = ""):
    current_public_key = _current_value("public_key", "")
    all_users = user_manager.get_all_users()
    teacher_users = user_manager.get_users_by_role("teacher")
    rows = []

    for user in all_users:
        if keyword and not any(
            keyword.lower() in str(value).lower()
            for value in [user.name, user.role, user.student_id or "", user.public_key]
        ):
            continue
        if role_filter and user.role != role_filter:
            continue

        stats = user_manager.get_user_related_stats(user.public_key)
        role_options = ["admin", "teacher", "student"]

        can_delete = True
        delete_reason = ""
        if user.public_key == current_public_key:
            can_delete = False
            delete_reason = "不能删除当前登录的管理员账号"
        elif user.role == "admin" and len(user_manager.get_users_by_role("admin")) <= 1:
            can_delete = False
            delete_reason = "系统至少需要保留一名管理员"
        elif user.role == "teacher" and stats["guided_students_count"] > 0:
            can_delete = False
            delete_reason = "该教师仍绑定指导学生"
        elif any([
            stats["attendance_count"] > 0,
            stats["leave_count"] > 0,
            stats["research_count"] > 0,
            stats["shared_to_user_count"] > 0
        ]):
            can_delete = False
            delete_reason = "该用户已有业务数据或共享记录"

        rows.append({
            "user": user,
            "stats": stats,
            "teacher_options": [
                teacher for teacher in teacher_users
                if teacher.public_key != user.public_key
            ],
            "role_options": role_options,
            "can_delete": can_delete,
            "delete_reason": delete_reason
        })

    return rows, teacher_users


def _admin_dashboard_response():
    search_keyword = request.args.get("keyword", "").strip()
    role_filter = request.args.get("role", "").strip()
    block_keyword = request.args.get("block_keyword", "").strip()
    block_field = request.args.get("block_field", "all").strip().lower()
    if block_field not in {"all", "index", "time"}:
        block_field = "all"
    chain_info = lab.get_chain_info()
    chain_blocks = lab.get_chain_blocks(
        query=block_keyword,
        search_field=block_field
    )
    all_users = user_manager.get_all_users()
    user_rows, teacher_users = _build_admin_user_rows(search_keyword, role_filter)
    created_user = _current_auth().get("admin_created_user")

    return render_template(
        "admin_dashboard.html",
        chain_info=chain_info,
        chain_blocks=chain_blocks,
        total_block_count=chain_info.get("chain_length", 0),
        filtered_block_count=len(chain_blocks),
        users=all_users,
        filtered_user_count=len(user_rows),
        user_rows=user_rows,
        teacher_users=teacher_users,
        created_user=created_user,
        search_keyword=search_keyword,
        role_filter=role_filter,
        block_keyword=block_keyword,
        block_field=block_field,
        student_id_length=STUDENT_ID_LENGTH
    )


def _current_auth() -> dict:
    return getattr(g, "auth_session", {})


def _current_auth_token() -> str:
    return getattr(g, "auth_token", "")


def _current_value(key: str, default=None):
    return _current_auth().get(key, default)


def _redirect_with_auth(endpoint: str, **values):
    auth_token = values.pop("auth_token", None)
    if auth_token is None:
        auth_token = _current_auth_token() if _current_value("user_id") else ""
    if auth_token:
        values["auth_token"] = auth_token
    return redirect(url_for(endpoint, **values))


def _create_auth_token() -> str:
    token = secrets.token_urlsafe(24)
    while token in auth_sessions:
        token = secrets.token_urlsafe(24)
    return token


def _save_current_auth(data: dict, auth_token: str | None = None) -> str:
    auth_token = auth_token or _current_auth_token() or _create_auth_token()
    auth_sessions[auth_token] = data
    g.auth_token = auth_token
    g.auth_session = data
    return auth_token


@bp.before_app_request
def load_auth_context():
    if request.endpoint == "static":
        return None

    auth_token = request.args.get("auth_token", "").strip()
    g.auth_token = auth_token
    g.auth_session = auth_sessions.get(auth_token, {}) if auth_token else {}
    return None


@bp.app_context_processor
def inject_auth_helpers():
    def auth_url(endpoint: str, **values):
        auth_token = values.pop("auth_token", None)
        if auth_token is None:
            auth_token = _current_auth_token() if _current_value("user_id") else ""
        if auth_token:
            values["auth_token"] = auth_token
        return url_for(endpoint, **values)

    return {
        "auth_url": auth_url,
        "current_user": _current_auth(),
        "current_auth_token": _current_auth_token()
    }


@bp.route("/")
def index():
    if _current_value("user_id"):
        role = _current_value("role")
        if role == "student":
            return _redirect_with_auth("main.student_dashboard")
        if role == "teacher":
            return _redirect_with_auth("main.teacher_dashboard")
        if role == "admin":
            return _redirect_with_auth("main.admin_dashboard")
    return _redirect_with_auth("main.login")


@bp.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        private_key = request.form.get("private_key", "").strip()
        if not private_key:
            flash("请输入私钥", "error")
            return _redirect_with_auth("main.login")

        success, msg, user = user_manager.login(private_key)
        if success:
            auth_token = _save_current_auth({
                "user_id": user.student_id or user.name,
                "name": user.name,
                "role": user.role,
                "public_key": user.public_key,
                "teacher_public_key": user.teacher_public_key,
                "private_key": private_key
            }, auth_token=_create_auth_token())
            flash(msg, "success")
            return _redirect_with_auth("main.index", auth_token=auth_token)

        flash(msg, "error")

    demo_credentials = user_manager.get_demo_credentials()
    return render_template("login.html", demo_credentials=demo_credentials)


@bp.route("/logout")
def logout():
    auth_token = _current_auth_token()
    if auth_token:
        auth_sessions.pop(auth_token, None)
    g.auth_token = ""
    g.auth_session = {}
    flash("已退出登录", "info")
    return redirect(url_for("main.login"))


@bp.route("/register", methods=["GET", "POST"])
def register():
    teacher_users = user_manager.get_users_by_role("teacher")
    default_teacher_public_key = user_manager.get_default_teacher_public_key() or ""

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        role = request.form.get("role", "student")
        student_id = request.form.get("student_id", "").strip()
        teacher_public_key = request.form.get("teacher_public_key", "").strip()

        if not name:
            flash("请输入姓名", "error")
            return _redirect_with_auth("main.register")

        if role == "student":
            if not student_id:
                flash("学生必须填写学号", "error")
                return _redirect_with_auth("main.register")
            if len(student_id) != STUDENT_ID_LENGTH or not student_id.isdigit():
                flash(f"学号必须为 {STUDENT_ID_LENGTH} 位数字", "error")
                return _redirect_with_auth("main.register")

        success, msg, public_key, private_key = user_manager.register_user(
            name=name,
            role=role,
            student_id=student_id if role == "student" else None,
            teacher_public_key=teacher_public_key if role == "student" else None
        )

        if success:
            return render_template(
                "register_success.html",
                name=name,
                role=role,
                public_key=public_key,
                private_key=private_key
            )

        flash(msg, "error")

    return render_template(
        "register.html",
        student_id_length=STUDENT_ID_LENGTH,
        teacher_users=teacher_users,
        default_teacher_public_key=default_teacher_public_key
    )


@bp.route("/student/dashboard")
def student_dashboard():
    if _current_value("role") != "student":
        return _redirect_with_auth("main.login")

    user_id = _current_value("user_id")
    user_name = _current_value("name")
    date_filter = request.args.get("date", "").strip()

    all_attendance = lab.get_student_attendance(user_id)
    my_leaves = lab.get_student_leave(user_id)
    my_research = [
        tx for tx in lab.get_research_records_with_status()
        if tx.get("data", {}).get("author") == user_name
    ]
    raw_leaves = list(my_leaves)
    raw_research = list(my_research)
    shared_research = lab.get_shared_research_records_for_user(user_name)
    research_logs = lab.get_research_operation_logs_for_author(user_name)

    if date_filter:
        all_attendance = [
            tx for tx in all_attendance
            if _contains_date(tx.get("data", {}).get("readable_time", ""), date_filter)
        ]
        my_leaves = [
            tx for tx in my_leaves
            if _leave_matches_date(tx.get("data", {}), date_filter)
        ]
        my_research = [
            tx for tx in my_research
            if _contains_date(tx.get("data", {}).get("readable_time", ""), date_filter)
        ]
        shared_research = [
            tx for tx in shared_research
            if _contains_date(tx.get("data", {}).get("readable_time", ""), date_filter)
        ]
        research_logs = [
            tx for tx in research_logs
            if _contains_date(tx.get("data", {}).get("readable_time", ""), date_filter)
        ]

    attendance_state = lab.get_student_attendance_state(user_id)
    today_str = datetime.now().strftime("%Y-%m-%d")
    today_records = [
        tx for tx in lab.get_student_attendance(user_id)
        if _contains_date(tx.get("data", {}).get("readable_time", ""), today_str)
    ]
    today_stats = {
        "checkin": sum(1 for tx in today_records if tx.get("data", {}).get("action") == "CHECK_IN"),
        "checkout": sum(1 for tx in today_records if tx.get("data", {}).get("action") == "CHECK_OUT"),
        "completed": sum(1 for tx in today_records if tx.get("data", {}).get("action") == "CHECK_OUT")
    }
    my_research = sorted(
        my_research,
        key=lambda tx: tx.get("data", {}).get("timestamp", 0),
        reverse=True
    )
    shared_research = sorted(
        shared_research,
        key=lambda tx: tx.get("data", {}).get("timestamp", 0),
        reverse=True
    )
    research_logs = sorted(
        research_logs,
        key=lambda tx: tx.get("data", {}).get("timestamp", 0),
        reverse=True
    )
    share_targets = [
        user for user in user_manager.get_all_users()
        if user.name != user_name
    ]
    research_logs_map = _group_research_logs(lab.get_research_operation_logs())
    pending_leave_count = sum(
        1 for tx in raw_leaves
        if tx.get("data", {}).get("status") == "PENDING"
    )
    pending_research_count = sum(
        1 for tx in raw_research
        if tx.get("data", {}).get("status") == "PENDING"
    )
    recent_updates = []
    for tx in raw_leaves:
        data = tx.get("data", {})
        status = data.get("status")
        if status not in {"APPROVED", "REJECTED"}:
            continue
        approval_time = data.get("approval_time") or data.get("readable_time", "")
        leave_id = data.get("leave_id", "")
        recent_updates.append({
            "kind": "请假申请",
            "title": f"请假申请已{'通过' if status == 'APPROVED' else '驳回'}",
            "status": status,
            "time": approval_time,
            "detail": data.get("reason", ""),
            "approver": data.get("approver", ""),
            "reminder_id": f"leave:{leave_id}:{status}:{approval_time}",
            "focus_target": f"leave-record-{leave_id}",
            "open_targets": ["leave-details"],
            "sort_key": approval_time
        })

    for tx in raw_research:
        data = tx.get("data", {})
        status = data.get("status")
        if status not in {"APPROVED", "REJECTED"}:
            continue
        approval_time = data.get("approval_time") or data.get("readable_time", "")
        file_hash = data.get("file_hash", "")
        research_anchor = f"research-file-{file_hash[:12]}"
        recent_updates.append({
            "kind": "科研成果",
            "title": f"科研成果《{data.get('file_name', '')}》已{'通过' if status == 'APPROVED' else '驳回'}",
            "status": status,
            "time": approval_time,
            "detail": data.get("comment", ""),
            "approver": data.get("approver", ""),
            "reminder_id": f"research:{file_hash}:{status}:{approval_time}",
            "focus_target": research_anchor,
            "open_targets": ["research-details", research_anchor],
            "sort_key": approval_time
        })

    recent_updates = sorted(
        recent_updates,
        key=lambda item: item.get("sort_key", ""),
        reverse=True
    )

    return render_template(
        "student_dashboard.html",
        attendance=all_attendance,
        leaves=my_leaves,
        research_records=my_research,
        shared_research=shared_research,
        research_logs=research_logs,
        research_logs_map=research_logs_map,
        share_targets=share_targets,
        today_stats=today_stats,
        attendance_state=attendance_state,
        date_filter=date_filter,
        review_summary={
            "pending_leave_count": pending_leave_count,
            "pending_research_count": pending_research_count,
            "pending_total": pending_leave_count + pending_research_count,
            "recent_updates": recent_updates
        }
    )


@bp.route("/student/clock_in", methods=["POST"])
def clock_in():
    if _current_value("role") != "student":
        return _redirect_with_auth("main.login")

    success, msg = lab.clock_in(_current_value("user_id"), _current_value("private_key"))
    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")
    return _redirect_with_auth("main.student_dashboard")


@bp.route("/student/clock_out", methods=["POST"])
def clock_out():
    if _current_value("role") != "student":
        return _redirect_with_auth("main.login")

    success, msg = lab.clock_out(_current_value("user_id"), _current_value("private_key"))
    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")
    return _redirect_with_auth("main.student_dashboard")


@bp.route("/student/leave", methods=["POST"])
def submit_leave():
    if _current_value("role") != "student":
        return _redirect_with_auth("main.login")

    reason = request.form.get("reason", "").strip()
    start_time = request.form.get("start_time", "").strip()
    end_time = request.form.get("end_time", "").strip()

    if not reason or not start_time or not end_time:
        flash("请填写请假开始时间、结束时间和原因", "error")
        return _redirect_with_auth("main.student_dashboard")

    success, msg = lab.submit_leave(
        student_id=_current_value("user_id"),
        private_key_hex=_current_value("private_key"),
        reason=reason,
        start_time=start_time,
        end_time=end_time
    )

    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")
    return _redirect_with_auth("main.student_dashboard")


@bp.route("/student/upload", methods=["POST"])
def upload_file():
    if "file" not in request.files:
        flash("没有文件", "error")
        return _redirect_with_auth("main.student_dashboard")

    file = request.files["file"]
    if file.filename == "":
        flash("未选择文件", "error")
        return _redirect_with_auth("main.student_dashboard")

    file_bytes = file.read()
    success, msg, _ = lab.upload_research_data(
        author_name=_current_value("name"),
        file_name=file.filename,
        file_bytes=file_bytes,
        private_key_hex=_current_value("private_key"),
        actor_role=_current_value("role")
    )

    if success:
        flash(msg, "success")
    else:
        flash(msg, "error")

    return _redirect_with_auth("main.student_dashboard")


@bp.route("/student/research/<file_hash>/modify", methods=["POST"])
def modify_research(file_hash):
    if _current_value("role") != "student":
        return _redirect_with_auth("main.login")

    if "file" not in request.files:
        flash("请选择要上传的新版本文件", "error")
        return _redirect_with_auth("main.student_dashboard")

    file = request.files["file"]
    if file.filename == "":
        flash("请选择要上传的新版本文件", "error")
        return _redirect_with_auth("main.student_dashboard")

    success, msg, _ = lab.modify_research_data(
        original_file_hash=file_hash,
        author_name=_current_value("name"),
        file_name=file.filename,
        file_bytes=file.read(),
        private_key_hex=_current_value("private_key"),
        actor_role=_current_value("role")
    )
    if success:
        flash(msg, "success")
    else:
        flash(msg, "error")
    return _redirect_with_auth("main.student_dashboard")


@bp.route("/research/<file_hash>/share", methods=["POST"])
def share_research(file_hash):
    if not _current_value("user_id"):
        return _redirect_with_auth("main.login")

    current_name = _current_value("name")
    selected_names = [
        name.strip()
        for name in request.form.getlist("target_names")
        if name and name.strip()
    ]
    if not selected_names:
        legacy_target = request.form.get("target_name", "").strip()
        if legacy_target:
            selected_names = [legacy_target]

    selected_names = list(dict.fromkeys(selected_names))
    available_users = {
        user.name: user
        for user in user_manager.get_all_users()
        if user.name != current_name
    }
    target_names = [
        name for name in selected_names
        if name in available_users
    ]
    invalid_names = [
        name for name in selected_names
        if name not in available_users
    ]
    detail = request.form.get("detail", "").strip()

    if not target_names:
        flash("共享失败：请至少选择一个共享对象", "error")
        if _current_value("role") == "teacher":
            return _redirect_with_auth("main.teacher_dashboard")
        return _redirect_with_auth("main.student_dashboard")

    success_names = []
    failed_messages = []
    for target_name in target_names:
        target_user = available_users[target_name]
        success, msg = lab.share_research_data(
            file_hash=file_hash,
            actor_name=current_name,
            actor_role=_current_value("role"),
            private_key_hex=_current_value("private_key"),
            target_name=target_name,
            target_role=target_user.role,
            detail=detail
        )
        if success:
            success_names.append(target_name)
        else:
            failed_messages.append(f"{target_name}（{msg}）")

    if success_names:
        lab.mine_pending_transactions()
        if not failed_messages and not invalid_names:
            flash(f"已将成果共享给：{'、'.join(success_names)}", "success")
        else:
            parts = [f"已共享给：{'、'.join(success_names)}"]
            if invalid_names:
                parts.append(f"以下对象无效：{'、'.join(invalid_names)}")
            if failed_messages:
                parts.append(f"以下对象共享失败：{'；'.join(failed_messages)}")
            flash("；".join(parts), "info")
    else:
        parts = []
        if invalid_names:
            parts.append(f"以下对象无效：{'、'.join(invalid_names)}")
        if failed_messages:
            parts.append(f"以下对象共享失败：{'；'.join(failed_messages)}")
        flash("；".join(parts) or "共享失败", "error")

    if _current_value("role") == "teacher":
        return _redirect_with_auth("main.teacher_dashboard")
    return _redirect_with_auth("main.student_dashboard")


@bp.route("/teacher/dashboard")
def teacher_dashboard():
    if _current_value("role") != "teacher":
        return _redirect_with_auth("main.login")

    search_student = request.args.get("student", "").strip()
    search_date = request.args.get("date", "").strip()
    teacher_public_key = _current_value("public_key")
    student_users = user_manager.get_students_for_teacher(teacher_public_key)
    student_groups = {}
    name_to_student_id = {}
    managed_student_ids = {user.student_id for user in student_users if user.student_id}

    def ensure_group(student_id: str, student_name: str = ""):
        if not student_id:
            return None
        if student_id not in student_groups:
            student_groups[student_id] = {
                "student_id": student_id,
                "student_name": student_name or student_id,
                "attendance": [],
                "attendance_logs": [],
                "leaves": [],
                "research": [],
                "valid_attendance_count": 0,
                "pending_leave_count": 0,
                "pending_research_count": 0
            }
        elif student_name and not student_groups[student_id]["student_name"]:
            student_groups[student_id]["student_name"] = student_name
        return student_groups[student_id]

    for user in student_users:
        if user.student_id:
            ensure_group(user.student_id, user.name)
            name_to_student_id[user.name] = user.student_id

    for tx in lab.get_attendance_records():
        data = tx.get("data", {})
        if data.get("student_id") not in managed_student_ids:
            continue
        group = ensure_group(data.get("student_id", "未知"), data.get("student_id", "未知"))
        if group is not None:
            group["attendance"].append(tx)

    for tx in lab.get_attendance_audit_logs():
        data = tx.get("data", {})
        if data.get("student_id") not in managed_student_ids:
            continue
        group = ensure_group(data.get("student_id", "未知"), data.get("student_id", "未知"))
        if group is not None:
            group["attendance_logs"].append(tx)

    for tx in lab.get_leave_records():
        data = tx.get("data", {})
        if data.get("student_id") not in managed_student_ids:
            continue
        group = ensure_group(data.get("student_id", "未知"), data.get("student_id", "未知"))
        if group is not None:
            group["leaves"].append(tx)

    for tx in lab.get_research_records_with_status():
        data = tx.get("data", {})
        student_id = name_to_student_id.get(data.get("author", ""), data.get("author", "未知"))
        if student_id not in managed_student_ids:
            continue
        group = ensure_group(student_id, data.get("author", student_id))
        if group is not None:
            group["research"].append(tx)

    filtered_groups = []
    summary_groups = []
    for group in student_groups.values():
        raw_attendance = sorted(
            group["attendance"],
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )
        raw_leaves = sorted(
            group["leaves"],
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )
        raw_attendance_logs = sorted(
            group["attendance_logs"],
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )
        raw_research = sorted(
            group["research"],
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )

        summary_group = dict(group)
        summary_group["pending_leave_count"] = sum(
            1 for tx in raw_leaves
            if tx.get("data", {}).get("status") == "PENDING"
        )
        summary_group["pending_research_count"] = sum(
            1 for tx in raw_research
            if tx.get("data", {}).get("status") == "PENDING"
        )
        summary_groups.append(summary_group)

        attendance = list(raw_attendance)
        leaves = list(raw_leaves)
        attendance_logs = list(raw_attendance_logs)
        research = list(raw_research)

        if search_date:
            attendance = [
                tx for tx in attendance
                if _contains_date(tx.get("data", {}).get("readable_time", ""), search_date)
            ]
            leaves = [
                tx for tx in leaves
                if _leave_matches_date(tx.get("data", {}), search_date)
            ]
            attendance_logs = [
                tx for tx in attendance_logs
                if _contains_date(tx.get("data", {}).get("readable_time", ""), search_date)
            ]
            research = [
                tx for tx in research
                if _contains_date(tx.get("data", {}).get("readable_time", ""), search_date)
            ]

        current_group = dict(group)
        current_group["attendance"] = attendance
        current_group["attendance_logs"] = attendance_logs
        current_group["leaves"] = leaves
        current_group["research"] = research
        current_group["attendance_total"] = len(attendance)
        current_group["leave_total"] = len(leaves)
        current_group["research_total"] = len(research)
        current_group["valid_attendance_count"] = sum(
            1 for tx in attendance
            if tx.get("data", {}).get("action") == "CHECK_OUT"
        )
        current_group["pending_leave_count"] = sum(
            1 for tx in leaves
            if tx.get("data", {}).get("status") == "PENDING"
        )
        current_group["pending_research_count"] = sum(
            1 for tx in research
            if tx.get("data", {}).get("status") == "PENDING"
        )

        has_any_records = bool(attendance or attendance_logs or leaves or research)
        if search_date and not has_any_records:
            continue
        if not _student_matches_keyword(current_group, search_student):
            continue

        filtered_groups.append(current_group)

    filtered_groups.sort(key=lambda item: item.get("student_id", ""))
    total_pending_leave = sum(group.get("pending_leave_count", 0) for group in summary_groups)
    total_pending_research = sum(group.get("pending_research_count", 0) for group in summary_groups)
    pending_students = [
        {
            "student_id": group.get("student_id", ""),
            "student_name": group.get("student_name", ""),
            "pending_leave_count": group.get("pending_leave_count", 0),
            "pending_research_count": group.get("pending_research_count", 0),
            "reminder_id": _build_teacher_pending_reminder_id(group)
        }
        for group in summary_groups
        if group.get("pending_leave_count", 0) or group.get("pending_research_count", 0)
    ]
    attendance_logs_map = {
        group.get("student_id", ""): group.get("attendance_logs", [])
        for group in filtered_groups
        if group.get("student_id")
    }
    research_logs_map = _group_research_logs(lab.get_research_operation_logs())

    return render_template(
        "teacher_dashboard.html",
        student_groups=filtered_groups,
        pending_summary={
            "total_pending_leave": total_pending_leave,
            "total_pending_research": total_pending_research,
            "total": total_pending_leave + total_pending_research,
            "students": pending_students
        },
        attendance_logs_map=attendance_logs_map,
        research_logs_map=research_logs_map,
        search_student=search_student,
        search_date=search_date
    )


@bp.route("/teacher/attendance/<record_id>/modify", methods=["POST"])
def modify_attendance_record(record_id):
    if _current_value("role") != "teacher":
        return _redirect_with_auth("main.login")

    new_action = request.form.get("action_type", "").strip()
    new_time = request.form.get("readable_time", "").strip()
    comment = request.form.get("comment", "").strip()

    success, msg = lab.modify_attendance_record(
        record_id=record_id,
        editor_name=_current_value("name"),
        editor_role=_current_value("role"),
        editor_private_key=_current_value("private_key"),
        editor_public_key=_current_value("public_key"),
        new_action=new_action,
        new_time_text=new_time,
        comment=comment
    )
    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")

    return _redirect_with_auth("main.teacher_dashboard")


@bp.route("/teacher/attendance/<student_id>/export")
def export_attendance(student_id):
    if _current_value("role") != "teacher":
        return _redirect_with_auth("main.login")

    date_filter = request.args.get("date", "").strip()
    records = sorted(
        lab.get_student_attendance(student_id),
        key=lambda tx: tx.get("data", {}).get("timestamp", 0),
        reverse=True
    )
    if date_filter:
        records = [
            tx for tx in records
            if _contains_date(tx.get("data", {}).get("readable_time", ""), date_filter)
        ]

    success, msg = lab.record_attendance_export(
        student_id=student_id,
        actor_name=_current_value("name"),
        actor_role=_current_value("role"),
        private_key_hex=_current_value("private_key"),
        actor_public_key=_current_value("public_key"),
        export_count=len(records),
        filters={"date": date_filter}
    )
    if not success:
        flash(msg, "error")
        return _redirect_with_auth("main.teacher_dashboard")

    if lab.get_pending_count() > 0:
        lab.mine_pending_transactions()

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "student_id",
        "record_id",
        "action",
        "readable_time",
        "duration_readable",
        "is_modified",
        "modified_by",
        "modified_time",
        "modify_comment"
    ])
    for tx in records:
        data = tx.get("data", {})
        writer.writerow([
            data.get("student_id", ""),
            data.get("record_id", ""),
            data.get("action", ""),
            data.get("readable_time", ""),
            data.get("duration_readable", ""),
            "Y" if data.get("is_modified") else "N",
            data.get("modified_by", ""),
            data.get("modified_time", ""),
            data.get("modify_comment", "")
        ])

    csv_bytes = output.getvalue().encode("utf-8-sig")
    download_name = f"attendance_{student_id}"
    if date_filter:
        download_name += f"_{date_filter}"
    download_name += ".csv"
    return send_file(
        io.BytesIO(csv_bytes),
        mimetype="text/csv; charset=utf-8",
        as_attachment=True,
        download_name=download_name
    )


@bp.route("/teacher/approve/<file_hash>", methods=["POST"])
def approve_file(file_hash):
    if _current_value("role") != "teacher":
        return _redirect_with_auth("main.login")

    action = request.form.get("action")
    approved = action == "approve"
    comment = request.form.get("comment", "").strip()

    success, msg = lab.approve_research(
        file_hash=file_hash,
        teacher_private_key=_current_value("private_key"),
        teacher_name=_current_value("name"),
        teacher_public_key=_current_value("public_key"),
        approved=approved,
        comment=comment
    )

    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")

    return _redirect_with_auth("main.teacher_dashboard")


@bp.route("/teacher/leave/<leave_id>/approve", methods=["POST"])
def approve_leave(leave_id):
    if _current_value("role") != "teacher":
        return _redirect_with_auth("main.login")

    action = request.form.get("action")
    approved = action == "approve"
    comment = request.form.get("comment", "").strip()

    success, msg = lab.approve_leave(
        leave_id=leave_id,
        teacher_private_key=_current_value("private_key"),
        teacher_name=_current_value("name"),
        teacher_id=_current_value("user_id") or _current_value("name"),
        teacher_public_key=_current_value("public_key"),
        approved=approved,
        comment=comment
    )

    if success:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        flash(msg, "success")
    else:
        flash(msg, "error")

    return _redirect_with_auth("main.teacher_dashboard")


@bp.route("/research/<file_hash>/download")
def download_research_file(file_hash):
    if not _current_value("user_id"):
        return _redirect_with_auth("main.login")

    success, msg, file_path, download_name = lab.download_research_data(
        file_hash=file_hash,
        actor_name=_current_value("name"),
        actor_role=_current_value("role"),
        private_key_hex=_current_value("private_key"),
        actor_public_key=_current_value("public_key")
    )
    if success and file_path is not None:
        if lab.get_pending_count() > 0:
            lab.mine_pending_transactions()
        return send_file(file_path, as_attachment=True, download_name=download_name)

    flash(msg, "error")
    return redirect(request.referrer or url_for("main.index"))


@bp.route("/download/<timestamp>/<filename>")
def download_file(timestamp, filename):
    if not _current_value("user_id"):
        return _redirect_with_auth("main.login")

    record = lab.find_research_record_by_legacy_ref(timestamp, filename)
    if record:
        return _redirect_with_auth(
            "main.download_research_file",
            file_hash=record.get("data", {}).get("file_hash", "")
        )

    flash("文件不存在", "error")
    return redirect(request.referrer or url_for("main.index"))


@bp.route("/admin/dashboard")
def admin_dashboard():
    if _current_value("role") != "admin":
        return _redirect_with_auth("main.login")

    return _admin_dashboard_response()


@bp.route("/admin/users/create", methods=["POST"])
def admin_create_user():
    if _current_value("role") != "admin":
        return _redirect_with_auth("main.login")

    name = request.form.get("name", "").strip()
    role = request.form.get("role", "student").strip()
    student_id = request.form.get("student_id", "").strip()
    teacher_public_key = request.form.get("teacher_public_key", "").strip()

    success, msg, public_key, private_key = user_manager.register_user(
        name=name,
        role=role,
        student_id=student_id if role == "student" else None,
        teacher_public_key=teacher_public_key if role == "student" else None
    )
    if success:
        current_auth = dict(_current_auth())
        current_auth["admin_created_user"] = {
            "name": name,
            "role": role,
            "student_id": student_id if role == "student" else "",
            "public_key": public_key,
            "private_key": private_key
        }
        _save_current_auth(current_auth)
        flash(msg, "success")
    else:
        flash(msg, "error")

    return _redirect_with_auth("main.admin_dashboard")


@bp.route("/admin/users/created/clear", methods=["POST"])
def admin_clear_created_user():
    if _current_value("role") != "admin":
        return _redirect_with_auth("main.login")

    current_auth = dict(_current_auth())
    current_auth.pop("admin_created_user", None)
    _save_current_auth(current_auth)
    return _redirect_with_auth("main.admin_dashboard")


@bp.route("/admin/users/<public_key>/update", methods=["POST"])
def admin_update_user(public_key):
    if _current_value("role") != "admin":
        return _redirect_with_auth("main.login")

    name = request.form.get("name", "").strip()
    role = request.form.get("role", "").strip()
    student_id = request.form.get("student_id", "").strip()
    teacher_public_key = request.form.get("teacher_public_key", "").strip()

    if public_key == _current_value("public_key") and role != "admin":
        flash("当前登录管理员不能将自己的角色改为非管理员", "error")
        return _redirect_with_auth("main.admin_dashboard")

    success, msg = user_manager.update_user(
        public_key,
        name=name,
        role=role,
        student_id=student_id if role == "student" else None,
        teacher_public_key=teacher_public_key if role == "student" else None
    )
    if success and public_key == _current_value("public_key"):
        updated_user = user_manager.get_user_by_public_key(public_key)
        if updated_user is not None:
            current_auth = dict(_current_auth())
            current_auth.update({
                "user_id": updated_user.student_id or updated_user.name,
                "name": updated_user.name,
                "role": updated_user.role,
                "public_key": updated_user.public_key,
                "teacher_public_key": updated_user.teacher_public_key
            })
            _save_current_auth(current_auth)
    flash(msg, "success" if success else "error")
    return _redirect_with_auth("main.admin_dashboard")


@bp.route("/admin/users/<public_key>/delete", methods=["POST"])
def admin_delete_user(public_key):
    if _current_value("role") != "admin":
        return _redirect_with_auth("main.login")

    if public_key == _current_value("public_key"):
        flash("不能删除当前登录的管理员账号", "error")
        return _redirect_with_auth("main.admin_dashboard")

    success, msg = user_manager.delete_user(public_key)
    flash(msg, "success" if success else "error")
    return _redirect_with_auth("main.admin_dashboard")
