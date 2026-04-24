"""
身份认证模块
============

保留原有 JSON 逻辑，同时支持将用户信息同步到 MySQL。
"""

import json
import time
from dataclasses import asdict, dataclass
from typing import Any, Dict, List, Optional, Tuple

from src.crypto.keys import generate_keys
from src.services.db import get_mysql_store
from src.utils.paths import get_data_dir

STUDENT_ID_LENGTH = 11


@dataclass
class User:
    """用户数据类。"""

    name: str
    role: str
    public_key: str
    student_id: Optional[str] = None
    teacher_public_key: Optional[str] = None
    created_at: Optional[float] = None

    def __post_init__(self):
        if self.created_at is None:
            self.created_at = time.time()

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "User":
        return cls(**data)


class UserManager:
    """用户注册、登录和权限管理。"""

    _instance = None
    _initialized = False

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if UserManager._initialized:
            return

        self.users_file = get_data_dir() / "users.json"
        self.users: Dict[str, User] = {}
        self._private_keys: Dict[str, str] = {}
        self.db = get_mysql_store()
        self.db.ensure_tables()

        if self.db.enabled and self._load_users_from_db():
            pass
        elif self._load_users_from_file():
            self._sync_users_to_db()
        else:
            self._create_default_users()

        self._ensure_admin_demo_account()
        self._ensure_student_teacher_links()

        UserManager._initialized = True
        print(f"[UserManager] 初始化完成，共 {len(self.users)} 个用户")

    def _load_users_from_file(self) -> bool:
        """从 users.json 加载用户。"""
        try:
            if not self.users_file.exists():
                return False

            with open(self.users_file, "r", encoding="utf-8") as f:
                data = json.load(f)

            self.users = {
                public_key: User.from_dict(user_data)
                for public_key, user_data in data.get("users", {}).items()
            }
            self._private_keys = data.get("demo_private_keys", {})

            print(f"[UserManager] 从文件加载了 {len(self.users)} 个用户")
            return True

        except Exception as e:
            print(f"[UserManager] 文件加载失败: {e}")
            return False

    def _load_users_from_db(self) -> bool:
        """从 MySQL 加载用户。"""
        try:
            user_rows, private_keys = self.db.load_users()
            if not user_rows:
                return False

            self.users = {
                public_key: User.from_dict(user_data)
                for public_key, user_data in user_rows.items()
            }
            self._private_keys = private_keys

            print(f"[UserManager] 从 MySQL 加载了 {len(self.users)} 个用户")
            self._save_users_to_file()
            return True

        except Exception as e:
            print(f"[UserManager] MySQL 加载失败: {e}")
            return False

    def _save_users_to_file(self) -> bool:
        """将用户保存到 users.json。"""
        try:
            self.users_file.parent.mkdir(parents=True, exist_ok=True)
            demo_private_keys = {} if self.db.enabled else self._private_keys

            data = {
                "metadata": {
                    "version": "1.0",
                    "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
                    "user_count": len(self.users),
                    "primary_store": "mysql" if self.db.enabled else "json",
                    "file_role": "backup_cache" if self.db.enabled else "primary_store",
                    "contains_demo_private_keys": not self.db.enabled
                },
                "users": {
                    public_key: user.to_dict()
                    for public_key, user in self.users.items()
                },
                "demo_private_keys": demo_private_keys
            }

            with open(self.users_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)

            return True

        except Exception as e:
            print(f"[UserManager] 文件保存失败: {e}")
            return False

    def _sync_users_to_db(self) -> None:
        """将当前内存中的用户同步到 MySQL。"""
        if not self.db.enabled:
            return

        for public_key, user in self.users.items():
            self.db.save_user(
                user.to_dict(),
                demo_private_key=self._private_keys.get(public_key)
            )

    def _save_users(self) -> bool:
        """同时保存到 JSON，并在可用时同步到 MySQL。"""
        self._sync_users_to_db()
        return self._save_users_to_file()

    def _get_teacher_users(self) -> List[User]:
        return sorted(
            [user for user in self.users.values() if user.role == "teacher"],
            key=lambda item: (item.name, item.created_at or 0)
        )

    def _replace_user_keypair(self, old_public_key: str) -> Optional[str]:
        user = self.users.get(old_public_key)
        if not user:
            return None

        private_key, public_key = generate_keys()
        replacement = User(
            name=user.name,
            role=user.role,
            public_key=public_key,
            student_id=user.student_id,
            teacher_public_key=user.teacher_public_key,
            created_at=user.created_at
        )

        self.users.pop(old_public_key, None)
        self._private_keys.pop(old_public_key, None)
        if self.db.enabled:
            self.db.delete_user(old_public_key)

        if user.role == "teacher":
            for current_user in self.users.values():
                if current_user.teacher_public_key == old_public_key:
                    current_user.teacher_public_key = public_key

        self.users[public_key] = replacement
        self._private_keys[public_key] = private_key
        self._save_users()
        return public_key

    def _ensure_admin_demo_account(self) -> None:
        admin_keys = [
            public_key
            for public_key, user in self.users.items()
            if user.role == "admin"
        ]
        if not admin_keys:
            self.register_user("系统管理员", "admin")
            return

        primary_admin_key = admin_keys[0]
        if primary_admin_key in self._private_keys:
            return

        new_public_key = self._replace_user_keypair(primary_admin_key)
        if new_public_key:
            print("[UserManager] 已为管理员重新生成演示私钥")

    def _ensure_student_teacher_links(self) -> None:
        default_teacher_public_key = self.get_default_teacher_public_key()
        if not default_teacher_public_key:
            return

        changed = False
        for user in self.users.values():
            if user.role == "student" and user.student_id and not user.teacher_public_key:
                user.teacher_public_key = default_teacher_public_key
                changed = True

        if changed:
            self._save_users()

    def _create_default_users(self) -> None:
        """创建默认演示用户。"""
        print("[UserManager] 创建默认用户...")

        self.register_user("系统管理员", "admin")
        success, _, teacher_public_key, _ = self.register_user("齐老师", "teacher")
        default_teacher_public_key = teacher_public_key if success else None
        self.register_user(
            "王同学",
            "student",
            student_id="20240000001",
            teacher_public_key=default_teacher_public_key
        )
        self.register_user(
            "李同学",
            "student",
            student_id="20240000002",
            teacher_public_key=default_teacher_public_key
        )

        self._save_users()
        print("[UserManager] 默认用户创建完成")

    def register_user(
        self,
        name: str,
        role: str,
        student_id: Optional[str] = None,
        teacher_public_key: Optional[str] = None
    ) -> Tuple[bool, str, Optional[str], Optional[str]]:
        """注册新用户。"""
        valid_roles = ["admin", "teacher", "student"]
        if role not in valid_roles:
            return False, f"无效角色，必须是: {valid_roles}", None, None

        normalized_name = (name or "").strip()
        if not normalized_name:
            return False, "姓名不能为空", None, None

        if role == "student":
            if not student_id:
                return False, "学生必须提供学号", None, None
            if len(student_id) != STUDENT_ID_LENGTH or not student_id.isdigit():
                return False, f"学号必须为 {STUDENT_ID_LENGTH} 位数字", None, None
            if any(existing.student_id == student_id for existing in self.users.values()):
                return False, "该学号已存在", None, None

            teacher_public_key = (teacher_public_key or "").strip() or self.get_default_teacher_public_key()
            if not teacher_public_key:
                teacher_users = self._get_teacher_users()
                if teacher_users:
                    return False, "请选择指导教师", None, None
                return False, "当前还没有可选的教师账号，请先注册教师", None, None

            teacher_user = self.get_user_by_public_key(teacher_public_key)
            if teacher_user is None or teacher_user.role != "teacher":
                return False, "指导教师不存在或角色不正确", None, None
        else:
            teacher_public_key = None

        private_key, public_key = generate_keys()
        user = User(
            name=normalized_name,
            role=role,
            public_key=public_key,
            student_id=student_id,
            teacher_public_key=teacher_public_key
        )

        self.users[public_key] = user
        self._private_keys[public_key] = private_key
        self._save_users()

        print(f"[UserManager] 注册用户: {normalized_name} ({role})")
        return True, "注册成功", public_key, private_key

    def _get_lab_system(self):
        from src.services.lab_system import get_lab_system

        return get_lab_system()

    def _get_user_related_stats(self, user: User) -> Dict[str, int]:
        lab = self._get_lab_system()
        stats = {
            "attendance_count": 0,
            "leave_count": 0,
            "research_count": 0,
            "shared_to_user_count": 0,
            "guided_students_count": 0
        }

        if user.role == "student" and user.student_id:
            stats["attendance_count"] = len(lab.get_student_attendance(user.student_id))
            stats["leave_count"] = len(lab.get_student_leave(user.student_id))
            stats["research_count"] = len([
                tx for tx in lab.get_research_records_with_status()
                if tx.get("data", {}).get("author") == user.name
            ])

        stats["shared_to_user_count"] = len(lab.get_shared_research_records_for_user(user.name))

        if user.role == "teacher":
            stats["guided_students_count"] = len(self.get_students_for_teacher(user.public_key))

        return stats

    def get_user_related_stats(self, public_key: str) -> Dict[str, int]:
        user = self.get_user_by_public_key(public_key)
        if user is None:
            return {
                "attendance_count": 0,
                "leave_count": 0,
                "research_count": 0,
                "shared_to_user_count": 0,
                "guided_students_count": 0
            }
        return self._get_user_related_stats(user)

    def _is_student_identity_locked(self, user: User) -> bool:
        stats = self._get_user_related_stats(user)
        return any([
            stats["attendance_count"] > 0,
            stats["leave_count"] > 0,
            stats["research_count"] > 0
        ])

    def _is_user_name_locked(self, user: User) -> bool:
        stats = self._get_user_related_stats(user)
        return any([
            stats["research_count"] > 0,
            stats["shared_to_user_count"] > 0
        ])

    def _validate_student_fields(
        self,
        *,
        student_id: Optional[str],
        teacher_public_key: Optional[str],
        ignore_public_key: str = ""
    ) -> Tuple[bool, str, Optional[str]]:
        if not student_id:
            return False, "学生必须提供学号", None
        if len(student_id) != STUDENT_ID_LENGTH or not student_id.isdigit():
            return False, f"学号必须为 {STUDENT_ID_LENGTH} 位数字", None
        if any(
            existing.student_id == student_id and existing.public_key != ignore_public_key
            for existing in self.users.values()
        ):
            return False, "该学号已存在", None

        resolved_teacher_public_key = (teacher_public_key or "").strip() or self.get_default_teacher_public_key()
        if not resolved_teacher_public_key:
            teacher_users = self._get_teacher_users()
            if teacher_users:
                return False, "请选择指导教师", None
            return False, "当前还没有可选的教师账号，请先注册教师", None

        teacher_user = self.get_user_by_public_key(resolved_teacher_public_key)
        if teacher_user is None or teacher_user.role != "teacher":
            return False, "指导教师不存在或角色不正确", None

        return True, "校验通过", resolved_teacher_public_key

    def update_user(
        self,
        public_key: str,
        *,
        name: str,
        role: str,
        student_id: Optional[str] = None,
        teacher_public_key: Optional[str] = None
    ) -> Tuple[bool, str]:
        user = self.get_user_by_public_key(public_key)
        if user is None:
            return False, "用户不存在"

        valid_roles = ["admin", "teacher", "student"]
        if role not in valid_roles:
            return False, f"无效角色，必须是: {valid_roles}"

        normalized_name = (name or "").strip()
        if not normalized_name:
            return False, "姓名不能为空"

        normalized_student_id = (student_id or "").strip() or None
        normalized_teacher_public_key = (teacher_public_key or "").strip() or None

        if normalized_name != user.name and self._is_user_name_locked(user):
            return False, "该用户已有科研或共享记录，暂不支持修改姓名"

        if user.role == "student":
            student_identity_locked = self._is_student_identity_locked(user)
            if role != "student" and student_identity_locked:
                return False, "该学生已有考勤、请假或科研记录，不能修改角色"
            if role == "student" and normalized_student_id != user.student_id and student_identity_locked:
                return False, "该学生已有考勤、请假或科研记录，不能修改学号"

        if user.role == "teacher":
            guided_students = self.get_students_for_teacher(user.public_key)
            if role != "teacher" and guided_students:
                return False, "该教师仍绑定指导学生，不能修改角色"

        admin_count = len(self.get_users_by_role("admin"))
        if user.role == "admin" and role != "admin" and admin_count <= 1:
            return False, "系统至少需要保留一名管理员"

        if role == "student":
            valid, msg, resolved_teacher_public_key = self._validate_student_fields(
                student_id=normalized_student_id,
                teacher_public_key=normalized_teacher_public_key,
                ignore_public_key=public_key
            )
            if not valid:
                return False, msg
            normalized_teacher_public_key = resolved_teacher_public_key
        else:
            normalized_student_id = None
            normalized_teacher_public_key = None

        user.name = normalized_name
        user.role = role
        user.student_id = normalized_student_id
        user.teacher_public_key = normalized_teacher_public_key
        self._save_users()

        print(f"[UserManager] 更新用户: {user.name} ({user.role})")
        return True, "用户信息已更新"

    def delete_user(self, public_key: str) -> Tuple[bool, str]:
        user = self.get_user_by_public_key(public_key)
        if user is None:
            return False, "用户不存在"

        stats = self._get_user_related_stats(user)
        if user.role == "admin" and len(self.get_users_by_role("admin")) <= 1:
            return False, "系统至少需要保留一名管理员"
        if user.role == "teacher" and stats["guided_students_count"] > 0:
            return False, "该教师仍绑定指导学生，不能删除"
        if any([
            stats["attendance_count"] > 0,
            stats["leave_count"] > 0,
            stats["research_count"] > 0,
            stats["shared_to_user_count"] > 0
        ]):
            return False, "该用户已有业务数据或共享记录，不能删除"

        self.users.pop(public_key, None)
        self._private_keys.pop(public_key, None)
        if self.db.enabled:
            self.db.delete_user(public_key)
        self._save_users_to_file()

        print(f"[UserManager] 删除用户: {user.name} ({user.role})")
        return True, "用户已删除"

    def login(self, private_key_hex: str) -> Tuple[bool, str, Optional[User]]:
        """使用私钥登录。"""
        try:
            from ecdsa import SECP256k1, SigningKey

            private_key_bytes = bytes.fromhex(private_key_hex)
            sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
            public_key_hex = sk.get_verifying_key().to_string().hex()

            if public_key_hex not in self.users:
                return False, "用户不存在，请先注册", None

            user = self.users[public_key_hex]
            print(f"[UserManager] 用户登录: {user.name} ({user.role})")
            return True, f"欢迎回来，{user.name}！", user

        except Exception as e:
            return False, f"登录失败：私钥格式错误 ({e})", None

    def get_user_by_public_key(self, public_key: str) -> Optional[User]:
        """通过公钥获取用户。"""
        return self.users.get(public_key)

    def get_users_by_role(self, role: str) -> List[User]:
        """获取指定角色的所有用户。"""
        return [
            user for user in sorted(
                self.users.values(),
                key=lambda item: (item.name, item.created_at or 0)
            )
            if user.role == role
        ]

    def get_all_users(self) -> List[User]:
        """获取所有用户。"""
        return sorted(
            self.users.values(),
            key=lambda item: (item.role, item.name, item.created_at or 0)
        )

    def get_default_teacher_public_key(self) -> Optional[str]:
        teachers = self._get_teacher_users()
        if len(teachers) == 1:
            return teachers[0].public_key
        return None

    def get_students_for_teacher(self, teacher_public_key: str) -> List[User]:
        if not teacher_public_key:
            return []
        return [
            user for user in self.get_users_by_role("student")
            if user.teacher_public_key == teacher_public_key
        ]

    def get_student_by_student_id(self, student_id: str) -> Optional[User]:
        if not student_id:
            return None
        for user in self.users.values():
            if user.role == "student" and user.student_id == student_id:
                return user
        return None

    def get_student_by_name(self, name: str) -> Optional[User]:
        if not name:
            return None
        for user in self.users.values():
            if user.role == "student" and user.name == name:
                return user
        return None

    def is_teacher_assigned_to_student(
        self,
        teacher_public_key: str,
        *,
        student_id: str = "",
        student_name: str = ""
    ) -> bool:
        if not teacher_public_key:
            return False

        student = None
        if student_id:
            student = self.get_student_by_student_id(student_id)
        if student is None and student_name:
            student = self.get_student_by_name(student_name)
        if student is None:
            return False
        return student.teacher_public_key == teacher_public_key

    def get_demo_credentials(self) -> List[Dict[str, Any]]:
        """获取演示账号信息。"""
        credentials = []
        for public_key, user in self.users.items():
            if public_key in self._private_keys:
                credentials.append({
                    "name": user.name,
                    "role": user.role,
                    "student_id": user.student_id,
                    "public_key": public_key,
                    "private_key": self._private_keys[public_key]
                })
        return credentials

    def has_permission(self, user: User, action: str) -> bool:
        """检查用户权限。"""
        permissions = {
            "admin": ["view_all", "manage_users", "approve_research", "clock_in", "upload_research"],
            "teacher": ["view_students", "approve_research", "clock_in", "upload_research"],
            "student": ["clock_in", "upload_research", "view_own"]
        }
        return action in permissions.get(user.role, [])
