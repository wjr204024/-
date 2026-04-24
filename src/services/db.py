"""
MySQL 存储模块
==============

在不推翻现有 JSON/区块链逻辑的前提下，提供可选的 MySQL 持久化能力。
"""

import os
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from src.utils.env import load_local_env

MYSQL_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    public_key VARCHAR(255) NOT NULL UNIQUE,
    name VARCHAR(100) NOT NULL,
    role VARCHAR(20) NOT NULL,
    student_id VARCHAR(32) NULL UNIQUE,
    teacher_public_key VARCHAR(255) NULL,
    demo_private_key TEXT NULL,
    created_at DATETIME NOT NULL,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_role (role),
    INDEX idx_student_id (student_id),
    INDEX idx_teacher_public_key (teacher_public_key)
);

CREATE TABLE IF NOT EXISTS attendance_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    student_id VARCHAR(32) NOT NULL,
    action VARCHAR(20) NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    duration_seconds INT NULL,
    duration_readable VARCHAR(100) NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_attendance_tx (student_id, action, tx_timestamp),
    INDEX idx_attendance_student (student_id),
    INDEX idx_attendance_time (readable_time)
);

CREATE TABLE IF NOT EXISTS leave_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    leave_id VARCHAR(64) NOT NULL UNIQUE,
    student_id VARCHAR(32) NOT NULL,
    reason TEXT NOT NULL,
    start_time DATETIME NOT NULL,
    end_time DATETIME NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    approver VARCHAR(100) NULL,
    approver_id VARCHAR(64) NULL,
    approval_comment TEXT NULL,
    approval_time DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_leave_student (student_id),
    INDEX idx_leave_status (status),
    INDEX idx_leave_time (start_time, end_time)
);

CREATE TABLE IF NOT EXISTS research_records (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_hash VARCHAR(128) NOT NULL UNIQUE,
    author VARCHAR(100) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    file_size BIGINT NOT NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    status VARCHAR(20) NOT NULL DEFAULT 'PENDING',
    approver VARCHAR(100) NULL,
    approval_comment TEXT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_research_author (author),
    INDEX idx_research_status (status),
    INDEX idx_research_time (readable_time)
);

CREATE TABLE IF NOT EXISTS research_operation_logs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    log_id VARCHAR(64) NOT NULL UNIQUE,
    research_id VARCHAR(128) NOT NULL,
    file_hash VARCHAR(128) NOT NULL,
    file_name VARCHAR(255) NOT NULL,
    operation VARCHAR(32) NOT NULL,
    actor_name VARCHAR(100) NOT NULL,
    actor_role VARCHAR(20) NOT NULL,
    target_name VARCHAR(100) NULL,
    target_role VARCHAR(20) NULL,
    detail TEXT NULL,
    related_file_hash VARCHAR(128) NULL,
    readable_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_research_log_file (file_hash),
    INDEX idx_research_log_research (research_id),
    INDEX idx_research_log_actor (actor_name),
    INDEX idx_research_log_target (target_name),
    INDEX idx_research_log_time (tx_timestamp)
);

CREATE TABLE IF NOT EXISTS research_shares (
    id INT AUTO_INCREMENT PRIMARY KEY,
    file_hash VARCHAR(128) NOT NULL,
    research_id VARCHAR(128) NOT NULL,
    owner_name VARCHAR(100) NOT NULL,
    target_name VARCHAR(100) NOT NULL,
    target_role VARCHAR(20) NULL,
    detail TEXT NULL,
    shared_time DATETIME NOT NULL,
    tx_timestamp DOUBLE NOT NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uk_research_share (file_hash, target_name),
    INDEX idx_research_share_target (target_name),
    INDEX idx_research_share_owner (owner_name),
    INDEX idx_research_share_research (research_id),
    INDEX idx_research_share_time (tx_timestamp)
);
""".strip()


_mysql_store_instance: Optional["MySQLStore"] = None


def get_mysql_store() -> "MySQLStore":
    """获取全局唯一的 MySQLStore 实例。"""
    global _mysql_store_instance

    if _mysql_store_instance is None:
        _mysql_store_instance = MySQLStore()
    return _mysql_store_instance


class MySQLStore:
    """MySQL 可选存储层。"""

    TIME_FORMAT = "%Y-%m-%d %H:%M"

    def __init__(self):
        load_local_env()
        self.host = os.getenv("LABCHAIN_MYSQL_HOST", "127.0.0.1")
        self.port = int(os.getenv("LABCHAIN_MYSQL_PORT", "3306"))
        self.user = os.getenv("LABCHAIN_MYSQL_USER", "")
        self.password = os.getenv("LABCHAIN_MYSQL_PASSWORD", "")
        self.database = os.getenv("LABCHAIN_MYSQL_DATABASE", "")
        self.charset = os.getenv("LABCHAIN_MYSQL_CHARSET", "utf8mb4")
        self._connector = None
        self._schema_ready = False
        self.enabled = bool(self.user and self.database)

        if not self.enabled:
            print("[MySQLStore] 未配置 MySQL，继续使用本地 JSON/区块链文件")
            return

        try:
            import mysql.connector

            self._connector = mysql.connector
            print(f"[MySQLStore] 已启用 MySQL 存储: {self.host}:{self.port}/{self.database}")
        except Exception as e:
            self.enabled = False
            print(f"[MySQLStore] mysql-connector-python 不可用，已回退到本地存储: {e}")

    def get_schema_sql(self) -> str:
        """返回建表 SQL。"""
        return MYSQL_SCHEMA_SQL

    def _connect(self):
        """创建数据库连接。"""
        if not self.enabled or self._connector is None:
            return None

        return self._connector.connect(
            host=self.host,
            port=self.port,
            user=self.user,
            password=self.password,
            database=self.database,
            charset=self.charset,
            use_unicode=True,
            autocommit=False
        )

    def _parse_datetime(self, value: Any) -> Optional[datetime]:
        """将文本或 datetime 统一转为 datetime 对象。"""
        if value is None or value == "":
            return None
        if isinstance(value, datetime):
            return value

        text = str(value).strip()
        formats = [
            self.TIME_FORMAT,
            "%Y-%m-%d %H:%M",
            "%Y-%m-%d %H:%M:%S",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M"
        ]
        for fmt in formats:
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue
        return None

    def _format_datetime(self, value: Any) -> str:
        """将数据库中的时间统一格式化为字符串。"""
        dt = self._parse_datetime(value)
        if dt is None:
            return ""
        return dt.strftime(self.TIME_FORMAT)

    def _column_exists(self, cursor, table_name: str, column_name: str) -> bool:
        cursor.execute(f"SHOW COLUMNS FROM {table_name} LIKE %s", (column_name,))
        return cursor.fetchone() is not None

    def _index_exists(self, cursor, table_name: str, index_name: str) -> bool:
        cursor.execute(f"SHOW INDEX FROM {table_name} WHERE Key_name = %s", (index_name,))
        return cursor.fetchone() is not None

    def _execute(
        self,
        query: str,
        params: Optional[Tuple[Any, ...]] = None,
        *,
        fetch: bool = False,
        many: bool = False,
        many_params: Optional[List[Tuple[Any, ...]]] = None
    ):
        """执行 SQL 并在失败时优雅回退。"""
        if not self.enabled:
            return [] if fetch else False

        conn = None
        cursor = None
        try:
            conn = self._connect()
            if conn is None:
                return [] if fetch else False

            cursor = conn.cursor(dictionary=fetch)
            if many and many_params is not None:
                cursor.executemany(query, many_params)
            else:
                cursor.execute(query, params or ())

            rows = cursor.fetchall() if fetch else True
            conn.commit()
            return rows

        except Exception as e:
            print(f"[MySQLStore] SQL 执行失败: {e}")
            if conn is not None:
                conn.rollback()
            return [] if fetch else False

        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None:
                conn.close()

    def ensure_tables(self) -> bool:
        """确保 MySQL 表已创建。"""
        if not self.enabled:
            return False
        if self._schema_ready:
            return True

        conn = None
        cursor = None
        try:
            conn = self._connect()
            if conn is None:
                return False

            cursor = conn.cursor()
            for statement in MYSQL_SCHEMA_SQL.split(";"):
                sql = statement.strip()
                if sql:
                    cursor.execute(sql)
            if not self._column_exists(cursor, "users", "teacher_public_key"):
                cursor.execute("ALTER TABLE users ADD COLUMN teacher_public_key VARCHAR(255) NULL")
            if not self._index_exists(cursor, "users", "idx_teacher_public_key"):
                cursor.execute("ALTER TABLE users ADD INDEX idx_teacher_public_key (teacher_public_key)")
            conn.commit()
            self._schema_ready = True
            print("[MySQLStore] 数据表检查完成")
            return True

        except Exception as e:
            print(f"[MySQLStore] 建表失败: {e}")
            if conn is not None:
                conn.rollback()
            return False

        finally:
            if cursor is not None:
                cursor.close()
            if conn is not None:
                conn.close()

    # ==================== 用户 ====================

    def load_users(self) -> Tuple[Dict[str, Dict[str, Any]], Dict[str, str]]:
        """从 MySQL 加载用户与演示私钥。"""
        self.ensure_tables()
        rows = self._execute(
            """
            SELECT public_key, name, role, student_id, teacher_public_key, demo_private_key, created_at
            FROM users
            ORDER BY created_at ASC
            """,
            fetch=True
        )

        users: Dict[str, Dict[str, Any]] = {}
        private_keys: Dict[str, str] = {}
        for row in rows:
            public_key = row["public_key"]
            users[public_key] = {
                "name": row["name"],
                "role": row["role"],
                "public_key": public_key,
                "student_id": row["student_id"],
                "teacher_public_key": row.get("teacher_public_key"),
                "created_at": row["created_at"].timestamp() if row["created_at"] else None
            }
            if row.get("demo_private_key"):
                private_keys[public_key] = row["demo_private_key"]
        return users, private_keys

    def save_user(self, user: Dict[str, Any], demo_private_key: Optional[str] = None) -> bool:
        """写入或更新用户。"""
        self.ensure_tables()
        created_at = self._parse_datetime(user.get("created_at"))
        if created_at is None and user.get("created_at"):
            created_at = datetime.fromtimestamp(float(user["created_at"]))
        if created_at is None:
            created_at = datetime.now()

        return bool(self._execute(
            """
            INSERT INTO users (public_key, name, role, student_id, teacher_public_key, demo_private_key, created_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                name = VALUES(name),
                role = VALUES(role),
                student_id = VALUES(student_id),
                teacher_public_key = VALUES(teacher_public_key),
                demo_private_key = VALUES(demo_private_key)
            """,
            (
                user.get("public_key"),
                user.get("name"),
                user.get("role"),
                user.get("student_id"),
                user.get("teacher_public_key"),
                demo_private_key,
                created_at
            )
        ))

    # ==================== 考勤 ====================

    def delete_user(self, public_key: str) -> bool:
        self.ensure_tables()
        return bool(self._execute(
            "DELETE FROM users WHERE public_key = %s",
            (public_key,)
        ))

    def save_attendance(self, data: Dict[str, Any]) -> bool:
        """写入考勤记录。"""
        self.ensure_tables()
        return bool(self._execute(
            """
            INSERT INTO attendance_records
            (student_id, action, readable_time, tx_timestamp, duration_seconds, duration_readable)
            VALUES (%s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                readable_time = VALUES(readable_time),
                duration_seconds = VALUES(duration_seconds),
                duration_readable = VALUES(duration_readable)
            """,
            (
                data.get("student_id"),
                data.get("action"),
                self._parse_datetime(data.get("readable_time")),
                data.get("timestamp"),
                data.get("duration_seconds"),
                data.get("duration_readable")
            )
        ))

    def fetch_attendance_records(self, student_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """读取考勤记录。"""
        self.ensure_tables()
        query = """
            SELECT student_id, action, readable_time, tx_timestamp, duration_seconds, duration_readable
            FROM attendance_records
        """
        params: Tuple[Any, ...] = ()
        if student_id:
            query += " WHERE student_id = %s"
            params = (student_id,)
        query += " ORDER BY tx_timestamp ASC"

        rows = self._execute(query, params, fetch=True)
        return [
            {
                "sender": "MYSQL",
                "signature": "MYSQL_SYNC",
                "timestamp": row["tx_timestamp"],
                "data": {
                    "type": "ATTENDANCE",
                    "student_id": row["student_id"],
                    "action": row["action"],
                    "timestamp": row["tx_timestamp"],
                    "readable_time": self._format_datetime(row["readable_time"]),
                    "duration_seconds": row["duration_seconds"],
                    "duration_readable": row["duration_readable"]
                }
            }
            for row in rows
        ]

    def fetch_research_operation_logs(
        self,
        *,
        file_hash: str = "",
        research_id: str = ""
    ) -> List[Dict[str, Any]]:
        """璇诲彇绉戠爺鎿嶄綔鏃ュ織銆?"""
        self.ensure_tables()
        query = """
            SELECT log_id, research_id, file_hash, file_name, operation, actor_name, actor_role,
                   target_name, target_role, detail, related_file_hash, readable_time, tx_timestamp
            FROM research_operation_logs
            WHERE 1 = 1
        """
        params: List[Any] = []
        if file_hash:
            query += " AND file_hash = %s"
            params.append(file_hash)
        if research_id:
            query += " AND research_id = %s"
            params.append(research_id)
        query += " ORDER BY tx_timestamp DESC"

        rows = self._execute(query, tuple(params), fetch=True)
        return [
            {
                "sender": "MYSQL",
                "signature": "MYSQL_SYNC",
                "timestamp": row["tx_timestamp"],
                "data": {
                    "type": "RESEARCH_LOG",
                    "log_id": row["log_id"],
                    "research_id": row["research_id"],
                    "file_hash": row["file_hash"],
                    "file_name": row["file_name"],
                    "operation": row["operation"],
                    "actor_name": row["actor_name"],
                    "actor_role": row["actor_role"],
                    "target_name": row["target_name"] or "",
                    "target_role": row["target_role"] or "",
                    "detail": row["detail"] or "",
                    "related_file_hash": row["related_file_hash"] or "",
                    "timestamp": row["tx_timestamp"],
                    "readable_time": self._format_datetime(row["readable_time"])
                }
            }
            for row in rows
        ]

    def fetch_shared_research_hashes(self, target_name: str) -> List[str]:
        """鑾峰彇鍏变韩缁欑敤鎴风殑鏂囦欢鍝堝笇鍒楄〃銆?"""
        self.ensure_tables()
        rows = self._execute(
            """
            SELECT file_hash
            FROM research_shares
            WHERE target_name = %s
            ORDER BY tx_timestamp DESC
            """,
            (target_name,),
            fetch=True
        )
        return [row["file_hash"] for row in rows]

    def has_research_share(self, file_hash: str, target_name: str) -> bool:
        """妫€鏌ョ敤鎴锋槸鍚︿綔涓鸿鏂囦欢鐨勫叡浜璞°€?"""
        self.ensure_tables()
        rows = self._execute(
            """
            SELECT 1
            FROM research_shares
            WHERE file_hash = %s AND target_name = %s
            LIMIT 1
            """,
            (file_hash, target_name),
            fetch=True
        )
        return bool(rows)

    # ==================== 请假 ====================

    def save_leave(self, data: Dict[str, Any]) -> bool:
        """写入请假记录。"""
        self.ensure_tables()
        return bool(self._execute(
            """
            INSERT INTO leave_records
            (leave_id, student_id, reason, start_time, end_time, readable_time, tx_timestamp,
             status, approver, approver_id, approval_comment, approval_time)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                reason = VALUES(reason),
                start_time = VALUES(start_time),
                end_time = VALUES(end_time),
                readable_time = VALUES(readable_time),
                tx_timestamp = VALUES(tx_timestamp),
                status = VALUES(status),
                approver = VALUES(approver),
                approver_id = VALUES(approver_id)
            """,
            (
                data.get("leave_id"),
                data.get("student_id"),
                data.get("reason"),
                self._parse_datetime(data.get("start_time") or data.get("leave_date")),
                self._parse_datetime(data.get("end_time") or data.get("leave_date")),
                self._parse_datetime(data.get("readable_time")),
                data.get("timestamp"),
                data.get("status", "PENDING"),
                data.get("approver"),
                data.get("approver_id"),
                data.get("approval_comment"),
                self._parse_datetime(data.get("approval_time"))
            )
        ))

    def update_leave_approval(
        self,
        leave_id: str,
        status: str,
        approver: str,
        approver_id: str,
        comment: str,
        approval_time: str
    ) -> bool:
        """更新请假审批结果。"""
        self.ensure_tables()
        return bool(self._execute(
            """
            UPDATE leave_records
            SET status = %s,
                approver = %s,
                approver_id = %s,
                approval_comment = %s,
                approval_time = %s
            WHERE leave_id = %s
            """,
            (
                status,
                approver,
                approver_id,
                comment,
                self._parse_datetime(approval_time),
                leave_id
            )
        ))

    def fetch_leave_records(self, student_id: Optional[str] = None) -> List[Dict[str, Any]]:
        """读取请假记录。"""
        self.ensure_tables()
        query = """
            SELECT leave_id, student_id, reason, start_time, end_time, readable_time, tx_timestamp,
                   status, approver, approver_id, approval_comment, approval_time
            FROM leave_records
        """
        params: Tuple[Any, ...] = ()
        if student_id:
            query += " WHERE student_id = %s"
            params = (student_id,)
        query += " ORDER BY tx_timestamp ASC"

        rows = self._execute(query, params, fetch=True)
        return [
            {
                "sender": "MYSQL",
                "signature": "MYSQL_SYNC",
                "timestamp": row["tx_timestamp"],
                "data": {
                    "type": "LEAVE",
                    "leave_id": row["leave_id"],
                    "student_id": row["student_id"],
                    "reason": row["reason"],
                    "start_time": self._format_datetime(row["start_time"]),
                    "end_time": self._format_datetime(row["end_time"]),
                    "leave_date": self._format_datetime(row["start_time"]),
                    "timestamp": row["tx_timestamp"],
                    "readable_time": self._format_datetime(row["readable_time"]),
                    "status": row["status"] or "PENDING",
                    "approver": row["approver"] or "",
                    "approver_id": row["approver_id"] or "",
                    "approval_comment": row["approval_comment"] or "",
                    "approval_time": self._format_datetime(row["approval_time"])
                }
            }
            for row in rows
        ]

    # ==================== 科研记录 ====================

    def save_research(self, data: Dict[str, Any]) -> bool:
        """写入科研成果基本信息。"""
        self.ensure_tables()
        return bool(self._execute(
            """
            INSERT INTO research_records
            (file_hash, author, file_name, file_size, readable_time, tx_timestamp,
             status, approver, approval_comment)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                author = VALUES(author),
                file_name = VALUES(file_name),
                file_size = VALUES(file_size),
                readable_time = VALUES(readable_time),
                tx_timestamp = VALUES(tx_timestamp),
                status = VALUES(status),
                approver = VALUES(approver),
                approval_comment = VALUES(approval_comment)
            """,
            (
                data.get("file_hash"),
                data.get("author"),
                data.get("file_name"),
                data.get("file_size", 0),
                self._parse_datetime(data.get("readable_time")),
                data.get("timestamp"),
                data.get("status", "PENDING"),
                data.get("approver"),
                data.get("comment") or data.get("approval_comment")
            )
        ))

    def update_research_approval(
        self,
        file_hash: str,
        status: str,
        approver: str,
        comment: str
    ) -> bool:
        """更新科研成果审批结果。"""
        self.ensure_tables()
        return bool(self._execute(
            """
            UPDATE research_records
            SET status = %s,
                approver = %s,
                approval_comment = %s
            WHERE file_hash = %s
            """,
            (status, approver, comment, file_hash)
        ))

    def save_research_operation_log(self, data: Dict[str, Any]) -> bool:
        """鍐欏叆绉戠爺鎿嶄綔鏃ュ織锛屽苟鍦?SHARE 鏃跺悓姝ュ叡浜叧绯汇€?"""
        self.ensure_tables()
        log_saved = bool(self._execute(
            """
            INSERT INTO research_operation_logs
            (log_id, research_id, file_hash, file_name, operation, actor_name, actor_role,
             target_name, target_role, detail, related_file_hash, readable_time, tx_timestamp)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                research_id = VALUES(research_id),
                file_hash = VALUES(file_hash),
                file_name = VALUES(file_name),
                operation = VALUES(operation),
                actor_name = VALUES(actor_name),
                actor_role = VALUES(actor_role),
                target_name = VALUES(target_name),
                target_role = VALUES(target_role),
                detail = VALUES(detail),
                related_file_hash = VALUES(related_file_hash),
                readable_time = VALUES(readable_time),
                tx_timestamp = VALUES(tx_timestamp)
            """,
            (
                data.get("log_id"),
                data.get("research_id"),
                data.get("file_hash"),
                data.get("file_name"),
                data.get("operation"),
                data.get("actor_name"),
                data.get("actor_role"),
                data.get("target_name"),
                data.get("target_role"),
                data.get("detail"),
                data.get("related_file_hash"),
                self._parse_datetime(data.get("readable_time")),
                data.get("timestamp")
            )
        ))
        if not log_saved:
            return False

        if data.get("operation") != "SHARE":
            return True

        return bool(self._execute(
            """
            INSERT INTO research_shares
            (file_hash, research_id, owner_name, target_name, target_role, detail, shared_time, tx_timestamp)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            ON DUPLICATE KEY UPDATE
                research_id = VALUES(research_id),
                owner_name = VALUES(owner_name),
                target_role = VALUES(target_role),
                detail = VALUES(detail),
                shared_time = VALUES(shared_time),
                tx_timestamp = VALUES(tx_timestamp)
            """,
            (
                data.get("file_hash"),
                data.get("research_id"),
                data.get("actor_name"),
                data.get("target_name"),
                data.get("target_role"),
                data.get("detail"),
                self._parse_datetime(data.get("readable_time")),
                data.get("timestamp")
            )
        ))

    def fetch_research_records(self, author: Optional[str] = None) -> List[Dict[str, Any]]:
        """读取科研成果基本信息。"""
        self.ensure_tables()
        query = """
            SELECT file_hash, author, file_name, file_size, readable_time, tx_timestamp,
                   status, approver, approval_comment
            FROM research_records
        """
        params: Tuple[Any, ...] = ()
        if author:
            query += " WHERE author = %s"
            params = (author,)
        query += " ORDER BY tx_timestamp ASC"

        rows = self._execute(query, params, fetch=True)
        return [
            {
                "sender": "MYSQL",
                "signature": "MYSQL_SYNC",
                "timestamp": row["tx_timestamp"],
                "data": {
                    "type": "RESEARCH",
                    "author": row["author"],
                    "file_name": row["file_name"],
                    "file_hash": row["file_hash"],
                    "file_size": row["file_size"],
                    "timestamp": row["tx_timestamp"],
                    "readable_time": self._format_datetime(row["readable_time"]),
                    "status": row["status"] or "PENDING",
                    "approver": row["approver"] or "",
                    "comment": row["approval_comment"] or ""
                }
            }
            for row in rows
        ]

    def fetch_research_operation_logs(
        self,
        *,
        file_hash: str = "",
        research_id: str = ""
    ) -> List[Dict[str, Any]]:
        """璇诲彇绉戠爺鎿嶄綔鏃ュ織銆?"""
        self.ensure_tables()
        query = """
            SELECT log_id, research_id, file_hash, file_name, operation, actor_name, actor_role,
                   target_name, target_role, detail, related_file_hash, readable_time, tx_timestamp
            FROM research_operation_logs
            WHERE 1 = 1
        """
        params: List[Any] = []
        if file_hash:
            query += " AND file_hash = %s"
            params.append(file_hash)
        if research_id:
            query += " AND research_id = %s"
            params.append(research_id)
        query += " ORDER BY tx_timestamp DESC"

        rows = self._execute(query, tuple(params), fetch=True)
        return [
            {
                "sender": "MYSQL",
                "signature": "MYSQL_SYNC",
                "timestamp": row["tx_timestamp"],
                "data": {
                    "type": "RESEARCH_LOG",
                    "log_id": row["log_id"],
                    "research_id": row["research_id"],
                    "file_hash": row["file_hash"],
                    "file_name": row["file_name"],
                    "operation": row["operation"],
                    "actor_name": row["actor_name"],
                    "actor_role": row["actor_role"],
                    "target_name": row["target_name"] or "",
                    "target_role": row["target_role"] or "",
                    "detail": row["detail"] or "",
                    "related_file_hash": row["related_file_hash"] or "",
                    "timestamp": row["tx_timestamp"],
                    "readable_time": self._format_datetime(row["readable_time"])
                }
            }
            for row in rows
        ]

    def fetch_shared_research_hashes(self, target_name: str) -> List[str]:
        """鑾峰彇鍏变韩缁欑敤鎴风殑鏂囦欢鍝堝笇鍒楄〃銆?"""
        self.ensure_tables()
        rows = self._execute(
            """
            SELECT file_hash
            FROM research_shares
            WHERE target_name = %s
            ORDER BY tx_timestamp DESC
            """,
            (target_name,),
            fetch=True
        )
        return [row["file_hash"] for row in rows]

    def has_research_share(self, file_hash: str, target_name: str) -> bool:
        """妫€鏌ョ敤鎴锋槸鍚︿綔涓鸿鏂囦欢鐨勫叡浜璞°€?"""
        self.ensure_tables()
        rows = self._execute(
            """
            SELECT 1
            FROM research_shares
            WHERE file_hash = %s AND target_name = %s
            LIMIT 1
            """,
            (file_hash, target_name),
            fetch=True
        )
        return bool(rows)
