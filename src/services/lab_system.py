"""
实验室管理系统业务逻辑
====================

保留区块链与本地文件逻辑，同时将用户可查询的业务数据同步到 MySQL。
"""

import hashlib
import json
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.core.blockchain import Blockchain
from src.crypto.keys import sign_message
from src.services.db import get_mysql_store
from src.utils.paths import get_data_dir


_blockchain_instance: Optional[Blockchain] = None
_lab_system_instance: Optional["LabSystem"] = None


def get_blockchain() -> Blockchain:
    """获取全局唯一的 Blockchain 实例。"""
    global _blockchain_instance

    if _blockchain_instance is None:
        print("[Singleton] 首次初始化 Blockchain 实例...")
        _blockchain_instance = Blockchain()

    return _blockchain_instance


def get_lab_system() -> "LabSystem":
    """获取全局唯一的 LabSystem 实例。"""
    global _lab_system_instance

    if _lab_system_instance is None:
        print("[Singleton] 首次初始化 LabSystem 实例...")
        _lab_system_instance = LabSystem()

    return _lab_system_instance


class LabSystem:
    """实验室管理系统业务核心类。"""

    TX_TYPE_ATTENDANCE = "ATTENDANCE"
    TX_TYPE_ATTENDANCE_AUDIT = "ATTENDANCE_AUDIT"
    TX_TYPE_RESEARCH = "RESEARCH"
    TX_TYPE_RESEARCH_LOG = "RESEARCH_LOG"
    TX_TYPE_APPROVAL = "APPROVAL"
    TX_TYPE_LEAVE = "LEAVE"
    TX_TYPE_LEAVE_APPROVAL = "LEAVE_APPROVAL"
    TX_TYPE_SYSTEM = "SYSTEM"
    TIME_FORMAT = "%Y-%m-%d %H:%M"
    DISPLAY_TIME_FORMAT = "%Y年%m月%d日 %H:%M"

    _instance = None
    _initialized = False

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super().__new__(cls)
        return cls._instance

    def __init__(self):
        if LabSystem._initialized:
            return

        self.blockchain = get_blockchain()
        self.db = get_mysql_store()
        self.db.ensure_tables()

        self.uploads_dir = get_data_dir() / "uploads"
        self.uploads_dir.mkdir(parents=True, exist_ok=True)
        self.pending_research_file = get_data_dir() / "pending_research.json"

        self._db_synced = False
        self.sync_blockchain_to_db()

        LabSystem._initialized = True

        print("[LabSystem] 系统初始化完成")
        print(f"  - 区块链长度: {self.blockchain.get_chain_length()} 个区块")
        print(f"  - 上传目录: {self.uploads_dir}")

    # ==================== 辅助方法 ====================

    def _get_user_manager(self):
        from src.services.auth import UserManager

        return UserManager()

    def teacher_can_access_student(
        self,
        teacher_public_key: str,
        *,
        student_id: str = "",
        student_name: str = ""
    ) -> bool:
        return self._get_user_manager().is_teacher_assigned_to_student(
            teacher_public_key,
            student_id=student_id,
            student_name=student_name
        )

    def _get_public_key_from_private(self, private_key_hex: str) -> str:
        """从私钥推导公钥。"""
        from ecdsa import SECP256k1, SigningKey

        private_key_bytes = bytes.fromhex(private_key_hex)
        sk = SigningKey.from_string(private_key_bytes, curve=SECP256k1)
        return sk.get_verifying_key().to_string().hex()

    def _sign_and_submit(
        self,
        private_key_hex: str,
        tx_data: Dict[str, Any]
    ) -> bool:
        """签名并提交交易。"""
        public_key_hex, tx_signature = self._build_signed_transaction(
            private_key_hex,
            tx_data
        )
        return self._submit_signed_transaction(public_key_hex, tx_data, tx_signature)

    def _build_signed_transaction(
        self,
        private_key_hex: str,
        tx_data: Dict[str, Any]
    ) -> Tuple[str, str]:
        """生成可延迟提交的签名交易。"""
        public_key_hex = self._get_public_key_from_private(private_key_hex)
        tx_message = json.dumps(tx_data, sort_keys=True, ensure_ascii=False)
        tx_signature = sign_message(private_key_hex, tx_message)
        return public_key_hex, tx_signature

    def _submit_signed_transaction(
        self,
        sender_pubkey: str,
        tx_data: Dict[str, Any],
        signature: str
    ) -> bool:
        """提交已签名交易。"""
        return self.blockchain.add_transaction(
            sender_pubkey=sender_pubkey,
            data=tx_data,
            signature=signature
        )

    def format_datetime(self, timestamp: Optional[float] = None) -> str:
        """统一格式化时间。"""
        if timestamp is None:
            timestamp = time.time()
        return time.strftime(self.TIME_FORMAT, time.localtime(timestamp))

    def format_datetime_display(self, value: Any) -> str:
        """将内部时间统一转为中文展示格式。"""
        if value in (None, ""):
            return ""
        if isinstance(value, (int, float)):
            dt = datetime.fromtimestamp(value)
        else:
            normalized = self.normalize_datetime_text(str(value))
            dt = datetime.strptime(normalized, self.TIME_FORMAT)
        return dt.strftime(self.DISPLAY_TIME_FORMAT)

    def normalize_datetime_text(self, value: str) -> str:
        """兼容 datetime-local 和已有时间格式。"""
        text = str(value or "").strip()
        if not text:
            return ""

        formats = [
            self.TIME_FORMAT,
            "%Y-%m-%d %H:%M",
            "%Y-%m-%dT%H:%M:%S",
            "%Y-%m-%dT%H:%M",
            "%Y-%m-%d"
        ]
        for fmt in formats:
            try:
                return datetime.strptime(text, fmt).strftime(self.TIME_FORMAT)
            except ValueError:
                continue

        raise ValueError("时间格式错误，请使用 2026年03月26日 14:30 对应的时间")

    def _copy_transaction_with_data(
        self,
        tx: Dict[str, Any],
        data: Dict[str, Any]
    ) -> Dict[str, Any]:
        result = dict(tx)
        result["data"] = data
        return result

    def _normalize_file_name(self, file_name: str) -> str:
        safe_name = Path(str(file_name or "").strip()).name
        return safe_name or "unnamed.bin"

    def _build_storage_name(
        self,
        timestamp: float,
        file_hash: str,
        file_name: str
    ) -> str:
        safe_name = self._normalize_file_name(file_name)
        return f"{int(timestamp * 1000)}_{file_hash[:12]}_{safe_name}"

    def _resolve_storage_name(self, data: Dict[str, Any]) -> str:
        storage_name = str(data.get("storage_name", "")).strip()
        if storage_name:
            return storage_name

        safe_name = self._normalize_file_name(data.get("file_name", ""))
        timestamp = int(float(data.get("timestamp", 0) or 0))
        return f"{timestamp}_{safe_name}"

    def _make_research_log_id(
        self,
        research_id: str,
        file_hash: str,
        operation: str,
        actor_name: str,
        timestamp: float
    ) -> str:
        raw = "|".join([
            research_id,
            file_hash,
            operation,
            actor_name,
            str(timestamp)
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _build_leave_id(self, leave_data: Dict[str, Any]) -> str:
        """兼容旧数据，没有 leave_id 时生成稳定标识。"""
        leave_id = leave_data.get("leave_id")
        if leave_id:
            return leave_id

        raw = "|".join([
            str(leave_data.get("student_id", "")),
            str(leave_data.get("start_time") or leave_data.get("leave_date", "")),
            str(leave_data.get("end_time") or leave_data.get("leave_date", "")),
            str(leave_data.get("reason", "")),
            str(leave_data.get("timestamp") or leave_data.get("readable_time", ""))
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _make_attendance_record_id(self, attendance_data: Dict[str, Any]) -> str:
        """为考勤记录生成稳定标识。"""
        record_id = str(attendance_data.get("record_id", "")).strip()
        if record_id:
            return record_id

        raw = "|".join([
            str(attendance_data.get("student_id", "")),
            str(attendance_data.get("action", "")),
            str(attendance_data.get("timestamp", "")),
            str(attendance_data.get("readable_time", ""))
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _make_attendance_audit_id(
        self,
        *,
        operation: str,
        student_id: str,
        actor_name: str,
        timestamp: float,
        record_id: str = ""
    ) -> str:
        raw = "|".join([
            operation,
            student_id,
            actor_name,
            record_id,
            str(timestamp)
        ])
        return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]

    def _format_duration_readable(self, duration_seconds: int) -> str:
        """将秒数格式化为可读时长。"""
        duration_seconds = max(0, int(duration_seconds or 0))
        hours = duration_seconds // 3600
        minutes = (duration_seconds % 3600) // 60
        seconds = duration_seconds % 60
        if hours > 0:
            return f"{hours}小时{minutes}分钟"
        if minutes > 0:
            return f"{minutes}分钟{seconds}秒"
        return f"{seconds}秒"

    def _build_attendance_audit_data(
        self,
        *,
        operation: str,
        student_id: str,
        actor_name: str,
        actor_role: str,
        timestamp: Optional[float] = None,
        record_id: str = "",
        detail: str = "",
        original_data: Optional[Dict[str, Any]] = None,
        new_data: Optional[Dict[str, Any]] = None,
        export_count: int = 0,
        filters: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        event_ts = timestamp or time.time()
        original_data = original_data or {}
        new_data = new_data or {}
        return {
            "type": self.TX_TYPE_ATTENDANCE_AUDIT,
            "log_id": self._make_attendance_audit_id(
                operation=operation,
                student_id=student_id,
                actor_name=actor_name,
                timestamp=event_ts,
                record_id=record_id
            ),
            "operation": operation,
            "student_id": student_id,
            "record_id": record_id,
            "actor_name": actor_name,
            "actor_role": actor_role,
            "detail": detail,
            "original_action": original_data.get("action", ""),
            "original_timestamp": original_data.get("timestamp", 0),
            "original_readable_time": original_data.get("readable_time", ""),
            "new_action": new_data.get("action", ""),
            "new_timestamp": new_data.get("timestamp", 0),
            "new_readable_time": new_data.get("readable_time", ""),
            "export_count": export_count,
            "filters": filters or {},
            "timestamp": event_ts,
            "readable_time": self.format_datetime(event_ts)
        }

    def _record_attendance_audit(
        self,
        *,
        operation: str,
        student_id: str,
        actor_name: str,
        actor_role: str,
        private_key_hex: str,
        record_id: str = "",
        detail: str = "",
        original_data: Optional[Dict[str, Any]] = None,
        new_data: Optional[Dict[str, Any]] = None,
        export_count: int = 0,
        filters: Optional[Dict[str, Any]] = None
    ) -> bool:
        tx_data = self._build_attendance_audit_data(
            operation=operation,
            student_id=student_id,
            actor_name=actor_name,
            actor_role=actor_role,
            record_id=record_id,
            detail=detail,
            original_data=original_data,
            new_data=new_data,
            export_count=export_count,
            filters=filters
        )
        return self._sign_and_submit(private_key_hex, tx_data)

    def _get_latest_attendance_modify_map(self) -> Dict[str, Dict[str, Any]]:
        """获取考勤记录的最新修正结果。"""
        latest_map: Dict[str, Dict[str, Any]] = {}
        logs = sorted(
            self.get_transactions_by_type(self.TX_TYPE_ATTENDANCE_AUDIT),
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )
        for tx in logs:
            data = tx.get("data", {})
            if data.get("operation") != "MODIFY":
                continue
            record_id = data.get("record_id", "")
            if record_id:
                latest_map[record_id] = data
        return latest_map

    def _build_attendance_records_with_status(self) -> List[Dict[str, Any]]:
        """构建应用修正后的考勤记录列表。"""
        modify_map = self._get_latest_attendance_modify_map()
        base_records = sorted(
            self.get_transactions_by_type(self.TX_TYPE_ATTENDANCE),
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )

        normalized_records: List[Dict[str, Any]] = []
        for tx in base_records:
            data = dict(tx.get("data", {}))
            record_id = self._make_attendance_record_id(data)
            data["record_id"] = record_id
            data["original_action"] = data.get("action", "")
            data["original_timestamp"] = data.get("timestamp", 0)
            data["original_readable_time"] = data.get("readable_time", "")
            data["is_modified"] = False
            data["modified_by"] = ""
            data["modified_time"] = ""
            data["modify_comment"] = ""

            latest_modify = modify_map.get(record_id)
            if latest_modify:
                data["action"] = latest_modify.get("new_action") or data.get("action", "")
                data["timestamp"] = latest_modify.get("new_timestamp") or data.get("timestamp", 0)
                data["readable_time"] = latest_modify.get("new_readable_time") or data.get("readable_time", "")
                data["is_modified"] = True
                data["modified_by"] = latest_modify.get("actor_name", "")
                data["modified_time"] = latest_modify.get("readable_time", "")
                data["modify_comment"] = latest_modify.get("detail", "")

            data["duration_seconds"] = None
            data["duration_readable"] = ""
            normalized_records.append(self._copy_transaction_with_data(tx, data))

        normalized_records.sort(
            key=lambda tx: (
                tx.get("data", {}).get("student_id", ""),
                tx.get("data", {}).get("timestamp", 0)
            )
        )

        open_checkins: Dict[str, Dict[str, Any]] = {}
        for tx in normalized_records:
            data = tx.get("data", {})
            student_id = data.get("student_id", "")
            action = data.get("action", "")
            if action == "CHECK_IN":
                open_checkins[student_id] = data
                continue

            if action != "CHECK_OUT":
                continue

            checkin = open_checkins.get(student_id)
            if not checkin:
                continue

            duration_seconds = max(
                0,
                int(float(data.get("timestamp", 0) or 0) - float(checkin.get("timestamp", 0) or 0))
            )
            data["duration_seconds"] = duration_seconds
            data["duration_readable"] = self._format_duration_readable(duration_seconds)
            open_checkins.pop(student_id, None)

        return normalized_records

    def _get_latest_unfinished_checkin(
        self,
        student_id: str
    ) -> Optional[Dict[str, Any]]:
        """获取最近一次未完成签退的签到记录。"""
        records = sorted(
            self.get_student_attendance(student_id),
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )
        pending_checkin = None
        for tx in records:
            action = tx.get("data", {}).get("action")
            if action == "CHECK_IN":
                pending_checkin = tx.get("data", {})
            elif action == "CHECK_OUT":
                pending_checkin = None
        return pending_checkin

    def _get_latest_approval_map(
        self,
        approval_type: str,
        key_name: str
    ) -> Dict[str, Dict[str, Any]]:
        """从区块链审批记录中提取最新状态。"""
        latest_map: Dict[str, Dict[str, Any]] = {}
        approvals = sorted(
            self.get_transactions_by_type(approval_type),
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )
        for tx in approvals:
            data = tx.get("data", {})
            key = data.get(key_name)
            if key:
                latest_map[key] = data
        return latest_map

    def _get_blockchain_research_records_with_status(self) -> List[Dict[str, Any]]:
        """从区块链构造带审批状态的科研记录。"""
        approval_map = self._get_latest_approval_map(
            self.TX_TYPE_APPROVAL,
            "target_file_hash"
        )
        records = []
        version_map: Dict[str, int] = {}
        ordered_records = sorted(
            self.get_transactions_by_type(self.TX_TYPE_RESEARCH),
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )
        for tx in ordered_records:
            data = dict(tx.get("data", {}))
            research_id = data.get("research_id") or data.get("file_hash", "")
            version = int(data.get("version") or (version_map.get(research_id, 0) + 1))
            version_map[research_id] = max(version_map.get(research_id, 0), version)

            data["research_id"] = research_id
            data["version"] = version
            data["parent_file_hash"] = data.get("parent_file_hash", "")
            data["storage_name"] = self._resolve_storage_name(data)
            data["operation_source"] = data.get("operation_source", "UPLOAD")
            latest = approval_map.get(data.get("file_hash", ""), {})
            data["status"] = latest.get("status", data.get("status", "PENDING"))
            data["approver"] = latest.get("approver", "")
            data["comment"] = latest.get("comment", "")
            data["approval_time"] = latest.get("readable_time", "")
            data["is_on_chain"] = True
            records.append(self._copy_transaction_with_data(tx, data))
        return records

    def _build_research_log_data(
        self,
        *,
        operation: str,
        file_hash: str,
        research_id: str,
        file_name: str,
        actor_name: str,
        actor_role: str,
        timestamp: Optional[float] = None,
        target_name: str = "",
        target_role: str = "",
        detail: str = "",
        related_file_hash: str = ""
    ) -> Dict[str, Any]:
        event_ts = timestamp or time.time()
        return {
            "type": self.TX_TYPE_RESEARCH_LOG,
            "log_id": self._make_research_log_id(
                research_id=research_id,
                file_hash=file_hash,
                operation=operation,
                actor_name=actor_name,
                timestamp=event_ts
            ),
            "research_id": research_id,
            "file_hash": file_hash,
            "file_name": self._normalize_file_name(file_name),
            "operation": operation,
            "actor_name": actor_name,
            "actor_role": actor_role,
            "target_name": target_name,
            "target_role": target_role,
            "detail": detail,
            "related_file_hash": related_file_hash,
            "timestamp": event_ts,
            "readable_time": self.format_datetime(event_ts)
        }

    def _record_research_log(
        self,
        *,
        operation: str,
        file_hash: str,
        research_id: str,
        file_name: str,
        actor_name: str,
        actor_role: str,
        private_key_hex: str,
        target_name: str = "",
        target_role: str = "",
        detail: str = "",
        related_file_hash: str = "",
        timestamp: Optional[float] = None
    ) -> bool:
        tx_data = self._build_research_log_data(
            operation=operation,
            file_hash=file_hash,
            research_id=research_id,
            file_name=file_name,
            actor_name=actor_name,
            actor_role=actor_role,
            timestamp=timestamp,
            target_name=target_name,
            target_role=target_role,
            detail=detail,
            related_file_hash=related_file_hash
        )
        return self._sign_and_submit(private_key_hex, tx_data)

    def _resolve_research_file_path(self, record_data: Dict[str, Any]) -> Path:
        return self.uploads_dir / self._resolve_storage_name(record_data)

    def _extract_research_tx_data(self, record_data: Dict[str, Any]) -> Dict[str, Any]:
        """提取科研成果上链所需的原始负载。"""
        return {
            "type": self.TX_TYPE_RESEARCH,
            "research_id": record_data.get("research_id") or record_data.get("file_hash", ""),
            "version": int(record_data.get("version", 1) or 1),
            "parent_file_hash": record_data.get("parent_file_hash", ""),
            "operation_source": record_data.get("operation_source", "UPLOAD"),
            "author": record_data.get("author", ""),
            "file_name": self._normalize_file_name(record_data.get("file_name", "")),
            "storage_name": self._resolve_storage_name(record_data),
            "file_hash": record_data.get("file_hash", ""),
            "file_size": int(record_data.get("file_size", 0) or 0),
            "timestamp": float(record_data.get("timestamp", 0) or 0),
            "readable_time": record_data.get("readable_time", ""),
            "status": "PENDING"
        }

    def _normalize_pending_research_record(self, record_data: Dict[str, Any]) -> Dict[str, Any]:
        """统一待审核科研成果的本地结构。"""
        normalized = dict(record_data or {})
        tx_data = self._extract_research_tx_data(
            normalized.get("signed_tx_data") or normalized
        )
        normalized.update(tx_data)
        normalized["readable_time"] = normalized.get("readable_time") or self.format_datetime(
            tx_data.get("timestamp")
        )
        normalized["status"] = normalized.get("status", "PENDING")
        normalized["approver"] = normalized.get("approver", "")
        normalized["comment"] = normalized.get("comment", "")
        normalized["approval_time"] = normalized.get("approval_time", "")
        normalized["is_on_chain"] = False
        normalized["sender_pubkey"] = normalized.get("sender_pubkey", "")
        normalized["signature"] = normalized.get("signature", "")
        normalized["signed_tx_data"] = tx_data
        return normalized

    def _load_pending_research_records(self) -> List[Dict[str, Any]]:
        """读取本地待审核科研成果。"""
        if not self.pending_research_file.exists():
            return []

        try:
            payload = json.loads(self.pending_research_file.read_text(encoding="utf-8"))
        except Exception as e:
            print(f"[LabSystem] 读取待审核科研成果失败: {e}")
            return []

        raw_records = payload.get("records", payload if isinstance(payload, list) else [])
        if not isinstance(raw_records, list):
            return []

        records = []
        for item in raw_records:
            if isinstance(item, dict):
                records.append(self._normalize_pending_research_record(item))
        return records

    def _save_pending_research_records(self, records: List[Dict[str, Any]]) -> None:
        """保存本地待审核科研成果。"""
        self.pending_research_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "updated_at": self.format_datetime(),
            "records": records
        }
        self.pending_research_file.write_text(
            json.dumps(payload, ensure_ascii=False, indent=2),
            encoding="utf-8"
        )

    def _get_pending_research_record(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """按文件哈希获取待审核科研成果。"""
        for record in self._load_pending_research_records():
            if record.get("file_hash") == file_hash:
                return record
        return None

    def _upsert_pending_research_record(self, record_data: Dict[str, Any]) -> Dict[str, Any]:
        """新增或更新待审核科研成果。"""
        normalized = self._normalize_pending_research_record(record_data)
        records = self._load_pending_research_records()
        updated = False
        for index, existing in enumerate(records):
            if existing.get("file_hash") == normalized.get("file_hash"):
                records[index] = normalized
                updated = True
                break
        if not updated:
            records.append(normalized)
        self._save_pending_research_records(records)
        return normalized

    def _remove_pending_research_record(self, file_hash: str) -> None:
        """删除已处理的待审核科研成果。"""
        records = [
            record for record in self._load_pending_research_records()
            if record.get("file_hash") != file_hash
        ]
        self._save_pending_research_records(records)

    def _build_pending_research_entry(self, record_data: Dict[str, Any]) -> Dict[str, Any]:
        """构造与链上记录兼容的本地待审核结果。"""
        normalized = self._normalize_pending_research_record(record_data)
        return {
            "sender": normalized.get("sender_pubkey", "LOCAL_PENDING"),
            "signature": normalized.get("signature", "LOCAL_PENDING"),
            "timestamp": normalized.get("timestamp", 0),
            "data": normalized
        }

    def _get_explicit_research_operation_logs(
        self,
        *,
        file_hash: str = "",
        research_id: str = ""
    ) -> List[Dict[str, Any]]:
        if self.db.enabled:
            logs = self.db.fetch_research_operation_logs(
                file_hash=file_hash,
                research_id=research_id
            )
            if logs:
                return logs

        return [
            tx for tx in self.get_transactions_by_type(self.TX_TYPE_RESEARCH_LOG)
            if (not file_hash or tx.get("data", {}).get("file_hash") == file_hash)
            and (not research_id or tx.get("data", {}).get("research_id") == research_id)
        ]

    def _get_blockchain_leave_records_with_status(self) -> List[Dict[str, Any]]:
        """从区块链构造带审批状态的请假记录。"""
        approval_map = self._get_latest_approval_map(
            self.TX_TYPE_LEAVE_APPROVAL,
            "leave_id"
        )
        records = []
        for tx in self.get_transactions_by_type(self.TX_TYPE_LEAVE):
            data = dict(tx.get("data", {}))
            leave_id = self._build_leave_id(data)
            latest = approval_map.get(leave_id, {})

            data["leave_id"] = leave_id
            data["start_time"] = self.normalize_datetime_text(
                data.get("start_time") or data.get("leave_date", "")
            )
            data["end_time"] = self.normalize_datetime_text(
                data.get("end_time") or data.get("leave_date", "")
            )
            data["leave_date"] = data["start_time"]
            data["status"] = latest.get("status", data.get("status", "PENDING"))
            data["approver"] = latest.get("approver", "")
            data["approver_id"] = latest.get("approver_id", "")
            data["approval_comment"] = latest.get("comment", "")
            data["approval_time"] = latest.get("readable_time", "")

            records.append(self._copy_transaction_with_data(tx, data))
        return records

    def sync_blockchain_to_db(self) -> None:
        """将区块链里可查询的业务数据同步到 MySQL。"""
        if not self.db.enabled or self._db_synced:
            return

        try:
            for tx in self.get_all_transactions():
                data = tx.get("data", {})
                tx_type = data.get("type")

                if tx_type == self.TX_TYPE_ATTENDANCE:
                    self.db.save_attendance(data)
                elif tx_type == self.TX_TYPE_LEAVE:
                    leave_data = dict(data)
                    leave_data["leave_id"] = self._build_leave_id(leave_data)
                    leave_data["start_time"] = self.normalize_datetime_text(
                        leave_data.get("start_time") or leave_data.get("leave_date", "")
                    )
                    leave_data["end_time"] = self.normalize_datetime_text(
                        leave_data.get("end_time") or leave_data.get("leave_date", "")
                    )
                    self.db.save_leave(leave_data)
                elif tx_type == self.TX_TYPE_LEAVE_APPROVAL:
                    self.db.update_leave_approval(
                        leave_id=data.get("leave_id", ""),
                        status=data.get("status", "PENDING"),
                        approver=data.get("approver", ""),
                        approver_id=data.get("approver_id", ""),
                        comment=data.get("comment", ""),
                        approval_time=data.get("readable_time", "")
                    )
                elif tx_type == self.TX_TYPE_RESEARCH:
                    self.db.save_research(data)
                elif tx_type == self.TX_TYPE_APPROVAL:
                    self.db.update_research_approval(
                        file_hash=data.get("target_file_hash", ""),
                        status=data.get("status", "PENDING"),
                        approver=data.get("approver", ""),
                        comment=data.get("comment", "")
                    )
                elif tx_type == self.TX_TYPE_RESEARCH_LOG:
                    self.db.save_research_operation_log(data)

            self._db_synced = True
            print("[LabSystem] 区块链数据已同步到 MySQL")

        except Exception as e:
            print(f"[LabSystem] 区块链同步 MySQL 失败: {e}")

    def _refresh_db_sync(self) -> None:
        """每次写入后允许再次同步。"""
        if self.db.enabled:
            self._db_synced = False
            self.sync_blockchain_to_db()

    # ==================== 功能 A: 考勤打卡 ====================

    def get_student_attendance_state(self, student_id: str) -> Dict[str, Any]:
        """汇总学生当前签到状态。"""
        records = self.get_student_attendance(student_id)
        checkin_count = sum(
            1 for tx in records
            if tx.get("data", {}).get("action") == "CHECK_IN"
        )
        checkout_count = sum(
            1 for tx in records
            if tx.get("data", {}).get("action") == "CHECK_OUT"
        )
        open_checkin = self._get_latest_unfinished_checkin(student_id)
        has_open_session = open_checkin is not None

        return {
            "checkin_count": checkin_count,
            "checkout_count": checkout_count,
            "completed_count": checkout_count,
            "has_open_session": has_open_session,
            "can_check_in": not has_open_session,
            "can_check_out": has_open_session,
            "current_label": "待签退" if has_open_session else "可签到",
            "message": "请先签退" if has_open_session else "当前可以签到",
            "open_checkin": open_checkin
        }

    def clock_in(
        self,
        student_id: str,
        private_key_hex: str,
        actor_role: str = "student"
    ) -> Tuple[bool, str]:
        """学生签到。"""
        try:
            attendance_state = self.get_student_attendance_state(student_id)
            if attendance_state["has_open_session"]:
                return False, "签到失败：请先签退，当前仍有未完成的签到记录"

            timestamp = time.time()
            readable_time = self.format_datetime(timestamp)
            tx_data = {
                "type": self.TX_TYPE_ATTENDANCE,
                "student_id": student_id,
                "timestamp": timestamp,
                "readable_time": readable_time,
                "action": "CHECK_IN"
            }

            success = self._sign_and_submit(private_key_hex, tx_data)
            if not success:
                return False, "签到失败：签名验证未通过"

            self.db.save_attendance(tx_data)
            self._refresh_db_sync()
            print(f"[LabSystem] 签到成功 - 学号: {student_id}, 时间: {readable_time}")
            return True, f"签到成功！时间：{self.format_datetime_display(readable_time)}"

        except Exception as e:
            error_msg = f"签到失败：{str(e)}"
            print(f"[LabSystem] {error_msg}")
            return False, error_msg

    def clock_out(
        self,
        student_id: str,
        private_key_hex: str
    ) -> Tuple[bool, str]:
        """学生签退。"""
        try:
            attendance_state = self.get_student_attendance_state(student_id)
            if not attendance_state["has_open_session"]:
                if attendance_state["checkin_count"] == 0:
                    return False, "签退失败：尚未签到，请先签到"
                return False, "签退失败：当前没有未签退的签到记录，请先签到"

            last_checkin = attendance_state["open_checkin"] or {}
            last_checkin_ts = last_checkin.get("timestamp", 0)
            now_ts = time.time()
            duration_seconds = max(0, int(now_ts - last_checkin_ts))

            hours = duration_seconds // 3600
            minutes = (duration_seconds % 3600) // 60
            seconds = duration_seconds % 60
            if hours > 0:
                duration_str = f"{hours}小时{minutes}分钟"
            elif minutes > 0:
                duration_str = f"{minutes}分钟{seconds}秒"
            else:
                duration_str = f"{seconds}秒"

            readable_time = self.format_datetime(now_ts)
            tx_data = {
                "type": self.TX_TYPE_ATTENDANCE,
                "student_id": student_id,
                "timestamp": now_ts,
                "readable_time": readable_time,
                "action": "CHECK_OUT",
                "duration_seconds": duration_seconds,
                "duration_readable": duration_str
            }

            success = self._sign_and_submit(private_key_hex, tx_data)
            if not success:
                return False, "签退失败：签名验证未通过"

            self.db.save_attendance(tx_data)
            self._refresh_db_sync()
            print(f"[LabSystem] 签退成功 - 学号: {student_id}, 时长: {duration_str}")
            return True, f"签退成功！本次在实验室时长: {duration_str}"

        except Exception as e:
            error_msg = f"签退失败：{str(e)}"
            print(f"[LabSystem] {error_msg}")
            return False, error_msg

    # ==================== 功能 B: 科研成果存证 ====================

    def get_attendance_record(self, record_id: str) -> Optional[Dict[str, Any]]:
        """按记录标识获取考勤记录。"""
        for tx in self.get_attendance_records():
            if tx.get("data", {}).get("record_id") == record_id:
                return tx
        return None

    def get_attendance_audit_logs(
        self,
        *,
        student_id: str = "",
        record_id: str = ""
    ) -> List[Dict[str, Any]]:
        """获取考勤审计日志。"""
        logs = [
            tx for tx in self.get_transactions_by_type(self.TX_TYPE_ATTENDANCE_AUDIT)
            if (
                (not student_id or tx.get("data", {}).get("student_id") == student_id)
                and (not record_id or tx.get("data", {}).get("record_id") == record_id)
            )
        ]
        return sorted(
            logs,
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )

    def modify_attendance_record(
        self,
        *,
        record_id: str,
        editor_name: str,
        editor_role: str,
        editor_private_key: str,
        editor_public_key: str = "",
        new_action: str,
        new_time_text: str,
        comment: str = ""
    ) -> Tuple[bool, str]:
        """修改考勤记录并记录审计日志。"""
        record = self.get_attendance_record(record_id)
        if not record:
            return False, "修改失败：未找到考勤记录"

        data = dict(record.get("data", {}))
        student_id = data.get("student_id", "")
        if editor_role == "teacher" and not self.teacher_can_access_student(
            editor_public_key,
            student_id=student_id
        ):
            return False, "修改失败：当前教师没有权限修改该学生考勤"

        normalized_action = str(new_action or "").strip().upper()
        if normalized_action not in {"CHECK_IN", "CHECK_OUT"}:
            return False, "修改失败：考勤动作仅支持“签到”或“签退”"

        normalized_time = self.normalize_datetime_text(new_time_text)
        new_dt = datetime.strptime(normalized_time, self.TIME_FORMAT)
        new_data = {
            "action": normalized_action,
            "timestamp": new_dt.timestamp(),
            "readable_time": normalized_time
        }
        detail = comment.strip() or f"将 {data.get('action', '')} 调整为 {normalized_action}"
        success = self._record_attendance_audit(
            operation="MODIFY",
            student_id=student_id,
            actor_name=editor_name,
            actor_role=editor_role,
            private_key_hex=editor_private_key,
            record_id=record_id,
            detail=detail,
            original_data=data,
            new_data=new_data
        )
        if not success:
            return False, "修改失败：审计签名验证未通过"

        self._refresh_db_sync()
        return True, "考勤修改已记录，并写入审计日志"

    def record_attendance_export(
        self,
        *,
        student_id: str,
        actor_name: str,
        actor_role: str,
        private_key_hex: str,
        actor_public_key: str = "",
        export_count: int = 0,
        filters: Optional[Dict[str, Any]] = None
    ) -> Tuple[bool, str]:
        """记录考勤导出审计日志。"""
        if actor_role == "teacher" and not self.teacher_can_access_student(
            actor_public_key,
            student_id=student_id
        ):
            return False, "导出失败：当前教师没有权限导出该学生考勤"

        success = self._record_attendance_audit(
            operation="EXPORT",
            student_id=student_id,
            actor_name=actor_name,
            actor_role=actor_role,
            private_key_hex=private_key_hex,
            detail=f"导出考勤记录 {int(export_count or 0)} 条",
            export_count=int(export_count or 0),
            filters=filters or {}
        )
        if not success:
            return False, "导出失败：审计签名验证未通过"

        self._refresh_db_sync()
        return True, "导出审计日志已记录"
    def upload_research_data(
        self,
        author_name: str,
        file_name: str,
        file_bytes: bytes,
        private_key_hex: str,
        actor_role: str = "student"
    ) -> Tuple[bool, str, Optional[str]]:
        """上传科研成果，先进入教师审核队列。"""
        try:
            safe_name = self._normalize_file_name(file_name)
            file_hash = hashlib.sha256(file_bytes).hexdigest()
            if self.get_research_record(file_hash):
                return False, "上传失败：相同内容的成果已上传，无需重复提交", None

            latest_same_name_record = self.get_latest_research_record_by_author_and_name(
                author_name=author_name,
                file_name=safe_name
            )
            if latest_same_name_record:
                latest_hash = latest_same_name_record.get("data", {}).get("file_hash", "")
                if latest_hash:
                    return self.modify_research_data(
                        original_file_hash=latest_hash,
                        author_name=author_name,
                        file_name=safe_name,
                        file_bytes=file_bytes,
                        private_key_hex=private_key_hex,
                        actor_role=actor_role
                    )

            research_id = file_hash
            timestamp = time.time()
            readable_time = self.format_datetime(timestamp)
            storage_name = self._build_storage_name(timestamp, file_hash, safe_name)
            tx_data = {
                "type": self.TX_TYPE_RESEARCH,
                "research_id": research_id,
                "version": 1,
                "parent_file_hash": "",
                "operation_source": "UPLOAD",
                "author": author_name,
                "file_name": safe_name,
                "storage_name": storage_name,
                "file_hash": file_hash,
                "file_size": len(file_bytes),
                "timestamp": timestamp,
                "readable_time": readable_time,
                "status": "PENDING"
            }
            sender_pubkey, signature = self._build_signed_transaction(private_key_hex, tx_data)

            file_path = self.uploads_dir / storage_name
            with open(file_path, "wb") as f:
                f.write(file_bytes)

            self._upsert_pending_research_record({
                **tx_data,
                "status": "PENDING",
                "approver": "",
                "comment": "",
                "approval_time": "",
                "sender_pubkey": sender_pubkey,
                "signature": signature,
                "signed_tx_data": tx_data,
                "submit_actor_role": actor_role
            })

            print("[LabSystem] 科研成果已提交，等待教师审核")
            return True, f"提交成功，等待教师审核后决定是否上链。文件哈希：{file_hash[:16]}...", file_hash

        except Exception as e:
            error_msg = f"上传失败：{str(e)}"
            print(f"[LabSystem] {error_msg}")
            return False, error_msg, None

    def modify_research_data(
        self,
        original_file_hash: str,
        author_name: str,
        file_name: str,
        file_bytes: bytes,
        private_key_hex: str,
        actor_role: str = "student"
    ) -> Tuple[bool, str, Optional[str]]:
        """修改科研成果并生成待审核新版本。"""
        source_record = self.get_research_record(original_file_hash)
        if not source_record:
            return False, "修改失败：未找到原始科研成果", None

        source_data = source_record.get("data", {})
        if source_data.get("author") != author_name:
            return False, "修改失败：只能修改自己的科研成果", None

        new_hash = hashlib.sha256(file_bytes).hexdigest()
        if new_hash == original_file_hash:
            return False, "修改失败：新文件内容与当前版本一致", None
        if self.get_research_record(new_hash):
            return False, "修改失败：相同内容的新版本已存在", None

        research_id = source_data.get("research_id") or source_data.get("file_hash", "")
        existing_versions = [
            int(tx.get("data", {}).get("version", 1))
            for tx in self.get_research_records_with_status()
            if tx.get("data", {}).get("research_id") == research_id
        ]
        next_version = (max(existing_versions) if existing_versions else 1) + 1
        timestamp = time.time()
        safe_name = self._normalize_file_name(file_name)
        storage_name = self._build_storage_name(timestamp, new_hash, safe_name)
        tx_data = {
            "type": self.TX_TYPE_RESEARCH,
            "research_id": research_id,
            "version": next_version,
            "parent_file_hash": original_file_hash,
            "operation_source": "MODIFY",
            "author": author_name,
            "file_name": safe_name,
            "storage_name": storage_name,
            "file_hash": new_hash,
            "file_size": len(file_bytes),
            "timestamp": timestamp,
            "readable_time": self.format_datetime(timestamp),
            "status": "PENDING"
        }
        sender_pubkey, signature = self._build_signed_transaction(private_key_hex, tx_data)

        file_path = self.uploads_dir / storage_name
        with open(file_path, "wb") as f:
            f.write(file_bytes)

        self._upsert_pending_research_record({
            **tx_data,
            "status": "PENDING",
            "approver": "",
            "comment": "",
            "approval_time": "",
            "sender_pubkey": sender_pubkey,
            "signature": signature,
            "signed_tx_data": tx_data,
            "submit_actor_role": actor_role
        })

        return True, f"新版本已提交，等待教师审核后上链。当前版本：v{next_version}", new_hash

    def share_research_data(
        self,
        file_hash: str,
        actor_name: str,
        actor_role: str,
        private_key_hex: str,
        target_name: str,
        target_role: str = "",
        detail: str = ""
    ) -> Tuple[bool, str]:
        """共享科研成果并记录日志。"""
        record = self.get_research_record(file_hash)
        if not record:
            return False, "共享失败：未找到科研成果"

        data = record.get("data", {})
        if actor_role == "student" and data.get("author") != actor_name:
            return False, "共享失败：只能共享自己的科研成果"
        if not target_name or target_name == actor_name:
            return False, "共享失败：请选择其他共享对象"
        if not data.get("is_on_chain") or data.get("status") != "APPROVED":
            return False, "共享失败：只有审核通过且已上链的成果才可共享"

        success = self._record_research_log(
            operation="SHARE",
            file_hash=file_hash,
            research_id=data.get("research_id") or file_hash,
            file_name=data.get("file_name", ""),
            actor_name=actor_name,
            actor_role=actor_role,
            private_key_hex=private_key_hex,
            target_name=target_name,
            target_role=target_role,
            detail=detail or "共享科研成果",
            timestamp=time.time()
        )
        if not success:
            return False, "共享失败：签名验证未通过"

        self._refresh_db_sync()
        return True, f"已将成果共享给 {target_name}"

    def download_research_data(
        self,
        file_hash: str,
        actor_name: str,
        actor_role: str,
        private_key_hex: str,
        actor_public_key: str = ""
    ) -> Tuple[bool, str, Optional[Path], Optional[str]]:
        """准备科研成果下载；未上链待审稿不写入链上下载日志。"""
        record = self.get_research_record(file_hash)
        if not record:
            return False, "下载失败：未找到科研成果", None, None

        data = record.get("data", {})
        if not self.can_access_research(
            file_hash,
            actor_name,
            actor_role,
            user_public_key=actor_public_key
        ):
            return False, "下载失败：当前账号没有访问该成果的权限", None, None

        file_path = self._resolve_research_file_path(data)
        if not file_path.exists():
            return False, "下载失败：文件不存在或已丢失", None, None

        if not data.get("is_on_chain") or data.get("status") != "APPROVED":
            return True, "下载准备完成", file_path, data.get("file_name", file_path.name)

        success = self._record_research_log(
            operation="DOWNLOAD",
            file_hash=file_hash,
            research_id=data.get("research_id") or file_hash,
            file_name=data.get("file_name", ""),
            actor_name=actor_name,
            actor_role=actor_role,
            private_key_hex=private_key_hex,
            detail="下载科研成果",
            timestamp=time.time()
        )
        if not success:
            return False, "下载失败：日志记录未通过签名验证", None, None

        self._refresh_db_sync()
        return True, "下载准备完成", file_path, data.get("file_name", file_path.name)

    def verify_research_file(
        self,
        file_bytes: bytes,
        expected_hash: str
    ) -> Tuple[bool, str]:
        """校验文件是否与链上记录一致。"""
        actual_hash = hashlib.sha256(file_bytes).hexdigest()
        if actual_hash == expected_hash:
            return True, "验证通过：文件内容与链上记录一致"
        return False, f"验证失败：文件已被修改，当前哈希: {actual_hash[:16]}..."

    # ==================== 功能 C: 教师审批 ====================

    def approve_research(
        self,
        file_hash: str,
        teacher_private_key: str,
        teacher_name: str,
        teacher_public_key: str = "",
        approved: bool = True,
        comment: str = ""
    ) -> Tuple[bool, str]:
        """教师审核科研成果，并决定是否上链。"""
        try:
            pending_record = self._get_pending_research_record(file_hash)
            if pending_record:
                if teacher_public_key and not self.teacher_can_access_student(
                    teacher_public_key,
                    student_name=pending_record.get("author", "")
                ):
                    return False, "审批失败：当前教师没有权限审核该学生成果"
                if pending_record.get("status") != "PENDING":
                    return False, "审批失败：该成果已处理，无需重复审批"

                timestamp = time.time()
                readable_time = self.format_datetime(timestamp)
                if approved:
                    signed_tx_data = pending_record.get("signed_tx_data") or self._extract_research_tx_data(pending_record)
                    sender_pubkey = pending_record.get("sender_pubkey", "")
                    signature = pending_record.get("signature", "")
                    if not sender_pubkey or not signature:
                        return False, "审批失败：缺少学生上传签名，无法提交上链"

                    success = self._submit_signed_transaction(
                        sender_pubkey,
                        signed_tx_data,
                        signature
                    )
                    if not success:
                        return False, "审批失败：学生上传签名验证未通过"

                    approval_tx = {
                        "type": self.TX_TYPE_APPROVAL,
                        "target_file_hash": file_hash,
                        "approver": teacher_name,
                        "approved": True,
                        "status": "APPROVED",
                        "comment": comment,
                        "timestamp": timestamp,
                        "readable_time": readable_time
                    }
                    success = self._sign_and_submit(teacher_private_key, approval_tx)
                    if not success:
                        return False, "审批失败：教师审批签名验证未通过"

                    self.db.save_research(signed_tx_data)
                    self.db.update_research_approval(
                        file_hash=file_hash,
                        status="APPROVED",
                        approver=teacher_name,
                        comment=comment
                    )
                    self._remove_pending_research_record(file_hash)
                    self._refresh_db_sync()
                    print(f"[LabSystem] 科研成果审核通过并准备上链 - 教师: {teacher_name}")
                    return True, "审核通过，成果已提交上链"

                pending_record["status"] = "REJECTED"
                pending_record["approver"] = teacher_name
                pending_record["comment"] = comment
                pending_record["approval_time"] = readable_time
                self._upsert_pending_research_record(pending_record)
                print(f"[LabSystem] 科研成果已驳回 - 教师: {teacher_name}")
                return True, "已驳回该成果，未上链"

            record = self.get_research_record(file_hash)
            if not record:
                return False, "审批失败：未找到科研成果"
            if teacher_public_key and not self.teacher_can_access_student(
                teacher_public_key,
                student_name=record.get("data", {}).get("author", "")
            ):
                return False, "审批失败：当前教师没有权限审核该学生成果"

            timestamp = time.time()
            readable_time = self.format_datetime(timestamp)
            tx_data = {
                "type": self.TX_TYPE_APPROVAL,
                "target_file_hash": file_hash,
                "approver": teacher_name,
                "approved": approved,
                "status": "APPROVED" if approved else "REJECTED",
                "comment": comment,
                "timestamp": timestamp,
                "readable_time": readable_time
            }

            success = self._sign_and_submit(teacher_private_key, tx_data)
            if not success:
                return False, "审批失败：签名验证未通过"

            self.db.update_research_approval(
                file_hash=file_hash,
                status=tx_data["status"],
                approver=teacher_name,
                comment=comment
            )
            self._refresh_db_sync()
            status_text = "批准" if approved else "拒绝"
            print(f"[LabSystem] 科研审批完成 - 教师: {teacher_name}, 结果: {status_text}")
            return True, f"审批成功，状态：{status_text}"

        except Exception as e:
            error_msg = f"审批失败：{str(e)}"
            print(f"[LabSystem] {error_msg}")
            return False, error_msg

    def approve_leave(
        self,
        leave_id: str,
        teacher_private_key: str,
        teacher_name: str,
        teacher_id: str,
        teacher_public_key: str = "",
        approved: bool = True,
        comment: str = ""
    ) -> Tuple[bool, str]:
        """教师审批请假申请。"""
        try:
            leave_record = self.get_leave_record(leave_id)
            if not leave_record:
                return False, "璇峰亣瀹℃壒澶辫触锛氭湭鎵惧埌璇峰亣鐢宠"
            if teacher_public_key and not self.teacher_can_access_student(
                teacher_public_key,
                student_id=leave_record.get("data", {}).get("student_id", "")
            ):
                return False, "璇峰亣瀹℃壒澶辫触锛氬彧鑳藉鎵规寚瀵煎鐢熺殑璇峰亣鐢宠"
            timestamp = time.time()
            readable_time = self.format_datetime(timestamp)
            tx_data = {
                "type": self.TX_TYPE_LEAVE_APPROVAL,
                "leave_id": leave_id,
                "approver": teacher_name,
                "approver_id": teacher_id,
                "approved": approved,
                "status": "APPROVED" if approved else "REJECTED",
                "comment": comment,
                "timestamp": timestamp,
                "readable_time": readable_time
            }

            success = self._sign_and_submit(teacher_private_key, tx_data)
            if not success:
                return False, "请假审批失败：签名验证未通过"

            self.db.update_leave_approval(
                leave_id=leave_id,
                status=tx_data["status"],
                approver=teacher_name,
                approver_id=teacher_id,
                comment=comment,
                approval_time=readable_time
            )
            self._refresh_db_sync()
            status_text = "同意" if approved else "拒绝"
            print(f"[LabSystem] 请假审批完成 - 教师: {teacher_name}, 结果: {status_text}")
            return True, f"请假审批成功！状态: {status_text}"

        except Exception as e:
            error_msg = f"请假审批失败：{str(e)}"
            print(f"[LabSystem] {error_msg}")
            return False, error_msg

    def get_research_status(self, file_hash: str) -> Dict[str, Any]:
        """获取科研成果审批状态。"""
        research_records = self.get_research_records_with_status()
        upload_record = None
        for tx in research_records:
            if tx.get("data", {}).get("file_hash") == file_hash:
                upload_record = tx
                break

        approvals = [
            tx for tx in self.get_approval_records()
            if tx.get("data", {}).get("target_file_hash") == file_hash
        ]
        approvals = sorted(
            approvals,
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )
        latest = approvals[-1].get("data", {}) if approvals else {}

        return {
            "file_hash": file_hash,
            "upload_record": upload_record,
            "approval_history": approvals,
            "is_approved": latest.get("approved", False),
            "status": latest.get("status", upload_record.get("data", {}).get("status", "PENDING") if upload_record else "PENDING"),
            "approver": latest.get("approver", upload_record.get("data", {}).get("approver", "") if upload_record else ""),
            "comment": latest.get("comment", upload_record.get("data", {}).get("comment", "") if upload_record else "")
        }

    def get_research_record(self, file_hash: str) -> Optional[Dict[str, Any]]:
        """按文件哈希获取科研成果记录。"""
        for tx in self.get_research_records_with_status():
            if tx.get("data", {}).get("file_hash") == file_hash:
                return tx
        return None

    def get_latest_research_record_by_author_and_name(
        self,
        author_name: str,
        file_name: str
    ) -> Optional[Dict[str, Any]]:
        """按作者和文件名获取最新一条科研记录。"""
        safe_name = self._normalize_file_name(file_name)
        candidates = [
            tx for tx in self.get_research_records_with_status()
            if tx.get("data", {}).get("author") == author_name
            and self._normalize_file_name(tx.get("data", {}).get("file_name", "")) == safe_name
        ]
        if not candidates:
            return None
        return max(
            candidates,
            key=lambda tx: (
                tx.get("data", {}).get("timestamp", 0),
                int(tx.get("data", {}).get("version", 1) or 1)
            )
        )

    def get_leave_record(self, leave_id: str) -> Optional[Dict[str, Any]]:
        """鎸夎鍋?ID 鑾峰彇璇峰亣璁板綍銆?"""
        for tx in self.get_leave_records():
            if tx.get("data", {}).get("leave_id") == leave_id:
                return tx
        return None

    def find_research_record_by_legacy_ref(
        self,
        timestamp: str,
        file_name: str
    ) -> Optional[Dict[str, Any]]:
        """兼容旧下载链接，根据时间戳和文件名查找记录。"""
        legacy_name = self._normalize_file_name(file_name)
        for tx in self.get_research_records_with_status():
            data = tx.get("data", {})
            if str(int(float(data.get("timestamp", 0) or 0))) == str(timestamp) and (
                self._normalize_file_name(data.get("file_name", "")) == legacy_name
            ):
                return tx
        return None

    def get_research_operation_logs(
        self,
        *,
        file_hash: str = "",
        research_id: str = ""
    ) -> List[Dict[str, Any]]:
        """获取科研成果操作日志。"""
        logs = list(self._get_explicit_research_operation_logs(
            file_hash=file_hash,
            research_id=research_id
        ))
        existing_keys = {
            (
                tx.get("data", {}).get("file_hash", ""),
                tx.get("data", {}).get("operation", "")
            )
            for tx in logs
        }

        for tx in self.get_research_records_with_status():
            data = tx.get("data", {})
            current_hash = data.get("file_hash", "")
            current_research_id = data.get("research_id", "")
            operation = data.get("operation_source", "UPLOAD")

            if file_hash and current_hash != file_hash:
                continue
            if research_id and current_research_id != research_id:
                continue
            if (current_hash, operation) in existing_keys:
                continue

            detail = "上传科研成果并完成存证"
            if operation == "MODIFY":
                detail = f"基于 {data.get('parent_file_hash', '-')[:16]}... 生成版本 {data.get('version', 1)}"

            logs.append({
                "sender": tx.get("sender", "SYSTEM"),
                "signature": tx.get("signature", "SYNTHETIC"),
                "timestamp": data.get("timestamp", 0),
                "data": self._build_research_log_data(
                    operation=operation,
                    file_hash=current_hash,
                    research_id=current_research_id or current_hash,
                    file_name=data.get("file_name", ""),
                    actor_name=data.get("author", ""),
                    actor_role="student",
                    timestamp=data.get("timestamp", 0),
                    detail=detail,
                    related_file_hash=data.get("parent_file_hash", "")
                )
            })

        return sorted(
            logs,
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )

    def get_research_operation_logs_for_author(self, author_name: str) -> List[Dict[str, Any]]:
        """获取作者相关的科研成果操作日志。"""
        my_research_ids = {
            tx.get("data", {}).get("research_id")
            for tx in self.get_research_records_with_status()
            if tx.get("data", {}).get("author") == author_name
        }
        return [
            tx for tx in self.get_research_operation_logs()
            if tx.get("data", {}).get("research_id") in my_research_ids
        ]

    def can_access_research(
        self,
        file_hash: str,
        user_name: str,
        role: str,
        *,
        user_public_key: str = ""
    ) -> bool:
        """判断用户是否有权限访问科研成果。"""
        if role == "admin":
            return True

        record = self.get_research_record(file_hash)
        if not record:
            return False

        data = record.get("data", {})
        if role == "teacher":
            return self.teacher_can_access_student(
                user_public_key,
                student_name=data.get("author", "")
            )

        if data.get("author") == user_name:
            return True
        if not data.get("is_on_chain") or data.get("status") != "APPROVED":
            return False

        if self.db.enabled and self.db.has_research_share(file_hash, user_name):
            return True

        share_logs = self.get_research_operation_logs(file_hash=file_hash)
        return any(
            tx.get("data", {}).get("operation") == "SHARE"
            and tx.get("data", {}).get("target_name") == user_name
            for tx in share_logs
        )

    def get_shared_research_records_for_user(self, user_name: str) -> List[Dict[str, Any]]:
        """获取共享给当前用户的科研成果。"""
        shared_hashes: List[str] = []
        if self.db.enabled:
            shared_hashes = self.db.fetch_shared_research_hashes(user_name)
        if not shared_hashes:
            shared_hashes = [
                tx.get("data", {}).get("file_hash", "")
                for tx in self.get_research_operation_logs()
                if tx.get("data", {}).get("operation") == "SHARE"
                and tx.get("data", {}).get("target_name") == user_name
            ]

        records = []
        seen = set()
        for file_hash in shared_hashes:
            if file_hash in seen:
                continue
            seen.add(file_hash)
            record = self.get_research_record(file_hash)
            if record and record.get("data", {}).get("author") != user_name:
                records.append(record)

        return sorted(
            records,
            key=lambda tx: tx.get("data", {}).get("timestamp", 0),
            reverse=True
        )

    def get_approval_records(self) -> List[Dict[str, Any]]:
        """获取所有科研审批记录。"""
        return self.get_transactions_by_type(self.TX_TYPE_APPROVAL)

    def get_leave_approval_records(self) -> List[Dict[str, Any]]:
        """获取所有请假审批记录。"""
        return self.get_transactions_by_type(self.TX_TYPE_LEAVE_APPROVAL)

    def get_pending_approvals(self) -> List[Dict[str, Any]]:
        """获取待审批的科研成果。"""
        records = self.get_research_records_with_status()
        return [
            tx for tx in records
            if tx.get("data", {}).get("status") == "PENDING"
        ]

    # ==================== 数据查询 ====================

    def get_all_transactions(self) -> List[Dict[str, Any]]:
        """获取所有已确认交易。"""
        return self.blockchain.get_all_transactions()

    def get_transactions_by_type(
        self,
        tx_type: str
    ) -> List[Dict[str, Any]]:
        """按类型筛选区块链交易。"""
        return [
            tx for tx in self.get_all_transactions()
            if tx.get("data", {}).get("type") == tx_type
        ]

    def get_attendance_records(self) -> List[Dict[str, Any]]:
        """获取所有考勤记录。"""
        return self._build_attendance_records_with_status()

    def get_student_attendance(self, student_id: str) -> List[Dict[str, Any]]:
        """获取指定学生的考勤记录。"""
        return [
            tx for tx in self.get_attendance_records()
            if tx.get("data", {}).get("student_id") == student_id
        ]

    def get_research_records(self) -> List[Dict[str, Any]]:
        """获取科研成果基础记录。"""
        return self.get_research_records_with_status()

    def get_research_records_with_status(self) -> List[Dict[str, Any]]:
        """获取包含待审核本地记录和已上链记录的科研成果列表。"""
        blockchain_records = self._get_blockchain_research_records_with_status()
        confirmed_hashes = {
            tx.get("data", {}).get("file_hash", "")
            for tx in blockchain_records
        }
        pending_records = [
            self._build_pending_research_entry(record)
            for record in self._load_pending_research_records()
            if record.get("file_hash", "") not in confirmed_hashes
        ]
        return sorted(
            blockchain_records + pending_records,
            key=lambda tx: tx.get("data", {}).get("timestamp", 0)
        )

    def get_leave_records(self) -> List[Dict[str, Any]]:
        """获取带审批状态的请假记录。"""
        if self.db.enabled:
            records = self.db.fetch_leave_records()
            if records:
                return records
            self.sync_blockchain_to_db()
            records = self.db.fetch_leave_records()
            if records:
                return records
        return self._get_blockchain_leave_records_with_status()

    def get_student_leave(self, student_id: str) -> List[Dict[str, Any]]:
        """获取指定学生的请假记录。"""
        if self.db.enabled:
            records = self.db.fetch_leave_records(student_id=student_id)
            if records:
                return records
        return [
            tx for tx in self.get_leave_records()
            if tx.get("data", {}).get("student_id") == student_id
        ]

    def submit_leave(
        self,
        student_id: str,
        private_key_hex: str,
        reason: str,
        start_time: str,
        end_time: str
    ) -> Tuple[bool, str]:
        """提交请假申请。"""
        try:
            normalized_start = self.normalize_datetime_text(start_time)
            normalized_end = self.normalize_datetime_text(end_time)
            start_dt = datetime.strptime(normalized_start, self.TIME_FORMAT)
            end_dt = datetime.strptime(normalized_end, self.TIME_FORMAT)

            if end_dt < start_dt:
                return False, "请假失败：结束时间不能早于开始时间"

            timestamp = time.time()
            readable_time = self.format_datetime(timestamp)
            leave_id = hashlib.sha256(
                f"{student_id}|{reason}|{timestamp}".encode("utf-8")
            ).hexdigest()[:24]

            tx_data = {
                "type": self.TX_TYPE_LEAVE,
                "leave_id": leave_id,
                "student_id": student_id,
                "reason": reason,
                "start_time": normalized_start,
                "end_time": normalized_end,
                "leave_date": normalized_start,
                "status": "PENDING",
                "approver": "",
                "approver_id": "",
                "timestamp": timestamp,
                "readable_time": readable_time
            }

            success = self._sign_and_submit(private_key_hex, tx_data)
            if not success:
                return False, "请假失败：签名验证未通过"

            self.db.save_leave(tx_data)
            self._refresh_db_sync()
            return True, (
                f"请假申请已提交："
                f"{self.format_datetime_display(normalized_start)} 至 "
                f"{self.format_datetime_display(normalized_end)}"
            )

        except ValueError as e:
            return False, f"请假失败：{str(e)}"
        except Exception as e:
            return False, f"请假失败：{str(e)}"

    # ==================== 链管理 ====================

    def mine_pending_transactions(self) -> Optional[Dict[str, Any]]:
        """挖矿打包待处理交易。"""
        block = self.blockchain.mine_pending_transactions()
        if block:
            self._refresh_db_sync()
            return block.to_dict()
        return None

    def get_pending_count(self) -> int:
        """获取待处理交易数。"""
        return len(self.blockchain.pending_transactions)

    def get_chain_info(self) -> Dict[str, Any]:
        """获取区块链信息。"""
        latest = self.blockchain.get_latest_block()
        is_valid, message = self.blockchain.is_chain_valid()

        return {
            "chain_length": self.blockchain.get_chain_length(),
            "pending_transactions": len(self.blockchain.pending_transactions),
            "latest_block_hash": latest.hash if latest else None,
            "latest_block_index": latest.index if latest else None,
            "is_valid": is_valid,
            "validation_message": message,
            "difficulty": self.blockchain.DIFFICULTY
        }

    def _block_matches_search(
        self,
        block_data: Dict[str, Any],
        *,
        query: str,
        search_field: str
    ) -> bool:
        """判断区块是否命中管理员查询条件。"""
        normalized_query = str(query or "").strip().lower()
        if not normalized_query:
            return True

        field = str(search_field or "all").strip().lower()
        if field not in {"all", "index", "time"}:
            field = "all"

        if field in {"all", "index"}:
            if normalized_query == str(block_data.get("index", "")).strip().lower():
                return True


        if field in {"all", "time"}:
            time_candidates = [
                str(block_data.get("timestamp", "")),
                self.format_datetime(block_data.get("timestamp")),
                self.format_datetime_display(block_data.get("timestamp"))
            ]

            for tx in block_data.get("transactions", []):
                tx_data = tx.get("data", {}) if isinstance(tx.get("data"), dict) else {}
                tx_timestamp = tx.get("timestamp", "")
                tx_readable_time = tx_data.get("readable_time", "")
                time_candidates.extend([
                    str(tx_timestamp),
                    self.format_datetime(tx_timestamp) if tx_timestamp not in ("", None) else "",
                    self.format_datetime_display(tx_timestamp) if tx_timestamp not in ("", None) else "",
                    str(tx_readable_time),
                    str(tx_data.get("start_time", "")),
                    str(tx_data.get("end_time", "")),
                    str(tx_data.get("approval_time", ""))
                ])

            if any(normalized_query in str(value).strip().lower() for value in time_candidates if str(value).strip()):
                return True

        return False

    def _summarize_chain_transaction(self, tx: Dict[str, Any]) -> Dict[str, str]:
        """为管理员区块列表生成可读的交易摘要。"""
        data = tx.get("data", {}) if isinstance(tx.get("data"), dict) else {}
        tx_type = str(data.get("type") or "UNKNOWN").upper()

        def _short_hash(value: Any, length: int = 12) -> str:
            text = str(value or "").strip()
            if not text:
                return ""
            return text if len(text) <= length else f"{text[:length]}..."

        if tx_type == self.TX_TYPE_ATTENDANCE:
            action = data.get("action")
            student_id = data.get("student_id", "未知学生")
            if action == "CHECK_IN":
                return {"display_type": "考勤", "display_action": f"学生 {student_id} 签到"}
            if action == "CHECK_OUT":
                duration = str(data.get("duration_readable", "")).strip()
                summary = f"学生 {student_id} 签退"
                if duration:
                    summary += f"（时长 {duration}）"
                return {"display_type": "考勤", "display_action": summary}
            return {"display_type": "考勤", "display_action": f"学生 {student_id} 提交考勤记录"}

        if tx_type == self.TX_TYPE_LEAVE:
            student_id = data.get("student_id", "未知学生")
            start_time = data.get("start_time") or data.get("leave_date", "")
            end_time = data.get("end_time") or data.get("leave_date", "")
            return {
                "display_type": "请假",
                "display_action": f"学生 {student_id} 提交请假申请（{start_time} 至 {end_time}）"
            }

        if tx_type == self.TX_TYPE_LEAVE_APPROVAL:
            approver = data.get("approver", "教师")
            leave_id = _short_hash(data.get("leave_id", ""))
            status = "通过" if data.get("status") == "APPROVED" else "驳回"
            return {
                "display_type": "请假审批",
                "display_action": f"{approver} {status}请假申请 {leave_id}"
            }

        if tx_type == self.TX_TYPE_RESEARCH:
            author = data.get("author", "未知用户")
            file_name = data.get("file_name", "未命名文件")
            operation_source = str(data.get("operation_source", "UPLOAD")).upper()
            action_text = "上传" if operation_source == "UPLOAD" else "提交"
            return {
                "display_type": "科研成果",
                "display_action": f"{author}{action_text}科研成果《{file_name}》"
            }

        if tx_type == self.TX_TYPE_APPROVAL:
            approver = data.get("approver", "教师")
            target_hash = _short_hash(data.get("target_file_hash", ""))
            status = "通过" if data.get("status") == "APPROVED" else "驳回"
            return {
                "display_type": "科研审批",
                "display_action": f"{approver} {status}科研成果 {target_hash}"
            }

        if tx_type == self.TX_TYPE_RESEARCH_LOG:
            actor_name = data.get("actor_name", "未知用户")
            file_name = data.get("file_name", "未命名文件")
            operation = str(data.get("operation", "")).upper()
            target_name = data.get("target_name", "")
            operation_map = {
                "UPLOAD": f"{actor_name} 上传科研成果《{file_name}》",
                "DOWNLOAD": f"{actor_name} 下载科研成果《{file_name}》",
                "SHARE": f"{actor_name} 向 {target_name or '指定对象'} 共享科研成果《{file_name}》",
                "UPDATE": f"{actor_name} 更新科研成果《{file_name}》"
            }
            return {
                "display_type": "科研日志",
                "display_action": operation_map.get(
                    operation,
                    f"{actor_name} 执行科研操作 {operation or 'UNKNOWN'}"
                )
            }

        if tx_type == self.TX_TYPE_ATTENDANCE_AUDIT:
            actor_name = data.get("actor_name", "未知用户")
            student_id = data.get("student_id", "未知学生")
            operation = str(data.get("operation", "")).upper()
            if operation == "MODIFY":
                return {
                    "display_type": "考勤审计",
                    "display_action": f"{actor_name} 修改学生 {student_id} 的考勤记录"
                }
            if operation == "EXPORT":
                return {
                    "display_type": "考勤审计",
                    "display_action": f"{actor_name} 导出学生 {student_id} 的考勤记录"
                }
            return {
                "display_type": "考勤审计",
                "display_action": f"{actor_name} 执行考勤审计操作"
            }

        if tx_type == self.TX_TYPE_SYSTEM:
            return {
                "display_type": "系统",
                "display_action": str(data.get("message", "系统操作")).strip() or "系统操作"
            }

        if tx_type == "GENESIS":
            return {
                "display_type": "创世区块",
                "display_action": str(data.get("message", "系统初始化")).strip() or "系统初始化"
            }

        return {
            "display_type": tx_type,
            "display_action": f"记录了一笔 {tx_type} 交易"
        }

    def get_chain_blocks(
        self,
        *,
        query: str = "",
        search_field: str = "all"
    ) -> List[Dict[str, Any]]:
        """获取全部区块记录。"""
        blocks = []
        for block in reversed(self.blockchain.chain):
            block_data = block.to_dict()
            transactions = []
            operation_summaries = []

            for tx in block_data.get("transactions", []):
                tx_item = dict(tx)
                tx_item.update(self._summarize_chain_transaction(tx))
                transactions.append(tx_item)
                operation_summaries.append(tx_item.get("display_action", ""))

            block_data["transactions"] = transactions
            block_data["operation_preview"] = "；".join(
                summary for summary in operation_summaries[:3] if summary
            )
            if len(operation_summaries) > 3 and block_data["operation_preview"]:
                block_data["operation_preview"] += " 等"

            if not self._block_matches_search(
                block_data,
                query=query,
                search_field=search_field
            ):
                continue

            blocks.append(block_data)

        return blocks

    def validate_chain(self) -> Tuple[bool, str]:
        """验证区块链完整性。"""
        return self.blockchain.is_chain_valid()
