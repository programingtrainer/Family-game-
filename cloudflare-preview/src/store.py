from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pyodide.ffi import run_sync
from flask_login import UserMixin


def _plain(value: Any) -> Any:
    """Convert JavaScript proxy values returned by Workers bindings to Python values."""
    if value is None:
        return None
    converter = getattr(value, "to_py", None)
    return converter() if callable(converter) else value


def _datetime(value: Any) -> datetime | None:
    if not value:
        return None
    if isinstance(value, datetime):
        return value
    text = str(value).replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(text)
    except ValueError:
        return None


@dataclass
class UserRecord(UserMixin):
    id: int
    username: str
    password: str
    points: int = 0
    is_blocked: bool = False
    last_seen: datetime | None = None
    bio: str = "لاعب جديد في FamilyGame"
    avatar: str = "default.png"
    is_online_status: bool = False

    @property
    def level(self) -> int:
        return (self.points // 500) + 1

    @property
    def progress_to_next_level(self) -> float:
        return (self.points % 500) / 5

    @property
    def is_online(self) -> bool:
        return bool(self.is_online_status)

    @classmethod
    def from_row(cls, row: dict[str, Any] | None):
        if not row:
            return None
        return cls(
            id=int(row["id"]),
            username=str(row["username"]),
            password=str(row["password"]),
            points=int(row.get("points") or 0),
            is_blocked=bool(row.get("is_blocked")),
            last_seen=_datetime(row.get("last_seen")),
            bio=str(row.get("bio") or "لاعب جديد في FamilyGame"),
            avatar=str(row.get("avatar") or "default.png"),
            is_online_status=bool(row.get("is_online_status")),
        )


class D1Store:
    """Small synchronous repository for Flask routes running on Python Workers.

    D1 operations are asynchronous; run_sync bridges them into Flask's WSGI handlers.
    All values are bound parameters, never interpolated into SQL.
    """

    def __init__(self, database):
        self.database = database

    def first(self, sql: str, *params):
        statement = self.database.prepare(sql)
        if params:
            statement = statement.bind(*params)
        return _plain(run_sync(statement.first()))

    def all(self, sql: str, *params) -> list[dict[str, Any]]:
        statement = self.database.prepare(sql)
        if params:
            statement = statement.bind(*params)
        result = _plain(run_sync(statement.all())) or {}
        rows = result.get("results", []) if isinstance(result, dict) else []
        return list(rows or [])

    def run(self, sql: str, *params):
        statement = self.database.prepare(sql)
        if params:
            statement = statement.bind(*params)
        return _plain(run_sync(statement.run()))

    def get_user(self, user_id: int) -> UserRecord | None:
        return UserRecord.from_row(
            self.first(
                """SELECT id, username, password, points, is_blocked,
                          last_seen, bio, avatar, is_online_status
                   FROM user WHERE id = ? LIMIT 1""",
                int(user_id),
            )
        )

    def get_user_by_username(self, username: str) -> UserRecord | None:
        return UserRecord.from_row(
            self.first(
                """SELECT id, username, password, points, is_blocked,
                          last_seen, bio, avatar, is_online_status
                   FROM user WHERE username = ? LIMIT 1""",
                username,
            )
        )

    def create_user(self, username: str, password_hash: str) -> UserRecord | None:
        self.run(
            "INSERT INTO user (username, password) VALUES (?, ?)",
            username,
            password_hash,
        )
        return self.get_user_by_username(username)

    def update_user(self, user_id: int, **fields):
        allowed = {
            "password", "points", "is_blocked", "last_seen",
            "bio", "avatar", "is_online_status",
        }
        updates = [(key, value) for key, value in fields.items() if key in allowed]
        if not updates:
            return
        assignments = ", ".join(f"{key} = ?" for key, _ in updates)
        values = [value.isoformat() if isinstance(value, datetime) else value
                  for _, value in updates]
        self.run(
            f"UPDATE user SET {assignments} WHERE id = ?",
            *values,
            int(user_id),
        )

    def are_accepted_friends(self, user_id: int, friend_id: int) -> bool:
        row = self.first(
            """SELECT 1 AS accepted FROM friend
               WHERE status = 'accepted'
                 AND ((user_id = ? AND friend_id = ?)
                   OR (user_id = ? AND friend_id = ?))
               LIMIT 1""",
            int(user_id), int(friend_id), int(friend_id), int(user_id),
        )
        return bool(row and row.get("accepted"))

    def unread_message_count(self, user_id: int) -> int:
        row = self.first(
            "SELECT COUNT(*) AS total FROM message WHERE receiver_id = ? AND is_read = 0",
            int(user_id),
        )
        return int(row.get("total", 0)) if row else 0

    def health(self) -> dict[str, Any]:
        check = self.first("SELECT 1 AS ok")
        schema = self.first(
            """SELECT COUNT(*) AS total FROM sqlite_master
               WHERE type = 'table'
                 AND name IN ('user', 'friend', 'notification', 'message')"""
        )
        return {
            "d1": bool(check and int(check.get("ok", 0)) == 1),
            "schema_tables": int(schema.get("total", 0)) if schema else 0,
        }
