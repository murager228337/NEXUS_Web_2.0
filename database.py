import os
import sqlite3
import hashlib
import secrets
import hmac
from datetime import datetime, timedelta, timezone
from contextlib import contextmanager


class Database:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(Database, cls).__new__(cls)
        return cls._instance

    def __init__(self):
        if not hasattr(self, "db_name"):
            self.db_name = "support.db"

    @contextmanager
    def connect(self):
        conn = sqlite3.connect(self.db_name)
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def create_tables(self):
        schema_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "schema.sql")
        with open(schema_path, "r", encoding="utf-8") as f:
            schema_sql = f.read()
        with self.connect() as conn:
            conn.executescript(schema_sql)

    def hash_password(self, password, salt=None):
        if salt is None:
            salt = secrets.token_hex(16)
        password_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            600000
        ).hex()
        return password_hash, salt

    def add_user(self, username, email, password, role_name="User"):
        password_hash, salt = self.hash_password(password)
        with self.connect() as conn:
            role_row = conn.execute("SELECT id FROM roles WHERE name = ?", (role_name,)).fetchone()
            if not role_row:
                raise ValueError("Invalid role")
            conn.execute("""
                INSERT INTO users (username, email, password_hash, salt, role_id)
                VALUES (?, ?, ?, ?, ?)
            """, (username, email, password_hash, salt, role_row[0]))

    def log_security_event(self, user_id, event_type, ip_address, details=""):
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO security_logs (user_id, event_type, ip_address, details)
                VALUES (?, ?, ?, ?)
            """, (user_id, event_type, ip_address or "unknown", details))

    def verify_user(self, username, password, ip_address="unknown"):
        with self.connect() as conn:
            recent_fails = conn.execute("""
                            SELECT COUNT(*) FROM security_logs
                            WHERE ip_address = ?
                              AND event_type IN ('LOGIN_FAILED', 'LOGIN_FAILED_UNKNOWN_USER')
                              AND created_at >= datetime('now', '-15 minutes')
                        """, (ip_address or "unknown",)).fetchone()[0]

            if recent_fails >= 5:
                conn.execute("""
                                INSERT INTO security_logs (user_id, event_type, ip_address, details)
                                VALUES (?, ?, ?, ?)
                            """, (None, "IP_LOCKED", ip_address or "unknown", "5+ failed attempts from IP in 15 min"))
                return None, "Too many failed attempts from your IP. Try again in 15 minutes."

            row = conn.execute("""
                SELECT u.id, u.username, u.password_hash, u.salt, r.name,
                       u.is_active, u.failed_attempts, u.locked_until
                FROM users u
                JOIN roles r ON u.role_id = r.id
                WHERE u.username = ?
            """, (username,)).fetchone()

            if row is None:
                conn.execute("""
                    INSERT INTO security_logs (user_id, event_type, ip_address, details)
                    VALUES (?, ?, ?, ?)
                """, (None, "LOGIN_FAILED_UNKNOWN_USER", ip_address or "unknown", f"Username: {username}"))
                return None, "Invalid username or password."

            user_id, uname, stored_hash, salt, role_name, is_active, failed_attempts, locked_until = row

            if not is_active:
                conn.execute("""
                    INSERT INTO security_logs (user_id, event_type, ip_address, details)
                    VALUES (?, ?, ?, ?)
                """, (user_id, "LOGIN_BLOCKED_INACTIVE", ip_address or "unknown", "Account deactivated"))
                return None, "Account is deactivated. Contact administrator."

            now = datetime.now(timezone.utc)
            if locked_until:
                lock_dt = datetime.fromisoformat(locked_until)
                if lock_dt.tzinfo is None:
                    lock_dt = lock_dt.replace(tzinfo=timezone.utc)
                if now < lock_dt:
                    conn.execute("""
                        INSERT INTO security_logs (user_id, event_type, ip_address, details)
                        VALUES (?, ?, ?, ?)
                    """, (user_id, "LOGIN_ATTEMPT_WHILE_LOCKED", ip_address or "unknown", "Brute-force lock active"))
                    return None, "Account temporarily locked due to failed attempts. Try again later."

            password_hash, _ = self.hash_password(password, salt)
            if hmac.compare_digest(password_hash, stored_hash):
                conn.execute("""
                    UPDATE users SET failed_attempts = 0, locked_until = NULL WHERE id = ?
                """, (user_id,))
                conn.execute("""
                    INSERT INTO security_logs (user_id, event_type, ip_address, details)
                    VALUES (?, ?, ?, ?)
                """, (user_id, "LOGIN_SUCCESS", ip_address or "unknown", "Authenticated successfully"))
                return {"id": user_id, "username": uname, "role": role_name}, None

            new_attempts = failed_attempts + 1
            if new_attempts >= 5:
                lock_time = (now + timedelta(minutes=15)).isoformat()
                conn.execute("""
                    UPDATE users SET failed_attempts = ?, locked_until = ? WHERE id = ?
                """, (new_attempts, lock_time, user_id))
                conn.execute("""
                    INSERT INTO security_logs (user_id, event_type, ip_address, details)
                    VALUES (?, ?, ?, ?)
                """, (user_id, "ACCOUNT_LOCKED", ip_address or "unknown", "5 failed login attempts"))
                return None, "Too many failed attempts. Account locked for 15 minutes."
            else:
                conn.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (new_attempts, user_id))
                conn.execute("""
                    INSERT INTO security_logs (user_id, event_type, ip_address, details)
                    VALUES (?, ?, ?, ?)
                """, (user_id, "LOGIN_FAILED", ip_address or "unknown", f"Attempt {new_attempts}/5"))
                return None, "Invalid username or password."

    def initialize(self):
        self.create_tables()
        with self.connect() as conn:
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]

        if count == 0:
            default_accounts = [
                ("admin", "admin@nexus.local", "Admin"),
                ("support", "support@nexus.local", "IT Support"),
                ("user", "user@nexus.local", "User"),
            ]
            print("=== INITIAL GENERATED CREDENTIALS (SAVE THEM!) ===")
            for uname, email, role in default_accounts:
                raw_pwd = os.environ.get(f"INIT_{uname.upper()}_PWD") or (secrets.token_urlsafe(10) + "!1A")
                self.add_user(uname, email, raw_pwd, role)
                print(f"Role: {role:10s} | Login: {uname:8s} | Password: {raw_pwd}")
            print("====================================================")

    def get_categories(self):
        with self.connect() as conn:
            return conn.execute("SELECT id, name, sla_hours FROM categories ORDER BY id").fetchall()

    def create_ticket(self, title, description, category_name, priority, author_id):
        with self.connect() as conn:
            cat = conn.execute("SELECT id, sla_hours FROM categories WHERE name = ?", (category_name,)).fetchone()
            if not cat:
                raise ValueError("Unknown category")
            cat_id, sla_hours = cat
            if priority in ("High", "Critical"):
                sla_hours = max(1, sla_hours // 2)
            due_at = (datetime.now(timezone.utc) + timedelta(hours=sla_hours)).strftime("%Y-%m-%d %H:%M:%S")

            cursor = conn.execute("""
                INSERT INTO tickets (title, description, category_id, priority, author_id, due_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (title, description, cat_id, priority, author_id, due_at))
            ticket_id = cursor.lastrowid
            conn.execute("""
                INSERT INTO ticket_history (ticket_id, changed_by, field_name, old_value, new_value)
                VALUES (?, ?, 'status', NULL, 'Open')
            """, (ticket_id, author_id))
            return ticket_id

    def get_tickets(self, user_id, role):
        base_query = """
            SELECT t.id, t.title, t.description, c.name AS category,
                   t.priority, t.status, t.author_id,
                   u_author.username AS author_name,
                   u_assign.username AS assigned_name,
                   t.due_at
            FROM tickets t
            JOIN categories c ON t.category_id = c.id
            JOIN users u_author ON t.author_id = u_author.id
            LEFT JOIN users u_assign ON t.assigned_to = u_assign.id
        """
        with self.connect() as conn:
            if role in ("Admin", "IT Support"):
                return conn.execute(base_query + " ORDER BY t.id DESC").fetchall()
            return conn.execute(base_query + " WHERE t.author_id = ? ORDER BY t.id DESC", (user_id,)).fetchall()

    def get_ticket(self, ticket_id):
        with self.connect() as conn:
            return conn.execute("""
                SELECT t.id, t.title, t.description, c.name AS category,
                       t.priority, t.status, t.author_id, t.assigned_to,
                       u_author.username AS author_name,
                       u_assign.username AS assigned_name,
                       t.due_at, t.created_at
                FROM tickets t
                JOIN categories c ON t.category_id = c.id
                JOIN users u_author ON t.author_id = u_author.id
                LEFT JOIN users u_assign ON t.assigned_to = u_assign.id
                WHERE t.id = ?
            """, (ticket_id,)).fetchone()

    def update_ticket_status(self, ticket_id, new_status, changed_by):
        allowed_statuses = ("Open", "In Progress", "Resolved", "Closed")
        if new_status not in allowed_statuses:
            raise ValueError("Invalid ticket status")
        with self.connect() as conn:
            old_row = conn.execute("SELECT status FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
            if not old_row:
                return
            conn.execute("""
                UPDATE tickets SET status = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?
            """, (new_status, ticket_id))
            conn.execute("""
                INSERT INTO ticket_history (ticket_id, changed_by, field_name, old_value, new_value)
                VALUES (?, ?, 'status', ?, ?)
            """, (ticket_id, changed_by, old_row[0], new_status))

    def assign_ticket(self, ticket_id, assignee_id, changed_by):
        with self.connect() as conn:
            old_row = conn.execute("SELECT assigned_to FROM tickets WHERE id = ?", (ticket_id,)).fetchone()
            if not old_row:
                return
            conn.execute("""
                UPDATE tickets
                SET assigned_to = ?,
                    status = CASE WHEN status = 'Open' THEN 'In Progress' ELSE status END,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ?
            """, (assignee_id, ticket_id))
            conn.execute("""
                INSERT INTO ticket_history (ticket_id, changed_by, field_name, old_value, new_value)
                VALUES (?, ?, 'assigned_to', ?, ?)
            """, (ticket_id, changed_by, str(old_row[0]), str(assignee_id)))

    def add_comment(self, ticket_id, user_id, body, is_internal=0):
        with self.connect() as conn:
            conn.execute("""
                INSERT INTO ticket_comments (ticket_id, user_id, body, is_internal)
                VALUES (?, ?, ?, ?)
            """, (ticket_id, user_id, body, 1 if is_internal else 0))

    def get_comments(self, ticket_id, include_internal=False):
        with self.connect() as conn:
            if include_internal:
                return conn.execute("""
                    SELECT tc.id, u.username, r.name, tc.body, tc.is_internal, tc.created_at
                    FROM ticket_comments tc
                    JOIN users u ON tc.user_id = u.id
                    JOIN roles r ON u.role_id = r.id
                    WHERE tc.ticket_id = ?
                    ORDER BY tc.created_at ASC
                """, (ticket_id,)).fetchall()
            return conn.execute("""
                SELECT tc.id, u.username, r.name, tc.body, tc.is_internal, tc.created_at
                FROM ticket_comments tc
                JOIN users u ON tc.user_id = u.id
                JOIN roles r ON u.role_id = r.id
                WHERE tc.ticket_id = ? AND tc.is_internal = 0
                ORDER BY tc.created_at ASC
            """, (ticket_id,)).fetchall()

    def get_ticket_history(self, ticket_id):
        with self.connect() as conn:
            return conn.execute("""
                SELECT th.field_name, th.old_value, th.new_value, u.username, th.changed_at
                FROM ticket_history th
                JOIN users u ON th.changed_by = u.id
                WHERE th.ticket_id = ?
                ORDER BY th.changed_at DESC
            """, (ticket_id,)).fetchall()

    def get_ticket_stats(self, user_id, role):
        with self.connect() as conn:
            if role in ("Admin", "IT Support"):
                rows = conn.execute("SELECT status, COUNT(*) FROM tickets GROUP BY status").fetchall()
            else:
                rows = conn.execute("SELECT status, COUNT(*) FROM tickets WHERE author_id = ? GROUP BY status", (user_id,)).fetchall()

        stats = {"total": 0, "open": 0, "progress": 0, "closed": 0}
        for status, count in rows:
            stats["total"] += count
            if status == "Open":
                stats["open"] = count
            elif status == "In Progress":
                stats["progress"] = count
            elif status in ("Resolved", "Closed"):
                stats["closed"] += count
        return stats

    def get_recent_tickets(self, user_id, role):
        with self.connect() as conn:
            if role in ("Admin", "IT Support"):
                return conn.execute("""
                    SELECT t.id, t.title, c.name, t.status
                    FROM tickets t JOIN categories c ON t.category_id = c.id
                    ORDER BY t.id DESC LIMIT 5
                """).fetchall()
            return conn.execute("""
                SELECT t.id, t.title, c.name, t.status
                FROM tickets t JOIN categories c ON t.category_id = c.id
                WHERE t.author_id = ? ORDER BY t.id DESC LIMIT 5
            """, (user_id,)).fetchall()

    def get_all_users(self):
        with self.connect() as conn:
            return conn.execute("""
                SELECT u.id, u.username, u.email, r.name, u.is_active, u.failed_attempts, u.created_at
                FROM users u JOIN roles r ON u.role_id = r.id
                ORDER BY u.id ASC
            """).fetchall()

    def update_user_access(self, target_user_id, new_role, is_active):
        with self.connect() as conn:
            role_row = conn.execute("SELECT id FROM roles WHERE name = ?", (new_role,)).fetchone()
            if not role_row:
                raise ValueError("Invalid role")
            conn.execute("""
                UPDATE users
                SET role_id = ?, is_active = ?, failed_attempts = 0, locked_until = NULL
                WHERE id = ?
            """, (role_row[0], 1 if is_active else 0, target_user_id))

    def get_security_logs(self, limit=50):
        with self.connect() as conn:
            return conn.execute("""
                SELECT sl.id, COALESCE(u.username, 'Anonymous'), sl.event_type, sl.ip_address, sl.details, sl.created_at
                FROM security_logs sl
                LEFT JOIN users u ON sl.user_id = u.id
                ORDER BY sl.id DESC LIMIT ?
            """, (limit,)).fetchall()