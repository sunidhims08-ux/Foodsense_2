import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager
from pathlib import Path

import pandas as pd
import streamlit as st
from sklearn.linear_model import LinearRegression


# Point FOODSENSE_DB_PATH at persistent storage when hosting the app.
DB_PATH = Path(os.environ.get("FOODSENSE_DB_PATH") or Path(__file__).with_name("foodsense.sqlite3"))
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
SAMPLE_ROWS = [
    ("Monday", 0, 200, 180), ("Tuesday", 1, 250, 240),
    ("Wednesday", 0, 210, 195), ("Thursday", 0, 190, 175),
    ("Friday", 1, 260, 250),
]
COLUMNS = ["Day", "Is_Event", "Meals_Prepared", "Meals_Sold"]
REMEMBER_SECONDS = 30 * 24 * 60 * 60
COOKIE_NAME = "__Host-foodsense_remember"

# sessionStorage survives refresh in one tab. A persistent cookie also
# restores an opted-in account after the browser closes.
device_cookie = st.components.v2.component("foodsense_device_cookie", js="""
export default function ({data, setStateValue}) {
    const {action, name, token, maxAge} = data;
    const tabKey = 'foodsense.tab.login';
    const cookie = () => document.cookie.split(/; */).find(c => c.startsWith(name + '='))?.slice(name.length + 1) || '';
    const policy = window.top === window.self ? 'SameSite=Lax' : 'SameSite=None; Partitioned';
    const writeCookie = (value, age) => {
        document.cookie = name + '=' + value + '; Path=/; Secure; ' + policy + '; Max-Age=' + age;
    };
    if (action === 'read') {
        let tab = '', device = '';
        try { tab = sessionStorage.getItem(tabKey) || ''; } catch {}
        try { device = cookie(); } catch {}
        setStateValue('reply', {tab, device});
    } else if (action === 'save') {
        let savedTab = false, savedDevice = false;
        try {
            sessionStorage.setItem(tabKey, token);
            savedTab = sessionStorage.getItem(tabKey) === token;
        } catch {}
        if (maxAge) {
            try { writeCookie(token, maxAge); savedDevice = cookie() === token; } catch {}
        }
        setStateValue('reply', {savedTab, savedDevice});
    } else if (action === 'forget') {
        try { if (sessionStorage.getItem(tabKey) === token) sessionStorage.removeItem(tabKey); } catch {}
        try { if (cookie() === token) writeCookie('', 0); } catch {}
        setStateValue('reply', {done: true});
    }
}
""")


@contextmanager
def database():
    with closing(sqlite3.connect(DB_PATH, timeout=10)) as conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.row_factory = sqlite3.Row
        with conn:
            yield conn


def initialize():
    with database() as conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY COLLATE NOCASE,
                salt BLOB NOT NULL, password_hash BLOB NOT NULL
            );
            CREATE TABLE IF NOT EXISTS entries (
                id INTEGER PRIMARY KEY, day TEXT NOT NULL, is_event INTEGER NOT NULL,
                prepared INTEGER NOT NULL, sold INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS remembered_devices (
                token_hash BLOB PRIMARY KEY, username TEXT NOT NULL REFERENCES users(username),
                expires_at INTEGER NOT NULL
            );
        """)
        # Serialize the migration when two sessions open the same older database.
        conn.execute("BEGIN IMMEDIATE")
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(notifications)")}
        if columns and "reply_to" not in columns:
            conn.execute("ALTER TABLE notifications RENAME TO old_event_alerts")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS notifications (
                id INTEGER PRIMARY KEY, entry_id INTEGER REFERENCES entries(id),
                sender TEXT NOT NULL REFERENCES users(username),
                recipient TEXT NOT NULL REFERENCES users(username),
                note TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
                is_read INTEGER NOT NULL DEFAULT 0,
                reply_to INTEGER REFERENCES notifications(id)
            )
        """)
        if columns and "reply_to" not in columns:
            conn.execute("""
                INSERT INTO notifications (id, entry_id, sender, recipient, note, created_at, is_read)
                SELECT id, entry_id, sender, recipient, note, created_at, is_read FROM old_event_alerts
            """)
            conn.execute("DROP TABLE old_event_alerts")
        conn.execute("CREATE INDEX IF NOT EXISTS inbox_index ON notifications(recipient, id)")
        conn.execute("CREATE INDEX IF NOT EXISTS sent_index ON notifications(sender, id)")


def password_hash(password, salt):
    return hashlib.scrypt(password.encode(), salt=salt, n=2**15, r=8, p=1,
                          dklen=32, maxmem=64 * 1024 * 1024)


def issue_device_token(username, lifetime=REMEMBER_SECONDS):
    token = secrets.token_hex(32)
    now = int(time.time())
    with database() as conn:
        conn.execute("DELETE FROM remembered_devices WHERE expires_at <= ?", (now,))
        conn.execute("INSERT INTO remembered_devices VALUES (?, ?, ?)",
                     (hashlib.sha256(token.encode()).digest(), username, now + lifetime))
    return token


def remembered_user(token):
    if not isinstance(token, str) or not re.fullmatch(r"[a-f0-9]{64}", token):
        return None
    with database() as conn:
        row = conn.execute(
            "SELECT username FROM remembered_devices WHERE token_hash = ? AND expires_at > ?",
            (hashlib.sha256(token.encode()).digest(), int(time.time())),
        ).fetchone()
    return row["username"] if row else None


def end_login():
    token = st.session_state.get("device_token")
    if token:
        with database() as conn:
            conn.execute("DELETE FROM remembered_devices WHERE token_hash = ?",
                         (hashlib.sha256(token.encode()).digest(),))
    st.session_state.clear()
    st.session_state.checked_device = True
    if token:
        st.session_state.login_update = ("forget", token, 0)
    st.rerun()


def check_active_device():
    token = st.session_state.get("device_token")
    if token and remembered_user(token) != st.session_state.get("username"):
        end_login()


def account_panel():
    if not st.session_state.get("checked_device"):
        result = device_cookie(key="load_login", data={"action": "read", "name": COOKIE_NAME},
                               default={"reply": None}, on_reply_change=lambda: None)
        if result.reply is None:
            st.sidebar.caption("Checking your saved sign-in…")
            return
        st.session_state.checked_device = True
        for token in (result.reply.get("tab"), result.reply.get("device")):
            owner = remembered_user(token)
            if owner:
                st.session_state.username = owner
                st.session_state.device_token = token
                break

    if "login_update" in st.session_state:
        action, token, max_age = st.session_state.login_update
        result = device_cookie(
            key=f"{action}_login", data={"action": action, "name": COOKIE_NAME, "token": token, "maxAge": max_age},
            default={"reply": None}, on_reply_change=lambda: None,
        )
        if result.reply is None:
            st.sidebar.caption("Saving your sign-in…" if action == "save" else "Signing out…")
            return
        del st.session_state.login_update
        if action == "save":
            if max_age and result.reply.get("savedDevice"):
                st.session_state.login_notice = "This browser will remember you for 30 days."
            elif max_age or not result.reply.get("savedTab"):
                st.session_state.login_notice = ("This browser only saved your sign-in for this tab."
                                                if result.reply.get("savedTab") else
                                                "Browser storage is blocked. Refreshing will require signing in again.")

    check_active_device()
    user = st.session_state.get("username")
    if user:
        st.sidebar.text(f"Signed in as {user}")
        if st.session_state.get("login_notice"):
            st.sidebar.caption(st.session_state.login_notice)
        if st.sidebar.button("Sign out"):
            end_login()
        return user

    with st.sidebar.expander("Sign in to send or receive alerts"):
        mode = st.radio("Account", ["Sign in", "Create account"], horizontal=True)
        with st.form("account", clear_on_submit=True):
            username = st.text_input("Username", max_chars=30).strip().lower()
            password = st.text_input("Password", type="password", max_chars=128)
            remember = st.checkbox("Remember me on this device for 30 days", value=False)
            submitted = st.form_submit_button(mode)
        if submitted:
            if mode == "Create account":
                if not re.fullmatch(r"[a-z0-9_]{3,30}", username):
                    st.error("Use 3–30 letters, numbers or underscores for your username.")
                    return
                if len(password) < 8:
                    st.error("Use a password with at least 8 characters.")
                    return
                salt = os.urandom(16)
                try:
                    with database() as conn:
                        conn.execute("INSERT INTO users VALUES (?, ?, ?)",
                                     (username, salt, password_hash(password, salt)))
                except sqlite3.IntegrityError:
                    st.error("That username is taken.")
                    return
            else:
                with database() as conn:
                    row = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
                if row is None or not hmac.compare_digest(password_hash(password, row["salt"]), row["password_hash"]):
                    st.error("Check your username and password.")
                    return
            st.session_state.username = username
            token = issue_device_token(username, REMEMBER_SECONDS if remember else 24 * 60 * 60)
            st.session_state.device_token = token
            st.session_state.login_update = ("save", token, REMEMBER_SECONDS if remember else 0)
            st.rerun()


def check_recipient(conn, sender, recipient):
    if not sender:
        raise ValueError("Sign in to send a message.")
    if sender.lower() == recipient:
        raise ValueError("Enter another person's username.")
    if not conn.execute("SELECT 1 FROM users WHERE username = ?", (recipient,)).fetchone():
        raise ValueError("No account has that username. Check the spelling or ask them to create one.")


def save_entry(day, event, prepared, sold, sender, recipient, note):
    with database() as conn:
        if recipient:
            recipient = recipient.strip().lower()
            if not event:
                raise ValueError("Select a special event to send an event alert.")
            check_recipient(conn, sender, recipient)
        entry = conn.execute(
            "INSERT INTO entries (day, is_event, prepared, sold) VALUES (?, ?, ?, ?)",
            (day, int(event), prepared, sold),
        )
        if recipient:
            conn.execute(
                "INSERT INTO notifications (entry_id, sender, recipient, note) VALUES (?, ?, ?, ?)",
                (entry.lastrowid, sender, recipient, note),
            )


def send_message(sender, recipient, body, reply_to=None):
    recipient, body = recipient.strip().lower(), body.strip()
    if not 1 <= len(body) <= 500:
        raise ValueError("Write a message between 1 and 500 characters.")
    with database() as conn:
        check_recipient(conn, sender, recipient)
        if reply_to is not None:
            parent = conn.execute("""
                SELECT id FROM notifications WHERE id = ? AND recipient = ? AND sender = ?
            """, (reply_to, sender, recipient)).fetchone()
            if not parent:
                raise ValueError("Choose a message from your inbox to reply to.")
            conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ?", (parent["id"],))
        conn.execute("""
            INSERT INTO notifications (sender, recipient, note, reply_to) VALUES (?, ?, ?, ?)
        """, (sender, recipient, body, reply_to))


def compose_message(user):
    reply = st.session_state.get("reply_target")
    if st.session_state.pop("reset_message", False):
        st.session_state.pop("message_body", None)
        st.session_state.pop("message_to", None)
    if confirmation := st.session_state.pop("message_confirmation", None):
        st.success(confirmation)
    if reply:
        st.text(f"Replying to {reply['sender']} · {reply['preview']}")
        if st.button("Cancel reply"):
            del st.session_state.reply_target
            st.rerun()
    with st.form("compose_message"):
        recipient = reply["sender"] if reply else st.text_input(
            "To", placeholder="FoodSense username", max_chars=30, key="message_to"
        )
        body = st.text_area("Message", max_chars=500, key="message_body")
        submitted = st.form_submit_button("Send reply" if reply else "Send message")
    if submitted:
        try:
            send_message(user, recipient, body, reply["id"] if reply else None)
        except ValueError as error:
            st.error(str(error))
        else:
            st.session_state.message_confirmation = f"Message sent to {recipient.strip().lower()}."
            st.session_state.reset_message = True
            st.session_state.pop("reply_target", None)
            st.rerun()


@st.fragment(run_every="5s")
def show_inbox(user):
    check_active_device()
    folder = st.radio("Mailbox", ["Inbox", "Sent"], horizontal=True)
    incoming = folder == "Inbox"
    owner_column = "recipient" if incoming else "sender"
    limit_key = f"limit_{folder}"
    limit = st.session_state.get(limit_key, 10)
    with database() as conn:
        conn.execute("BEGIN")
        unread, latest = conn.execute("""
            SELECT COUNT(*), COALESCE(MAX(id), 0) FROM notifications
            WHERE recipient = ? AND is_read = 0
        """, (user,)).fetchone()
        rows = conn.execute(f"""
            SELECT n.*, e.day, p.note AS parent_note, pe.day AS parent_day
            FROM notifications n
            LEFT JOIN entries e ON e.id = n.entry_id
            LEFT JOIN notifications p ON p.id = n.reply_to
            LEFT JOIN entries pe ON pe.id = p.entry_id
            WHERE n.{owner_column} = ? ORDER BY n.id DESC LIMIT ?
        """, (user, limit + 1)).fetchall()
    if latest > st.session_state.get("last_alert_id", latest):
        st.toast("New message in your FoodSense inbox", icon="🔔")
    st.session_state.last_alert_id = max(st.session_state.get("last_alert_id", 0), latest)
    st.subheader(f"{folder} · {unread} unread in inbox" if not incoming else f"Inbox · {unread} unread")
    if not rows:
        st.caption("Your event alerts and messages will appear here." if incoming else "Your sent messages will appear here.")
    for row in rows[:limit]:
        with st.container(border=True):
            who = f"From {row['sender']}" if incoming else f"To {row['recipient']}"
            status = "Read" if row["is_read"] else "Unread"
            st.text(f"{who} · {status}")
            if row["day"]:
                st.text(f"Special event · {row['day']}")
            if row["reply_to"]:
                context = row["parent_note"] or f"Special event · {row['parent_day']}"
                st.text(f"Reply to: {context[:100]}")
            if row["note"]:
                st.text(row["note"])
            st.caption(f"{row['created_at']} UTC")
            if incoming:
                reply_col, read_col = st.columns(2)
                if reply_col.button("Reply", key=f"reply_{row['id']}"):
                    st.session_state.reply_target = {
                        "id": row["id"], "sender": row["sender"],
                        "preview": row["note"][:100] or f"Special event · {row['day']}",
                    }
                    st.rerun()
                if not row["is_read"] and read_col.button("Mark as read", key=f"read_{row['id']}"):
                    with database() as conn:
                        conn.execute("UPDATE notifications SET is_read = 1 WHERE id = ? AND recipient = ?",
                                     (row["id"], user))
                    st.rerun()
    if len(rows) > limit and st.button("Show older messages"):
        st.session_state[limit_key] = limit + 10
        st.rerun()


def main():
    st.title("🍽️ FoodSense: Campus Canteen Demand Predictor")
    initialize()
    user = account_panel()
    st.sidebar.header("Log Today's Data")
    day = st.sidebar.selectbox("Day of the Week", DAYS)
    event = st.sidebar.checkbox("Special Event / Exam Day?")
    recipient = note = ""
    if event:
        if user:
            recipient = st.sidebar.text_input("Notify someone (optional)", placeholder="Their FoodSense username",
                                              max_chars=30).strip().lower()
            if recipient:
                note = st.sidebar.text_area("Event message (optional)", max_chars=500).strip()
        else:
            st.sidebar.caption("Sign in above to notify someone about this event.")
    prepared = st.sidebar.number_input("Meals Prepared", min_value=50, max_value=500, value=200)
    sold = st.sidebar.number_input("Meals Sold", min_value=0, max_value=500, value=180)
    if st.sidebar.button("Save Entry"):
        try:
            save_entry(day, event, prepared, sold, user, recipient, note)
        except ValueError as error:
            st.sidebar.error(str(error))
        else:
            message = f"Entry saved. Event alert sent to {recipient}." if recipient else "Entry saved successfully!"
            st.sidebar.success(message)

    if user:
        st.subheader("🔔 Messages")
        compose_message(user)
        show_inbox(user)
    elif st.session_state.get("checked_device") and "login_update" not in st.session_state:
        st.info("Sign in from the sidebar to send messages and receive event alerts.")

    with database() as conn:
        saved = conn.execute("SELECT day, is_event, prepared, sold FROM entries ORDER BY id").fetchall()
    df = pd.DataFrame([*SAMPLE_ROWS, *saved], columns=COLUMNS)
    st.subheader("📊 Demand Prediction for Tomorrow")
    features = ["Is_Event", "Meals_Prepared"]
    model = LinearRegression().fit(df[features], df["Meals_Sold"])
    tomorrow = pd.DataFrame([[0, 200]], columns=features)
    st.metric(label="Predicted Meals Needed Tomorrow", value=int(model.predict(tomorrow)[0]))
    st.subheader("📋 Historical Canteen Log")
    st.dataframe(df, use_container_width=True)


if __name__ == "__main__":
    main()


# Run with: python -m streamlit run foodsense_notifications.py
