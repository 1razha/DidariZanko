"""
AgriLib Database Layer
SQLite database with full schema for users, books, documents, problems, categories
"""
import sqlite3
import os
import hashlib
import secrets
from datetime import datetime

DB_PATH = os.path.join(os.path.dirname(__file__), "agrilib.db")


def get_connection():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db():
    """Create all tables and seed initial data."""
    conn = get_connection()
    c = conn.cursor()

    # ── USERS ──────────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        username      TEXT    NOT NULL UNIQUE,
        email         TEXT    NOT NULL UNIQUE,
        password_hash TEXT    NOT NULL,
        salt          TEXT    NOT NULL,
        full_name     TEXT,
        role          TEXT    NOT NULL DEFAULT 'user',   -- user | admin | moderator
        bio           TEXT,
        country       TEXT,
        avatar_url    TEXT,
        is_active     INTEGER NOT NULL DEFAULT 1,
        created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
        last_login    TEXT
    )""")

    # ── CATEGORIES ─────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS categories (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT NOT NULL UNIQUE,
        slug        TEXT NOT NULL UNIQUE,
        icon        TEXT,
        description TEXT,
        book_count  INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    # ── BOOKS / DOCUMENTS ──────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS books (
        id            INTEGER PRIMARY KEY AUTOINCREMENT,
        title         TEXT    NOT NULL,
        author        TEXT    NOT NULL,
        description   TEXT,
        isbn          TEXT,
        publisher     TEXT,
        publish_year  INTEGER,
        language      TEXT    NOT NULL DEFAULT 'English',
        pages         INTEGER,
        file_path     TEXT,
        cover_path    TEXT,
        file_format   TEXT,   -- PDF | EPUB | DOCX | DJVU | TXT | MOBI
        file_size_kb  INTEGER,
        category_id   INTEGER REFERENCES categories(id) ON DELETE SET NULL,
        uploaded_by   INTEGER REFERENCES users(id) ON DELETE SET NULL,
        download_count INTEGER NOT NULL DEFAULT 0,
        view_count    INTEGER NOT NULL DEFAULT 0,
        is_approved   INTEGER NOT NULL DEFAULT 0,
        is_featured   INTEGER NOT NULL DEFAULT 0,
        tags          TEXT,   -- comma-separated
        created_at    TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at    TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    # Full-text search virtual table for books
    c.execute("""
    CREATE VIRTUAL TABLE IF NOT EXISTS books_fts USING fts5(
        title, author, description, tags,
        content='books', content_rowid='id'
    )""")

    # ── PROBLEMS / Q&A ─────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS problems (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        title       TEXT    NOT NULL,
        description TEXT    NOT NULL,
        category    TEXT,   -- pest | soil | irrigation | disease | fertilizer | other
        crop_type   TEXT,
        user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
        status      TEXT    NOT NULL DEFAULT 'open',  -- open | answered | closed
        views       INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now')),
        updated_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    # ── SOLUTIONS ──────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS solutions (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        problem_id  INTEGER NOT NULL REFERENCES problems(id) ON DELETE CASCADE,
        user_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
        content     TEXT    NOT NULL,
        is_accepted INTEGER NOT NULL DEFAULT 0,
        upvotes     INTEGER NOT NULL DEFAULT 0,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    # ── BOOKLISTS ──────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS booklists (
        id          INTEGER PRIMARY KEY AUTOINCREMENT,
        name        TEXT    NOT NULL,
        description TEXT,
        user_id     INTEGER REFERENCES users(id) ON DELETE CASCADE,
        is_public   INTEGER NOT NULL DEFAULT 1,
        created_at  TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    c.execute("""
    CREATE TABLE IF NOT EXISTS booklist_items (
        id           INTEGER PRIMARY KEY AUTOINCREMENT,
        booklist_id  INTEGER NOT NULL REFERENCES booklists(id) ON DELETE CASCADE,
        book_id      INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
        added_at     TEXT    NOT NULL DEFAULT (datetime('now')),
        UNIQUE(booklist_id, book_id)
    )""")

    # ── REVIEWS ────────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS reviews (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        rating     INTEGER NOT NULL CHECK(rating BETWEEN 1 AND 5),
        comment    TEXT,
        created_at TEXT    NOT NULL DEFAULT (datetime('now')),
        UNIQUE(book_id, user_id)
    )""")

    # ── DOWNLOADS LOG ──────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS download_logs (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
        user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
        ip_address TEXT,
        downloaded_at TEXT NOT NULL DEFAULT (datetime('now'))
    )""")

    # ── BOOKMARKS ──────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS bookmarks (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        book_id    INTEGER NOT NULL REFERENCES books(id) ON DELETE CASCADE,
        created_at TEXT    NOT NULL DEFAULT (datetime('now')),
        UNIQUE(user_id, book_id)
    )""")

    # ── AUDIT LOG ──────────────────────────────────────────────────────────────
    c.execute("""
    CREATE TABLE IF NOT EXISTS audit_log (
        id         INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id    INTEGER REFERENCES users(id) ON DELETE SET NULL,
        action     TEXT    NOT NULL,
        target     TEXT,
        detail     TEXT,
        ip_address TEXT,
        created_at TEXT    NOT NULL DEFAULT (datetime('now'))
    )""")

    # ── INDEXES ────────────────────────────────────────────────────────────────
    c.execute("CREATE INDEX IF NOT EXISTS idx_books_category ON books(category_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_books_uploader ON books(uploaded_by)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_books_approved ON books(is_approved)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_problems_status ON problems(status)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_solutions_problem ON solutions(problem_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_reviews_book ON reviews(book_id)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_bookmarks_user ON bookmarks(user_id)")

    conn.commit()
    _seed_data(conn)
    conn.close()
    print(f"[DB] Database initialized at {DB_PATH}")


def _seed_data(conn):
    c = conn.cursor()

    # Check if already seeded
    c.execute("SELECT COUNT(*) FROM categories")
    if c.fetchone()[0] > 0:
        return

    # Seed categories
    categories = [
        ("Crop Farming",       "crop-farming",       "🌾", "Books on growing cereals, vegetables, and field crops",   3200),
        ("Livestock",          "livestock",           "🐄", "Animal husbandry, feeding, and veterinary care",          2100),
        ("Horticulture",       "horticulture",        "🌻", "Fruits, flowers, ornamental plants and gardens",          1800),
        ("Soil Science",       "soil-science",        "🌍", "Soil health, composition, pH management",                  950),
        ("Agronomy",           "agronomy",            "🔬", "Scientific crop production and management",               1400),
        ("Aquaculture",        "aquaculture",         "🐟", "Fish farming, ponds, and water-based agriculture",         780),
        ("Food Science",       "food-science",        "🍎", "Food processing, preservation and nutrition",             1100),
        ("Agri Engineering",   "agri-engineering",    "⚙️",  "Farm machinery, irrigation systems, automation",          640),
        ("Forestry",           "forestry",            "🌲", "Forest management, timber, and agroforestry",              890),
        ("Organic Farming",    "organic-farming",     "♻️",  "Chemical-free, sustainable, and biodynamic farming",      720),
    ]
    c.executemany(
        "INSERT INTO categories(name,slug,icon,description,book_count) VALUES(?,?,?,?,?)",
        categories
    )

    # Seed admin user
    salt = secrets.token_hex(16)
    pw_hash = hashlib.sha256((salt + "admin123").encode()).hexdigest()
    c.execute("""
        INSERT INTO users(username,email,password_hash,salt,full_name,role)
        VALUES(?,?,?,?,?,?)
    """, ("admin", "admin@agrilib.com", pw_hash, salt, "AgriLib Admin", "admin"))

    # Seed sample books
    books = [
        ("Modern Crop Science",         "J. Harrison",   "Comprehensive guide to contemporary crop science techniques.", 2021, "Crop Farming",     1),
        ("Soil Health Handbook",         "M. Patel",      "Everything you need to know about maintaining healthy soil.",  2020, "Soil Science",     1),
        ("Integrated Pest Management",   "R. Singh",      "Practical IPM strategies for sustainable pest control.",       2022, "Crop Farming",     1),
        ("Precision Agriculture",        "K. Williams",   "Using GPS, drones and IoT for modern farm management.",        2023, "Agri Engineering", 1),
        ("Organic Farming Guide",        "A. Chen",       "Step-by-step guide to transitioning to organic methods.",      2021, "Organic Farming",  1),
        ("Water-Smart Farming",          "L. Okonkwo",    "Drip irrigation, water harvesting and drought adaptation.",    2022, "Agri Engineering", 1),
        ("Crop Rotation Mastery",        "D. Müller",     "Maximising yields through scientific crop rotation plans.",    2020, "Agronomy",         1),
        ("Livestock Nutrition",          "S. Ahmed",      "Optimal feeding strategies for cattle, poultry and swine.",   2021, "Livestock",        1),
        ("Climate-Smart Agriculture",   "T. Nguyen",     "Adapting farming practices for a changing climate.",           2023, "Agronomy",         1),
        ("Horticulture Essentials",      "P. Garcia",     "Growing fruits, vegetables and ornamentals successfully.",     2022, "Horticulture",     1),
    ]
    c.execute("SELECT id, name FROM categories")
    cat_map = {row["name"]: row["id"] for row in c.fetchall()}

    for title, author, desc, year, cat_name, _ in books:
        cat_id = cat_map.get(cat_name)
        c.execute("""
            INSERT INTO books(title,author,description,publish_year,category_id,is_approved,is_featured,file_format)
            VALUES(?,?,?,?,?,1,1,'PDF')
        """, (title, author, desc, year, cat_id))

    # Seed sample problems
    problems_data = [
        ("Yellow leaves on tomato plants", "My tomato plants are developing yellow leaves. What could be the cause?", "disease",    "Tomato"),
        ("Aphid infestation in wheat",     "Large aphid colonies appearing on wheat stems. How to manage organically?",  "pest",       "Wheat"),
        ("Soil pH too acidic",             "My soil pH is around 4.5, crops are underperforming. How to fix?",           "soil",       "General"),
        ("Overwatering or underwatering?", "Cucumber leaves are wilting despite regular irrigation. Please advise.",     "irrigation", "Cucumber"),
    ]
    c.execute("SELECT id FROM users WHERE username='admin'")
    admin_id = c.fetchone()["id"]
    for title, desc, cat, crop in problems_data:
        c.execute("""
            INSERT INTO problems(title,description,category,crop_type,user_id,status)
            VALUES(?,?,?,?,?,'answered')
        """, (title, desc, cat, crop, admin_id))

    conn.commit()
    print("[DB] Seed data inserted.")


# ── Helper utilities ───────────────────────────────────────────────────────────

def hash_password(password: str) -> tuple[str, str]:
    salt = secrets.token_hex(16)
    pw_hash = hashlib.sha256((salt + password).encode()).hexdigest()
    return pw_hash, salt


def verify_password(password: str, pw_hash: str, salt: str) -> bool:
    return hashlib.sha256((salt + password).encode()).hexdigest() == pw_hash
