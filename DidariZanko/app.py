"""
AgriLib Backend API
Flask REST API with SQLite database
Run: python app.py
"""
import os
import jwt
import json
import sqlite3
import secrets
import hashlib
from datetime import datetime, timedelta, timezone
from functools import wraps
from flask import Flask, request, jsonify, g, send_from_directory
from dotenv import load_dotenv
from werkzeug.utils import secure_filename

load_dotenv()
from database import get_connection, init_db, hash_password, verify_password

# ── App setup ──────────────────────────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
app = Flask(__name__, static_folder=BASE_DIR, static_url_path="")
app.config["SECRET_KEY"]     = os.getenv("SECRET_KEY", "agrilib-dev-key-please-set-env-variable")
app.config["UPLOAD_FOLDER"]  = os.path.join(BASE_DIR, "uploads")
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024   # 50 MB
ALLOWED_EXTENSIONS = {"pdf","epub","docx","djvu","txt","mobi"}
JWT_EXPIRY_HOURS = 24

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)


# ── CORS middleware ────────────────────────────────────────────────────────────
@app.after_request
def add_cors_headers(response):
    response.headers["Access-Control-Allow-Origin"]  = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET,POST,PUT,DELETE,PATCH,OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type,Authorization"
    return response

@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        return jsonify({}), 200


# ── JWT helpers ────────────────────────────────────────────────────────────────
def create_token(user_id: int, role: str) -> str:
    payload = {
        "sub":  str(user_id),
        "role": role,
        "iat":  datetime.now(timezone.utc),
        "exp":  datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRY_HOURS),
    }
    return jwt.encode(payload, app.config["SECRET_KEY"], algorithm="HS256")


def decode_token(token: str) -> dict | None:
    try:
        return jwt.decode(token, app.config["SECRET_KEY"], algorithms=["HS256"])
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        token = auth[7:] if auth.startswith("Bearer ") else request.args.get("token")
        if not token:
            return error("Unauthorized – token required", 401)
        payload = decode_token(token)
        if not payload:
            return error("Token invalid or expired", 401)
        try:
            g.user_id = int(payload["sub"])
        except (KeyError, TypeError, ValueError):
            return error("Token invalid or expired", 401)
        g.user_role = payload["role"]
        return f(*args, **kwargs)
    return decorated


def require_admin(f):
    @wraps(f)
    @require_auth
    def decorated(*args, **kwargs):
        if g.user_role not in ("admin", "moderator"):
            return error("Forbidden – admin only", 403)
        return f(*args, **kwargs)
    return decorated


# ── Response helpers ───────────────────────────────────────────────────────────
def ok(data=None, message="OK", status=200):
    return jsonify({"success": True, "message": message, "data": data}), status

def error(message="Error", status=400):
    return jsonify({"success": False, "message": message, "data": None}), status


@app.errorhandler(413)
def file_too_large(_err):
    return error("File is too large. Maximum upload size is 50 MB.", 413)

def paginate(query_fn, page, per_page=20):
    offset = (page - 1) * per_page
    return query_fn(per_page, offset)


# ── File helpers ───────────────────────────────────────────────────────────────
def allowed_file(filename):
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS

def secure_name(filename):
    return secure_filename(filename) or "upload"


# ══════════════════════════════════════════════════════════════════════════════
# AUTH ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/auth/register", methods=["POST"])
def register():
    """POST /api/auth/register  — create a new user account"""
    data = request.get_json() or {}
    username  = (data.get("username") or "").strip()
    email     = (data.get("email") or "").strip().lower()
    password  = data.get("password") or ""
    full_name = (data.get("full_name") or "").strip()

    if not username or not email or not password:
        return error("username, email and password are required")
    if len(password) < 6:
        return error("Password must be at least 6 characters")
    if "@" not in email:
        return error("Invalid email address")

    pw_hash, salt = hash_password(password)
    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO users(username,email,password_hash,salt,full_name)
            VALUES(?,?,?,?,?)
        """, (username, email, pw_hash, salt, full_name or username))
        conn.commit()
        c = conn.execute("SELECT id,role FROM users WHERE email=?", (email,))
        user = c.fetchone()
        token = create_token(user["id"], user["role"])
        _audit(conn, user["id"], "register", "user", username)
        conn.commit()
        return ok({"token": token, "user_id": user["id"], "role": user["role"]},
                  "Account created", 201)
    except sqlite3.IntegrityError as e:
        return error("Username or email already taken")
    finally:
        conn.close()


@app.route("/api/auth/login", methods=["POST"])
def login():
    """POST /api/auth/login  — authenticate and receive JWT"""
    data     = request.get_json() or {}
    email    = (data.get("email") or "").strip().lower()
    password = data.get("password") or ""

    if not email or not password:
        return error("email and password are required")

    conn = get_connection()
    try:
        c = conn.execute("SELECT * FROM users WHERE email=? AND is_active=1", (email,))
        user = c.fetchone()
        if not user or not verify_password(password, user["password_hash"], user["salt"]):
            return error("Invalid email or password", 401)

        conn.execute("UPDATE users SET last_login=datetime('now') WHERE id=?", (user["id"],))
        _audit(conn, user["id"], "login", "user", email)
        conn.commit()
        token = create_token(user["id"], user["role"])
        return ok({
            "token":    token,
            "user_id":  user["id"],
            "username": user["username"],
            "role":     user["role"],
            "full_name":user["full_name"],
        }, "Login successful")
    finally:
        conn.close()


@app.route("/api/auth/me", methods=["GET"])
@require_auth
def me():
    """GET /api/auth/me  — get current user profile"""
    conn = get_connection()
    try:
        c = conn.execute("""
            SELECT id,username,email,full_name,role,bio,country,avatar_url,created_at,last_login
            FROM users WHERE id=?
        """, (g.user_id,))
        user = c.fetchone()
        if not user:
            return error("User not found", 404)
        return ok(dict(user))
    finally:
        conn.close()


@app.route("/api/auth/me", methods=["PUT"])
@require_auth
def update_profile():
    """PUT /api/auth/me  — update current user profile"""
    data = request.get_json() or {}
    fields = {}
    for field in ("full_name","bio","country","avatar_url"):
        if field in data:
            fields[field] = data[field]
    if not fields:
        return error("Nothing to update")

    conn = get_connection()
    try:
        sets   = ", ".join(f"{k}=?" for k in fields)
        values = list(fields.values()) + [g.user_id]
        conn.execute(f"UPDATE users SET {sets} WHERE id=?", values)
        conn.commit()
        return ok(None, "Profile updated")
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# CATEGORIES ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/categories", methods=["GET"])
def get_categories():
    """GET /api/categories  — list all categories"""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM categories ORDER BY name").fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/categories", methods=["POST"])
@require_admin
def create_category():
    """POST /api/categories  — create a new category (admin only)"""
    data = request.get_json() or {}
    name = (data.get("name") or "").strip()
    slug = (data.get("slug") or "").strip().lower().replace(" ", "-")
    icon = data.get("icon") or "📁"
    description = data.get("description") or ""
    book_count = int(data.get("book_count") or 0)
    if not name or not slug:
        return error("name and slug are required")
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO categories(name,slug,icon,description,book_count) VALUES(?,?,?,?,?)",
            (name, slug, icon, description, book_count)
        )
        conn.commit()
        _audit(conn, g.user_id, "create_category", "category", name)
        conn.commit()
        return ok({"name": name, "slug": slug}, "Category created", 201)
    except sqlite3.IntegrityError:
        return error("Category name or slug already exists")
    finally:
        conn.close()


@app.route("/api/categories/<slug>", methods=["GET"])
def get_category(slug):
    """GET /api/categories/<slug>  — get single category with its books"""
    conn = get_connection()
    try:
        cat = conn.execute("SELECT * FROM categories WHERE slug=?", (slug,)).fetchone()
        if not cat:
            return error("Category not found", 404)
        page    = int(request.args.get("page", 1))
        per_page = int(request.args.get("per_page", 20))
        offset  = (page - 1) * per_page
        books   = conn.execute("""
            SELECT b.*, c.name AS category_name, u.username AS uploader
            FROM books b
            LEFT JOIN categories c ON b.category_id=c.id
            LEFT JOIN users u ON b.uploaded_by=u.id
            WHERE b.category_id=? AND b.is_approved=1
            ORDER BY b.download_count DESC
            LIMIT ? OFFSET ?
        """, (cat["id"], per_page, offset)).fetchall()
        total = conn.execute("SELECT COUNT(*) FROM books WHERE category_id=? AND is_approved=1",
                             (cat["id"],)).fetchone()[0]
        return ok({
            "category": dict(cat),
            "books":    [dict(b) for b in books],
            "total":    total,
            "page":     page,
            "per_page": per_page,
        })
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# BOOKS ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/books", methods=["GET"])
def list_books():
    """GET /api/books  — list books with optional filters
    Query params: page, per_page, category, language, year, sort, format
    """
    page      = int(request.args.get("page", 1))
    per_page  = int(request.args.get("per_page", 20))
    offset    = (page - 1) * per_page
    category  = request.args.get("category")
    language  = request.args.get("language")
    year      = request.args.get("year")
    fmt       = request.args.get("format")
    sort      = request.args.get("sort", "popular")  # popular | newest | title

    sort_map = {
        "popular": "b.download_count DESC",
        "newest":  "b.created_at DESC",
        "title":   "b.title ASC",
    }
    order_by = sort_map.get(sort, "b.download_count DESC")

    where   = ["b.is_approved=1"]
    params  = []
    if category:
        where.append("c.slug=?"); params.append(category)
    if language:
        where.append("b.language=?"); params.append(language)
    if year:
        where.append("b.publish_year=?"); params.append(int(year))
    if fmt:
        where.append("b.file_format=?"); params.append(fmt.upper())

    where_str = " AND ".join(where)
    conn = get_connection()
    try:
        total = conn.execute(f"""
            SELECT COUNT(*) FROM books b
            LEFT JOIN categories c ON b.category_id=c.id
            WHERE {where_str}
        """, params).fetchone()[0]

        rows = conn.execute(f"""
            SELECT b.*, c.name AS category_name, u.username AS uploader
            FROM books b
            LEFT JOIN categories c ON b.category_id=c.id
            LEFT JOIN users u ON b.uploaded_by=u.id
            WHERE {where_str}
            ORDER BY {order_by}
            LIMIT ? OFFSET ?
        """, params + [per_page, offset]).fetchall()

        return ok({
            "books":    [dict(r) for r in rows],
            "total":    total,
            "page":     page,
            "per_page": per_page,
            "pages":    (total + per_page - 1) // per_page,
        })
    finally:
        conn.close()


@app.route("/api/books/featured", methods=["GET"])
def featured_books():
    """GET /api/books/featured  — get featured books"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT b.*, c.name AS category_name
            FROM books b
            LEFT JOIN categories c ON b.category_id=c.id
            WHERE b.is_featured=1 AND b.is_approved=1
            ORDER BY b.download_count DESC LIMIT 10
        """).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/books/search", methods=["GET"])
def search_books():
    """GET /api/books/search?q=<query>  — full-text search"""
    q = (request.args.get("q") or "").strip()
    if not q:
        return error("Search query 'q' is required")

    page     = int(request.args.get("page", 1))
    per_page = int(request.args.get("per_page", 20))
    offset   = (page - 1) * per_page

    conn = get_connection()
    try:
        # Try FTS5 first
        try:
            rows = conn.execute("""
                SELECT b.*, c.name AS category_name
                FROM books_fts f
                JOIN books b ON f.rowid = b.id
                LEFT JOIN categories c ON b.category_id=c.id
                WHERE books_fts MATCH ? AND b.is_approved=1
                ORDER BY rank
                LIMIT ? OFFSET ?
            """, (q, per_page, offset)).fetchall()
        except Exception:
            # Fallback to LIKE
            like = f"%{q}%"
            rows = conn.execute("""
                SELECT b.*, c.name AS category_name
                FROM books b
                LEFT JOIN categories c ON b.category_id=c.id
                WHERE (b.title LIKE ? OR b.author LIKE ? OR b.description LIKE ?)
                  AND b.is_approved=1
                LIMIT ? OFFSET ?
            """, (like, like, like, per_page, offset)).fetchall()

        return ok({"query": q, "results": [dict(r) for r in rows], "count": len(rows)})
    finally:
        conn.close()


@app.route("/api/books/<int:book_id>", methods=["GET"])
def get_book(book_id):
    """GET /api/books/<id>  — get single book details"""
    conn = get_connection()
    try:
        book = conn.execute("""
            SELECT b.*, c.name AS category_name, u.username AS uploader,
                   ROUND(AVG(r.rating),1) AS avg_rating, COUNT(r.id) AS review_count
            FROM books b
            LEFT JOIN categories c ON b.category_id=c.id
            LEFT JOIN users u ON b.uploaded_by=u.id
            LEFT JOIN reviews r ON r.book_id=b.id
            WHERE b.id=? AND b.is_approved=1
        """, (book_id,)).fetchone()
        if not book:
            return error("Book not found", 404)
        conn.execute("UPDATE books SET view_count=view_count+1 WHERE id=?", (book_id,))
        conn.commit()
        return ok(dict(book))
    finally:
        conn.close()


@app.route("/api/books", methods=["POST"])
@require_auth
def upload_book():
    """POST /api/books  — upload a new book (multipart/form-data)"""
    title       = (request.form.get("title") or "").strip()
    author      = (request.form.get("author") or "").strip()
    description = (request.form.get("description") or "").strip()
    category_id = request.form.get("category_id") or None
    language    = request.form.get("language", "English")
    publisher   = request.form.get("publisher", "")
    publish_year= request.form.get("publish_year") or None
    tags        = request.form.get("tags", "")

    if not title or not author:
        return error("title and author are required")
    if category_id:
        try:
            category_id = int(category_id)
        except ValueError:
            return error("Invalid category")
    if publish_year:
        try:
            publish_year = int(publish_year)
        except ValueError:
            return error("Invalid publish year")

    file_path = None
    file_format = None
    file_size_kb = None
    if "file" in request.files:
        f = request.files["file"]
        if f.filename and allowed_file(f.filename):
            ext = f.filename.rsplit(".", 1)[1].lower()
            fname = f"{secrets.token_hex(8)}_{secure_name(f.filename)}"
            full_path = os.path.join(app.config["UPLOAD_FOLDER"], fname)
            f.save(full_path)
            file_path    = fname
            file_format  = ext.upper()
            file_size_kb = os.path.getsize(full_path) // 1024
        else:
            return error("File type not allowed")

    conn = get_connection()
    try:
        is_admin = g.user_role in ("admin","moderator")
        cur = conn.execute("""
            INSERT INTO books(title,author,description,category_id,language,publisher,
                              publish_year,file_path,file_format,file_size_kb,
                              uploaded_by,is_approved,tags)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, (title, author, description, category_id, language, publisher,
              publish_year, file_path, file_format, file_size_kb,
              g.user_id, 1 if is_admin else 0, tags))
        book_id = cur.lastrowid

        # Update category count
        if category_id:
            conn.execute("UPDATE categories SET book_count=book_count+1 WHERE id=?", (category_id,))

        _audit(conn, g.user_id, "upload_book", "book", title)
        conn.commit()
        return ok({"book_id": book_id, "approved": is_admin},
                  "Book uploaded" + ("" if is_admin else " – pending approval"), 201)
    finally:
        conn.close()


@app.route("/api/books/<int:book_id>", methods=["PUT"])
@require_auth
def update_book(book_id):
    """PUT /api/books/<id>  — update book metadata (owner or admin)"""
    conn = get_connection()
    try:
        book = conn.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
        if not book:
            return error("Book not found", 404)
        if book["uploaded_by"] != g.user_id and g.user_role not in ("admin","moderator"):
            return error("Forbidden", 403)

        data   = request.get_json() or {}
        fields = {}
        for f in ("title","author","description","language","publisher","publish_year","tags"):
            if f in data:
                fields[f] = data[f]
        if not fields:
            return error("Nothing to update")

        fields["updated_at"] = datetime.now().isoformat()
        sets   = ", ".join(f"{k}=?" for k in fields)
        values = list(fields.values()) + [book_id]
        conn.execute(f"UPDATE books SET {sets} WHERE id=?", values)
        _audit(conn, g.user_id, "update_book", "book", str(book_id))
        conn.commit()
        return ok(None, "Book updated")
    finally:
        conn.close()


@app.route("/api/books/<int:book_id>", methods=["DELETE"])
@require_auth
def delete_book(book_id):
    """DELETE /api/books/<id>  — delete a book (owner or admin)"""
    conn = get_connection()
    try:
        book = conn.execute("SELECT * FROM books WHERE id=?", (book_id,)).fetchone()
        if not book:
            return error("Book not found", 404)
        if book["uploaded_by"] != g.user_id and g.user_role not in ("admin","moderator"):
            return error("Forbidden", 403)

        conn.execute("DELETE FROM books WHERE id=?", (book_id,))
        if book["category_id"]:
            conn.execute("UPDATE categories SET book_count=MAX(book_count-1,0) WHERE id=?",
                         (book["category_id"],))
        _audit(conn, g.user_id, "delete_book", "book", str(book_id))
        conn.commit()

        # Remove file if exists
        if book["file_path"]:
            fp = os.path.join(app.config["UPLOAD_FOLDER"], book["file_path"])
            if os.path.exists(fp):
                os.remove(fp)

        return ok(None, "Book deleted")
    finally:
        conn.close()


@app.route("/api/books/<int:book_id>/download", methods=["GET"])
@require_auth
def download_book(book_id):
    """GET /api/books/<id>/download  — download book file"""
    conn = get_connection()
    try:
        book = conn.execute("SELECT * FROM books WHERE id=? AND is_approved=1", (book_id,)).fetchone()
        if not book:
            return error("Book not found", 404)
        if not book["file_path"]:
            return error("No file available for this book", 404)

        conn.execute("UPDATE books SET download_count=download_count+1 WHERE id=?", (book_id,))
        conn.execute("""
            INSERT INTO download_logs(book_id,user_id,ip_address)
            VALUES(?,?,?)
        """, (book_id, g.user_id, request.remote_addr))
        conn.commit()

        return send_from_directory(app.config["UPLOAD_FOLDER"], book["file_path"],
                                   as_attachment=True)
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# REVIEWS ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/books/<int:book_id>/reviews", methods=["GET"])
def get_reviews(book_id):
    """GET /api/books/<id>/reviews  — list reviews for a book"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT r.*, u.username FROM reviews r
            JOIN users u ON r.user_id=u.id
            WHERE r.book_id=? ORDER BY r.created_at DESC
        """, (book_id,)).fetchall()
        avg = conn.execute("SELECT ROUND(AVG(rating),1) FROM reviews WHERE book_id=?",
                           (book_id,)).fetchone()[0]
        return ok({"reviews": [dict(r) for r in rows], "avg_rating": avg or 0})
    finally:
        conn.close()


@app.route("/api/books/<int:book_id>/reviews", methods=["POST"])
@require_auth
def add_review(book_id):
    """POST /api/books/<id>/reviews  — add or update a review"""
    data    = request.get_json() or {}
    rating  = data.get("rating")
    comment = data.get("comment", "")
    if not rating or int(rating) not in range(1,6):
        return error("rating must be 1–5")

    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO reviews(book_id,user_id,rating,comment)
            VALUES(?,?,?,?)
            ON CONFLICT(book_id,user_id) DO UPDATE SET rating=excluded.rating, comment=excluded.comment
        """, (book_id, g.user_id, int(rating), comment))
        conn.commit()
        return ok(None, "Review saved", 201)
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# PROBLEMS / Q&A ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/problems", methods=["GET"])
def list_problems():
    """GET /api/problems  — list problems with optional filters"""
    page      = int(request.args.get("page", 1))
    per_page  = int(request.args.get("per_page", 20))
    offset    = (page - 1) * per_page
    status    = request.args.get("status")       # open | answered | closed
    category  = request.args.get("category")

    where  = ["1=1"]
    params = []
    if status:
        where.append("p.status=?"); params.append(status)
    if category:
        where.append("p.category=?"); params.append(category)
    where_str = " AND ".join(where)

    conn = get_connection()
    try:
        total = conn.execute(f"SELECT COUNT(*) FROM problems p WHERE {where_str}", params).fetchone()[0]
        rows  = conn.execute(f"""
            SELECT p.*, u.username,
                   (SELECT COUNT(*) FROM solutions s WHERE s.problem_id=p.id) AS solution_count
            FROM problems p
            LEFT JOIN users u ON p.user_id=u.id
            WHERE {where_str}
            ORDER BY p.created_at DESC
            LIMIT ? OFFSET ?
        """, params + [per_page, offset]).fetchall()
        return ok({"problems": [dict(r) for r in rows], "total": total, "page": page})
    finally:
        conn.close()


@app.route("/api/problems/<int:problem_id>", methods=["GET"])
def get_problem(problem_id):
    """GET /api/problems/<id>  — get problem with all solutions"""
    conn = get_connection()
    try:
        p = conn.execute("""
            SELECT p.*, u.username FROM problems p
            LEFT JOIN users u ON p.user_id=u.id
            WHERE p.id=?
        """, (problem_id,)).fetchone()
        if not p:
            return error("Problem not found", 404)

        conn.execute("UPDATE problems SET views=views+1 WHERE id=?", (problem_id,))
        conn.commit()

        solutions = conn.execute("""
            SELECT s.*, u.username FROM solutions s
            LEFT JOIN users u ON s.user_id=u.id
            WHERE s.problem_id=? ORDER BY s.is_accepted DESC, s.upvotes DESC
        """, (problem_id,)).fetchall()

        return ok({
            "problem":   dict(p),
            "solutions": [dict(s) for s in solutions],
        })
    finally:
        conn.close()


@app.route("/api/problems", methods=["POST"])
@require_auth
def create_problem():
    """POST /api/problems  — submit a new farming problem"""
    data = request.get_json() or {}
    title       = (data.get("title") or "").strip()
    description = (data.get("description") or "").strip()
    category    = data.get("category", "other")
    crop_type   = data.get("crop_type", "")

    if not title or not description:
        return error("title and description are required")

    conn = get_connection()
    try:
        cur = conn.execute("""
            INSERT INTO problems(title,description,category,crop_type,user_id)
            VALUES(?,?,?,?,?)
        """, (title, description, category, crop_type, g.user_id))
        _audit(conn, g.user_id, "create_problem", "problem", title)
        conn.commit()
        return ok({"problem_id": cur.lastrowid}, "Problem submitted", 201)
    finally:
        conn.close()


@app.route("/api/problems/<int:problem_id>/solutions", methods=["POST"])
@require_auth
def add_solution(problem_id):
    """POST /api/problems/<id>/solutions  — add a solution to a problem"""
    data    = request.get_json() or {}
    content = (data.get("content") or "").strip()
    if not content:
        return error("content is required")

    conn = get_connection()
    try:
        p = conn.execute("SELECT id FROM problems WHERE id=?", (problem_id,)).fetchone()
        if not p:
            return error("Problem not found", 404)

        cur = conn.execute("""
            INSERT INTO solutions(problem_id,user_id,content)
            VALUES(?,?,?)
        """, (problem_id, g.user_id, content))
        conn.execute("UPDATE problems SET status='answered', updated_at=datetime('now') WHERE id=?",
                     (problem_id,))
        _audit(conn, g.user_id, "add_solution", "problem", str(problem_id))
        conn.commit()
        return ok({"solution_id": cur.lastrowid}, "Solution added", 201)
    finally:
        conn.close()


@app.route("/api/solutions/<int:solution_id>/upvote", methods=["POST"])
@require_auth
def upvote_solution(solution_id):
    """POST /api/solutions/<id>/upvote  — upvote a solution"""
    conn = get_connection()
    try:
        conn.execute("UPDATE solutions SET upvotes=upvotes+1 WHERE id=?", (solution_id,))
        conn.commit()
        return ok(None, "Upvoted")
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# BOOKLISTS ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/booklists", methods=["GET"])
def list_booklists():
    """GET /api/booklists  — list public booklists"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT bl.*, u.username,
                   (SELECT COUNT(*) FROM booklist_items bi WHERE bi.booklist_id=bl.id) AS item_count
            FROM booklists bl
            LEFT JOIN users u ON bl.user_id=u.id
            WHERE bl.is_public=1
            ORDER BY bl.created_at DESC LIMIT 50
        """).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/booklists", methods=["POST"])
@require_auth
def create_booklist():
    """POST /api/booklists  — create a new booklist"""
    data = request.get_json() or {}
    name = (data.get("name") or "").strip()
    if not name:
        return error("name is required")

    conn = get_connection()
    try:
        cur = conn.execute("""
            INSERT INTO booklists(name,description,user_id,is_public)
            VALUES(?,?,?,?)
        """, (name, data.get("description",""), g.user_id, int(data.get("is_public",1))))
        conn.commit()
        return ok({"booklist_id": cur.lastrowid}, "Booklist created", 201)
    finally:
        conn.close()


@app.route("/api/booklists/<int:list_id>/books", methods=["POST"])
@require_auth
def add_to_booklist(list_id):
    """POST /api/booklists/<id>/books  — add a book to a booklist"""
    data    = request.get_json() or {}
    book_id = data.get("book_id")
    if not book_id:
        return error("book_id is required")

    conn = get_connection()
    try:
        bl = conn.execute("SELECT * FROM booklists WHERE id=?", (list_id,)).fetchone()
        if not bl:
            return error("Booklist not found", 404)
        if bl["user_id"] != g.user_id and g.user_role != "admin":
            return error("Forbidden", 403)
        try:
            conn.execute("INSERT INTO booklist_items(booklist_id,book_id) VALUES(?,?)",
                         (list_id, book_id))
            conn.commit()
            return ok(None, "Book added to list", 201)
        except sqlite3.IntegrityError:
            return error("Book already in list")
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# BOOKMARKS ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/bookmarks", methods=["GET"])
@require_auth
def get_bookmarks():
    """GET /api/bookmarks  — get current user's bookmarks"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT b.*, c.name AS category_name
            FROM bookmarks bm
            JOIN books b ON bm.book_id=b.id
            LEFT JOIN categories c ON b.category_id=c.id
            WHERE bm.user_id=? ORDER BY bm.created_at DESC
        """, (g.user_id,)).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/bookmarks/<int:book_id>", methods=["POST"])
@require_auth
def add_bookmark(book_id):
    """POST /api/bookmarks/<book_id>  — bookmark a book"""
    conn = get_connection()
    try:
        try:
            conn.execute("INSERT INTO bookmarks(user_id,book_id) VALUES(?,?)",
                         (g.user_id, book_id))
            conn.commit()
            return ok(None, "Bookmarked", 201)
        except sqlite3.IntegrityError:
            return error("Already bookmarked")
    finally:
        conn.close()


@app.route("/api/bookmarks/<int:book_id>", methods=["DELETE"])
@require_auth
def remove_bookmark(book_id):
    """DELETE /api/bookmarks/<book_id>  — remove a bookmark"""
    conn = get_connection()
    try:
        conn.execute("DELETE FROM bookmarks WHERE user_id=? AND book_id=?",
                     (g.user_id, book_id))
        conn.commit()
        return ok(None, "Bookmark removed")
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# ADMIN ROUTES
# ══════════════════════════════════════════════════════════════════════════════

@app.route("/api/admin/pending-books", methods=["GET"])
@require_admin
def pending_books():
    """GET /api/admin/pending-books  — list unapproved books"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT b.*, u.username AS uploader FROM books b
            LEFT JOIN users u ON b.uploaded_by=u.id
            WHERE b.is_approved=0 ORDER BY b.created_at ASC
        """).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/admin/books/<int:book_id>/approve", methods=["PATCH"])
@require_admin
def approve_book(book_id):
    """PATCH /api/admin/books/<id>/approve  — approve a book"""
    conn = get_connection()
    try:
        conn.execute("UPDATE books SET is_approved=1 WHERE id=?", (book_id,))
        _audit(conn, g.user_id, "approve_book", "book", str(book_id))
        conn.commit()
        return ok(None, "Book approved")
    finally:
        conn.close()


@app.route("/api/admin/stats", methods=["GET"])
@require_admin
def admin_stats():
    """GET /api/admin/stats  — platform statistics"""
    conn = get_connection()
    try:
        stats = {
            "total_books":      conn.execute("SELECT COUNT(*) FROM books WHERE is_approved=1").fetchone()[0],
            "pending_books":    conn.execute("SELECT COUNT(*) FROM books WHERE is_approved=0").fetchone()[0],
            "total_users":      conn.execute("SELECT COUNT(*) FROM users").fetchone()[0],
            "total_problems":   conn.execute("SELECT COUNT(*) FROM problems").fetchone()[0],
            "open_problems":    conn.execute("SELECT COUNT(*) FROM problems WHERE status='open'").fetchone()[0],
            "total_downloads":  conn.execute("SELECT COUNT(*) FROM download_logs").fetchone()[0],
            "total_reviews":    conn.execute("SELECT COUNT(*) FROM reviews").fetchone()[0],
            "total_solutions":  conn.execute("SELECT COUNT(*) FROM solutions").fetchone()[0],
            "top_categories":   [dict(r) for r in conn.execute("""
                SELECT name, book_count FROM categories ORDER BY book_count DESC LIMIT 5
            """).fetchall()],
            "recent_uploads":   [dict(r) for r in conn.execute("""
                SELECT title, author, created_at FROM books
                ORDER BY created_at DESC LIMIT 5
            """).fetchall()],
        }
        return ok(stats)
    finally:
        conn.close()


@app.route("/api/admin/users", methods=["GET"])
@require_admin
def list_users():
    """GET /api/admin/users  — list all users"""
    conn = get_connection()
    try:
        rows = conn.execute("""
            SELECT id,username,email,full_name,role,is_active,created_at,last_login
            FROM users ORDER BY created_at DESC
        """).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


@app.route("/api/admin/users/<int:user_id>/deactivate", methods=["PATCH"])
@require_admin
def deactivate_user(user_id):
    """PATCH /api/admin/users/<id>/deactivate  — deactivate a user account"""
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET is_active=0 WHERE id=?", (user_id,))
        _audit(conn, g.user_id, "deactivate_user", "user", str(user_id))
        conn.commit()
        return ok(None, "User deactivated")
    finally:
        conn.close()


@app.route("/api/admin/audit", methods=["GET"])
@require_admin
def audit_log():
    """GET /api/admin/audit  — retrieve audit log (admin only)"""
    conn = get_connection()
    try:
        limit = int(request.args.get("limit", 200))
        rows = conn.execute("""
            SELECT a.*, u.username FROM audit_log a
            LEFT JOIN users u ON a.user_id=u.id
            ORDER BY a.created_at DESC LIMIT ?
        """, (limit,)).fetchall()
        return ok([dict(r) for r in rows])
    finally:
        conn.close()


# ══════════════════════════════════════════════════════════════════════════════
# UTILITIES
# ══════════════════════════════════════════════════════════════════════════════

def _audit(conn, user_id, action, target, detail):
    conn.execute("""
        INSERT INTO audit_log(user_id,action,target,detail,ip_address)
        VALUES(?,?,?,?,?)
    """, (user_id, action, target, detail, request.remote_addr))


@app.route("/api/health", methods=["GET"])
def health():
    return ok({"status": "online", "time": datetime.now().isoformat()}, "AgriLib API running")


@app.route("/uploads/<path:filename>", methods=["GET"])
def serve_upload(filename):
    """Serve uploaded files directly"""
    return send_from_directory(app.config["UPLOAD_FOLDER"], filename)


@app.route("/", methods=["GET"])
def index():
    """Serve the main frontend"""
    return app.send_static_file("agrilib.html")


@app.route("/admin", methods=["GET"])
def admin_panel():
    """Serve the admin panel"""
    return app.send_static_file("admin.html")


# ── Entry point ────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    init_db()
    print("\n" + "="*55)
    print("  AgriLib API   —  http://localhost:5000/api/health")
    print("  Frontend      —  http://localhost:5000")
    print("  Admin Panel   —  http://localhost:5000/admin")
    print("  Admin login:     admin@agrilib.com / admin123")
    print("="*55 + "\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
