import ast
import hashlib
import hmac
import json
import os
import secrets
import socket
from functools import wraps
from typing import Dict, Optional

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

try:
    import openai
except ImportError:
    openai = None

USER_DB_PATH = "users.json"
DEFAULT_USERS = {"admin": "admin123", "developer": "devpass"}
ALLOWED_EXTENSIONS = {"py", "txt", "js", "ts", "json", "md", "java", "go", "rs", "cpp", "c", "h", "cs"}

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY", secrets.token_hex(16))


def hash_password(password: str, salt: Optional[bytes] = None) -> str:
    if salt is None:
        salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
    return f"{salt.hex()}:{digest.hex()}"


def verify_password(password: str, stored_password: str) -> bool:
    try:
        salt_hex, digest_hex = stored_password.split(":")
        salt = bytes.fromhex(salt_hex)
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)
        return hmac.compare_digest(candidate.hex(), digest_hex)
    except Exception:
        return False


def load_user_db() -> Dict[str, str]:
    if os.path.exists(USER_DB_PATH):
        with open(USER_DB_PATH, "r", encoding="utf-8") as handle:
            return json.load(handle)

    user_db = {user: hash_password(password) for user, password in DEFAULT_USERS.items()}
    save_user_db(user_db)
    return user_db


def save_user_db(user_db: Dict[str, str]) -> None:
    with open(USER_DB_PATH, "w", encoding="utf-8") as handle:
        json.dump(user_db, handle, indent=2)


def allowed_file(filename: str) -> bool:
    return "." in filename and filename.rsplit(".", 1)[1].lower() in ALLOWED_EXTENSIONS


def get_openai_response(prompt: str) -> str:
    if openai is None:
        return local_fallback_response(prompt)

    api_key = os.environ.get("OPENAI_API_KEY")
    if not api_key:
        return local_fallback_response(prompt)

    openai.api_key = api_key
    try:
        response = openai.ChatCompletion.create(
            model="gpt-3.5-turbo",
            messages=[
                {"role": "system", "content": "You are a helpful programming assistant."},
                {"role": "user", "content": prompt},
            ],
            temperature=0.3,
            max_tokens=400,
        )
        return response.choices[0].message.content.strip()
    except Exception as exc:
        return f"OpenAI error: {exc}\n\nPlease check your API key and network settings."


def local_fallback_response(prompt: str) -> str:
    prompt_lower = prompt.lower()
    if "review" in prompt_lower or "error" in prompt_lower or "bug" in prompt_lower:
        return (
            "No OpenAI API key found. This local Python web app can still perform basic Python syntax checks "
            "and code review guidance when you paste code or upload a file."
        )
    return (
        "No OpenAI API key found. This Python web app can answer simple programming questions with local guidance, "
        "or use OPENAI_API_KEY for richer responses."
    )


def is_python_code(filename: Optional[str], code: str) -> bool:
    if filename:
        return filename.lower().endswith(".py")
    try:
        ast.parse(code)
        return True
    except SyntaxError:
        return False
    except Exception:
        return False


def analyze_python_code(code: str) -> str:
    try:
        ast.parse(code)
    except SyntaxError as exc:
        return (
            f"Python syntax error at line {exc.lineno}, column {exc.offset}: {exc.msg}\n"
            f"Text: {exc.text.strip() if exc.text else 'N/A'}"
        )
    except Exception as exc:
        return f"Unexpected parse error: {exc}"

    suggestions = []
    if "TODO" in code or "FIXME" in code:
        suggestions.append("Found TODO/FIXME comments; consider addressing them before production.")
    if "print(" in code and "if __name__" not in code:
        suggestions.append("Consider wrapping ad-hoc prints in a main guard for reusable modules.")
    if "eval(" in code or "exec(" in code:
        suggestions.append("Avoid eval/exec if possible; it can introduce security risks.")

    if not suggestions:
        return "No Python syntax errors found. The code appears syntactically valid."
    return "\n".join(suggestions)


def review_code_snippet(code: str, filename: Optional[str] = None) -> str:
    if is_python_code(filename, code):
        return analyze_python_code(code)
    return (
        "Non-Python code review is not supported locally. "
        "For richer multi-language review, set OPENAI_API_KEY and install the openai package."
    )


def review_code_file(path: str) -> str:
    if not os.path.exists(path):
        return f"File not found: {path}"
    try:
        with open(path, "r", encoding="utf-8") as handle:
            code = handle.read()
        return review_code_snippet(code, filename=path)
    except Exception as exc:
        return f"Could not read or analyze file: {exc}"


def login_required(view):
    @wraps(view)
    def wrapped_view(*args, **kwargs):
        if "username" not in session:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped_view

user_db = load_user_db()


def find_available_port(start: int = 8501, end: int = 8510) -> int:
    for port in range(start, end + 1):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if sock.connect_ex(("127.0.0.1", port)) != 0:
                return port
    raise RuntimeError(f"No available ports found in range {start}-{end}.")

@app.route("/")
def home():
    if "username" in session:
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        stored_password = user_db.get(username)
        if stored_password and verify_password(password, stored_password):
            session["username"] = username
            flash("Logged in successfully.", "success")
            return redirect(url_for("dashboard"))
        flash("Invalid username or password.", "danger")
    return render_template("login.html", title="Login")

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm", "")
        if not username or not password:
            flash("Username and password are required.", "danger")
        elif username in user_db:
            flash("This username is already registered.", "danger")
        elif password != confirm:
            flash("Passwords do not match.", "danger")
        elif len(password) < 6:
            flash("Password must be at least 6 characters.", "danger")
        else:
            user_db[username] = hash_password(password)
            save_user_db(user_db)
            flash("Registration successful. You can now login.", "success")
            return redirect(url_for("login"))
    return render_template("login.html", title="Register")

@app.route("/logout")
def logout():
    session.clear()
    flash("You have been logged out.", "info")
    return redirect(url_for("login"))

@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def dashboard():
    result = None
    action = None
    question = ""
    snippet = ""
    filename = ""

    if request.method == "POST":
        if "ask_question" in request.form:
            question = request.form.get("question", "").strip()
            if question:
                result = get_openai_response(question)
                action = "question"
            else:
                flash("Please enter a programming question.", "warning")
        elif "review_snippet" in request.form:
            snippet = request.form.get("snippet", "").strip()
            if snippet:
                result = review_code_snippet(snippet)
                action = "snippet"
            else:
                flash("Please paste code to review.", "warning")
        elif "review_file" in request.form:
            uploaded_file = request.files.get("code_file")
            if uploaded_file and uploaded_file.filename:
                if allowed_file(uploaded_file.filename):
                    content = uploaded_file.read().decode("utf-8", errors="replace")
                    filename = uploaded_file.filename
                    result = review_code_snippet(content, filename=filename)
                    action = "file"
                else:
                    flash("Unsupported file type.", "danger")
            else:
                flash("Please choose a file to upload.", "warning")

    return render_template(
        "dashboard.html",
        title="Dashboard",
        username=session.get("username"),
        result=result,
        action=action,
        question=question,
        snippet=snippet,
        filename=filename,
    )

if __name__ == "__main__":
    env_port = os.environ.get("PORT")
    if env_port:
        requested_port = int(env_port)
        try:
            print(f"Trying to start app on requested port {requested_port}...")
            app.run(host="0.0.0.0", port=requested_port, debug=True, use_reloader=False)
        except OSError as exc:
            if "Address already in use" in str(exc) or getattr(exc, "errno", None) == 48:
                print(f"Requested port {requested_port} is already in use. Finding another free port...")
                port = find_available_port(8501, 8510)
                print(f"Starting app on port {port}")
                app.run(host="0.0.0.0", port=port, debug=True, use_reloader=False)
            else:
                raise
    else:
        port = find_available_port(8501, 8510)
        print(f"Starting app on port {port}")
        app.run(host="0.0.0.0", port=port, debug=True, use_reloader=False)
