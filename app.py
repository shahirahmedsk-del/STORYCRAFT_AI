
import os
import sqlite3
import uuid
from pathlib import Path
from functools import wraps

import requests
from flask import (
    Flask, render_template, request, redirect,
    url_for, session, flash, abort
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from database import initialize_database, DATABASE as DATABASE_PATH


# ---------------- APPLICATION SETUP ----------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "storycraft-local-development-key-change-before-deployment"
)

DATABASE = str(DATABASE_PATH)

UPLOAD_FOLDER = Path(app.root_path) / "static" / "covers"
UPLOAD_FOLDER.mkdir(parents=True, exist_ok=True)

app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

ALLOWED_EXTENSIONS = {".jpg", ".jpeg", ".png", ".webp"}

initialize_database()


# ---------------- DATABASE ----------------

def get_db():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            flash("Please sign in first.")
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


def get_owned_book(book_id):
    connection = get_db()
    try:
        return connection.execute(
            """
            SELECT *
            FROM books
            WHERE id = ? AND user_id = ?
            """,
            (book_id, session["user_id"])
        ).fetchone()
    finally:
        connection.close()


def valid_image_signature(file):
    header = file.stream.read(12)
    file.stream.seek(0)

    is_png = header.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpeg = header.startswith(b"\xff\xd8\xff")
    is_webp = (
        header.startswith(b"RIFF")
        and header[8:12] == b"WEBP"
    )

    return is_png or is_jpeg or is_webp


def save_uploaded_cover(book_id, file):
    if not file or not file.filename:
        raise ValueError("Please select an image first.")

    extension = Path(secure_filename(file.filename)).suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise ValueError("Use a JPG, JPEG, PNG or WEBP image.")

    if not valid_image_signature(file):
        raise ValueError("The selected file is not a valid supported image.")

    filename = f"book_{book_id}_{uuid.uuid4().hex}{extension}"
    destination = UPLOAD_FOLDER / filename

    file.save(destination)

    connection = get_db()
    try:
        connection.execute(
            """
            UPDATE books
            SET cover_path = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ?
            """,
            (f"covers/{filename}", book_id, session["user_id"])
        )
        connection.commit()
    except Exception:
        if destination.exists():
            destination.unlink()
        raise
    finally:
        connection.close()


# ---------------- DASHBOARD ----------------

@app.route("/")
def index():
    recent_books = []
    total_books = 0
    draft_books = 0
    published_books = 0

    if "user_id" in session:
        connection = get_db()
        try:
            recent_books = connection.execute(
                """
                SELECT id, title, genre, status, created_at, story, cover_path
                FROM books
                WHERE user_id = ?
                ORDER BY id DESC
                LIMIT 5
                """,
                (session["user_id"],)
            ).fetchall()

            total_books = connection.execute(
                "SELECT COUNT(*) FROM books WHERE user_id = ?",
                (session["user_id"],)
            ).fetchone()[0]

            draft_books = connection.execute(
                """
                SELECT COUNT(*) FROM books
                WHERE user_id = ? AND status = 'draft'
                """,
                (session["user_id"],)
            ).fetchone()[0]

            published_books = connection.execute(
                """
                SELECT COUNT(*) FROM books
                WHERE user_id = ? AND status = 'published'
                """,
                (session["user_id"],)
            ).fetchone()[0]
        finally:
            connection.close()

    return render_template(
        "index.html",
        recent_books=recent_books,
        total_books=total_books,
        draft_books=draft_books,
        published_books=published_books
    )


# ---------------- ACCOUNT ----------------

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not username or not email or not password:
            flash("Please complete all fields.")
            return redirect(url_for("register"))

        if len(username) < 2 or len(username) > 30:
            flash("Username must be between 2 and 30 characters.")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.")
            return redirect(url_for("register"))

        connection = get_db()
        try:
            connection.execute(
                """
                INSERT INTO users (username, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (username, email, generate_password_hash(password))
            )
            connection.commit()

            user = connection.execute(
                "SELECT id, username FROM users WHERE email = ?",
                (email,)
            ).fetchone()

            session["user_id"] = user["id"]
            session["username"] = user["username"]

            return redirect(url_for("index"))

        except sqlite3.IntegrityError:
            flash("That email address is already registered.")
            return redirect(url_for("register"))
        finally:
            connection.close()

    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        connection = get_db()
        try:
            user = connection.execute(
                "SELECT * FROM users WHERE email = ?",
                (email,)
            ).fetchone()
        finally:
            connection.close()

        if user and check_password_hash(user["password_hash"], password):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            return redirect(url_for("index"))

        flash("Incorrect email or password.")

    return render_template("login.html")


@app.route("/logout")
def logout():
    session.clear()
    flash("You have been signed out.")
    return redirect(url_for("index"))


# ---------------- MY STORIES ----------------

@app.route("/stories")
@login_required
def my_stories():
    connection = get_db()
    try:
        books = connection.execute(
            """
            SELECT *
            FROM books
            WHERE user_id = ?
            ORDER BY id DESC
            """,
            (session["user_id"],)
        ).fetchall()
    finally:
        connection.close()

    return render_template(
        "workspace.html",
        section="stories",
        heading="My Stories",
        description="Your saved books, drafts and writing history.",
        books=books
    )


# ---------------- BOOK EDITOR ----------------

@app.route("/book/<int:book_id>")
@login_required
def edit_book(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    return render_template("editor.html", book=book)


@app.route("/book/<int:book_id>/save", methods=["POST"])
@login_required
def save_book(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    title = request.form.get("title", "").strip()
    story = request.form.get("story", "").strip()
    remarks = request.form.get("remarks", "").strip()

    if not title or not story:
        flash("Title and story cannot be empty.")
        return redirect(url_for("edit_book", book_id=book_id))

    connection = get_db()
    try:
        connection.execute(
            """
            UPDATE books
            SET title = ?,
                story = ?,
                remarks = ?,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ?
            """,
            (title, story, remarks, book_id, session["user_id"])
        )
        connection.commit()
    finally:
        connection.close()

    flash("Your book has been saved.")
    return redirect(url_for("edit_book", book_id=book_id))


# ---------------- BOOK COVER UPLOAD ----------------

@app.route("/book/<int:book_id>/cover", methods=["POST"])
@login_required
def upload_cover(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    try:
        save_uploaded_cover(book_id, request.files.get("cover"))
        flash("Your book cover has been uploaded successfully.")
    except ValueError as error:
        flash(str(error))
    except Exception as error:
        print("Cover upload error:", error)
        flash("Could not upload the cover. Please try again.")

    return redirect(url_for("edit_book", book_id=book_id))


# ---------------- AI COVER CREATION ----------------

@app.route("/book/<int:book_id>/cover/generate", methods=["POST"])
@login_required
def generate_cover(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    hf_token = os.environ.get("HF_TOKEN", "").strip()

    if not hf_token:
        flash("AI cover generation is not configured. Add HF_TOKEN in Render.")
        return redirect(url_for("edit_book", book_id=book_id))

    cover_prompt = request.form.get("cover_prompt", "").strip()

    if len(cover_prompt) < 8:
        flash("Please provide a more detailed cover description.")
        return redirect(url_for("edit_book", book_id=book_id))

    if len(cover_prompt) > 900:
        flash("Your cover description must be 900 characters or fewer.")
        return redirect(url_for("edit_book", book_id=book_id))

    model = os.environ.get(
        "HF_IMAGE_MODEL",
        "stabilityai/stable-diffusion-xl-base-1.0"
    ).strip()

    prompt = (
        "Create a professional, visually striking book cover. "
        "Portrait orientation, polished publishing-quality artwork. "
        "Do not include misspelled text, watermarks, logos or signatures. "
        f"Book title: {book['title']}. "
        f"Genre: {book['genre'] or 'General fiction'}. "
        f"Author's visual direction: {cover_prompt}"
    )

    try:
        response = requests.post(
            f"https://router.huggingface.co/hf-inference/models/{model}",
            headers={
                "Authorization": f"Bearer {hf_token}",
                "Content-Type": "application/json",
                "Accept": "image/png"
            },
            json={"inputs": prompt},
            timeout=(30, 240)
        )

        if response.status_code == 401:
            raise RuntimeError(
                "Hugging Face rejected the token. Check HF_TOKEN in Render."
            )

        if response.status_code == 403:
            raise RuntimeError(
                "Hugging Face denied access to this model. "
                "Check its access requirements."
            )

        if response.status_code == 429:
            raise RuntimeError(
                "The image service is busy or rate-limited. Please try again later."
            )

        if not response.ok:
            try:
                details = response.json().get(
                    "error",
                    "Unknown image-service error"
                )
            except ValueError:
                details = response.text[:300]

            raise RuntimeError(f"Image generation failed: {details}")

        image_data = response.content

        if image_data.startswith(b"\x89PNG\r\n\x1a\n"):
            extension = ".png"
        elif image_data.startswith(b"\xff\xd8\xff"):
            extension = ".jpg"
        elif (
            image_data.startswith(b"RIFF")
            and image_data[8:12] == b"WEBP"
        ):
            extension = ".webp"
        else:
            raise RuntimeError(
                "The image service returned an unsupported response. "
                "Check the selected model and Hugging Face provider."
            )

        filename = f"book_{book_id}_{uuid.uuid4().hex}{extension}"
        destination = UPLOAD_FOLDER / filename

        destination.write_bytes(image_data)

        connection = get_db()
        try:
            connection.execute(
                """
                UPDATE books
                SET cover_path = ?,
                    updated_at = CURRENT_TIMESTAMP
                WHERE id = ? AND user_id = ?
                """,
                (f"covers/{filename}", book_id, session["user_id"])
            )
            connection.commit()
        except Exception:
            if destination.exists():
                destination.unlink()
            raise
        finally:
            connection.close()

        flash("Your AI-generated book cover has been created and saved!")

    except requests.exceptions.Timeout:
        flash("Image generation took too long. Please try again.")

    except requests.exceptions.RequestException as error:
        print("Hugging Face connection error:", error)
        flash("Could not connect to the image-generation service.")

    except RuntimeError as error:
        flash(str(error))

    except Exception as error:
        print("AI cover generation error:", error)
        flash("Something went wrong while generating your cover.")

    return redirect(url_for("edit_book", book_id=book_id))


# ---------------- PUBLISH BOOK ----------------

def publish_book_record(book_id):
    connection = get_db()
    try:
        connection.execute(
            """
            UPDATE books
            SET status = 'published',
                published_at = CURRENT_TIMESTAMP,
                updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND user_id = ? AND status = 'draft'
            """,
            (book_id, session["user_id"])
        )
        connection.commit()
    finally:
        connection.close()


@app.route("/book/<int:book_id>/publish", methods=["POST"])
@login_required
def publish_book(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    if not book["title"].strip() or not book["story"].strip():
        flash("Your book needs a title and story before publishing.")
        return redirect(url_for("edit_book", book_id=book_id))

    if book["status"] == "published":
        flash("This book is already published.")
        return redirect(url_for("read_book", book_id=book_id))

    if not book["cover_path"]:
        return render_template("publish_confirm.html", book=book)

    publish_book_record(book_id)
    flash("Your book has been published!")
    return redirect(url_for("read_book", book_id=book_id))


@app.route("/book/<int:book_id>/publish/confirm", methods=["POST"])
@login_required
def confirm_publish_without_cover(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    if book["status"] == "published":
        return redirect(url_for("read_book", book_id=book_id))

    if not book["title"].strip() or not book["story"].strip():
        flash("Your book needs a title and story before publishing.")
        return redirect(url_for("edit_book", book_id=book_id))

    publish_book_record(book_id)
    flash("Your book has been published without a cover. You can add one later.")
    return redirect(url_for("read_book", book_id=book_id))


@app.route("/book/<int:book_id>/publish/cancel", methods=["POST"])
@login_required
def cancel_publish(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    flash("Publishing cancelled. Your book remains saved as a draft.")
    return redirect(url_for("edit_book", book_id=book_id))


# ---------------- PUBLIC BOOK READING ----------------

@app.route("/read/<int:book_id>")
def read_book(book_id):
    connection = get_db()
    try:
        book = connection.execute(
            """
            SELECT *
            FROM books
            WHERE id = ? AND status = 'published'
            """,
            (book_id,)
        ).fetchone()
    finally:
        connection.close()

    if not book:
        abort(404)

    return render_template("book_reader.html", book=book)


# ---------------- BOOK LIBRARY ----------------

@app.route("/library")
def book_library():
    connection = get_db()
    try:
        books = connection.execute(
            """
            SELECT id, title, author_name, genre, status,
                   created_at, story, cover_path
            FROM books
            WHERE status = 'published'
            ORDER BY published_at DESC, id DESC
            """
        ).fetchall()
    finally:
        connection.close()

    return render_template(
        "workspace.html",
        section="library",
        heading="Book Library",
        description="Discover stories published by Storycraft authors.",
        books=books
    )


# ---------------- SETTINGS ----------------

@app.route("/settings")
@login_required
def settings():
    connection = get_db()
    try:
        user = connection.execute(
            """
            SELECT username, email, created_at
            FROM users
            WHERE id = ?
            """,
            (session["user_id"],)
        ).fetchone()

        total_books = connection.execute(
            "SELECT COUNT(*) FROM books WHERE user_id = ?",
            (session["user_id"],)
        ).fetchone()[0]

        draft_books = connection.execute(
            """
            SELECT COUNT(*) FROM books
            WHERE user_id = ? AND status = 'draft'
            """,
            (session["user_id"],)
        ).fetchone()[0]

        published_books = connection.execute(
            """
            SELECT COUNT(*) FROM books
            WHERE user_id = ? AND status = 'published'
            """,
            (session["user_id"],)
        ).fetchone()[0]
    finally:
        connection.close()

    return render_template(
        "workspace.html",
        section="settings",
        heading="Settings",
        description="Your Storycraft account information.",
        user=user,
        books=[],
        total_books=total_books,
        draft_books=draft_books,
        published_books=published_books
    )


@app.route("/settings/username", methods=["POST"])
@login_required
def settings_username():
    username = request.form.get("username", "").strip()

    if len(username) < 2 or len(username) > 30:
        flash("Username must be between 2 and 30 characters.")
        return redirect(url_for("settings"))

    connection = get_db()
    try:
        connection.execute(
            "UPDATE users SET username = ? WHERE id = ?",
            (username, session["user_id"])
        )
        connection.commit()
    finally:
        connection.close()

    session["username"] = username

    flash("Your username has been updated.")
    return redirect(url_for("settings"))


# ---------------- FEEDBACK ----------------

@app.route("/feedback", methods=["GET", "POST"])
def feedback():
    if request.method == "POST":
        category = request.form.get("category", "").strip()
        message = request.form.get("message", "").strip()
        contact_email = request.form.get("contact_email", "").strip()

        allowed_categories = {
            "Bug",
            "Suggestion",
            "Feature Request",
            "Other"
        }

        if category not in allowed_categories:
            flash("Please select a valid feedback category.")
            return redirect(url_for("feedback"))

        if len(message) < 5 or len(message) > 5000:
            flash("Feedback must be between 5 and 5000 characters.")
            return redirect(url_for("feedback"))

        connection = get_db()
        try:
            connection.execute(
                """
                INSERT INTO feedback
                (user_id, category, message, contact_email)
                VALUES (?, ?, ?, ?)
                """,
                (
                    session.get("user_id"),
                    category,
                    message,
                    contact_email
                )
            )
            connection.commit()
        finally:
            connection.close()

        flash("Thank you! Your feedback has been submitted.")
        return redirect(url_for("feedback"))

    return render_template("feedback.html")


# ---------------- HOSTED AI AUTHOR ----------------

@app.route("/create")
@login_required
def create_story():
    return render_template("create_story.html")


def generate_with_ai(prompt):
    """Generate a story using the Groq Chat Completions API."""

    api_key = os.environ.get("GROQ_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError(
            "GROQ_API_KEY is missing. Add it under Render → your service "
            "→ Environment, then redeploy."
        )

    model = os.environ.get(
        "GROQ_MODEL",
        "openai/gpt-oss-20b"
    ).strip()

    if not model:
        model = "openai/gpt-oss-20b"

    try:
        response = requests.post(
            "https://api.groq.com/openai/v1/chat/completions",
            headers={
                "Authorization": f"Bearer {api_key}",
                "Content-Type": "application/json"
            },
            json={
                "model": model,
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are STORYCRAFT, a professional creative "
                            "writing assistant. Write original, engaging, "
                            "coherent and age-appropriate books. Follow the "
                            "author's genre, characters, tone, audience and "
                            "plot. Use clear chapter headings, substantial "
                            "scenes, and maintain consistency throughout. "
                            "Do not skip requested chapters. Give the book "
                            "a satisfying ending."
                        )
                    },
                    {
                        "role": "user",
                        "content": prompt
                    }
                ],
                "temperature": 0.8,
                "max_completion_tokens": 6000
            },
            timeout=(20, 180)
        )

    except requests.exceptions.Timeout as error:
        raise RuntimeError(
            "Groq did not respond before the timeout. Please try again."
        ) from error

    except requests.exceptions.RequestException as error:
        print("Groq connection error:", repr(error))
        raise RuntimeError(
            "Could not connect to Groq. Check the Render service network "
            "and try again."
        ) from error

    if not response.ok:
        status_code = response.status_code

        try:
            error_data = response.json()
            error_value = error_data.get("error", error_data)

            if isinstance(error_value, dict):
                error_message = (
                    error_value.get("message")
                    or error_value.get("code")
                    or str(error_value)
                )
            else:
                error_message = str(error_value)

        except (ValueError, AttributeError):
            error_message = response.text or "No error details were returned."

        error_message = str(error_message).replace("\\n", " ").strip()[:500]

        if status_code == 401:
            raise RuntimeError(
                "Groq rejected GROQ_API_KEY (HTTP 401). Check that the "
                "key in Render is correct, active, and has no extra spaces."
            )

        if status_code == 403:
            raise RuntimeError(
                f"Groq access was denied (HTTP 403): {error_message}"
            )

        if status_code == 404:
            raise RuntimeError(
                f"Groq could not find the model '{model}' (HTTP 404). "
                "Check the GROQ_MODEL setting. "
                f"Details: {error_message}"
            )

        if status_code == 429:
            raise RuntimeError(
                "Groq rate limit or quota reached (HTTP 429). "
                f"Please wait and try again. Details: {error_message}"
            )

        raise RuntimeError(
            f"Groq API error (HTTP {status_code}): {error_message}"
        )

    try:
        result = response.json()
        story = result["choices"][0]["message"]["content"]

    except (ValueError, KeyError, IndexError, TypeError) as error:
        print("Unexpected Groq response:", response.text[:1000])
        raise RuntimeError(
            "Groq responded, but STORYCRAFT could not read the story "
            "from its response. Check the Render logs."
        ) from error

    if not isinstance(story, str) or not story.strip():
        raise RuntimeError(
            "Groq returned an empty story. Please try again."
        )

    return story.strip()


@app.route("/generate", methods=["POST"])
@login_required
def generate_story():
    title = request.form.get("title", "").strip()
    genre = request.form.get("genre", "").strip()
    style = request.form.get("style", "").strip()
    character = request.form.get("character", "").strip()
    other_characters = request.form.get("other_characters", "").strip()
    plot = request.form.get("plot", "").strip()
    chapters = request.form.get("chapters", "5").strip()
    audience = request.form.get("audience", "Everyone").strip()
    remarks = request.form.get("remarks", "").strip()

    if not title or not genre or not style or not character or not plot:
        flash(
            "Please complete the required fields: title, genre, writing "
            "style, main character and story idea."
        )
        return redirect(url_for("create_story"))

    if len(title) > 150:
        flash("The story title must be 150 characters or fewer.")
        return redirect(url_for("create_story"))

    if chapters not in {"3", "5", "8", "10"}:
        chapters = "5"

    prompt = f"""
Write a complete original book using the following requirements.

Book title: {title}
Genre: {genre}
Writing style: {style}
Main character: {character}
Other characters: {other_characters or "Create suitable supporting characters."}
Main plot: {plot}
Requested number of chapters: {chapters}
Target audience: {audience or "Everyone"}
Additional author instructions: {remarks or "None"}

IMPORTANT REQUIREMENTS:
1. Write exactly {chapters} clearly numbered chapters.
2. Give every chapter a meaningful heading.
3. Develop the plot progressively and keep character details consistent.
4. Use scenes, dialogue and descriptive details appropriate to the selected style.
5. Do not replace chapters with summaries or outlines.
6. Make the story coherent and provide a satisfying conclusion.
7. Keep the content suitable for the target audience.
"""

    try:
        story = generate_with_ai(prompt)

        connection = get_db()
        try:
            cursor = connection.execute(
                """
                INSERT INTO books
                (user_id, title, author_name, genre, story, remarks, status)
                VALUES (?, ?, ?, ?, ?, ?, 'draft')
                """,
                (
                    session["user_id"],
                    title,
                    session.get("username", "Unknown Author"),
                    genre,
                    story,
                    remarks
                )
            )

            connection.commit()
            book_id = cursor.lastrowid

        finally:
            connection.close()

        return render_template(
            "result.html",
            title=title,
            story=story,
            book_id=book_id
        )

    except RuntimeError as error:
        print("Story generation configuration/API error:", str(error))
        flash(str(error))
        return redirect(url_for("create_story"))

    except sqlite3.Error as error:
        print("Story database save error:", repr(error))
        flash(
            "The story was generated, but it could not be saved to your "
            "library. Please check the Render logs."
        )
        return redirect(url_for("create_story"))

    except Exception as error:
        print("Unexpected story generation error:", repr(error))
        flash(
            "An unexpected error occurred while generating your story. "
            "Please check the Render logs."
        )
        return redirect(url_for("create_story"))


# ---------------- ERROR HANDLING ----------------

@app.errorhandler(404)
def page_not_found(error):
    return render_template("404.html"), 404


@app.errorhandler(413)
def file_too_large(error):
    flash("The image is too large. Maximum upload size is 5 MB.")
    return redirect(request.referrer or url_for("my_stories"))


# ---------------- RUN APPLICATION ----------------

if __name__ == "__main__":
    app.run(debug=True, host="127.0.0.1", port=5000)
