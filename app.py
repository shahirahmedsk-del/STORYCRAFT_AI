import os
import sqlite3
import uuid
from pathlib import Path
from functools import wraps
from urllib.parse import quote
from io import BytesIO

from PIL import Image, ImageDraw, ImageFont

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
    """Check that an uploaded file has a supported image signature."""
    header = file.stream.read(12)
    file.stream.seek(0)

    is_png = header.startswith(b"\x89PNG\r\n\x1a\n")
    is_jpeg = header.startswith(b"\xff\xd8\xff")
    is_webp = (
        header.startswith(b"RIFF")
        and header[8:12] == b"WEBP"
    )

    return is_png or is_jpeg or is_webp


def get_image_extension(image_data):
    """Identify the image format using its file signature."""
    if image_data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"

    if image_data.startswith(b"\xff\xd8\xff"):
        return ".jpg"

    if (
        image_data.startswith(b"RIFF")
        and image_data[8:12] == b"WEBP"
    ):
        return ".webp"

    return None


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


# ---------------- STORY-AWARE AI COVER CREATION ----------------

def create_cover_art_direction(book, optional_direction=""):
    """
    Ask Groq to understand the saved story and turn it into a visual
    art direction for the cover. The actual cover artwork is generated
    separately by Pollinations.
    """
    api_key = os.environ.get("GROQ_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError(
            "AI is not configured. Add GROQ_API_KEY in Render."
        )

    model = os.environ.get(
        "GROQ_MODEL",
        "openai/gpt-oss-20b"
    )

    story = (book["story"] or "").strip()
    if not story:
        raise RuntimeError(
            "This book does not contain a story yet. Save the story first."
        )

    art_direction_request = f"""
You are an expert literary art director creating a premium commercial book cover.

Read the complete story below and understand it before deciding on the cover.
Identify the most visually powerful and story-accurate scene or visual metaphor.
Use the actual characters, setting, important objects, conflict and atmosphere
from the story. Do not invent characters, locations, events or objects that
contradict the story.

Return only a vivid visual art direction of approximately 120 to 180 words.
Describe:
- the central visual subject and its placement;
- the story-specific environment and important visual details;
- the lighting, colour palette and emotional atmosphere;
- the camera angle, depth and cinematic composition;
- how the artwork should leave clear negative space in the upper central area
  for the book title to be added later.

Do not write the book title, author name, letters, typography or any text
inside the artwork. Do not give an explanation or use bullet points.

BOOK TITLE:
{book["title"]}

GENRE:
{book["genre"] or "General fiction"}

OPTIONAL AUTHOR VISUAL PREFERENCE:
{optional_direction or "No additional preference. Choose the strongest cover concept from the story."}

COMPLETE SAVED STORY:
{story}
"""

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
                        "You are a meticulous literary art director. "
                        "Your cover concept must be faithful to the supplied story."
                    )
                },
                {
                    "role": "user",
                    "content": art_direction_request
                }
            ],
            "temperature": 0.7,
            "max_completion_tokens": 700
        },
        timeout=(20, 180)
    )

    if response.status_code == 401:
        raise RuntimeError(
            "The AI key was rejected. Check GROQ_API_KEY in Render."
        )

    if response.status_code == 429:
        raise RuntimeError(
            "The AI service is temporarily rate-limited. Please try again later."
        )

    if not response.ok:
        try:
            details = response.json().get("error", {}).get(
                "message", response.text[:300]
            )
        except (ValueError, AttributeError):
            details = response.text[:300]

        raise RuntimeError(
            f"Story analysis failed with HTTP {response.status_code}: {details}"
        )

    try:
        direction = response.json()["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError, AttributeError):
        raise RuntimeError(
            "The AI could not create a cover direction from this story."
        )

    if not direction:
        raise RuntimeError(
            "The AI returned an empty cover direction. Please try again."
        )

    return direction


def load_cover_font(size):
    """Load a bold font available on Render or common local systems."""
    font_candidates = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf",
        "/usr/share/fonts/truetype/liberation/LiberationSans-Bold.ttf",
        "C:/Windows/Fonts/arialbd.ttf",
        "C:/Windows/Fonts/ARIALBD.TTF"
    ]

    for font_path in font_candidates:
        try:
            return ImageFont.truetype(font_path, size=size)
        except (OSError, IOError):
            continue

    return ImageFont.load_default()


def add_book_title_to_cover(image_data, title):
    """
    Fit generated artwork to a portrait cover and render the exact title
    at the top centre. Rendering text after image generation avoids
    misspelled or distorted AI-generated lettering.
    """
    try:
        image = Image.open(BytesIO(image_data)).convert("RGB")
    except Exception as error:
        raise RuntimeError(
            "The generated cover image could not be opened."
        ) from error

    target_width = 768
    target_height = 1024

    image_ratio = image.width / image.height
    target_ratio = target_width / target_height

    if image_ratio > target_ratio:
        new_height = target_height
        new_width = int(new_height * image_ratio)
    else:
        new_width = target_width
        new_height = int(new_width / image_ratio)

    image = image.resize(
        (new_width, new_height),
        Image.Resampling.LANCZOS
    )

    left = (new_width - target_width) // 2
    top = (new_height - target_height) // 2
    image = image.crop((
        left,
        top,
        left + target_width,
        top + target_height
    ))

    # Add a subtle dark gradient at the top so white title text remains legible.
    overlay = Image.new("RGBA", (target_width, target_height), (0, 0, 0, 0))
    gradient_height = 330
    pixels = overlay.load()

    for y in range(gradient_height):
        alpha = int(145 * (1 - (y / gradient_height)) ** 1.35)
        for x in range(target_width):
            pixels[x, y] = (0, 0, 0, alpha)

    image = Image.alpha_composite(image.convert("RGBA"), overlay)
    draw = ImageDraw.Draw(image)

    clean_title = " ".join((title or "").split())
    if not clean_title:
        raise RuntimeError("The book title is empty.")

    max_text_width = target_width - 92
    chosen_font = None
    wrapped_lines = None

    # Find the largest font size that fits the title in the upper area.
    for font_size in range(58, 27, -2):
        font = load_cover_font(font_size)
        words = clean_title.split()
        lines = []
        current_line = ""

        for word in words:
            candidate = word if not current_line else current_line + " " + word
            bounds = draw.textbbox((0, 0), candidate, font=font)
            if bounds[2] - bounds[0] <= max_text_width:
                current_line = candidate
            else:
                if current_line:
                    lines.append(current_line)
                current_line = word

        if current_line:
            lines.append(current_line)

        line_height = font_size + 13
        if len(lines) <= 4 and len(lines) * line_height <= 245:
            chosen_font = font
            wrapped_lines = lines
            break

    if chosen_font is None:
        chosen_font = load_cover_font(28)
        wrapped_lines = [clean_title]

    line_height = max(36, int(chosen_font.size * 1.22))
    total_text_height = len(wrapped_lines) * line_height
    y = 54

    # Centre each line horizontally and add a restrained shadow/outline.
    for line in wrapped_lines:
        bounds = draw.textbbox((0, 0), line, font=chosen_font, stroke_width=1)
        text_width = bounds[2] - bounds[0]
        x = (target_width - text_width) // 2

        draw.text(
            (x + 3, y + 4),
            line,
            font=chosen_font,
            fill=(0, 0, 0, 190),
            stroke_width=3,
            stroke_fill=(0, 0, 0, 150)
        )
        draw.text(
            (x, y),
            line,
            font=chosen_font,
            fill=(255, 255, 255, 255),
            stroke_width=1,
            stroke_fill=(25, 25, 25, 210)
        )
        y += line_height

    output = BytesIO()
    image.convert("RGB").save(
        output,
        format="JPEG",
        quality=94,
        optimize=True
    )
    return output.getvalue()


@app.route("/book/<int:book_id>/cover/generate", methods=["POST"])
@login_required
def generate_cover(book_id):
    book = get_owned_book(book_id)

    if not book:
        flash("Book not found in your account.")
        return redirect(url_for("my_stories"))

    cover_prompt = request.form.get("cover_prompt", "").strip()

    if len(cover_prompt) > 900:
        flash("Your optional cover preference must be 900 characters or fewer.")
        return redirect(url_for("edit_book", book_id=book_id))

    try:
        # Step 1: Groq reads the saved story and develops a cover concept.
        art_direction = create_cover_art_direction(book, cover_prompt)

        # Step 2: Pollinations creates the artwork from that story-aware concept.
        prompt = (
            "Create premium, professional book-cover artwork for a published novel. "
            "Vertical portrait composition, 3:4 aspect ratio, cinematic and "
            "artistically sophisticated, highly detailed, strong visual hierarchy, "
            "beautiful controlled lighting, rich but coherent colour grading. "
            "The scene must follow this story-specific art direction exactly: "
            f"{art_direction} "
            "Keep the upper central portion relatively uncluttered and darker "
            "enough for a title to be placed over it later. "
            "Do not draw any text, letters, words, title, author name, typography, "
            "watermark, logo, signature, border or book mockup. "
            "Create only the finished full-bleed cover illustration."
        )

        encoded_prompt = quote(prompt, safe="")
        image_url = (
            "https://image.pollinations.ai/prompt/"
            f"{encoded_prompt}"
        )

        response = requests.get(
            image_url,
            params={
                "width": 768,
                "height": 1024,
                "nologo": "true"
            },
            headers={
                "Accept": "image/*",
                "User-Agent": "STORYCRAFT-AI/1.0"
            },
            timeout=(30, 240)
        )

        if response.status_code == 429:
            raise RuntimeError(
                "The free image service is temporarily rate-limited. "
                "Please wait a little before trying again."
            )

        if response.status_code == 402:
            raise RuntimeError(
                "The image service requires additional access. "
                "Please try again later."
            )

        if response.status_code in (401, 403):
            raise RuntimeError(
                "The image service denied this request. "
                "Please try again later."
            )

        if not response.ok:
            raise RuntimeError(
                f"Image generation service returned HTTP "
                f"{response.status_code}. Please try again later."
            )

        image_data = response.content
        extension = get_image_extension(image_data)

        if not extension:
            content_type = response.headers.get("Content-Type", "")
            print(
                "Pollinations returned an unexpected response:",
                content_type,
                response.text[:300]
                if "text" in content_type or "json" in content_type
                else "Non-image response"
            )
            raise RuntimeError(
                "The image service did not return a valid image. "
                "Please try again later."
            )

        # Step 3: Overlay the exact saved title at the top centre.
        final_image_data = add_book_title_to_cover(
            image_data,
            book["title"]
        )

        # Step 4: Save the final cover and update the book record.
        filename = f"book_{book_id}_{uuid.uuid4().hex}.jpg"
        destination = UPLOAD_FOLDER / filename
        destination.write_bytes(final_image_data)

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

        flash(
            "Your story-inspired AI cover has been created. "
            "The exact book title has been placed at the top centre."
        )

    except requests.exceptions.Timeout:
        flash(
            "AI cover creation took too long. Please try again."
        )

    except requests.exceptions.ConnectionError as error:
        print("AI cover connection error:", error)
        flash(
            "Could not connect to an AI service. Please try again later."
        )

    except requests.exceptions.RequestException as error:
        print("AI cover request error:", error)
        flash("The AI service could not complete your cover request.")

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
    flash(
        "Your book has been published without a cover. "
        "You can add one later."
    )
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
    """Generate stories using Groq's hosted AI API."""

    api_key = os.environ.get("GROQ_API_KEY", "").strip()

    if not api_key:
        raise RuntimeError(
            "AI is not configured. Add GROQ_API_KEY in Render."
        )

    model = os.environ.get(
        "GROQ_MODEL",
        "openai/gpt-oss-20b"
    )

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
                        "plot. Use clear chapter headings and substantial "
                        "scenes. Maintain consistency throughout."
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

    if response.status_code == 401:
        raise RuntimeError(
            "The AI key was rejected. Check GROQ_API_KEY in Render."
        )

    if response.status_code == 429:
        raise RuntimeError(
            "AI rate limit reached. Please try again later."
        )

    if not response.ok:
        try:
            details = response.json().get("error", {}).get(
                "message", response.text[:300]
            )
        except (ValueError, AttributeError):
            details = response.text[:300]

        raise RuntimeError(
            f"Groq returned HTTP {response.status_code}: {details}"
        )

    result = response.json()

    try:
        story = result["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        raise RuntimeError("The AI returned an unexpected response.")

    if not story or not story.strip():
        raise RuntimeError("The AI returned an empty story.")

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
    audience = request.form.get("audience", "").strip()
    remarks = request.form.get("remarks", "").strip()

    if not title or not plot:
        flash("Please provide a title and story idea.")
        return redirect(url_for("create_story"))

    if len(title) > 150:
        flash("Please keep the book title under 150 characters.")
        return redirect(url_for("create_story"))

    prompt = f"""
Write an original book with the following requirements.

Book title: {title}
Genre: {genre}
Writing style: {style}
Main character: {character}
Other characters: {other_characters}
Main plot: {plot}
Requested chapters: {chapters}
Target audience: {audience}
Additional author remarks: {remarks}

Write an engaging story with clear chapter headings.
Create meaningful scenes and character development.
Keep the story consistent from beginning to end.
Give the story a satisfying ending.
Keep the content appropriate for the intended audience.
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

    except requests.exceptions.RequestException as error:
        print("Hosted AI connection error:", error)
        flash("Could not reach the AI service. Please try again.")
        return redirect(url_for("create_story"))

    except RuntimeError as error:
        flash(str(error))
        return redirect(url_for("create_story"))

    except Exception as error:
        print("Story generation error:", error)
        flash("Something went wrong while generating your story.")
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
