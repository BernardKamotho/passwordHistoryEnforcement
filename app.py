from flask import Flask, request, jsonify, render_template
import pymysql
import bcrypt
from datetime import datetime

app = Flask(__name__)

# Max old passwords to keep
MAX_HISTORY = 3

@app.route("/")
def home():
    return render_template("home.html")


# ---------- MYSQL CONNECTION FUNCTION ----------
def get_db():
    return pymysql.connect(
        host="localhost",
        user="root",
        password="",
        database="sokogarden",
        cursorclass=pymysql.cursors.DictCursor
    )


# ---------- PASSWORD UTILITY FUNCTIONS ----------
def hash_password(password):
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def check_password(password, hashed):
    return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))


# ---------- SHOW PASSWORD CHANGE FORM ----------
@app.route("/changepassword", methods=["GET"])
def change_pass_form():
    return render_template("changepassword.html")


# ---------- PROCESS PASSWORD CHANGE ----------
@app.route("/changepassword", methods=["POST"])
def change_password():
    username = request.form.get("username")
    old_password = request.form.get("old_password")
    new_password = request.form.get("new_password")

    db = get_db()
    cur = db.cursor()

    # 1. Get user
    cur.execute("SELECT * FROM users WHERE username=%s", (username,))
    user = cur.fetchone()

    if not user:
        return jsonify({"error": "User not found"}), 404

    user_id = user["id"]
    current_hash = user["password_hash"]

    # 2. Check old password
    if not check_password(old_password, current_hash):
        return jsonify({"error": "Old password is incorrect"}), 400

    # 3. Hash new password
    new_hash = hash_password(new_password)

    # 4. Check if new password was used before (history)
    cur.execute(
        "SELECT password_hash FROM password_history WHERE user_id=%s",
        (user_id,),
    )
    history = cur.fetchall()

    for row in history:
        if check_password(new_password, row["password_hash"]):
            return jsonify({"error": "Password was used before. Choose another password."}), 400

    # Also check against current password
    if check_password(new_password, current_hash):
        return jsonify({"error": "New password cannot match current password"}), 400

    # 5. Save current password into history
    cur.execute("""
        INSERT INTO password_history (user_id, password_hash)
        VALUES (%s, %s)
    """, (user_id, current_hash))

    db.commit()

    # 6. Enforce max history
    cur.execute("""
        SELECT id FROM password_history 
        WHERE user_id=%s ORDER BY changed_at DESC
    """, (user_id,))
    history_ids = [row["id"] for row in cur.fetchall()]

    if len(history_ids) > MAX_HISTORY:
        ids_to_delete = history_ids[MAX_HISTORY:]
        cur.execute(
            "DELETE FROM password_history WHERE id IN (%s)" %
            ",".join(["%s"] * len(ids_to_delete)),
            ids_to_delete
        )
        db.commit()

    # 7. Update current password
    cur.execute("""
        UPDATE users
        SET password_hash=%s, password_last_changed=%s
        WHERE id=%s
    """, (new_hash, datetime.now(), user_id))

    db.commit()
    cur.close()
    db.close()

    return jsonify({"message": "Password updated successfully!"})




# ---------- REGISTER USER ----------
@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "GET":
        return render_template("register.html")

    # POST request
    username = request.form.get("username")
    password = request.form.get("password")

    db = get_db()
    cur = db.cursor()

    # Check if username exists
    cur.execute("SELECT id FROM users WHERE username=%s", (username,))
    existing = cur.fetchone()

    if existing:
        return jsonify({"error": "Username already exists"}), 400

    # Hash password
    hashed = hash_password(password)

    # Insert user
    cur.execute("""
        INSERT INTO users (username, password_hash)
        VALUES (%s, %s)
    """, (username, hashed))

    db.commit()
    cur.close()
    db.close()

    return jsonify({"message": "User registered successfully!"})


if __name__ == "__main__":
    app.run(debug=True)
