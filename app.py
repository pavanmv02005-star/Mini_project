from flask import Flask, render_template, request
from detector import analyze_url
from database import (create_table,save_scan,get_history,get_statistics)
from urllib.parse import urlparse

app = Flask(__name__)

# Create the database table
create_table()


@app.route("/", methods=["GET", "POST"])
def home():
    result = None
    error = None
    stats = get_statistics()

    if request.method == "POST":
        url = request.form.get("url", "").strip()
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            error = "Please enter a valid URL starting with http:// or https://"
        else:
            result = analyze_url(url)
            save_scan(result)
            stats = get_statistics()

    return render_template(
        "index.html",
        result=result,
        error=error,
        stats=stats
    )


@app.route("/history")
def history():
    scans = get_history()
    return render_template("history.html", scans=scans)


if __name__ == "__main__":
    app.run(debug=True)