"""Flask web application for Real-Time Fake Website Detection.

Run:
    python app.py            # http://127.0.0.1:5000
Routes:
    GET  /            URL input form
    POST /analyze     HTML result page
    POST /api/analyze JSON  {"url": "..."}  → AnalysisResult (for the browser extension)
"""
from flask import Flask, render_template, request, jsonify

from detector import analyze_url
from detector.segments import segment_url
from detector.classifier import ModelNotFoundError

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 16 * 1024  # URLs only; refuse large bodies

MAX_URL_LEN = 2048


def _validate(url: str) -> str | None:
    """Return an error message, or None if the URL is acceptable."""
    if not url:
        return "Enter a website address to check."
    if len(url) > MAX_URL_LEN:
        return f"That address is longer than {MAX_URL_LEN} characters — please shorten it."
    if any(ch.isspace() for ch in url):
        return "A web address cannot contain spaces."
    return None


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/about")
def about():
    return render_template("about.html")


@app.post("/analyze")
def analyze():
    url = (request.form.get("url") or "").strip()
    err = _validate(url)
    if err:
        return render_template("index.html", error=err, url=url), 400
    try:
        result = analyze_url(url)
    except ModelNotFoundError as e:
        return render_template("index.html", error=str(e), url=url), 500
    return render_template("result.html", r=result, url_segments=segment_url(result.url))


@app.post("/api/analyze")
def api_analyze():
    payload = request.get_json(silent=True) or {}
    url = str(payload.get("url", "")).strip()
    err = _validate(url)
    if err:
        return jsonify({"error": err}), 400
    try:
        return jsonify(analyze_url(url).to_dict())
    except ModelNotFoundError as e:
        return jsonify({"error": str(e)}), 500


@app.errorhandler(404)
def not_found(_):
    return render_template("index.html", error="That page doesn't exist."), 404


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
