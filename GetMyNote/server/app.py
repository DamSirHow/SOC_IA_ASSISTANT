from flask import Flask
app = Flask(__name__)

@app.route("/")
def index():
    return "<h1>GetMyNote — Serveur interne</h1>"

if __name__ == "__main__":
    # Ecouter sur toutes les interfaces
    app.run(host="0.0.0.0", port=5000)
