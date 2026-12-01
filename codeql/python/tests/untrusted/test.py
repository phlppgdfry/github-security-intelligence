import tarfile
from flask import Flask, request
app = Flask(__name__)

@app.route("/u", methods=["POST"])
def u():
    f = request.files["a"]
    t = tarfile.open(fileobj=f.stream)
    t.extractall("/data")                    # flagged: untrusted -> filterless
    return "ok"

def local():
    t = tarfile.open("/opt/app/assets.tar")  # trusted constant
    t.extractall("/opt/app/out")             # not flagged
