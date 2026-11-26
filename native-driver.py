import json
import os
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request

url = sys.argv[1]
with socket.socket() as sock:
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
base = "http://127.0.0.1:" + str(port)

def call(method, route, data=None):
    body = None if data is None else json.dumps(data).encode()
    req = urllib.request.Request(base + route, data=body, method=method, headers={"Content-Type":"application/json"})
    try:
        with urllib.request.urlopen(req,timeout=60) as resp:
            return json.load(resp).get("value")
    except urllib.error.HTTPError as exc:
        print("SafariDriver HTTP", exc.code, exc.read().decode(), flush=True)
        raise

driver = subprocess.Popen(["/usr/bin/safaridriver", "-p", str(port)])
sid = None
try:
    for _ in range(24):
        try:
            call("GET", "/status")
            break
        except urllib.error.URLError:
            time.sleep(0.5)
    session = call("POST", "/session", {"capabilities":{"alwaysMatch":{"browserName":"Safari","acceptInsecureCerts":True}}})
    sid = session["sessionId"]
    print("Apple SafariDriver",session["capabilities"].get("browserVersion"),flush=True)
    call("POST", "/session/" + sid + "/url", {"url":url})
    for _ in range(60):
        if os.path.isfile(sys.argv[2]):
            break
        time.sleep(1)
    else:
        print("SafariDriver current URL", call("GET","/session/"+sid+"/url"), flush=True)
        print("SafariDriver title", call("GET","/session/"+sid+"/title"), flush=True)
        print("SafariDriver document text",call("POST","/session/"+sid+"/execute/sync",{"script":"return document.body && document.body.innerText.slice(0,500);","args":[]}),flush=True)
finally:
    if sid:
        try:
            call("DELETE", "/session/"+sid)
        except Exception:
            pass
    driver.terminate()
