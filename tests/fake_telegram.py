"""Stand-in for Telegram. Writes each accepted message to a file. Modes: ok, 429, 500, 401, 400, moved (read from a file)."""
import http.server, json, sys
out, modef, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
n = 0


class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        global n
        b = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        try:
            mode = open(modef).read().strip()
        except OSError:
            mode = "ok"
        if mode == "moved" and str(b["chat_id"]) == "-10099":
            mode = "ok"
        if mode == "ok":
            n += 1
            open(out, "a", encoding="utf-8").write(json.dumps(b) + "\n")
            code, r = 200, {"ok": True, "result": {"message_id": n}}
        elif mode == "moved":
            code, r = 400, {"ok": False, "parameters": {"migrate_to_chat_id": -10099}}
        else:
            code, r = int(mode), {"ok": False, "parameters": {"retry_after": 2} if mode == "429" else {}}
        self.send_response(code); self.end_headers(); self.wfile.write(json.dumps(r).encode())

    def log_message(self, *a):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
