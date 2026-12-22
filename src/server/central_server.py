
import json
import os
import hmac
import ssl

from getpass import getpass
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


# Central server configuration
HOST = "0.0.0.0"
PORT = 8443

MAX_REQUEST_SIZE = 1024 * 1024  # 1 MB
MAX_EVENTS = 500

BASE_DIR = Path(__file__).resolve().parents[2]
CERT_DIR = BASE_DIR / "certs"

SERVER_CERT = CERT_DIR / "server_cert.pem"
SERVER_KEY = CERT_DIR / "server_key.pem"

AUTH_TOKEN = os.environ.get("SECURITY_LOG_TOKEN")


class SecurityLogHandler(BaseHTTPRequestHandler):

    server_version = "SecurityLogServer"
    sys_version = ""

    def send_json(self, status_code, data):

        response = json.dumps(data).encode("utf-8")

        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

        self.wfile.write(response)

    def do_GET(self):

        if self.path == "/health":
            self.send_json(200, {
                "status": "running",
                "service": "Security Log Central Server",
                "secure_transport": "HTTPS"
            })
        else:
            self.send_json(404, {
                "error": "Endpoint not found"
            })

    def do_POST(self):

        if self.path != "/events":
            self.send_json(404, {
                "error": "Endpoint not found"
            })
            return

        # Verify bearer-token authentication
        authorization = self.headers.get("Authorization", "")
        expected = f"Bearer {AUTH_TOKEN}"

        if not AUTH_TOKEN or not hmac.compare_digest(
            authorization, expected
        ):
            self.send_json(401, {
                "error": "Unauthorized"
            })
            return

        # Validate content length
        try:
            content_length = int(
                self.headers.get("Content-Length", "0")
            )
        except ValueError:
            self.send_json(400, {
                "error": "Invalid content length"
            })
            return

        if content_length <= 0:
            self.send_json(400, {
                "error": "Empty request"
            })
            return

        if content_length > MAX_REQUEST_SIZE:
            self.send_json(413, {
                "error": "Request too large"
            })
            return

        # Read and validate JSON
        try:
            raw_data = self.rfile.read(content_length)
            data = json.loads(raw_data.decode("utf-8"))

        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {
                "error": "Invalid JSON"
            })
            return

        if not isinstance(data, dict):
            self.send_json(400, {
                "error": "JSON object required"
            })
            return

        computer = data.get("computer")
        events = data.get("events")

        if not isinstance(computer, str) or not computer.strip():
            self.send_json(400, {
                "error": "Invalid computer name"
            })
            return

        if not isinstance(events, list) or not events:
            self.send_json(400, {
                "error": "Events list required"
            })
            return

        if len(events) > MAX_EVENTS:
            self.send_json(400, {
                "error": "Maximum 500 events allowed"
            })
            return

        required_fields = [
            "event_id",
            "timestamp",
            "computer",
            "event_type"
        ]

        # Validate individual events
        for event in events:

            if not isinstance(event, dict):
                self.send_json(400, {
                    "error": "Invalid event format"
                })
                return

            for field in required_fields:
                value = event.get(field)

                if not isinstance(value, str) or not value.strip():
                    self.send_json(400, {
                        "error": f"Missing or invalid field: {field}"
                    })
                    return

        print("\n===== NEW ENDPOINT EVENTS =====")
        print("Computer:", computer)
        print("Events received:", len(events))

        self.send_json(200, {
            "status": "accepted",
            "computer": computer,
            "events_received": len(events)
        })

    def log_message(self, format, *args):
        print("[SERVER]", format % args)


def main():

    if not AUTH_TOKEN or len(AUTH_TOKEN) < 24:
        print("ERROR: Set a secure token of at least 24 characters.")
        return

    if not SERVER_CERT.exists() or not SERVER_KEY.exists():
        print("ERROR: TLS certificate or private key not found.")
        return

    # Ask for password without displaying it
    key_password = getpass("Enter TLS private-key password: ")

    # Configure HTTPS
    tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls_context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        tls_context.load_cert_chain(
            certfile=str(SERVER_CERT),
            keyfile=str(SERVER_KEY),
            password=key_password
        )

    except (ssl.SSLError, OSError, ValueError) as error:
        print("ERROR: Could not load TLS certificate.")
        print("Details:", error)
        return

    server = ThreadingHTTPServer(
        (HOST, PORT),
        SecurityLogHandler
    )

    server.socket = tls_context.wrap_socket(
        server.socket,
        server_side=True
    )

    print("\n===== SECURITY LOG CENTRAL SERVER =====")
    print("HTTPS server is running.")
    print("Listening on port:", PORT)
    print("Health endpoint: https://192.168.18.150:8443/health")
    print("Event endpoint: https://192.168.18.150:8443/events")
    print("TLS minimum version: 1.2")
    print("Press CTRL+C to stop.")

    try:
        server.serve_forever()

    except KeyboardInterrupt:
        print("\nServer shutting down.")

    finally:
        server.server_close()


if __name__ == "__main__":
    main()
