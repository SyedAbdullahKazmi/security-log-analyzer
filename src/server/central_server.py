
import json
import os
import ssl
import hmac
import getpass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from src.storage.storage_manager import (
    save_endpoint_events,
    get_endpoint_storage_counts
)

from src.detection.endpoint_detection import (
    process_endpoint_events
)

from src.server.heartbeat import (
    register_heartbeat
)


HOST = "0.0.0.0"
PORT = 8443

BASE_DIR = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)

CERT_FILE = os.path.join(BASE_DIR, "certs", "server_cert.pem")
KEY_FILE = os.path.join(BASE_DIR, "certs", "server_key.pem")

MAX_CONTENT_LENGTH = 1_000_000
MAX_EVENTS = 500

REQUIRED_FIELDS = (
    "event_id",
    "timestamp",
    "computer",
    "event_type"
)


class SecurityLogHandler(BaseHTTPRequestHandler):

    def send_json(self, status_code, data):
        response = json.dumps(data).encode("utf-8")

        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def authenticate(self):
        expected_token = os.environ.get("SECURITY_LOG_TOKEN")

        if not expected_token:
            self.send_json(500, {
                "error": "Server authentication token is not configured."
            })
            return False

        supplied = self.headers.get("Authorization", "")
        expected = "Bearer " + expected_token

        if not hmac.compare_digest(supplied, expected):
            self.send_json(401, {
                "error": "Unauthorized request."
            })
            return False

        return True

    def do_GET(self):

        if self.path == "/health":
            self.send_json(200, {
                "status": "running",
                "service": "Security Log Central Server",
                "secure_transport": "HTTPS"
            })
            return

        self.send_json(404, {
            "error": "Endpoint not found."
        })

    def do_POST(self):

        if self.path not in ("/events", "/heartbeat"):
            self.send_json(404, {
                "error": "Endpoint not found."
            })
            return

        if not self.authenticate():
            return

        try:
            content_length = int(
                self.headers.get("Content-Length", "0")
            )

            if content_length <= 0:
                self.send_json(400, {
                    "error": "Request body is empty."
                })
                return

            if content_length > MAX_CONTENT_LENGTH:
                self.send_json(413, {
                    "error": "Request body exceeds size limit."
                })
                return

            raw_data = self.rfile.read(content_length)
            payload = json.loads(raw_data.decode("utf-8"))

            if not isinstance(payload, dict):
                self.send_json(400, {
                    "error": "JSON body must be an object."
                })
                return

            # HEARTBEAT ENDPOINT
            if self.path == "/heartbeat":

                computer = payload.get("computer")

                if (
                    not isinstance(computer, str)
                    or not computer.strip()
                ):
                    self.send_json(400, {
                        "error": "Valid computer name required."
                    })
                    return

                register_heartbeat(computer.strip())

                self.send_json(200, {
                    "status": "success",
                    "message": "Heartbeat received.",
                    "computer": computer.strip()
                })

                print(
                    "\nHeartbeat received from:",
                    computer.strip()
                )
                return

            # SECURITY EVENTS ENDPOINT
            events = payload.get("events")

            if not isinstance(events, list) or not events:
                self.send_json(400, {
                    "error": "Events must be a non-empty list."
                })
                return

            if len(events) > MAX_EVENTS:
                self.send_json(400, {
                    "error": "Maximum 500 events allowed per request."
                })
                return

            for event in events:

                if not isinstance(event, dict):
                    self.send_json(400, {
                        "error": "Every event must be a JSON object."
                    })
                    return

                for field in REQUIRED_FIELDS:
                    value = event.get(field)

                    if not isinstance(value, (str, int)):
                        self.send_json(400, {
                            "error": "Missing or invalid field: " + field
                        })
                        return

                    if not str(value).strip():
                        self.send_json(400, {
                            "error": "Empty field: " + field
                        })
                        return

            result = save_endpoint_events(events)

            processing_status = "success"

            try:
                process_endpoint_events()

            except Exception as error:
                processing_status = "failed"
                print(
                    "Automatic detection processing failed:",
                    str(error)
                )

            counts = get_endpoint_storage_counts()

            self.send_json(200, {
                "status": "success",
                "message": "Endpoint events received and stored.",
                "received": len(events),
                "inserted": result["inserted"],
                "duplicates": result["duplicates"],
                "computer": events[0].get("computer"),
                "processing": processing_status,
                "storage": counts
            })

            print(
                "\nReceived events:", len(events),
                "| Inserted:", result["inserted"],
                "| Duplicates:", result["duplicates"],
                "| Processing:", processing_status
            )

        except (UnicodeDecodeError, json.JSONDecodeError):
            self.send_json(400, {
                "error": "Invalid JSON request."
            })

        except ValueError as error:
            self.send_json(400, {
                "error": str(error)
            })

        except Exception as error:
            print("Server processing error:", str(error))
            self.send_json(500, {
                "error": "Internal server processing error."
            })


def main():

    if not os.path.exists(CERT_FILE):
        print("ERROR: Server certificate not found.")
        return

    if not os.path.exists(KEY_FILE):
        print("ERROR: Server private key not found.")
        return

    if not os.environ.get("SECURITY_LOG_TOKEN"):
        print("ERROR: SECURITY_LOG_TOKEN is not configured.")
        return

    server = ThreadingHTTPServer(
        (HOST, PORT),
        SecurityLogHandler
    )

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2

    try:
        context.load_cert_chain(
            certfile=CERT_FILE,
            keyfile=KEY_FILE,
            password=lambda: getpass.getpass(
                "Enter TLS private-key password: "
            )
        )

        server.socket = context.wrap_socket(
            server.socket,
            server_side=True
        )

        print("\nHTTPS Central Server is running.")
        print("Listening on port:", PORT)
        print("Endpoint: /events")
        print("Heartbeat: /heartbeat")
        print("Health check: /health")
        print("Automatic endpoint detection: ENABLED")

        server.serve_forever()

    except KeyboardInterrupt:
        print("\nServer shutting down.")

    except Exception as error:
        print("ERROR: Could not start HTTPS server.")
        print("Details:", error)

    finally:
        server.server_close()


if __name__ == "__main__":
    main()
