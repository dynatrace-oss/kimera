# Copyright 2026 Dynatrace LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


import ipaddress
import json
import secrets
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DT_AUTH_ENV = "KIMERA_KIND_HARNESS_DT_TOKEN"
DT_AUTH_VALUE = secrets.token_hex(16)


def write_ca_and_leaf(directory: Path) -> tuple[Path, Path, Path]:
    """Write a harness-local CA and a 127.0.0.1 leaf certificate."""
    directory.mkdir(parents=True, exist_ok=True)
    now = datetime.now(tz=UTC)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kind-harness-root.invalid")])
    ca_certificate = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "kind-harness.invalid")])
    leaf_certificate = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_certificate.subject)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=7))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=True,
        )
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=True,
        )
        .sign(ca_key, hashes.SHA256())
    )
    ca_path = directory / "ca.pem"
    cert_path = directory / "leaf.pem"
    key_path = directory / "leaf-key.pem"
    ca_path.write_bytes(ca_certificate.public_bytes(serialization.Encoding.PEM))
    cert_path.write_bytes(leaf_certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    key_path.chmod(0o600)
    return ca_path, cert_path, key_path


class EntitiesStub:
    """Small HTTPS Entities API stub programmed with live environment identities."""

    def __init__(
        self,
        *,
        cluster_uid: str,
        namespace: str,
        certificate: Path,
        key: Path,
        suffix: str,
    ) -> None:
        self.cluster_uid = cluster_uid
        self.namespace = namespace
        self.suffix = suffix
        self.cluster_entity_id = f"KUBERNETES_CLUSTER-KINDHARNESS{suffix}"
        self.namespace_entity_id = f"CLOUD_APPLICATION_NAMESPACE-KINDHARNESS{suffix}"
        self.requests: list[str] = []
        self._lock = threading.Lock()
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                outer._respond(self)

            def log_message(self, format: str, *args: object) -> None:
                del format, args

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._server.daemon_threads = True
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=certificate, keyfile=key)
        self._server.socket = context.wrap_socket(self._server.socket, server_side=True)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        self.origin = f"https://127.0.0.1:{self._server.server_address[1]}"

    def close(self) -> None:
        """Stop the stub server."""
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)

    def _respond(self, handler: BaseHTTPRequestHandler) -> None:
        if handler.headers.get("Authorization") != f"Bearer {DT_AUTH_VALUE}":
            self._send(handler, 403, {"entities": []})
            return
        parsed = urlsplit(handler.path)
        query = parse_qs(parsed.query)
        selector = query.get("entitySelector", [""])[0]
        with self._lock:
            self.requests.append(selector)
        if parsed.path != "/api/v2/entities":
            self._send(handler, 404, {"entities": []})
            return
        if selector.startswith('type("KUBERNETES_CLUSTER")'):
            entity = self._cluster_entity()
        elif selector.startswith('type("CLOUD_APPLICATION_NAMESPACE")'):
            entity = self._namespace_entity()
        else:
            entity = None
        self._send(
            handler,
            200,
            {
                "totalCount": 1 if entity is not None else 0,
                "pageSize": 50,
                "entities": [] if entity is None else [entity],
            },
        )

    def _send(self, handler: BaseHTTPRequestHandler, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        handler.send_response(status)
        handler.send_header("Content-Type", "application/json")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    def _cluster_entity(self) -> dict[str, Any]:
        return {
            "entityId": self.cluster_entity_id,
            "type": "KUBERNETES_CLUSTER",
            "displayName": "kind-harness-cluster",
            "lastSeenTms": int(time.time() * 1000),
            "properties": {"kubernetesClusterId": self.cluster_uid},
            "toRelationships": {},
            "fromRelationships": {},
        }

    def _namespace_entity(self) -> dict[str, Any]:
        return {
            "entityId": self.namespace_entity_id,
            "type": "CLOUD_APPLICATION_NAMESPACE",
            "displayName": self.namespace,
            "lastSeenTms": int(time.time() * 1000),
            "properties": {"kubernetesClusterId": self.cluster_uid},
            "toRelationships": {
                "runsOn": [{"id": self.cluster_entity_id, "type": "KUBERNETES_CLUSTER"}]
            },
            "fromRelationships": {},
        }
