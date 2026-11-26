"""Authenticated streaming decoder for the MinIO v3 configuration export.

The envelope is pinned to madmin-go/v3 v3.0.109 and sio-go v0.3.1. Cryptographic
primitives come from cryptography; this module only owns framing and admission.
No alternate key, cipher, route or actor is tried after an authentication fault.
"""

from __future__ import annotations

import hashlib
import threading
import time
import zlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

from ...scheduler import NestedSchedulerCancelled

SOURCE = "minio.admin_configuration"
ENDPOINT = "/minio/admin/v3/config"
_ARGON2_ADMISSION = threading.Lock()
_BLOCK = 16384
_CIPHER_BLOCK = _BLOCK + 16


class ConfigDecodeError(ValueError):
    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(reason)


class AdminConfigDecoder:
    def __init__(
        self,
        *,
        secret_key: str,
        on_plaintext: Callable[[bytes], Any],
        deadline: float | None,
        cancelled: Callable[[], bool] | None,
    ) -> None:
        self.secret_key: str | None = secret_key
        self.on_plaintext = on_plaintext
        self.deadline, self.cancelled = deadline, cancelled
        self.header = bytearray()
        self.buffer = bytearray()
        self.aead: Any = None
        self.nonce = self.seed = b""
        self.sequence = 1
        self.finished = False
        self.argon2_memory_bytes = 0

    def check(self) -> None:
        if self.cancelled is not None and self.cancelled():
            raise ConfigDecodeError("cancelled")
        if self.deadline is not None and time.monotonic() >= self.deadline:
            raise ConfigDecodeError("discover_time")

    def setup(self) -> None:
        self.check()
        algorithm = self.header[32]
        if algorithm not in {0, 1, 2}:
            raise ConfigDecodeError("unsupported_encryption")
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
        except ImportError as exc:
            raise ConfigDecodeError("unsupported_crypto_backend") from exc
        salt, self.nonce = bytes(self.header[:32]), bytes(self.header[33:41])
        assert self.secret_key is not None
        try:
            if algorithm == 2:
                key = hashlib.pbkdf2_hmac("sha256", self.secret_key.encode("utf-8"), salt, 8192, 32)
            else:
                self.argon2_memory_bytes = 64 * 1024 * 1024
                try:
                    from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
                except ImportError as exc:
                    raise ConfigDecodeError("unsupported_crypto_backend") from exc
                while True:
                    self.check()
                    remaining = self.deadline - time.monotonic() if self.deadline is not None else 0.05
                    if _ARGON2_ADMISSION.acquire(timeout=max(0.001, min(0.05, remaining))):
                        break
                try:
                    self.check()
                    key = Argon2id(salt=salt, length=32, iterations=1, lanes=4, memory_cost=65536).derive(
                        self.secret_key.encode("utf-8")
                    )
                finally:
                    _ARGON2_ADMISSION.release()
            self.check()
            self.aead = ChaCha20Poly1305(key) if algorithm == 1 else AESGCM(key)
            self.seed = self.aead.encrypt(self.nonce + bytes(4), b"", b"")
        except UnsupportedAlgorithm as exc:
            raise ConfigDecodeError("unsupported_crypto_backend") from exc
        except MemoryError as exc:
            raise ConfigDecodeError("crypto_resource_failure") from exc
        finally:
            self.secret_key = None

    def decrypt(self, ciphertext: bytes, *, final: bool) -> None:
        self.check()
        if self.sequence > 0xFFFFFFFF or len(ciphertext) < 16:
            raise ConfigDecodeError("not_authentic")
        from cryptography.exceptions import InvalidTag

        try:
            plaintext = self.aead.decrypt(
                self.nonce + self.sequence.to_bytes(4, "little"),
                ciphertext,
                (b"\x80" if final else b"\0") + self.seed,
            )
        except InvalidTag as exc:
            raise ConfigDecodeError("not_authentic") from exc
        self.sequence += 1
        self.check()
        if plaintext:
            self.on_plaintext(plaintext)

    def feed(self, chunk: bytes) -> None:
        self.check()
        if self.finished:
            raise ConfigDecodeError("decoder_finished")
        view = memoryview(chunk)
        offset = 0
        if len(self.header) < 41:
            count = min(len(view), 41 - len(self.header))
            self.header.extend(view[:count])
            offset = count
            if len(self.header) < 41:
                return
            self.setup()
        while offset < len(view):
            self.check()
            count = min(len(view) - offset, _CIPHER_BLOCK + 1 - len(self.buffer))
            self.buffer.extend(view[offset : offset + count])
            offset += count
            if len(self.buffer) > _CIPHER_BLOCK:
                self.decrypt(bytes(self.buffer[:_CIPHER_BLOCK]), final=False)
                del self.buffer[:_CIPHER_BLOCK]

    def finish(self) -> None:
        self.check()
        if self.finished:
            raise ConfigDecodeError("decoder_finished")
        if len(self.header) != 41:
            raise ConfigDecodeError("unexpected_header")
        self.decrypt(bytes(self.buffer), final=True)
        self.buffer.clear()
        self.finished = True

    def close(self) -> None:
        self.buffer.clear()
        self.header.clear()
        self.secret_key = None
        self.aead = None
        self.seed = self.nonce = b""


@dataclass(frozen=True)
class ConfigRead:
    complete: bool
    http_status: int | None
    reason: str | None = None
    bytes_read: int = 0
    plaintext_bytes: int = 0
    plaintext_sha256: str | None = None
    argon2_memory_bytes: int = 0


def read_admin_config(
    client: Any,
    *,
    deadline: float | None,
    cancelled: Callable[[], bool] | None,
    on_plaintext: Callable[[bytes], Any],
) -> ConfigRead:
    status: int | None = None
    reason: str | None = None
    received = plaintext_bytes = 0
    digest = hashlib.sha256()
    gzip_decoder: Any = None
    gzip_tail = b""
    accepted = False
    decoder: AdminConfigDecoder | None = None

    def check() -> None:
        if cancelled is not None and cancelled():
            raise ConfigDecodeError("cancelled")
        if deadline is not None and time.monotonic() >= deadline:
            raise ConfigDecodeError("discover_time")

    def plaintext(chunk: bytes) -> None:
        nonlocal plaintext_bytes
        check()
        on_plaintext(chunk)
        digest.update(chunk)
        plaintext_bytes += len(chunk)

    try:
        check()
        secret = getattr(client, "secret_key", None)
        if not isinstance(secret, str):
            return ConfigRead(False, None, "selected_secret_unavailable")
        if not callable(getattr(client, "admin_config_stream", None)):
            return ConfigRead(False, None, "unsupported_transport")
        decoder = AdminConfigDecoder(secret_key=secret, on_plaintext=plaintext, deadline=deadline, cancelled=cancelled)

        def response(http_status: int, headers: Mapping[str, str]) -> None:
            nonlocal status, reason, accepted, gzip_decoder
            status = http_status
            if http_status != 200:
                reason = f"http_{http_status}"
                return
            encoding = next(
                (str(v).strip().lower() for k, v in headers.items() if str(k).lower() == "content-encoding"), ""
            )
            if encoding == "gzip":
                gzip_decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
            elif encoding not in {"", "identity"}:
                reason = "unsupported_encoding"
                return
            accepted = True

        def gzip_feed(data: bytes) -> None:
            while data:
                check()
                decoder.feed(gzip_decoder.decompress(data, 65536))
                data = gzip_decoder.unconsumed_tail
                if gzip_decoder.unused_data:
                    raise ConfigDecodeError("invalid_gzip")

        def chunk(data: bytes) -> None:
            nonlocal received, reason, gzip_tail
            try:
                check()
                if not accepted:
                    return
                received += len(data)
                if gzip_decoder is None:
                    decoder.feed(data)
                else:
                    pending = gzip_tail + data
                    gzip_tail = pending[-8:]
                    gzip_feed(pending[:-8])
            except ConfigDecodeError as exc:
                reason = exc.reason
                raise
            except NestedSchedulerCancelled:
                reason = "cancelled"
                raise
            except zlib.error:
                reason = "invalid_gzip"
                raise
            except (UnicodeError, ValueError):
                reason = "invalid_plaintext"
                raise
            except OSError:
                reason = "storage_failure"
                raise

        result = client.admin_config_stream(
            on_response=response,
            on_chunk=chunk,
            deadline=deadline,
        )
        status = result.http_status
        if result.transport_error:
            reason = reason or "transport_error"
        elif result.truncated:
            reason = reason or "response_truncated"
        elif status != 200:
            reason = reason or f"http_{status}"
        elif not accepted:
            reason = reason or "invalid_export"
        if reason is None:
            if gzip_decoder is not None:
                gzip_feed(gzip_tail)
                if not gzip_decoder.eof:
                    raise ConfigDecodeError("invalid_gzip")
            decoder.finish()
    except ConfigDecodeError as exc:
        reason = exc.reason
    except NestedSchedulerCancelled:
        reason = "cancelled"
    except zlib.error:
        reason = "invalid_gzip"
    except (UnicodeError, ValueError):
        reason = "invalid_plaintext"
    except OSError:
        reason = "storage_failure"
    finally:
        if decoder is not None:
            decoder.close()
    return ConfigRead(
        reason is None,
        status,
        reason,
        received,
        plaintext_bytes,
        digest.hexdigest(),
        decoder.argon2_memory_bytes if decoder is not None else 0,
    )
