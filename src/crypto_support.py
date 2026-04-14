"""
Utilidades criptograficas para HealthCarePlus.

Implementa:
- AES-256-GCM (AEAD real, via libreria 'cryptography')
- Derivacion de clave con PBKDF2-HMAC-SHA256 y salt aleatorio
- Tokenizacion con HMAC y clave secreta
- Cifrado a nivel de campo con metadatos de version de clave
- Registro de auditoria de accesos

Requiere: pip install cryptography
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import secrets
from dataclasses import dataclass

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    _AESGCM_AVAILABLE = True
except ImportError:  # pragma: no cover
    _AESGCM_AVAILABLE = False

# ── Constantes ────────────────────────────────────────────────────────────────

KEY_SIZE = 32     # 256 bits
NONCE_SIZE = 12   # 96 bits — recomendado para GCM (NIST SP 800-38D)
SALT_SIZE = 32    # 256 bits
KDF_ITERATIONS = 300_000


# ── Tipos ─────────────────────────────────────────────────────────────────────

@dataclass
class KeyMaterial:
    """Clave derivada con sus metadatos para soportar rotacion y re-derivacion."""
    key: bytes
    salt_b64: str
    version: int
    iterations: int = KDF_ITERATIONS


@dataclass
class ProtectedRecord:
    """Registro clinico cifrado con AES-256-GCM."""
    nonce_b64: str
    ciphertext_b64: str   # incluye el tag GCM de 16 bytes al final
    token: str
    key_version: int
    aad_b64: str = ""     # datos autenticados pero NO cifrados (p.ej. ID del paciente)


# ── Derivacion de claves ──────────────────────────────────────────────────────

def derive_key(
    master_secret: str,
    salt: bytes | None = None,
    iterations: int = KDF_ITERATIONS,
    version: int = 1,
) -> KeyMaterial:
    """
    Deriva una clave AES-256 con PBKDF2-HMAC-SHA256.

    Si no se pasa salt se genera uno aleatorio de 32 bytes.  El salt y la
    version se deben persistir junto con cada registro cifrado para poder
    re-derivar la clave durante el descifrado.
    """
    if salt is None:
        salt = secrets.token_bytes(SALT_SIZE)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        master_secret.encode("utf-8"),
        salt,
        iterations,
        dklen=KEY_SIZE,
    )
    return KeyMaterial(
        key=key,
        salt_b64=base64.b64encode(salt).decode("ascii"),
        version=version,
        iterations=iterations,
    )


def rederive_key(master_secret: str, material: KeyMaterial) -> KeyMaterial:
    """
    Re-deriva la clave a partir del salt y los parametros guardados en un
    KeyMaterial existente.  Necesario para descifrar registros almacenados.
    """
    salt = base64.b64decode(material.salt_b64)
    key = hashlib.pbkdf2_hmac(
        "sha256",
        master_secret.encode("utf-8"),
        salt,
        material.iterations,
        dklen=KEY_SIZE,
    )
    return KeyMaterial(
        key=key,
        salt_b64=material.salt_b64,
        version=material.version,
        iterations=material.iterations,
    )


# ── AES-256-GCM ───────────────────────────────────────────────────────────────

def _check_gcm() -> None:
    if not _AESGCM_AVAILABLE:
        raise RuntimeError(
            "La libreria 'cryptography' no esta instalada. "
            "Ejecuta: pip install cryptography"
        )


def _encrypt_gcm(key: bytes, plaintext: bytes, aad: bytes | None = None) -> tuple[bytes, bytes]:
    """Cifra con AES-256-GCM. Devuelve (nonce, ciphertext_con_tag)."""
    _check_gcm()
    nonce = secrets.token_bytes(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def _decrypt_gcm(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None) -> bytes:
    """
    Descifra y verifica el tag GCM.
    Lanza cryptography.exceptions.InvalidTag si los datos estan corrompidos
    o la clave es incorrecta.
    """
    _check_gcm()
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


# ── Registros clinicos ────────────────────────────────────────────────────────

def protect_health_record(
    plaintext: str,
    key_material: KeyMaterial,
    associated_data: str | None = None,
) -> ProtectedRecord:
    """
    Cifra un registro clinico con AES-256-GCM.

    `associated_data` puede contener metadatos no secretos que se autentican
    junto con el ciphertext (p.ej. ID del paciente, timestamp del registro).
    Si los metadatos se alteran, el descifrado falla aunque la clave sea valida.
    """
    aad = associated_data.encode("utf-8") if associated_data else None
    nonce, ciphertext = _encrypt_gcm(key_material.key, plaintext.encode("utf-8"), aad)
    token = "HCP-" + secrets.token_hex(8).upper()
    return ProtectedRecord(
        nonce_b64=base64.b64encode(nonce).decode("ascii"),
        ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        token=token,
        key_version=key_material.version,
        aad_b64=base64.b64encode(aad).decode("ascii") if aad else "",
    )


def reveal_health_record(record: ProtectedRecord, key_material: KeyMaterial) -> str:
    """
    Descifra y verifica integridad con AES-256-GCM.

    Lanza ValueError si la clave es incorrecta, el registro fue alterado, o
    los datos asociados no coinciden.
    """
    if record.key_version != key_material.version:
        raise ValueError(
            f"Version de clave incorrecta: el registro usa v{record.key_version}, "
            f"pero se proporciono v{key_material.version}."
        )
    try:
        nonce = base64.b64decode(record.nonce_b64)
        ciphertext = base64.b64decode(record.ciphertext_b64)
        aad = base64.b64decode(record.aad_b64) if record.aad_b64 else None
        plaintext = _decrypt_gcm(key_material.key, nonce, ciphertext, aad)
        return plaintext.decode("utf-8")
    except Exception as exc:
        raise ValueError(
            "Descifrado fallido: integridad comprometida o clave incorrecta."
        ) from exc


# ── Cifrado a nivel de campo ──────────────────────────────────────────────────

def encrypt_field(value: str, key: bytes) -> str:
    """
    Cifra un campo individual (diagnostico, numero de poliza, etc.).

    Devuelve una cadena Base64 portable: nonce || ciphertext_con_tag.
    Permite cifrar solo los campos sensibles sin cifrar toda la fila.
    """
    nonce, ciphertext = _encrypt_gcm(key, value.encode("utf-8"))
    return base64.b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(encrypted_b64: str, key: bytes) -> str:
    """Descifra un campo cifrado con encrypt_field."""
    raw = base64.b64decode(encrypted_b64)
    nonce, ciphertext = raw[:NONCE_SIZE], raw[NONCE_SIZE:]
    return _decrypt_gcm(key, nonce, ciphertext).decode("utf-8")


# ── Tokenizacion ──────────────────────────────────────────────────────────────

def tokenize_identifier(identifier: str, token_key: bytes) -> str:
    """
    Genera un token HMAC-SHA256 para un identificador sensible.

    Usar una clave secreta (en lugar de hash directo) evita que un atacante
    reconstruya tokens probando identificadores conocidos (ataque de diccionario).
    El token_key debe gestionarse en KMS/Vault igual que las claves de cifrado.
    """
    mac = hmac.new(token_key, identifier.encode("utf-8"), hashlib.sha256).digest()
    return "TOKEN-" + base64.b32encode(mac[:10]).decode("ascii")


# ── Auditoria ─────────────────────────────────────────────────────────────────

def setup_audit_logger(log_path: str = "audit.log") -> logging.Logger:
    """
    Configura un logger de auditoria.

    En produccion apuntaria a un SIEM o sistema de logs centralizado
    (p.ej. CloudWatch, Splunk, Elastic Stack).
    """
    logger = logging.getLogger("healthcareplus.audit")
    if not logger.handlers:
        logger.setLevel(logging.INFO)
        fmt = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(message)s",
            datefmt="%Y-%m-%dT%H:%M:%SZ",
        )
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(fmt)
        logger.addHandler(fh)
    return logger


def audit_access(
    logger: logging.Logger,
    user: str,
    action: str,
    record_token: str,
    granted: bool,
) -> None:
    """Registra un evento de acceso o intento de acceso a un registro clinico."""
    status = "GRANTED" if granted else "DENIED"
    logger.info("user=%r action=%r token=%r status=%s", user, action, record_token, status)


# ── Perfil TLS ────────────────────────────────────────────────────────────────

def tls_profile() -> dict[str, str]:
    """Perfil recomendado para comunicaciones seguras en HealthCarePlus."""
    return {
        "protocol": "TLS 1.3",
        "internal_auth": "mTLS",
        "cipher_suites": "TLS_AES_256_GCM_SHA384 / TLS_CHACHA20_POLY1305_SHA256",
        "key_exchange": "ECDHE (X25519 / P-256)",
        "forward_secrecy": "habilitado por defecto en TLS 1.3",
        "certificate_policy": "Rotacion periodica, validacion OCSP/CRL",
        "hsts": "max-age=63072000; includeSubDomains; preload",
    }
