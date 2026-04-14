"""
Demo de apoyo para el caso HealthCarePlus.

Muestra, con ejemplos concretos, como proteger:
- datos en reposo con AES-256-GCM y salt aleatorio;
- datos en transito (perfil TLS 1.3 / mTLS);
- identificadores con tokenizacion basada en HMAC;
- campos individuales con cifrado a nivel de campo;
- accesos mediante registro de auditoria.
"""

from __future__ import annotations

import base64
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.crypto_support import (
    KeyMaterial,
    audit_access,
    decrypt_field,
    derive_key,
    encrypt_field,
    protect_health_record,
    rederive_key,
    reveal_health_record,
    setup_audit_logger,
    tls_profile,
    tokenize_identifier,
)

DEMO_MASTER_SECRET = "DEMO_ONLY_MASTER_SECRET_FROM_KMS"
DEMO_ROTATION_SECRET_V1 = "DEMO_ONLY_ROTATION_SECRET_V1"
DEMO_ROTATION_SECRET_V2 = "DEMO_ONLY_ROTATION_SECRET_V2"
DEMO_FIELD_SECRET = "DEMO_ONLY_FIELD_SECRET_FROM_KMS"
DEMO_TOKENIZATION_SECRET = "DEMO_ONLY_TOKENIZATION_SECRET_FROM_KMS"


# ── Utilidades de presentacion ────────────────────────────────────────────────

def header(title: str) -> None:
    print("\n" + "=" * 72)
    print(title)
    print("=" * 72)


def show_case_summary() -> None:
    header("HEALTHCAREPLUS - APOYO PARA CASO DE CRIPTOGRAFIA")
    print(
        """
Escenario:
HealthCarePlus administra historias clinicas, resultados de laboratorio
y datos de seguros. Una evaluacion de seguridad detecto ausencia de
cifrado adecuado y riesgo de acceso no autorizado.

Meta:
Proteger confidencialidad e integridad sin afectar la continuidad
operativa ni el acceso del personal medico autorizado.

Mejoras implementadas en esta demo:
  [1] AES-256-GCM real (AEAD) en lugar de cifrador XOR educativo
  [2] Salt aleatorio por sesion - nunca hardcodeado
  [3] Versionado de claves para soportar rotacion
  [4] Datos adicionales autenticados (AAD) para metadatos
  [5] Tokenizacion con HMAC y clave secreta
  [6] Cifrado a nivel de campo (granular)
  [7] Registro de auditoria de accesos
""".strip()
    )


# ── 1. Datos en transito ──────────────────────────────────────────────────────

def show_transit_controls() -> None:
    header("1. DATOS EN TRANSITO — Perfil TLS 1.3")
    for key, value in tls_profile().items():
        print(f"  {key:<22}: {value}")
    print(
        """
Interpretacion:
- Todo trafico externo viaja por HTTPS con TLS 1.3.
- Entre microservicios internos se usa mTLS para autenticar ambos lados.
- Las suites modernas (AES-GCM, ChaCha20) son rapidas en hardware y software.
- HSTS previene downgrade a HTTP.
""".strip()
    )


# ── 2. Datos en reposo con AES-256-GCM ───────────────────────────────────────

def show_at_rest_controls() -> None:
    header("2. DATOS EN REPOSO — AES-256-GCM con salt aleatorio")

    clinical_record = (
        "Paciente: Ana Ruiz | Diagnostico: Hipertension | "
        "Aseguradora: SaludTotal | Poliza: PZ-883214"
    )
    # Salt generado aleatoriamente en cada derivacion (nunca hardcodeado).
    # En produccion el master_secret vendria de KMS/Vault, no del codigo fuente.
    key_v1 = derive_key(DEMO_MASTER_SECRET, version=1)

    # Metadatos autenticados pero NO cifrados: si alguien los altera,
    # el descifrado falla aunque la clave sea valida.
    aad = "paciente_id=CC-1020304050 | timestamp=2026-04-13T10:00:00Z"

    protected = protect_health_record(clinical_record, key_v1, associated_data=aad)

    print("Registro original:")
    print(f"  {clinical_record}")
    print("\nRegistro almacenado en BD:")
    print(f"  token operativo : {protected.token}")
    print(f"  key_version     : {protected.key_version}")
    print(f"  salt (KDF)      : {key_v1.salt_b64[:32]}...")
    print(f"  nonce           : {protected.nonce_b64}")
    print(f"  ciphertext+tag  : {protected.ciphertext_b64[:60]}...")
    print(f"  aad             : {aad}")

    # Para descifrar se re-deriva la clave usando el salt persistido
    restored_key = rederive_key(DEMO_MASTER_SECRET, key_v1)
    revealed = reveal_health_record(protected, restored_key)
    print("\nLectura por usuario autorizado:")
    print(f"  {revealed}")

    print(
        """
Interpretacion:
- AES-256-GCM combina cifrado + verificacion de integridad en una sola pasada.
- El nonce de 96 bits es unico por operacion; no se reutiliza.
- El salt aleatorio garantiza que dos derivaciones del mismo secreto
  produzcan claves distintas.
- Los AAD autentican metadatos criticos sin cifrarlos, facilitando busquedas.
- En produccion la clave maestra residira en KMS/HSM, nunca en codigo fuente.
""".strip()
    )


# ── 3. Rotacion de claves ─────────────────────────────────────────────────────

def show_key_rotation() -> None:
    header("3. ROTACION Y VERSIONADO DE CLAVES")

    texto = "Resultado: Glucosa 110 mg/dL — dentro de rango normal"

    key_v1 = derive_key(DEMO_ROTATION_SECRET_V1, version=1)
    key_v2 = derive_key(DEMO_ROTATION_SECRET_V2, version=2)

    # Registro cifrado con clave v1
    record_v1 = protect_health_record(texto, key_v1)
    print(f"Registro cifrado con clave v1 (token: {record_v1.token})")

    # Al intentar descifrar con clave v2 se detecta la incompatibilidad
    try:
        reveal_health_record(record_v1, key_v2)
    except ValueError as e:
        print(f"Intento con clave v2 -> ERROR esperado: {e}")

    # Descifrado correcto con clave v1
    revealed = reveal_health_record(record_v1, key_v1)
    print(f"Descifrado con clave v1 -> OK: {revealed}")

    print(
        """
Interpretacion:
- Cada registro almacena su key_version.
- La aplicacion elige la clave correcta segun la version del registro.
- Durante una rotacion, los registros nuevos usan la clave nueva mientras
  los antiguos se van re-cifrando en background sin interrumpir el servicio.
""".strip()
    )


# ── 4. Cifrado a nivel de campo ───────────────────────────────────────────────

def show_field_level_encryption() -> None:
    header("4. CIFRADO A NIVEL DE CAMPO")

    field_key = derive_key(DEMO_FIELD_SECRET).key  # solo la clave en bytes

    campos_sensibles = {
        "diagnostico": "Hipertension arterial esencial (I10)",
        "poliza": "PZ-883214",
        "resultado_lab": "Colesterol LDL: 145 mg/dL",
    }

    print("Campos originales:")
    for campo, valor in campos_sensibles.items():
        print(f"  {campo:<16}: {valor}")

    print("\nCampos cifrados (almacenados en BD):")
    cifrados = {}
    for campo, valor in campos_sensibles.items():
        cifrados[campo] = encrypt_field(valor, field_key)
        print(f"  {campo:<16}: {cifrados[campo][:50]}...")

    print("\nCampos descifrados por usuario autorizado:")
    for campo, enc in cifrados.items():
        print(f"  {campo:<16}: {decrypt_field(enc, field_key)}")

    print(
        """
Interpretacion:
- Solo los campos de alto riesgo se cifran, no toda la fila.
- Permite busquedas por columnas no cifradas (token, fecha, rol).
- El overhead es minimo: AES-GCM es O(n) y muy rapido en hardware moderno.
""".strip()
    )


# ── 5. Tokenizacion con HMAC ──────────────────────────────────────────────────

def show_tokenization() -> None:
    header("5. TOKENIZACION CON HMAC Y CLAVE SECRETA")

    # La clave de tokenizacion se gestiona en KMS igual que las de cifrado
    token_key = derive_key(DEMO_TOKENIZATION_SECRET).key

    identificadores = {
        "CC-1020304050":   "Cedula de ciudadania del paciente",
        "SEG-HEALTH-99881": "Identificador de aseguradora",
        "MED-DOC-00477":   "Matricula del medico tratante",
    }

    print("Identificadores reales  →  Tokens operativos:")
    for id_real, descripcion in identificadores.items():
        token = tokenize_identifier(id_real, token_key)
        print(f"  {id_real:<22} → {token}  ({descripcion})")

    print(
        """
Interpretacion:
- HMAC con clave secreta impide reconstruir el identificador original
  aunque el atacante tenga una lista de identificadores candidatos.
- Modulos de analitica, soporte y ambientes de prueba solo ven tokens.
- La clave de tokenizacion rota igual que las claves de cifrado.
""".strip()
    )


# ── 6. Auditoria de accesos ───────────────────────────────────────────────────

def show_audit_log() -> None:
    header("6. REGISTRO DE AUDITORIA DE ACCESOS")

    from datetime import datetime, timezone

    logger = setup_audit_logger("audit_demo.log")

    # Simula eventos tipicos en un sistema clinico
    eventos = [
        ("dr.gomez",     "READ",   "HCP-A1B2C3D4E5F6", True),
        ("admin.soporte","READ",   "HCP-A1B2C3D4E5F6", False),  # sin permiso
        ("dr.gomez",     "UPDATE", "HCP-A1B2C3D4E5F6", True),
        ("analista.bi",  "READ",   "HCP-FF0011223344", False),   # sin permiso
    ]

    print("Eventos (tambien escritos en audit_demo.log):\n")
    for user, action, token, granted in eventos:
        status = "GRANTED" if granted else "DENIED "
        ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        print(f"  {ts} | {status} | user={user!r} action={action!r} token={token!r}")
        audit_access(logger, user, action, token, granted)

    print(
        """
Interpretacion:
- Cada acceso (exitoso o denegado) queda registrado con timestamp UTC.
- En produccion estos logs van a un SIEM (Splunk, Elastic, CloudWatch).
- Los intentos denegados generan alertas automaticas.
- La auditoria es requerida por HIPAA y normativas de proteccion de datos.
""".strip()
    )


# ── Main ──────────────────────────────────────────────────────────────────────

def main() -> None:
    show_case_summary()
    show_transit_controls()
    show_at_rest_controls()
    show_key_rotation()
    show_field_level_encryption()
    show_tokenization()
    show_audit_log()

    header("FIN DE LA DEMO")
    print("Archivo de auditoria generado: audit_demo.log")


if __name__ == "__main__":
    main()
