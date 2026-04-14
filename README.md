# HealthCarePlus - Proyecto de Apoyo para Criptografia

## Descripcion
Proyecto academico en espanol para responder el caso "Proteccion de datos en HealthCarePlus".
Incluye:

- material escrito listo para sustentar la respuesta del caso;
- una propuesta de arquitectura criptografica;
- una demo en Python con conceptos de cifrado en transito, cifrado en reposo, gestion de claves y pseudonimizacion.

## Objetivo del caso
HealthCarePlus necesita proteger informacion medica y de seguros frente a accesos no autorizados, tanto en reposo como en transito, sin afectar la calidad del servicio ni la accesibilidad para el personal de salud.

## Recomendacion central
La combinacion mas solida para este caso es:

- `TLS 1.3` para datos en transito;
- `AES-256-GCM` para datos en reposo;
- `KMS/HSM` para gestion segura de claves;
- `mTLS` entre servicios internos;
- `tokenizacion` o `pseudonimizacion` para reducir exposicion operativa;
- `hashing con PBKDF2/Argon2` para credenciales;
- `control de acceso por roles` y auditoria para limitar quien puede descifrar.

## Estructura
```text
healthcareplus-cryptography/
├── README.md
├── analysis/
│   ├── respuesta_caso.md
│   └── plan_integracion.md
└── src/
    ├── __init__.py
    ├── crypto_support.py
    └── healthcareplus_demo.py
```

## Como usarlo
Leer primero:

- `analysis/respuesta_caso.md`
- `analysis/plan_integracion.md`

Ejecutar la demo:

```bash
python3 src/healthcareplus_demo.py
```

## Nota tecnica
La demo usa solo librerias estandar de Python para fines educativos. Explica el flujo y las decisiones de seguridad, pero no sustituye una implementacion real con `AES-256-GCM`, `Vault`, `AWS KMS`, `Azure Key Vault`, `GCP KMS` o una base de datos con TDE/cifrado a nivel de aplicacion.

## Publicacion y secretos
Este repositorio no incluye credenciales reales, API keys, tokens de acceso ni llaves privadas.
Las cadenas `DEMO_ONLY_*` del codigo son placeholders educativos para ilustrar integracion con `KMS/Vault` y no deben usarse en produccion.
Los artefactos locales como logs, caches de Python y archivos `.env` estan excluidos por `.gitignore`.
