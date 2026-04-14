# Plan de Integracion para HealthCarePlus

## Objetivo
Integrar controles criptograficos sin deteriorar tiempos de respuesta, usabilidad clinica ni interoperabilidad.

## Fase 1. Proteccion inmediata

1. Forzar `HTTPS` con `TLS 1.3` en portales, apps y APIs.
2. Deshabilitar `HTTP`, `SSL`, `TLS 1.0` y `TLS 1.1`.
3. Activar cifrado de volumen y backups.
4. Mover secretos y claves a `KMS` o `Vault`.
5. Aplicar hashing robusto a credenciales.

## Fase 2. Proteccion de datos clinicos

1. Identificar campos de alto riesgo:
   diagnosticos, antecedentes, resultados, prescripciones, numero de poliza.
2. Aplicar cifrado a nivel de campo para esos datos.
3. Introducir tokenizacion para analitica, soporte y ambientes no productivos.
4. Configurar logs de acceso al descifrado.

## Fase 3. Entorno distribuido

1. Habilitar `mTLS` entre microservicios.
2. Firmar mensajes o usar `HMAC` en integraciones internas.
3. Separar dominios de claves por sistema o modulo.
4. Implementar rotacion periodica y versionado de claves.

## Fase 4. Operacion estable

1. Medir latencia antes y despues del cambio.
2. Mantener cache corta de claves de sesion.
3. Descifrar solo al momento de uso y segun rol autorizado.
4. Ejecutar pruebas de carga en consultas medicas, agenda y resultados.
5. Ajustar indices y consultas para que el cifrado de campo no rompa flujos criticos.

## Arquitectura propuesta

```text
[Paciente/App] -- TLS 1.3 --> [API Gateway]
                                 |
                                 v
                        [Servicios Clinicos]
                           |            |
                         mTLS         mTLS
                           |            |
                           v            v
                    [BD Clinica]   [Servicio Seguros]
                           |
                 AES-256-GCM / TDE / campo sensible
                           |
                           v
                    [Backups cifrados]

Claves:
[KMS/HSM/Vault] --> entrega y rota claves, registra uso y limita acceso
```

## Punto clave para la exposicion

La integracion no debe pensarse como "cifrar todo de golpe", sino como "cifrar mejor donde el riesgo es mayor". En salud, esto permite conservar rapidez operativa para el medico mientras se protege el dato mas sensible con controles adicionales.
