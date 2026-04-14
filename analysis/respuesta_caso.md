# Respuesta del Caso: Proteccion de datos en HealthCarePlus

## 1. Que herramientas y tecnicas criptograficas deberia implementar HealthCarePlus

HealthCarePlus deberia aplicar una estrategia de defensa por capas, porque la informacion medica y de seguros es altamente sensible y puede circular por varios puntos de la infraestructura: navegadores, APIs, bases de datos, respaldos, integraciones con aseguradoras y dispositivos del personal clinico.

### Herramientas y tecnicas recomendadas

#### 1. TLS 1.3 para datos en transito
Todo intercambio entre pacientes, profesionales de la salud, aplicaciones moviles, APIs, microservicios y terceros debe viajar por `HTTPS con TLS 1.3`. Esto protege contra intercepcion, espionaje en redes inseguras y ataques Man-in-the-Middle.

Aplicacion concreta:

- portal del paciente;
- consultas virtuales;
- carga de resultados de laboratorio;
- integraciones con aseguradoras;
- trafico interno entre microservicios mediante `mTLS`.

#### 2. AES-256-GCM para datos en reposo
Los historiales medicos, resultados de pruebas, documentos clinicos, datos de seguros y respaldos deben cifrarse con `AES-256-GCM`, ya sea a nivel de base de datos, disco, archivo o campo sensible. Este modo ofrece confidencialidad e integridad en la misma operacion.

Aplicacion concreta:

- base de datos clinica;
- almacenamiento de archivos PDF e imagenes medicas;
- backups;
- campos de alto impacto como diagnosticos, identificadores y polizas.

#### 3. Gestion de claves con KMS o HSM
El cifrado solo es fuerte si las claves estan bien protegidas. Por eso, las claves no deben guardarse en el codigo fuente ni en archivos de configuracion expuestos. Deben administrarse mediante `KMS` o `HSM`, con rotacion, control de acceso y registro de uso.

Ejemplos:

- `AWS KMS`;
- `Azure Key Vault`;
- `Google Cloud KMS`;
- `HashiCorp Vault`;
- HSM on-premise si la entidad maneja infraestructura propia.

#### 4. Pseudonimizacion o tokenizacion
No todos los sistemas necesitan ver la identidad real del paciente. Para analitica, pruebas, soporte o integraciones parciales, conviene reemplazar datos identificables por tokens o identificadores seudonimos.

Esto reduce el impacto de una filtracion y limita la exposicion de:

- nombre completo;
- numero de documento;
- numero de poliza;
- identificadores clinicos.

#### 5. Hashing de credenciales
Las contrasenas nunca deben almacenarse cifradas ni en texto plano. Deben guardarse con `PBKDF2`, `Argon2` o `bcrypt`, usando salt unico por usuario y parametros de costo adecuados.

#### 6. Firmas digitales y MAC
Para validar integridad y autenticidad en documentos, resultados, recetas o mensajes entre sistemas, se deben usar `HMAC` o firmas digitales. Esto evita modificaciones invisibles y facilita auditoria.

### Tecnica destacada para mitigar riesgos

La tecnica que mejor mitiga el riesgo principal del caso es el `cifrado en reposo con AES-256-GCM gestionado por KMS`.

Razon:

- si un atacante accede a la base de datos, discos o respaldos, no obtiene informacion legible;
- el modo GCM agrega verificacion de integridad;
- el uso de KMS separa los datos de las claves;
- la rotacion de claves y el control de acceso reducen el riesgo operativo.

En el contexto de HealthCarePlus, esta tecnica es especialmente eficaz porque una filtracion de historias clinicas o datos de seguros tiene impacto legal, etico y reputacional muy alto. Incluso si ocurre un acceso indebido a la infraestructura, el atacante solo veria datos cifrados.

## 2. Como integrar estas herramientas sin afectar la calidad del servicio

La integracion debe hacerse de forma gradual y por capas, priorizando los datos mas sensibles y evitando redisenos bruscos.

### Propuesta de integracion

#### 1. Clasificar los datos
Primero se deben clasificar los activos:

- criticos: historia clinica, diagnosticos, recetas, resultados, seguros;
- sensibles: datos personales, identificadores, contactos;
- operativos: logs, metricas, datos anonimizados.

Esto permite aplicar cifrado fuerte donde realmente importa y no degradar procesos innecesariamente.

#### 2. Cifrar en transito por defecto
Se debe habilitar `TLS 1.3` en el portal, apps y APIs, y aplicar `mTLS` entre servicios internos. Esto suele tener bajo impacto en rendimiento si se configura con balanceadores modernos, reutilizacion de sesiones y aceleracion por hardware.

#### 3. Aplicar cifrado en reposo en varias capas
La mejor practica es combinar:

- cifrado de disco o volumen;
- cifrado nativo de la base de datos;
- cifrado a nivel de aplicacion para campos clinicos de alto valor.

Asi, el personal clinico sigue usando el sistema normalmente, mientras la aplicacion descifra solo lo necesario segun permisos.

#### 4. Gestionar claves fuera de la aplicacion
La aplicacion debe pedir claves o llaves de sesion a un `KMS/Vault`, de modo que el acceso a datos clinicos dependa no solo de entrar al sistema, sino tambien de la autorizacion criptografica correspondiente.

#### 5. Usar control de acceso contextual
No todo usuario necesita descifrar todo. El acceso debe combinar:

- roles;
- minimo privilegio;
- trazabilidad;
- justificacion de acceso en datos altamente sensibles.

Esto mantiene la accesibilidad para medicos y personal autorizado sin abrir visibilidad total a toda la organizacion.

#### 6. Optimizar el rendimiento
Para no afectar la calidad del servicio:

- usar cifrado simetrico moderno, que es rapido;
- descifrar bajo demanda y no masivamente;
- cachear claves de sesion de forma controlada;
- usar balanceadores con soporte TLS;
- cifrar campos especificos en vez de cifrar indiscriminadamente toda la logica de negocio.

### Respuesta integradora

HealthCarePlus puede integrar estas tecnicas en su infraestructura actual adoptando `TLS 1.3` en todas las comunicaciones, `AES-256-GCM` para bases de datos, archivos y respaldos, y un `KMS/HSM` para custodiar claves. El impacto en el servicio puede mantenerse bajo si la implantacion se hace por fases, empezando por los activos criticos, usando aceleracion criptografica del servidor, descifrado selectivo segun rol y tokenizacion para procesos que no requieren identidad completa del paciente.

## Conclusion

HealthCarePlus no necesita elegir una sola herramienta, sino una arquitectura criptografica integrada. La combinacion de `TLS 1.3`, `AES-256-GCM`, `KMS/HSM`, `mTLS`, tokenizacion y hashing seguro permite proteger la confidencialidad de la informacion medica y de seguros sin sacrificar disponibilidad ni usabilidad para los profesionales de la salud. Entre todas las medidas, el cifrado en reposo con claves administradas externamente destaca como una de las tecnicas mas efectivas para mitigar el riesgo de filtraciones masivas.
