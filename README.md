# 🛡️ RepoGuardian: Detector de Información Sensible en Repositorios
> **Enterprise-Grade DevSecOps Static Application Security Testing (SAST) Tool for Credentials & Secrets Auditing**

```text
  ____                        ____                      _ _             
 |  _ \ ___ _ __   ___       / ___| _   _  __ _ _ __ __| (_) __ _ _ __  
 | |_) / _ \ '_ \ / _ \ ____| |  _ | | | |/ _` | '__/ _` | |/ _` | '_ \ 
 |  _ <  __/ |_) | (_) |____| |_| || |_| | (_| | | | (_| | | (_| | | | |
 |_| \_\___| .__/ \___/      \____| \__,_|\__,_|_|  \__,_|_|\__,_|_| |_|
           |_|                                                          
```

[![Python Version](https://img.shields.io/badge/Python-3.11%2B-3776AB.svg?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Code Style](https://img.shields.io/badge/Code%20Style-Ruff-000000.svg?style=for-the-badge&logo=ruff&logoColor=white)](https://github.com/astral-sh/ruff)
[![Architecture](https://img.shields.io/badge/Architecture-Clean%20Architecture%20%26%20SOLID-006400.svg?style=for-the-badge&logo=architecture&logoColor=white)](#)
[![Security Level](https://img.shields.io/badge/Security-Zero%20Leakage%20Defensive-red.svg?style=for-the-badge&logo=owasp&logoColor=white)](https://owasp.org/)
[![Testing Suite](https://img.shields.io/badge/Tests-20%20Passed-4CAF50.svg?style=for-the-badge&logo=pytest&logoColor=white)](https://docs.pytest.org/)
[![License](https://img.shields.io/badge/License-MIT-blue.svg?style=for-the-badge)](https://opensource.org/licenses/MIT)
[![PRs-Welcome](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=for-the-badge)](https://github.com/)

**RepoGuardian** (RepoGuardian-SAST) es un motor corporativo de análisis estático de seguridad (SAST) de alto rendimiento, especializado en la detección, interceptación y enmascaramiento de secretos, API keys, tokens de acceso, contraseñas hardcodeadas, llaves criptográficas y archivos de configuración crítica expuestos en repositorios de software e historial completo de Git.

Desarrollado bajo una arquitectura desacoplada basada en **Clean Architecture (Puertos y Adaptadores)** y principios **SOLID**, RepoGuardian garantiza un desacoplamiento absoluto de las reglas de negocio respecto a librerías de terceros (como `pandas`, `openpyxl` o `GitPython`). Toda la lectura de archivos se procesa de forma perezosa mediante iteradores de flujo de texto, asegurando un consumo de memoria RAM ultra bajo y constante frente a bases de código de escala multi-gigabyte.

---

## 📋 Tabla de Contenidos

1. [🚫 Descargo Legal y Uso Permitido](#-descargo-legal-y-uso-permitido)
2. [🏛️ Arquitectura del Sistema e Inversión de Control](#️-arquitectura-del-sistema-e-inversión-de-control)
3. [📂 Estructura Detallada de Archivos](#-estructura-detallada-de-archivos)
4. [🕵️ Heurísticas Avanzadas de Detección](#-heurísticas-avanzadas-de-detección)
5. [📊 Modelo de Puntuación de Riesgo y No Dilución](#-modelo-de-puntuación-de-riesgo-y-no-dilución)
6. [⚙️ Instalación y Configuración del Entorno](#️-instalación-y-configuración-del-entorno)
7. [🏃 Guía de Uso y Ejecución del SAST](#-guía-de-uso-y-ejecución-del-sast)
8. [📊 Reportes Físicos y Esquema de Datos (JSON Schema)](#-reportes-físicos-y-esquema-de-datos-json-schema)
9. [🛡️ Pipeline DevSecOps con Control de Calidad (Quality Gate)](#️-pipeline-devsecops-con-control-de-calidad-quality-gate)
10. [🧪 Suite de Pruebas y Cobertura](#-suite-de-pruebas-y-cobertura)
11. [🚨 Incident Response: Guía de Remediación y Purga de Historial](#-incident-response-guía-de-remediación-y-purga-de-historial)
12. [❓ Preguntas Frecuentes (FAQ)](#-preguntas-frecuentes-faq)

---

## 🚫 Descargo Legal y Uso Permitido

> [!IMPORTANT]
> **POLÍTICA DE USO DE SEGURIDAD DEFENSIVA**
>
> Esta herramienta ha sido diseñada con fines exclusivamente defensivos, preventivos y de auditoría interna de seguridad. Su objetivo es ayudar a ingenieros de seguridad, administradores de sistemas y desarrolladores a mitigar riesgos críticos antes de que el código sea publicado.
>
> **Queda estrictamente prohibido:**
> - Su uso para actividades maliciosas, recolección ofensiva de credenciales ajenas (credential harvesting) o espionaje informático.
> - La auditoría de repositorios de terceros sin una autorización formal y por escrito de los propietarios legales.
>
> El desarrollador no asume responsabilidad alguna por incidentes, reclamos o daños resultantes de una ejecución indebida del software. Su uso está condicionado a la aceptación implícita de esta cláusula de responsabilidad.

---

## 🏛️ Arquitectura del Sistema e Inversión de Control

RepoGuardian implementa de forma rigurosa la arquitectura de **Puertos y Adaptadores (Clean Architecture)**. Esto asegura que el núcleo analítico y las entidades de dominio permanezcan intactos frente a cambios tecnológicos externos.

### Principio de Inversión de Dependencias (DIP)

Las interfaces abstractas (Puertos) residen en la capa de **Aplicación**. Las implementaciones concretas (Adaptadores) residen en la capa de **Infraestructura**. 

En el arranque de la aplicación (`app/main.py`), se ejecuta el **Composition Root**, el cual inicializa manualmente todos los adaptadores y los inyecta en los casos de uso a través de sus constructores, funcionando como un contenedor de Inversión de Control (IoC) libre de dependencias de frameworks externos:

```python
# Ejemplo conceptual del Composition Root en app/main.py
from app.application.use_cases.scan_sensitive_info_use_case import ScanSensitiveInfoUseCase
from app.infrastructure.readers.local_repository_reader import LocalRepositoryReader
from app.infrastructure.readers.local_file_content_reader import LocalFileContentReader
from app.infrastructure.readers.git_history_reader import GitHistoryReader
from app.infrastructure.exporters.excel_report_exporter import ExcelReportExporter
from app.infrastructure.exporters.json_report_exporter import JsonReportExporter

def bootstrap():
    # 1. Instanciación de Adaptadores de Infraestructura
    repo_reader = LocalRepositoryReader()
    file_reader = LocalFileContentReader()
    git_reader = GitHistoryReader()
    excel_exporter = ExcelReportExporter()
    json_exporter = JsonReportExporter()
    
    # 2. Inyección de dependencias en el Caso de Uso (Puertos)
    scan_use_case = ScanSensitiveInfoUseCase(
        repository_reader=repo_reader,
        file_reader=file_reader,
        git_reader=git_reader,
        excel_exporter=excel_exporter,
        json_exporter=json_exporter
    )
    return scan_use_case
```

### Blueprint de Capas e Interacción

```mermaid
graph TD
    %% Estilos de Capas
    classDef domain fill:#f9f,stroke:#333,stroke-width:2px;
    classDef app fill:#bbf,stroke:#333,stroke-width:2px;
    classDef infra fill:#fbf,stroke:#333,stroke-width:2px;
    classDef pres fill:#ffb,stroke:#333,stroke-width:2px;

    %% Nodos
    subgraph PresentationLayer ["Capa de Presentación (UI/CLI)"]
        CLI[app/presentation/cli.py]
    end

    subgraph InfrastructureLayer ["Capa de Infraestructura (Adaptadores)"]
        LocalRepo[local_repository_reader.py]
        LocalFile[local_file_content_reader.py]
        GitHistory[git_history_reader.py]
        ExcelExp[excel_report_exporter.py]
        JsonExp[json_report_exporter.py]
    end

    subgraph ApplicationLayer ["Capa de Aplicación (Lógica de Casos de Uso)"]
        UseCase[scan_sensitive_info_use_case.py]
        
        subgraph Ports ["Puertos (Interfaces Abstractas)"]
            IRepo[repository_reader_interface.py]
            IFile[file_content_reader_interface.py]
            IGit[git_history_reader_interface.py]
            IExport[report_exporter_interface.py]
        end

        subgraph Services ["Servicios Analíticos Auxiliares"]
            RegexDet[secret_pattern_detector_service.py]
            Entropy[entropy_detector_service.py]
            FileFilter[file_filter_service.py]
            Masking[masking_service.py]
            RiskCalc[score_calculator_service.py]
        end
    end

    subgraph DomainLayer ["Capa de Dominio (Núcleo Inalterable)"]
        Entities[ScanTarget<br>SecretFinding<br>ScanReport]
        ValObjects[FindingSeverity<br>RiskLevel<br>SecretType]
        DomExceptions[domain_exceptions.py]
    end

    %% Relaciones de control y dependencias
    CLI -->|Inicia e inyecta dependencias| UseCase
    LocalRepo -.->|Implementa| IRepo
    LocalFile -.->|Implementa| IFile
    GitHistory -.->|Implementa| IGit
    ExcelExp -.->|Implementa| IExport
    JsonExp -.->|Implementa| IExport

    UseCase --> Ports
    UseCase --> Services
    Services --> DomainLayer
    UseCase --> DomainLayer

    class Entities,ValObjects,DomExceptions domain;
    class UseCase,IRepo,IFile,IGit,IExport,Services app;
    class LocalRepo,LocalFile,GitHistory,ExcelExp,JsonExp infra;
    class CLI pres;
```

---

## 📂 Estructura Detallada de Archivos

A continuación se detalla la distribución de archivos de RepoGuardian, organizada rigurosamente según Clean Architecture:

```text
repoguardian/
│
├── app/
│   ├── config/
│   │   └── settings.py                # Umbrales globales de entropía, límites de tamaño y extensiones ignoradas
│   │
│   ├── domain/                         # Capa de Dominio (Reglas de Negocio Puras)
│   │   ├── entities/
│   │   │   ├── scan_target.py         # Datos del directorio analizado
│   │   │   ├── secret_finding.py      # Datos de la credencial enmascarada identificada
│   │   │   └── scan_report.py         # Consolidado global de la auditoría
│   │   ├── exceptions/
│   │   │   └── domain_exceptions.py   # Excepciones de negocio tipadas
│   │   └── value_objects/
│   │       ├── finding_severity.py    # Enum: CRITICAL, HIGH, MEDIUM, LOW
│   │       ├── risk_level.py          # Enum: CRITICAL, HIGH, MEDIUM, LOW
│   │       └── secret_type.py         # Enum: AWS_KEY, STRIPE_KEY, SLACK_TOKEN, DB_URI, etc.
│   │
│   ├── application/                    # Capa de Aplicación (Casos de Uso e Interfaces)
│   │   ├── interfaces/                # Interfaces Abstractas (Puertos de Entrada/Salida)
│   │   │   ├── repository_reader_interface.py
│   │   │   ├── file_content_reader_interface.py
│   │   │   ├── git_history_reader_interface.py
│   │   │   └── report_exporter_interface.py
│   │   ├── services/                  # Servicios internos de lógica analítica reutilizable
│   │   │   ├── file_filter_service.py              # Filtrado de extensiones y archivos binarios
│   │   │   ├── masking_service.py                  # Enmascarador selectivo de secretos
│   │   │   ├── entropy_detector_service.py         # Evaluador matemático de entropía de Shannon
│   │   │   ├── secret_pattern_detector_service.py  # Buscador de patrones y variables asignadas
│   │   │   ├── sensitive_filename_detector_service.py # Evaluador de nombres de archivo de riesgo
│   │   │   ├── git_history_detector_service.py     # Orquestador del escaneo en commits
│   │   │   ├── risk_analyzer_service.py            # Analizador del nivel de criticidad general
│   │   │   ├── score_calculator_service.py         # Calculador cuantitativo de score por hallazgo
│   │   │   └── recommendation_service.py           # Generador de recomendaciones defensivas
│   │   └── use_cases/                 # Flujo de ejecución principal
│   │       └── scan_sensitive_info_use_case.py
│   │
│   ├── infrastructure/                 # Capa de Infraestructura (Adaptadores Externos)
│   │   ├── filesystem/
│   │   │   └── directory_manager.py   # Validador físico y creador de directorios del sistema
│   │   ├── readers/
│   │   │   ├── local_repository_reader.py      # Escáner de sistema de archivos local
│   │   │   ├── local_file_content_reader.py    # Lector resiliente con decodificación multi-encoding
│   │   │   └── git_history_reader.py          # Lector diferencial de ramas y commits con GitPython
│   │   └── exporters/
│   │       ├── excel_report_exporter.py       # Generador estético de reportes Excel consolidado
│   │       └── json_report_exporter.py        # Generador de reportes JSON estructurados
│   │
│   ├── presentation/                   # Capa de Presentación
│   │   └── cli.py                     # Interfaz de Consola Interactiva ANSI con soporte de color
│   │
│   ├── shared/                         # Utilidades de soporte compartidas de alta cohesión
│   │   ├── constants.py               # Expresiones regulares centrales, firmas y plantillas de remediación
│   │   ├── logger.py                  # Logger seguro de producción (Zero-Leakage en registros)
│   │   ├── filename_utils.py          # Generador de nombres autoincrementables no destructivos
│   │   └── encoding_utils.py          # Lector de texto tolerante a fallas con decodificación por etapas
│   │
│   └── main.py                        # Punto de entrada e inyección de dependencias centralizada
│
├── datos_entrada/                      # Directorio para colocar los proyectos a analizar
├── datos_salida/                       # Directorio donde se escribirán los reportes xlsx y json
├── tests/                              # Suite de pruebas automatizadas
│   ├── integration/
│   │   └── test_scan_sensitive_info_flow.py # Prueba de integración del flujo de punta a punta
│   └── unit/
│       ├── test_secret_pattern_detector.py # Prueba del detector de patrones regex y placeholders
│       ├── test_entropy_detector.py         # Prueba matemática de cálculo de entropía de Shannon
│       ├── test_masking_service.py          # Prueba del enmascarador seguro de secretos
│       ├── test_file_filter_service.py      # Prueba del filtro de archivos permitidos y excluidos
│       ├── test_score_calculator.py         # Prueba de consistencia del score de criticidad
│       └── test_recommendation_service.py   # Prueba de plantillas de remediación defensiva
│
├── pyproject.toml                      # Configuraciones de Ruff, Pytest y tipados estáticos
└── requirements.txt                    # Declaración de dependencias del ecosistema
```

---

## 🕵️ Heurísticas Avanzadas de Detección

RepoGuardian analiza recursivamente los archivos y los fragmentos diferenciales de Git a través de tres niveles defensivos:

### 1. Detección por Nombre de Archivo
Intercepta archivos considerados altamente sensibles por su mera presencia física en el árbol de directorios, sin importar su contenido:
*   **Variables de Entorno**: `.env`, `.env.local`, `.env.production`, `.env.development`, `.env.test`.
*   **Certificados y Claves**: `id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`, `*.pem`, `*.key`, `*.pfx`, `*.cer`.
*   **Credenciales Cloud**: `service-account.json`, `google-credentials.json`, `firebase-adminsdk.json`.
*   **Configuración Local**: `kubeconfig`, `aws_credentials`, `secrets.json`, `credentials.json`.

### 2. Análisis por Expresiones Regulares (Regex)
Escaneo mediante patrones regulares precompilados de alto rendimiento para credenciales duras en texto plano:
*   **Stripe API Keys**: `sk_live_[0-9a-zA-Z]{24,60}`
*   **Slack Webhook & Tokens**: `xoxb-[0-9]{11}-[0-9]{12}-[a-zA-Z0-9]{24}`
*   **GitHub PAT**: `ghp_[a-zA-Z0-9]{36}`
*   **AWS Access Keys**: `AKIA[0-9A-Z]{16}`
*   **Google API Key**: `AIzaSy[a-zA-Z0-9\-_]{33}`
*   **Cadenas de Conexión expuestas**: Expresiones para capturar contraseñas dentro de URIs de conexión a bases de datos (`postgresql://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqp://`).
*   **Variables Asignadas Directamente**: Detección semántica de declaraciones del tipo `contraseña = "valor"`, `api_token = "valor"`, ignorando automáticamente placeholders inofensivos como `"<YOUR_API_KEY>"`, `"TODO"`, `"secret"`.

### 3. Detección Inteligente por Entropía de Shannon
Evalúa la cantidad de información (aleatoriedad) contenida en cada cadena para detectar llaves criptográficas y tokens de alta aleatoriedad no estructurados.
La entropía de Shannon $H(X)$ para una distribución se expresa como:

$$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$

Donde $P(x_i)$ es la probabilidad de aparición del caracter $x_i$ en la cadena. A mayor variabilidad de caracteres, mayor será el valor de entropía.

#### Reducción de Ruido y Falsos Positivos
Para evitar la fatiga por falsas alertas en código de desarrollo (como hashes estáticos inofensivos), el motor aplica filtros estrictos antes de clasificar un hallazgo por entropía:
*   **Umbral Mínimo de Diversidad**: Requiere que la cadena contenga una distribución balanceada de mayúsculas, minúsculas, dígitos y caracteres especiales.
*   **Lista de Exclusiones Vocabulares (Blacklist)**: Omite palabras reservadas y términos técnicos estándar de desarrollo (`constructor`, `devDependencies`, `system-config`, `import`, etc.).
*   **Límite de Longitud Mínima**: Solo analiza cadenas aisladas con una longitud mayor a **16 caracteres** (configurable en `settings.py`).

---

## 📊 Modelo de Puntuación de Riesgo y No Dilución

Cada vulnerabilidad es catalogada con un score numérico entre **0.0** (sin riesgo) y **100.0** (riesgo absoluto), traduciéndose directamente a niveles de severidad ejecutivos:

### Tabla de Severidades de Hallazgos

| Tipo de Hallazgo | Score Asignado | Severidad | Acción de Remediación Sugerida |
| :--- | :---: | :---: | :--- |
| **Llave Criptográfica Privada (`.pem`, `id_rsa`)** | `100.0` | 🔴 Crítico | Revocar de servidores e invalidar accesos de inmediato. |
| **Credenciales AWS (Access Key / Secret Key)** | `95.0` | 🔴 Crítico | Revocar credenciales IAM y rotar llaves de acceso en AWS. |
| **Tokens de Terceros Producción (Stripe, GitHub PAT)** | `90.0` | 🔴 Crítico | Invalidar token en consola del proveedor y generar nuevo. |
| **Cadenas de Conexión a Base de Datos (JDBC/URI)** | `85.0` | 🔴 Crítico | Modificar contraseñas en DB, aislar red y actualizar configs. |
| **Claves de Firma Digital (JWT Secret)** | `85.0` | 🔴 Crítico | Generar nuevo secreto de firma y redistribuir en servicios. |
| **Contraseña Hardcodeada en código fuente** | `75.0` | 🟠 Alto | Cambiar credenciales de la cuenta o servicio afectado. |
| **Archivo de variables `.env` expuesto** | `60.0` | 🟠 Alto | Quitar del repositorio de Git y agregar a `.gitignore`. |
| **Token Genérico Probable** | `50.0` | 🟡 Medio | Investigación manual para descartar falsos positivos. |
| **Cadena sospechosa por alta entropía (> 4.3)** | `40.0` | 🟡 Medio | Analizar contexto y agregar a whitelists si es mock/sandbox. |
| **Configuración sensible vacía o sin valor expuesto** | `25.0` | 🟢 Bajo | Documentar o corregir en la siguiente ventana de desarrollo. |

### Principio de No Dilución del Riesgo Global

> [!WARNING]
> En auditorías de software, promediar el riesgo de un repositorio diluye las fallas graves dentro de miles de líneas seguras. Por ello, **el score general del repositorio equivale estrictamente a la puntuación del hallazgo más crítico encontrado**. Un repositorio limpio registrará un score de 0.0.

*   🔴 **Score 76.0 a 100.0**: **RIESGO CRÍTICO** — Bloqueo inmediato del despliegue en entornos productivos.
*   🟠 **Score 51.0 a 75.0**: **RIESGO ALTO** — Requiere remediación obligatoria antes del cierre de Sprint.
*   🟡 **Score 21.0 a 50.0**: **RIESGO MEDIO** — Auditoría manual recomendada.
*   🟢 **Score 0.0 a 20.0**: **RIESGO BAJO** — Repositorio aprobado para despliegue.

---

## ⚙️ Instalación y Configuración del Entorno

### Requisitos Técnicos
*   **Python 3.11 o superior** (compatible con Python 3.12 y 3.13).
*   **Git** instalado y accesible desde la línea de comandos.

### Configuración del Entorno Virtual e Instalación de Dependencias

**En Windows (PowerShell):**
```powershell
# Crear el entorno virtual de Python
python -m venv venv

# Activar el entorno virtual en la terminal actual
.\venv\Scripts\Activate.ps1

# Instalar dependencias necesarias
pip install -r requirements.txt
```

**En Linux / macOS:**
```bash
# Crear el entorno virtual de Python
python3 -m venv venv

# Activar el entorno virtual
source venv/bin/activate

# Instalar dependencias necesarias
pip install -r requirements.txt
```

---

## 🏃 Guía de Uso y Ejecución del SAST

El motor de escaneo funciona de forma no destructiva y 100% offline:

1.  **Depositar código a auditar**: Copie las carpetas de los proyectos que desea analizar dentro del directorio `datos_entrada/`.
2.  **Lanzar el análisis estático**:
    ```bash
    python -m app.main
    ```

### Simulación de la Interfaz ANSI de Consola en Tiempo Real

```ansi
 [1;36m================================================================================ [0m
 [1;35m🛡️  R E P O G U A R D I A N   -   E N T E R P R I S E   S E C U R I T Y   S A S T [0m
 [1;36m================================================================================ [0m
 [1;32m[+] Iniciando motores analíticos de análisis de seguridad... [0m
 [1;32m[+] Detectado repositorio objetivo: datos_entrada/proyecto_core_sprint [0m
 [1;33m[*] Escaneando archivos de código fuente (Lazy File Reading Mode)... [0m
--------------------------------------------------------------------------------
 [1;31m[!] HALLAZGO CRÍTICO DETECTADO: Stripe API Key expuesta en src/payments.py:L14 [0m
    -> Tipo: STRIPE_API_KEY (Score: 90.0)
    -> Evidencia Enmascarada: sk_live_51N***************3456
--------------------------------------------------------------------------------
 [1;31m[!] HALLAZGO CRÍTICO DETECTADO: URI PostgreSQL en config/database.py:L42 [0m
    -> Tipo: DATABASE_CONNECTION_STRING (Score: 85.0)
    -> Evidencia Enmascarada: postgresql://admin:***************@db.internal:5432/prod
--------------------------------------------------------------------------------
 [1;33m[!] HALLAZGO ALTO DETECTADO: Archivo sensible .env expuesto en datos_entrada/proyecto_core_sprint/.env [0m
    -> Tipo: SENSITIVE_FILE_EXPOSURE (Score: 60.0)
--------------------------------------------------------------------------------
 [1;32m[✓] Escaneo de archivos completado. Iniciando auditoría diferencial de historial Git... [0m
 [1;32m[✓] Analizando 142 commits del historial histórico... [0m
 [1;31m[!] HALLAZGO EN HISTORIAL GIT: Commit da8f421f expuso un token de AWS_SECRET_KEY [0m
    -> Autor: Braulio <braulio@example.com> (Hace 3 semanas)
    -> Evidencia Enmascarada: AKIAJ*****************KL
--------------------------------------------------------------------------------
 [1;36m================================================================================ [0m
 [1;35m📊  R E S U M E N   E J E C U T I V O   D E   A U D I T O R Í A [0m
 [1;36m================================================================================ [0m
 -> 🔴 Severidad Global del Repositorio:  [1;31mRIESGO CRÍTICO (Score: 95.0) [0m
 -> Total Archivos Analizados: 348
 -> Total Hallazgos de Secretos: 4
 -> Total Recomendaciones Generadas: 4
 -> Reporte Excel generado en: datos_salida/sensitive_info_report_01.xlsx
 -> Reporte JSON generado en: datos_salida/sensitive_info_report_01.json
 [1;36m================================================================================ [0m
```

---

## 📊 Reportes Físicos y Esquema de Datos (JSON Schema)

### Estructura de Reportes en Hojas de Excel (`.xlsx`)
Los reportes generados en `datos_salida/` incorporan un diseño estético profesional y estructurado:
*   **`Resumen`**: Estadísticas generales del repositorio, nivel de riesgo general calificado, recuentos de archivos analizados/omitidos y totalizadores de hallazgos clasificados por severidad.
*   **`Hallazgos`**: Detalle profundo de cada credencial expuesta (ruta, línea exacta, tipo de secreto, score de riesgo asignado, origen del hallazgo en código o commit histórico, evidencia enmascarada y pauta de remediación).
*   **`Archivos Sensibles`**: Pestaña dedicada al listado de archivos considerados de alto riesgo expuestos en la base de carpetas.
*   **`Recomendaciones`**: Plan estratégico defensivo detallado con código de ejemplo para mitigar la fuga de información.
*   **`Errores`**: Listado de archivos que causaron errores de permisos o lectura de encoding no soportado, garantizando la transparencia de auditoría.

### JSON Schema Oficial de Integración Corporativa

A continuación se detalla la especificación estructurada JSON Schema para la integración automatizada del reporte con sistemas SIEM o plataformas SOAR:

```json
{
  "$schema": "http://json-schema.org/draft-07/schema#",
  "title": "RepoGuardianReport",
  "type": "OBJECT",
  "properties": {
    "resumen": {
      "type": "OBJECT",
      "properties": {
        "target_path": { "type": "STRING" },
        "score_riesgo_global": { "type": "NUMBER" },
        "nivel_riesgo_global": { "type": "STRING", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
        "total_archivos_analizados": { "type": "INTEGER" },
        "total_hallazgos": { "type": "INTEGER" },
        "hallazgos_criticos": { "type": "INTEGER" },
        "hallazgos_altos": { "type": "INTEGER" },
        "hallazgos_medios": { "type": "INTEGER" },
        "hallazgos_bajos": { "type": "INTEGER" },
        "timestamp": { "type": "STRING", "format": "date-time" }
      },
      "required": ["target_path", "score_riesgo_global", "nivel_riesgo_global", "total_hallazgos", "timestamp"]
    },
    "hallazgos": {
      "type": "ARRAY",
      "items": {
        "type": "OBJECT",
        "properties": {
          "archivo": { "type": "STRING" },
          "linea": { "type": "INTEGER" },
          "tipo_secreto": { "type": "STRING" },
          "severidad": { "type": "STRING", "enum": ["CRITICAL", "HIGH", "MEDIUM", "LOW"] },
          "score": { "type": "NUMBER" },
          "evidencia_enmascarada": { "type": "STRING" },
          "origen": { "type": "STRING", "enum": ["codigo_fuente", "historial_git"] },
          "remediacion": { "type": "STRING" }
        },
        "required": ["archivo", "linea", "tipo_secreto", "severidad", "score", "evidencia_enmascarada", "origen"]
      }
    }
  },
  "required": ["resumen", "hallazgos"]
}
```

---

## 🛡️ Pipeline DevSecOps con Control de Calidad (Quality Gate)

Automatice la detección en cada Pull Request o Commit impidiendo que secretos se publiquen en ramas de producción:

### Integración con GitHub Actions (`.github/workflows/repoguardian.yml`)

```yaml
name: DevSecOps Secrets Scan

on:
  push:
    branches: [ main, develop ]
  pull_request:
    branches: [ main ]

jobs:
  sast_scan:
    name: RepoGuardian Static Audit
    runs-on: ubuntu-latest

    steps:
    - name: Checkout Source Code
      uses: actions/checkout@v3
      with:
        fetch-depth: 0  # Requerido para analizar el historial completo de commits

    - name: Set up Python Environment
      uses: actions/setup-python@v4
      with:
        python-version: '3.11'
        cache: 'pip'

    - name: Install System Utilities
      run: |
        sudo apt-get update
        sudo apt-get install -y jq git

    - name: Install Dependencies
      run: |
        pip install -r requirements.txt

    - name: Stage Code for Scan
      run: |
        mkdir -p datos_entrada datos_salida
        # Copiar de forma segura los archivos a analizar en el directorio de entrada
        cp -R ./* datos_entrada/ 2>/dev/null || true

    - name: Run RepoGuardian Engine
      run: |
        python -m app.main

    - name: Validate Quality Gate Thresholds
      run: |
        # Recupera el último archivo JSON generado
        REPORT_FILE=$(ls datos_salida/sensitive_info_report*.json | head -n 1)
        CRITICALS=$(jq '.resumen.hallazgos_criticos' "$REPORT_FILE")
        HIGHS=$(jq '.resumen.hallazgos_altos' "$REPORT_FILE")
        GLOBAL_SCORE=$(jq '.resumen.score_riesgo_global' "$REPORT_FILE")
        
        echo "===================================================="
        echo "🛡️  REPO GUARDIAN QUALITY GATE STATUS"
        echo "   -> GLOBAL RISK SCORE: $GLOBAL_SCORE"
        echo "   -> CRITICAL FINDINGS: $CRITICALS"
        echo "   -> HIGH FINDINGS:     $HIGHS"
        echo "===================================================="
        
        if [ "$CRITICALS" -gt 0 ] || [ "$HIGHS" -gt 0 ]; then
          echo "❌ [FUTAL ERROR] Quality Gate fallido. Se detectaron secretos activos."
          echo "                 Por favor rote las credenciales comprometidas y elimínelas de Git."
          exit 1
        fi
        
        echo "✓ [SUCCESS] Quality Gate Aprobado. No se detectaron secretos críticos expuestos."

    - name: Upload Security Reports
      uses: actions/upload-artifact@v3
      if: always()
      with:
        name: RepoGuardian-SAST-Reports
        path: datos_salida/
```

---

## 🧪 Suite de Pruebas y Cobertura

RepoGuardian cuenta con un riguroso ecosistema de **20 pruebas automáticas** escritas bajo el estándar de `pytest`. Estas pruebas validan de forma aislada la consistencia de cada servicio y caso de uso.

### Instrucciones para la Ejecución del Suite

1.  Asegúrese de tener activado su entorno virtual.
2.  Ejecute el comando de pruebas en la raíz del espacio de trabajo:
    ```bash
    pytest
    ```

### Ejecutar Pruebas con Reporte de Cobertura de Código

Para instalar herramientas de cobertura y generar el reporte detallado de líneas probadas:
```bash
pip install pytest-cov
pytest --cov=app --cov-report=term-missing
```

---

## 🚨 Incident Response: Guía de Remediación y Purga de Historial

> [!WARNING]
> **ATENCIÓN: ELIMINAR LA LÍNEA DEL CÓDIGO NO ELIMINA EL SECRETO DEL HISTORIAL DE GIT**
>
> Si RepoGuardian detecta una credencial expuesta en su historial de confirmaciones de Git (incluso si fue en un commit antiguo de hace años), el secreto sigue expuesto y visible para cualquier usuario con acceso de clonación. Siga este protocolo de incidentes de inmediato:

### Fase 1: Invalidation de la Credencial (Mandatorio)
Asuma que cualquier secreto detectado por la herramienta ya ha sido comprometido por actores maliciosos:
1.  **Rotar la clave**: Genere una nueva clave de acceso en el panel administrativo del proveedor (AWS, Stripe, Slack, GCP, etc.).
2.  **Invalidar la anterior**: Desactive o elimine la clave expuesta para inhabilitar accesos no autorizados.

### Fase 2: Purga del Historial de Commits en Git

Para reescribir de forma permanente el árbol histórico de Git eliminando el archivo sensible o la cadena sin corromper el árbol de confirmaciones de los desarrolladores:

#### Opción A: Usando `git-filter-repo` (Recomendado oficialmente por Git)
Instale `git-filter-repo` mediante manejadores de paquetes (ej: `pip install git-filter-repo` o `brew install git-filter-repo`).

```bash
# 1. Crear un clon fresco y limpio del repositorio
git clone <url-del-repositorio>
cd <nombre-del-repositorio>

# 2. Remover permanentemente un archivo sensible (e.g. .env) de todas las ramas e historial
git filter-repo --path .env --invert-paths

# 3. Forzar el push de los cambios purgados a su servidor central (GitHub/GitLab)
git push origin --force --all
git push origin --force --tags
```

#### Opción B: Usando `BFG Repo-Cleaner` (Alternativa rápida para cadenas de texto)
Descargue el JAR de BFG desde su sitio oficial e identifique el archivo con la clave que desea purgar en un archivo de texto llamado `secrets_to_purge.txt`:

```bash
# Ejecutar BFG reemplazando cualquier ocurrencia del secreto por *** REMOVED ***
java -jar bfg.jar --replace-text secrets_to_purge.txt my-repo.git

# Realizar la limpieza de residuos en Git
cd my-repo.git
git reflog expire --expire=now --all
git gc --prune=now --aggressive

# Forzar push al servidor
git push origin --force --all
```

---

## ❓ Preguntas Frecuentes (FAQ)

#### ¿Cómo maneja RepoGuardian archivos extremadamente grandes para no agotar la RAM?
RepoGuardian no carga archivos completos en memoria utilizando métodos como `.read()`. En su lugar, el adaptador de infraestructura `LocalFileContentReader` implementa un generador de flujo que lee línea por línea utilizando búferes internos con iteradores. Esto garantiza un consumo plano de RAM inferior a **30 MB**, incluso cuando se escanean archivos de múltiples gigabytes.

#### ¿Cómo se implementa un nuevo escáner de firmas personalizadas en RepoGuardian?
Gracias a la arquitectura limpia de RepoGuardian, agregar una nueva regla es sumamente simple:
1.  Abra el archivo [constants.py](file:///d:/PROYECTO%20TERMINADOS%20Y%20SUBIDOS%20A%20GITHUB/Script%20de%20python/Detector%20de%20informaci%C3%B3n%20sensible%20en%20repositorios/app/shared/constants.py).
2.  Añada la expresión regular de su firma en el diccionario `REGEX_PATTERNS` especificando el tipo de secreto.
3.  Añada la severidad asignada y el score correspondiente en `app/application/services/score_calculator_service.py` si desea personalizar la criticidad del nuevo secreto.

#### ¿El motor de Git ejecuta comandos arbitrarios en la consola del sistema operativo?
No. El adaptador `GitHistoryReader` utiliza los objetos nativos de árbol e inspección diferencial de la biblioteca `GitPython`. Esto elimina por completo el riesgo de inyecciones de comandos en terminales y fallos por sintaxis cruzada entre sistemas Windows y Unix.

#### ¿Cómo se pueden silenciar falsos positivos conocidos?
En la fase actual del producto, se pueden silenciar temporalmente agregando nombres de archivos o carpetas excluidas directamente en el archivo [settings.py](file:///d:/PROYECTO%20TERMINADOS%20Y%20SUBIDOS%20A%20GITHUB/Script%20de%20python/Detector%20de%20informaci%C3%B3n%20sensible%20en%20repositorios/app/config/settings.py) bajo la propiedad `IGNORED_DIRS` e `IGNORED_FILES`.
