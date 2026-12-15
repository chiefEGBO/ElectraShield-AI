# ElectraShield AI

### Electoral Cybersecurity Monitoring and Incident Response Platform

ElectraShield AI is a cybersecurity monitoring and incident response platform designed to improve the visibility, resilience and security of electoral infrastructure.

The project explores how machine learning, security event monitoring, automated response workflows and tamper-evident audit logging can be combined to support the protection of critical electoral systems.

Its development is centred on the security challenges associated with Nigeria's electoral infrastructure, including BVAS devices, result transmission services, the INEC Result Viewing Portal (IReV), voter information systems and the networks connecting these services.

ElectraShield brings these components into a unified monitoring environment where security events can be collected, analysed, escalated and investigated. It also provides response capabilities that allow automated actions to be reviewed and overridden by security analysts.

The platform is developed as a working prototype for the AI4Elections 2026 Hackathon, under Track 4: Electoral Cybersecurity and Resilience.

---


## 1. The Problem

Electoral processes increasingly depend on interconnected digital infrastructure. Systems responsible for voter accreditation, result transmission, electoral information management and public result viewing must remain available, reliable and protected throughout an election.

A disruption affecting any of these components can undermine the availability, integrity or public confidence of electoral services.

Some of the relevant security concerns include:

- Denial-of-service attacks against electoral portals and supporting services.
- Unusual traffic patterns and resource exhaustion.
- Communication interruptions affecting BVAS devices.
- Disruptions to result transmission and upload services.
- Suspicious activity involving electoral infrastructure.
- Limited visibility into security events across geographically distributed systems.
- Difficulties maintaining reliable incident records and accountability during response operations.

ElectraShield addresses these challenges by providing a centralised environment for monitoring infrastructure, identifying potentially malicious or abnormal activity, managing incidents and recording response decisions.


## 2. Project Objectives

The main objective is to develop an integrated platform that demonstrates how electoral infrastructure can be monitored and protected through a combination of cybersecurity controls and intelligent automation.

The specific objectives are to:

1. Monitor security events and operational telemetry from electoral infrastructure.
2. Identify suspicious activity using rule-based detection and machine learning.
3. Detect availability-related anomalies that may indicate service disruption or resource exhaustion.
4. Maintain a centralised incident management and investigation workflow.
5. Support automated response recommendations and controlled response execution.
6. Allow security analysts to approve, reject or override AI-generated response decisions.
7. Maintain tamper-evident audit records for security and response activities.
8. Support offline submission handling and subsequent replay when connectivity is restored.
9. Provide visibility into infrastructure health and geographical coverage.
10. Demonstrate resilience measures for critical electoral services.


## 3. Scope and Electoral Infrastructure

The prototype uses a synthetic electoral infrastructure model representing:

| Infrastructure component | Quantity |
|---|---:|
| States | 20 |
| Local Government Areas | 60 |
| Wards | 180 |
| Polling units | 900 |
| BVAS devices | 900 |
| National IReV portal | 1 |
| Voter database | 1 |
| Total infrastructure assets | 902 |

The infrastructure model provides a geographical context for associating monitored assets and security events with their respective locations.

### Primary attack surfaces

The platform considers the following areas:

- BVAS devices and their communication channels.
- The national INEC Result Viewing Portal.
- Voter information and database services.
- Electoral result transmission services.
- Supporting electoral networks and infrastructure.

These areas inform the platform's monitoring scenarios, threat detection rules and response workflows.


## 4. Core Capabilities

#### 4.1 Infrastructure and Asset Monitoring

ElectraShield maintains an inventory of electoral infrastructure assets and provides visibility into their operational status.

The monitoring environment incorporates geographical information, allowing infrastructure to be associated with states, LGAs, wards and polling units.

This provides a structured view of the infrastructure supporting electoral operations.

#### 4.2 Security Event Monitoring and Threat Detection

The backend accepts security events and evaluates them through detection services.

Rule-based detection identifies predefined suspicious conditions, while the machine learning component analyses selected operational telemetry for abnormal behaviour.

Detection results are recorded as alerts that can be reviewed, investigated and escalated.

#### 4.3 Machine Learning Anomaly Detection

The project uses the Isolation Forest algorithm from Scikit-learn to identify abnormal availability-related behaviour.

The model evaluates features including:

- Request rate ratio.
- Connection utilisation.
- Latency ratio.
- HTTP 5xx error rate.
- Failed transmissions.
- Upload queue depth.
- Heartbeat age.

The training workflow generates synthetic normal operational telemetry, allowing the model to learn baseline patterns without requiring access to live electoral infrastructure.

The evaluation workflow separately generates normal and anomalous observations and calculates performance metrics such as accuracy, precision, recall, F1-score and false-positive rate.

Machine learning is used alongside rule-based detection rather than as a replacement for deterministic security checks.

#### 4.4 Incident Management

Security alerts can be escalated into incidents for further investigation and response.

The incident management functionality supports:

- Incident creation and tracking.
- Incident status management.
- Assignment and investigation activities.
- Incident history.
- Recording analyst actions and decisions.

This provides a structured workflow for handling security events beyond their initial detection.

#### 4.5 AI-Assisted Response and Analyst Oversight

ElectraShield incorporates an AI response workflow that evaluates security events and alerts and coordinates appropriate response activities.

The response workflow supports:

- Evaluating available security events and detection alerts.
- Generating response recommendations.
- Recording AI execution history.
- Approving or rejecting recommendations.
- Creating and tracking response actions.
- Recording analyst overrides.

The platform is designed to combine automated response capabilities with human oversight. Analysts retain the ability to review recommendations and intervene when necessary.

#### 4.6 Resilience Operations

The platform includes availability and resilience scenarios covering several disruption conditions:

- Volumetric traffic spikes.
- Connection exhaustion.
- Application-layer degradation.
- Result upload disruption.
- BVAS communication interruption.

It also provides response workflows for resilience measures such as backup endpoint activation and connection throttling.

#### 4.7 Offline Queue Management

Electoral infrastructure may experience intermittent connectivity.

ElectraShield includes an offline submission queue for recording submissions that cannot immediately be processed through the normal workflow.

Submissions can subsequently be replayed, with their associated payload information and integrity hashes available for tracking.

This capability demonstrates how delayed connectivity can be accommodated without losing visibility into pending submissions.

#### 4.8 Tamper-Evident Audit Logging

Security monitoring and incident response require reliable records of what happened and which actions were taken.

ElectraShield incorporates audit logging and audit-chain verification to support accountability and the detection of unauthorised modifications to recorded audit history.

The audit functionality provides a record of relevant system activities and supports verification of the audit chain.

#### 4.9 Dashboard and Operational Visibility

The Streamlit dashboard provides the primary analyst-facing interface.

It communicates with the FastAPI backend to retrieve infrastructure information, events, alerts, incidents, response actions, AI history, resilience records and audit information.

The dashboard brings the different monitoring and response capabilities into one operational environment.


## 5. Technology Stack

| Component | Technology |
|---|---|
| Programming language | Python |
| Backend framework | FastAPI |
| API communication | HTTPX |
| Database | PostgreSQL 17 |
| ORM | SQLAlchemy |
| Database migrations | Alembic |
| Data processing | Pandas, NumPy |
| Machine learning | Scikit-learn |
| ML model persistence | Joblib |
| Dashboard | Streamlit |
| Data visualisation | Plotly |
| Configuration | Pydantic Settings, python-dotenv |
| Containerisation | Docker and Docker Compose |
| Testing | Pytest |


## 6. System Architecture

ElectraShield follows a modular backend architecture, separating API routes, database operations, detection logic, machine learning, incident management and response services.

At a high level, the system operates through the following workflow:

1. Security events and operational telemetry enter the backend.
2. Detection services evaluate incoming events.
3. Rule-based and machine learning mechanisms identify potentially abnormal activity.
4. Relevant findings are recorded as detection alerts.
5. Alerts can be escalated into incidents.
6. The AI response workflow evaluates available events and alerts and coordinates response recommendations or actions.
7. Analysts can review, approve, reject or override response decisions.
8. Relevant activities are recorded in the audit system.
9. The dashboard retrieves and presents operational information to analysts.

### Architecture overview

```text
              ELECTORAL INFRASTRUCTURE
                         |
                         v
              SECURITY EVENT INGESTION
                         |
                         v
                 FASTAPI BACKEND
                         |
           +-------------+-------------+
           |             |             |
           v             v             v
      Rule-Based       Machine       Infrastructure
      Detection        Learning      Monitoring
           |          Detection          |
           +-------------+-------------+
                         |
                         v
                  DETECTION ALERTS
                         |
                         v
                 INCIDENT MANAGEMENT
                         |
                         v
                 AI RESPONSE WORKFLOW
                         |
              +----------+----------+
              |                     |
              v                     v
       Response Actions       Analyst Oversight
              |                     |
              +----------+----------+
                         |
                         v
                  AUDIT LOGGING
                         |
                         v
                POSTGRESQL DATABASE
                         |
                         v
                STREAMLIT DASHBOARD
```

The architecture is modular so that individual components can be maintained and extended without requiring the entire application to be redesigned.


## 7. Project Structure

The repository is organised around the backend application, dashboard, database migrations, supporting data and deployment configuration.

```text
ElectraShield/
│
├── backend/
│   └── app/
│       ├── api/
│       │   └── v1/
│       ├── audit/
│       ├── core/
│       ├── database/
│       ├── detection/
│       ├── incidents/
│       ├── ml/
│       │   └── models/
│       ├── models/
│       ├── response/
│       ├── schemas/
│       ├── scripts/
│       ├── services/
│       │   ├── detection/
│       │   └── incidents/
│       ├── simulator/
│       └── main.py
│
├── dashboard/
│   ├── assets/
│   ├── components/
│   ├── services/
│   └── app.py
│
├── data/
│   └── synthetic/
│
├── docs/
│   └── 01_technical_briefs/
│
├── infrastructure/
│   └── docker-compose.yml
│
├── migrations/
│   └── versions/
│
├── tests/
│
├── .env.example
├── .gitignore
├── alembic.ini
├── requirements.txt
├── test_database.py
└── README.md
```


## 8. Installation and Setup

#### Prerequisites

The following software is required:

- Python 3.13 or a compatible Python version.
- Docker Desktop with Docker Compose.
- Git.
- A terminal such as PowerShell.
- A code editor such as Visual Studio Code.

#### Step 1: Clone the repository

```powershell
git clone https://github.com/chiefEGBO/ElectraShield-AI.git
cd ElectraShield-AI
```

#### Step 2: Create a virtual environment

```powershell
python -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

#### Step 3: Install dependencies

```powershell
python -m pip install --upgrade pip
pip install -r requirements.txt
```

#### Step 4: Configure environment variables

Create a local `.env` file from the supplied template:

```powershell
Copy-Item .env.example .env
```

Open `.env` and configure the database credentials.

The configuration includes:

```env
POSTGRES_DB=electrashield
POSTGRES_USER=electrashield_user
POSTGRES_PASSWORD=change_me
POSTGRES_PORT=5432

DATABASE_URL=postgresql+psycopg://electrashield_user:change_me@localhost:5432/electrashield
```

Replace the example password with a secure local password. Ensure the PostgreSQL credentials and `DATABASE_URL` remain consistent.

#### Step 5: Start PostgreSQL

From the project root:

```powershell
docker compose -f infrastructure/docker-compose.yml up -d
```

Check the container:

```powershell
docker ps
```

The PostgreSQL service uses a persistent Docker volume so that database records are retained across normal container restarts.

#### Step 6: Apply database migrations

With PostgreSQL running and the environment configured:

```powershell
python -m alembic upgrade head
```

This applies the available database migrations and brings the database schema to the latest migration revision.

#### Step 7: Start the backend

Open a terminal from the project root and run:

```powershell
uvicorn backend.app.main:app --host 127.0.0.1 --port 8765 --reload
```

The backend will be available at:

`http://127.0.0.1:8765`

FastAPI interactive API documentation is available at:

`http://127.0.0.1:8765/docs`

#### Step 8: Start the dashboard

Open another terminal, activate the virtual environment and run:

```powershell
python -m streamlit run dashboard/app.py
```

The dashboard normally opens in the browser at:

`http://localhost:8501`

The dashboard API client defaults to the backend address `http://127.0.0.1:8765`.

If the backend is hosted at another address, configure `ELECTRASHIELD_API_URL` in the dashboard's environment.


## 9. API and Health Checks

The backend exposes health endpoints for checking application and database availability.

| Endpoint | Method | Purpose |
|---|---|---|
| `/` | GET | Basic application information |
| `/health` | GET | Backend health check |
| `/health/database` | GET | Database connectivity check |

The main API routes are grouped under `/api/v1`.

Important route groups include:

| Route group | Functionality |
|---|---|
| `/api/v1/assets/` | Infrastructure asset management |
| `/api/v1/events/` | Security event access |
| `/api/v1/detection/` | Detection alerts and alert actions |
| `/api/v1/incidents/` | Incident management |
| `/api/v1/response-actions/` | Response action management |
| `/api/v1/availability/` | Availability monitoring scenarios |
| `/api/v1/resilience/` | Resilience operations |
| `/api/v1/offline-queue/` | Offline submission management |
| `/api/v1/audit/` | Audit records and verification |
| `/api/v1/geography/` | Electoral geography information |
| `/api/v1/ai/` | AI response execution and history |

For the complete request and response schemas, consult the interactive API documentation at `/docs`.


## 10. Running Tests

The project uses Pytest for automated testing.

From the project root:

```powershell
python -m pytest
```

For a more detailed test report:

```powershell
python -m pytest -v
```

Individual test modules can also be executed independently:

```powershell
python -m pytest tests/test_incidents.py -v
```

The test suite is intended to validate the behaviour of the backend services, API operations, detection mechanisms, incident workflows, response actions and other application components.


## 11. Data and Development Approach

ElectraShield uses synthetic electoral infrastructure data for development and demonstration.

The geographical dataset contains 900 polling-unit records and supports the creation of the geographical hierarchy used by the application.

The machine learning training workflow also generates synthetic availability telemetry for model development and evaluation.

This approach makes it possible to develop and test the platform without depending on private electoral records or access to operational electoral infrastructure.

The synthetic data should not be interpreted as actual electoral records or measurements from live infrastructure.


## 12. Security, Privacy and Limitations

ElectraShield AI is a working prototype developed to demonstrate how machine learning, security monitoring, incident management and automated response workflows can support electoral cybersecurity. It is not an officially deployed electoral security platform and does not claim integration with INEC's production infrastructure.

Although the platform implements several operational workflows, it has limitations that should be understood when evaluating its capabilities. 
The limitations include:

- **No live INEC integration:** Not connected to production BVAS devices, the IReV portal, voter databases or electoral networks.
- **Limited threat detection:** Rule-based detection and Isolation Forest cover selected security events and availability anomalies, not every category of cyberattack.
- **No election result verification:** Monitors infrastructure security but does not authenticate or independently verify election results.
- **No voter management:** Does not perform voter registration, identity verification or voter accreditation.
- **No production security enforcement:** Response workflows demonstrate security actions but are not connected to INEC's live infrastructure.
- **Data dependency:** Detection quality depends on the accuracy, completeness and availability of incoming events and telemetry.
- **No nationwide deployment validation:** Performance, scalability and resilience under actual nationwide election conditions have not yet been established.

The current implementation uses synthetic data and controlled development workflows. Its detection models, response logic and operational assumptions require further validation before any real-world deployment.


## 13. Future Development

A production implementation would require additional work, including:

- Secure integration with authorised infrastructure telemetry sources.
- Strong authentication and role-based access control.
- Production-grade secrets and key management.
- Network segmentation and secure deployment architecture.
- Independent security testing and penetration testing.
- Model validation against representative operational data.
- Performance and scalability testing.
- Operational monitoring and incident response procedures.
- Formal review of privacy, data protection and regulatory requirements.

Automated response capabilities should operate within clearly defined authorisation boundaries, with appropriate analyst oversight and accountability.


## 14. Project Information

**Project:** ElectraShield AI  
**Focus:** Electoral Cybersecurity and Resilience  
**Programme:** AI4Elections 2026 Hackathon  
**Track:** Track 4 — Electoral Cybersecurity and Resilience  
**Repository:** https://github.com/chiefEGBO/ElectraShield-AI

---
