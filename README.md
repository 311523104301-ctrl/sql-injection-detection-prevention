# AI/ML SQL Injection Detection and Prevention System

This project implements the main concepts shown in the supplied architecture:

1. User layer: web forms and HTTP requests
2. Front-end/web server layer: Flask routing and session handling
3. AI-based detection layer:
   - Query input inspection
   - Signature/pattern matching
   - ML classifier
   - Anomaly telemetry
4. Attack pattern monitoring
5. Logging and risk/alert monitoring
6. Prevention:
   - Parameterized queries
   - Input inspection
   - Rate limiting
7. Application/database infrastructure: SQLite for an easy local demo
8. Administration/response:
   - Admin dashboard
   - Incident reports
   - CSV audit export
9. Supporting components:
   - Local attack signature rules
   - Model metadata
   - Security event repository

## Important implementation note

The architecture image lists SVM, CNN, and LSTM as possible ML classifiers. This project implements a lightweight,
explainable **TF-IDF character n-gram + Logistic Regression** classifier instead. This keeps the application easy
to install and explain in a college viva. Do not claim CNN/LSTM are implemented unless you add those models.

The primary SQL injection prevention mechanism is still parameterized SQL. ML/rules are detection and monitoring
layers, not a substitute for secure database APIs.

## Requirements

Python 3.10+ recommended. The project has been designed for Windows + VS Code.

## Windows / VS Code setup

Open the project folder in VS Code and open Terminal.

If your Windows username/path contains an ampersand (&), quote paths when using cd:
cd "C:\Users\YOUR_NAME\Downloads\sql-injection-ai-system"

Create the environment:
python -m venv venv

If PowerShell says scripts are disabled:
Set-ExecutionPolicy -ExecutionPolicy RemoteSigned -Scope CurrentUser

Press Y, then:
venv\Scripts\activate

Install packages:
python -m pip install -r requirements.txt

Train the ML model:
python ml/train_model.py

Run:
python app.py

Open:
http://127.0.0.1:5000

## Demo credentials

Admin:
username: admin
password: Admin@123

User:
username: student
password: Student@123

## Suggested demonstration

1. Login as admin.
2. Dashboard shows security events.
3. Search for "admin" to show a normal request.
4. Search for "student" to show a normal request.
5. Use a test string such as "' OR 1=1 --" in the search field.
6. The detector should block it.
7. Open Security Logs and show:
   - detection type
   - severity
   - risk score
   - ML probability
   - action = BLOCKED
8. Open ML Model to show model information.
9. Open Incidents and create a report.
10. Export security events as CSV.

## Test data

Normal:
admin
student
adm
stu
hello123
college project

Suspicious:
' OR 1=1 --
' UNION SELECT
admin' --
DROP TABLE users
SLEEP(5)

Use only on this local demo application.

## Production hardening

Do not deploy the development server directly to production. For real deployments use:
- HTTPS
- a production WSGI server
- secure/random secret keys
- secure cookie flags
- CSRF protection
- rate limiting at the reverse proxy/WAF
- least-privilege database credentials
- centralized logging
- dependency updates
- a production database such as PostgreSQL/MySQL

## Database

SQLite is intentionally used to make the student project easy to run. The schema can be migrated to
MySQL/PostgreSQL using the same parameterized-query design.
