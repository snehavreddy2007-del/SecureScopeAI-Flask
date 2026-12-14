# Secure Scope AI – Web Application Security Testing & AI Explanation Portal

A modular Python Flask cybersecurity assessment portal built for engineering students and web developers. It inspects public websites for transport security, HTTP security headers, cookie flags, server information disclosure, and content exposure, computes a real security score, generates AI-powered remediation guidance, and exports downloadable PDF reports.

---

## Folder Structure

```text
flask_project/
├── app.py                  # Flask application, auth, user & admin routes, CLI commands
├── config.py               # Environment-driven configuration & security defaults
├── models.py               # SQLAlchemy models (User, OTPToken, ScanRecord, ScanFinding, SystemActivity)
├── scanner.py              # SSRF-safe passive HTTP/TLS website security scanner
├── otp_service.py          # 6-digit hashed OTP generation & SMTP / Dev Testing Mode delivery
├── ai_engine.py            # OpenAI-backed + deterministic security explanation engine
├── reports.py              # ReportLab PDF Security Assessment Report generator
├── requirements.txt        # Python dependencies
├── .env.example            # Environment variables template
├── instance/               # SQLite database directory (securescope.db)
├── static/
│   ├── css/style.css       # Custom dark cybersecurity SaaS styling
│   ├── js/main.js          # Sidebar, password toggles, scan loading state
│   ├── js/otp.js           # 6-digit OTP box navigation & resend countdown
│   └── js/charts.js        # Chart.js analytics helpers
└── templates/
    ├── base.html
    ├── auth/               # login.html, register.html, verify_otp.html, forgot_password.html
    ├── user/               # dashboard.html, scan_result.html, history.html, account.html
    └── admin/              # login.html, dashboard.html, users.html
```

---

## Step-by-Step Setup in Visual Studio Code (Windows)

### 1. Open the Project in VS Code
1. Extract the downloaded ZIP archive to a folder (for example, `C:\Projects\SecureScopeAI`).
2. Open Visual Studio Code, click **File -> Open Folder**, and select the extracted folder.
3. Open the integrated terminal in VS Code (**Terminal -> New Terminal**, or press `Ctrl + \``).

### 2. Create a Python Virtual Environment
Run the following commands in the VS Code terminal (Command Prompt or PowerShell):

```powershell
python -m venv venv
```

Activate the virtual environment:

```powershell
# PowerShell:
.\venv\Scripts\Activate.ps1

# Or Command Prompt (cmd):
venv\Scripts\activate.bat
```

### 3. Install All Dependencies
```powershell
pip install -r requirements.txt
```

### 4. Configure Environment Variables (`.env`)
Copy `.env.example` to `.env`:

```powershell
copy .env.example .env
```

Open `.env` in VS Code and update:
- `SECRET_KEY`: Set a long random string.
- **SMTP Email OTP Settings** (for real email verification):
  - `SMTP_HOST=smtp.gmail.com`
  - `SMTP_PORT=587`
  - `SMTP_USER=your-email@gmail.com`
  - `SMTP_PASSWORD=your-16-char-app-password`
  - `SMTP_FROM_EMAIL=your-email@gmail.com`
- **Development Testing Mode**:
  - If you leave `SMTP_USER` and `SMTP_PASSWORD` blank and keep `DEV_OTP_MODE=true`, the app activates a clearly labelled **Development Testing Mode** banner on the OTP screen so you can test the 6-digit OTP flow locally without SMTP credentials.
- **Optional OpenAI API**:
  - Add `OPENAI_API_KEY=sk-...` if you want live LLM explanations alongside the built-in deterministic remediation guidance.

### 5. Create the Initial Admin Account (Secure CLI Method)
Admin registration is never exposed publicly. Create your administrator account securely in the terminal:

```powershell
flask create-admin
```
Follow the interactive prompts for **Username**, **Email**, and **Password**.

### 6. Run the Flask Application
```powershell
python app.py
```
The server starts at `http://127.0.0.1:5000`.

### 7. Access the User Interface
- Open `http://127.0.0.1:5000/register` to create a user account.
- Enter the **6-digit OTP** sent to your email (or shown in the clearly labelled Development Testing Mode notice if SMTP is unconfigured).
- After verification, you will be redirected to `/dashboard`.

### 8. Access the Admin Interface
- Open `http://127.0.0.1:5000/admin/login` and sign in with the administrator credentials created in Step 5.
- Normal user accounts are blocked (`403 Forbidden`) from accessing `/admin/*` routes.

### 9. Perform a Website Security Scan & Export PDF
- On the User Dashboard, enter any public website URL (e.g., `https://example.com` or `https://python.org`) and click **Scan Website**.
- Private/local IP addresses (`127.0.0.1`, `localhost`, `192.168.x.x`, `10.x.x.x`) are blocked automatically by SSRF protection.
- On the results page, review the circular security score gauge, PASS/WARNING/FAIL findings, AI explanations, and click **Download PDF Report**.
