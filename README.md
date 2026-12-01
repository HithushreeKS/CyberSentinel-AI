# CyberSentinel AI

CyberSentinel AI is a local Streamlit prototype for detecting suspicious successful logins and correlated post-login behavior.

## Windows setup in VS Code

1. Install Python 3.10 or newer from python.org or the Microsoft Store. Add Python to PATH when prompted.
2. Open VS Code and open this project folder.
3. Open a VS Code terminal. Confirm Python:

```powershell
python --version
```

4. Create a virtual environment:

```powershell
python -m venv .venv
```

5. Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, allow local scripts for this session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
.\.venv\Scripts\Activate.ps1
```

6. Install dependencies:

```powershell
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

7. Run the application:

```powershell
streamlit run app.py
```

Streamlit will open at `http://localhost:8501`.

## Demo and testing

Click **LOAD DEMO DATA**, then **RUN THREAT ANALYSIS** from the sidebar.

To demo a combined log upload, open **Login Monitoring** or **Post-Login Activity** and upload `sample_logs.csv`. The uploader separates `event_type=login` and `event_type=activity` records, so the resulting login events and correlated session activities are both used by threat analysis.

Run tests:

```powershell
python -m pytest -q
```

## Optional LLM

Set a key in PowerShell before starting Streamlit:

```powershell
$env:CYBERSENTINEL_LLM_API_KEY="your-key"
streamlit run app.py
```

`OPENAI_API_KEY` is also supported. If no key is configured, the application uses evidence-grounded templates.

## Safety

Incident response controls are simulated only. They do not connect to real accounts or automatically change real security systems.
