# 🛡️ AI-Enhanced Honeypot & Deception System (v2.1.2)

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111.0+-green.svg)](https://fastapi.tiangolo.com/)

A powerful, cinematic, and intelligent Deception System designed to capture, analyze, and neutralize cyber threats in real-time. Featuring a **Triple-Layer AI Defense** engine and a high-interaction protocol suite.

---

## 🚀 Key Features

### 🧠 Triple-Layer Intelligence (Active Sentinel)
- **Layer 1 (Primary)**: **Gemini 2.5 Flash** for deep behavioral reasoning and 1M token context.
- **Layer 2 (Fallback)**: **Gemini 1.5 Flash** for high-quota reliability (1,500 RPD).
- **Layer 3 (Safety)**: **Local Sentinel Engine** – A Python-native mathematical engine using **TF-IDF Vectorization** and **Cosine Similarity** to analyze threats offline.

### 🎭 High-Interaction Protocol Suite
- **SSH/Telnet**: Full session capture with command logging.
- **HTTP Decoys**: ERP, WordPress, and Admin login decoys with automatic redirection.
- **Database (MySQL)**: Low-interaction protocol decoy.
- **RDP/FTP/SMTP/DNS**: Non-root compatible service decoys.

### 📊 Professional SOC Dashboard
- **Real-time Map**: Visualizes global attack vectors using 3D flying lines.
- **Dossier System**: Automated threat intelligence reports (HTML & JSON export).
- **Live Feed**: Instant WebSocket-driven attack alerts.

---

## 🛠️ Installation & Setup

### Prerequisites
- **Python 3.10+**
- **Node.js & npm** (for the Dashboard)
- **Git**

### 1-Click Setup (Recommended)
This project includes a comprehensive automation suite for easy deployment.

1.  **Clone the Repository**:
    ```bash
    git clone https://github.com/YOUR_USERNAME/v3_Ai_Enhanced_HoneyPot_System.git
    cd v3_Ai_Enhanced_HoneyPot_System
    ```

2.  **Run Setup**:
    Double-click `setup.bat`. This will:
    - Create a clean Python Virtual Environment (`venv`).
    - Install all backend dependencies (`requirements.txt`).
    - Install all frontend modules (`npm install`).
    - Initialize the SQLite database.

3.  **Configure Environment**:
    Edit the `backend/.env` file and add your credentials:
    - `GEMINI_API_KEY`: Get one from [Google AI Studio](https://aistudio.google.com/).
    - `NGROK_AUTH_TOKEN`: (Optional) for external tunnel mapping.

### 🚀 Launching the System
Simply run the launcher script:
```bash
launch.bat
```
This opens two windows:
- **Backend**: FastAPI server running on `http://localhost:8000`.
- **Frontend**: Vite development server running on `http://localhost:5173`.

---

## 📈 Architecture
- **Backend**: FastAPI (Python), SQLAlchemy (Async), AsyncSSH, Scikit-Learn.
- **Frontend**: React (JS), Vite, TailwindCSS, Framer Motion, React-Leaflet.
- **Database**: SQLite (Async) for zero-config portability.
- **Tunneling**: Pyngrok integration for global accessibility.

---

## 📄 License
Distributed under the MIT License. See `LICENSE` for more information.

---

*Disclaimer: This system is for educational and defensive research purposes only. Do not deploy on production sensitive networks without proper isolation.*
