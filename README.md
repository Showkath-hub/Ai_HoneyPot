# AI Enhanced HoneyPot & Deception System

A next-generation Deception System featuring high-interaction honeypots (SSH, HTTP), AI-driven threat analysis, and a cinematic SOC Dashboard.

## Features
- **High-Interaction SSH Honeypot**: Captures session commands and credentials.
- **Dynamic HTTP Decoy**: Simulates vulnerable web applications.
- **AI Analysis Engine**:
    - **Attacker Profiling**: Builds personas based on behavioral fingerprints.
    - **Natural Language Summaries**: "Attacker attempted to download malware..."
    - **Threat Scoring**: Real-time risk assessment.
- **SOC Dashboard**:
    - **3D World Map**: Real-time attack visualization.
    - **Live Feeds**: WebSocket integration for instant alerts.
    - **Attacker Dossiers**: Detailed history of every IP that touches the system.

## Quick Start
1.  **Run the System**:
    Double-click `start_system.bat`.

    *This will set up the python environment, install dependencies, seed the database with mock data, and launch both Backend and Frontend.*

2.  **Access the Dashboard**:
    Open [http://localhost:5173](http://localhost:5173) in your browser.

3.  **View API Docs**:
    Open [http://localhost:8000/docs](http://localhost:8000/docs).

## Architecture
- **Backend**: FastAPI, AsyncSQLAlchemy, AsyncSSH.
- **Frontend**: React, Vite, TailwindCSS, Recharts, React-Leaflet.
- **Database**: SQLite (Async) for portability.
