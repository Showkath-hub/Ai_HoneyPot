from app.models.attack import Attack
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
import re

class AIAnalyzer:
    async def analyze_attack(self, attack: Attack, db: AsyncSession):
        """
        Simulates AI Analysis of an attack payload.
        In a real production system, this would call OpenAI/Anthropic API.
        Here, we use Regex/Rule-based heuristics to mimic 'understanding'.
        """
        payload = (attack.payload or "").lower()
        summary = "Routine traffic."
        intent = "Unknown"
        confidence = 0.5

        # Heuristic Analysis
        if "login" in payload or "user" in payload:
            intent = "Credential Harvesting"
            summary = "Attacker attempted to guess valid credentials."
            confidence = 0.8
            if "admin" in payload or "root" in payload:
                summary += " Targeted privileged account."
                confidence = 0.95

        elif "select" in payload or "union" in payload or "drop" in payload:
            intent = "SQL Injection"
            summary = "Malicious SQL query detected attempting to dump or destroy database."
            confidence = 0.9

        elif "ls" in payload or "whoami" in payload or "pwd" in payload or "wget" in payload:
            intent = "Reconnaissance"
            summary = "Attacker is exploring the system environment using standard shell commands."
            confidence = 0.85

        # Update the attack record with AI insights (if we had specific columns for it)
        # For now, we just print the analysis or append to payload for visibility in dashboard
        # Ideally, we'd have an 'ai_summary' column.
        
        # Let's verify if we can append to payload without breaking anything, 
        # or just log it. 
        # For the V1 Dashboard to see it, we might want to prepend it to payload?
        # Actually, let's leave payload raw and just print to console for "Backend AI Log".
        
        print(f"🤖 AI ANALYSIS [Attack #{attack.id}]: Intent={intent} ({confidence*100}%) - {summary}")
        return intent, summary

ai_analyzer = AIAnalyzer()
