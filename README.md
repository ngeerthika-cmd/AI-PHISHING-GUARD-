# AI Phishing Guard

## Project Overview

AI Phishing Guard is an Enterprise Security Operations Center (SOC) dashboard designed to detect, analyze, and explain potential phishing, smishing, and social engineering threats.

The platform uses a Python FastAPI backend with an interactive web-based dashboard to provide threat analysis, risk assessment, security awareness, and phishing detection support.

## Features

- Interactive Scan Center for analyzing URLs and suspicious messages.
- Heuristic-based phishing risk detection.
- Risk scoring with Low Risk, Moderate Risk, and High Risk classifications.
- Attack Kill-Chain visualization with five threat stages.
- Digital Twin sandbox simulation for security analysis.
- Threat Intelligence dashboard referencing URLHaus, VirusTotal, and AbusePDB.
- Hidden HTML and Zero-Font detection interface.
- Defensive phishing awareness training generator.
- AI SOC Security Assistant interface.
- Security recommendations and threat indicator explanations.

## Technologies Used

- Python
- FastAPI
- Uvicorn
- HTML5
- CSS3
- JavaScript
- Regular Expressions (Regex)
- Heuristic-based Threat Detection

## Project Structure

The project contains the Python FastAPI application, HTML dashboard template, threat analysis logic, and configuration files required to run the AI Phishing Guard application.

## Installation

### 1. Install Python

Install Python 3.10 or later and verify that Python is available.

```bash
python --version
```

### 2. Open the project folder

Open the AI Phishing Guard project folder in Visual Studio Code.

### 3. Install dependencies

Run this command in the terminal:

```bash
pip install fastapi uvicorn python-multipart
```

### 4. Run the application

```bash
uvicorn app:app --reload --port 8000
```

### 5. Open the website

https://ai-phishing-guard.onrender.com

## How to Use

1. Start the AI Phishing Guard application.
2. Open the dashboard in your web browser.
3. Enter a URL or suspicious message in the Scan Center.
4. Analyze the displayed risk score and threat indicators.
5. Explore the Attack Kill-Chain and Digital Twin dashboard sections.
6. Review the Threat Intelligence and Hidden HTML detection sections.
7. Explore the defensive training and security assistant sections.

## Important Notes

- Keep the FastAPI server running while using the application.
- The application runs on port 8000 by default.
- Install the required Python dependencies before starting the application.
- Never upload API keys, passwords, or sensitive information to a public repository.
- The project uses a Python FastAPI backend.
- A separate frontend build command and publish directory are not required for the current FastAPI application.
- **Start Command:** `uvicorn app:app --host 0.0.0.0 --port $PORT`

## Project Details

- **Project Name:** AI Phishing Guard
- **Project Type:** AI-Based Phishing Detection and Cybersecurity Dashboard
- **Application:** Enterprise SOC Security Dashboard
- **Backend:** Python FastAPI
- **Detection Method:** Heuristic-Based Threat Analysis
