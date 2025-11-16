# Installation Guide

## Prerequisites

- Docker Desktop
- Docker Compose
- Git

## Quick Setup

1. **Clone the repository:**
```bash
git clone https://github.com/SamyakBhongade/Automated-Security-Assessment-Tool.git
cd Automated-Security-Assessment-Tool
```

2. **Start Docker Desktop**
   - Ensure Docker Desktop is running on your system

3. **Build and run the application:**
```bash
docker-compose up --build
```

4. **Access the application:**
   - Frontend: http://localhost:5173
   - Backend API: http://localhost:8080

## Manual Installation

### Backend Setup
```bash
cd backend
pip install -r app/requirements.txt
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

### Frontend Setup
```bash
cd frontend
npm install
npm run dev
```

## Troubleshooting

- Ensure Docker Desktop is running before executing docker-compose
- Check port availability (5173, 8080)
- For Windows users, enable WSL2 for Docker Desktop