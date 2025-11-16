# Automated Security Assessment Tool

Advanced Web Vulnerability Scanner & Security Assessment Tool with real-time scanning and comprehensive reporting.

## Features

- **Multi-Phase Scanning**: DNS, WHOIS, Subdomains, Headers, SSL, Directory Enumeration, Vulnerability Detection, Port Scanning
- **Real-Time Progress**: Live updates with visual progress indicators
- **Enhanced Nmap Integration**: Service detection, OS fingerprinting, vulnerability scripts
- **Comprehensive Reports**: Downloadable HTML reports with detailed findings
- **Modern UI**: React frontend with responsive design
- **Docker Support**: Containerized deployment for easy setup

## Quick Start

### Prerequisites
- Docker and Docker Compose
- Git

### Installation

1. Clone the repository:
```bash
git clone https://github.com/SamyakBhongade/Automated-Security-Assessment-Tool.git
cd Automated-Security-Assessment-Tool
```

2. Start the application:
```bash
docker-compose up --build
```

3. Access the application:
- Frontend: http://localhost:5173
- Backend API: http://localhost:8000

## Usage

1. Enter target domain or IP address
2. Confirm you have permission to scan the target
3. Click "Start Security Scan"
4. Monitor real-time progress through 8 scanning phases
5. View detailed results and download reports

## Scanning Tools

- **DNS Resolution**: A record lookup
- **WHOIS Lookup**: Domain registration details with expiration tracking
- **Subdomain Enumeration**: Common subdomain discovery
- **HTTP Headers**: Security headers analysis
- **SSL/TLS Analysis**: Certificate examination
- **Directory Enumeration**: Hidden directory discovery (Dirb)
- **Vulnerability Scanning**: Web vulnerability detection (Nikto)
- **Port Scanning**: Enhanced Nmap with service detection

## Architecture

- **Backend**: FastAPI with Python
- **Frontend**: React with Vite
- **Scanning Tools**: Nmap, Nikto, Dirb, OpenSSL, cURL
- **Deployment**: Docker containers with docker-compose

## Project Structure

```
automated-security-assessment-tool/
├── backend/
│   ├── app/
│   │   ├── main.py
│   │   ├── report_template.html
│   │   └── requirements.txt
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── App.jsx
│   │   ├── api.js
│   │   ├── index.css
│   │   └── main.jsx
│   ├── package.json
│   └── vite.config.js
├── docs/
│   ├── INSTALLATION.md
│   └── API.md
├── screenshots/
├── docker-compose.yml
├── .gitignore
├── LICENSE
└── README.md
```

## API Endpoints

- `POST /scan` - Start new scan
- `GET /status/{job_id}` - Get scan status
- `POST /stop/{job_id}` - Stop running scan
- `GET /download-pdf/{job_id}` - Download report
- `GET /files/{job_id}/results.json` - Get scan results

## Documentation

- [Installation Guide](docs/INSTALLATION.md)
- [API Documentation](docs/API.md)

## Security Notice

⚠️ **Important**: Only scan targets you own or have explicit permission to test. Unauthorized scanning may violate laws and terms of service.

## License

MIT License - see LICENSE file for details.

## Contributing

1. Fork the repository
2. Create feature branch
3. Commit changes
4. Push to branch
5. Create Pull Request