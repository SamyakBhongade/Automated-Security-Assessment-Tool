# API Documentation

## Base URL
```
http://localhost:8080
```

## Endpoints

### Start Scan
```http
POST /scan
Content-Type: application/json

{
  "target": "example.com"
}
```

**Response:**
```json
{
  "job_id": "uuid-string",
  "status": "started"
}
```

### Get Scan Status
```http
GET /status/{job_id}
```

**Response:**
```json
{
  "status": "running|completed|failed",
  "progress": {
    "current_phase": "dns",
    "completed_phases": ["dns", "whois"],
    "total_phases": 8
  }
}
```

### Stop Scan
```http
POST /stop/{job_id}
```

### Download Report
```http
GET /download-pdf/{job_id}
```

### Get Results
```http
GET /files/{job_id}/results.json
```

## Scanning Phases

1. **DNS Resolution** - A record lookup
2. **WHOIS Lookup** - Domain registration details
3. **Subdomain Enumeration** - Common subdomain discovery
4. **HTTP Headers** - Security headers analysis
5. **SSL/TLS Analysis** - Certificate examination
6. **Directory Enumeration** - Hidden directory discovery (Dirb)
7. **Vulnerability Scanning** - Web vulnerability detection (Nikto)
8. **Port Scanning** - Enhanced Nmap with service detection