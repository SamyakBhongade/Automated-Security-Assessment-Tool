import os, uuid, json, time, subprocess, ipaddress
from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, constr
from jinja2 import Environment, FileSystemLoader
import nmap
import whois
import dns.resolver
import dns.reversename

DATA_DIR = os.getenv("DATA_DIR", "/data")
os.makedirs(DATA_DIR, exist_ok=True)

app = FastAPI(title="WebScanner Prototype API")

# Add CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    target: constr(min_length=3)
    attest: bool

def write_meta(job_dir, meta):
    with open(os.path.join(job_dir, "meta.json"), "w") as f:
        json.dump(meta, f, indent=2)

def safe_filename(s):
    return "".join(c for c in s if c.isalnum() or c in "._-").rstrip()

def check_stop_status(job_dir):
    """Check if scan should be stopped"""
    meta_path = os.path.join(job_dir, "meta.json")
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
        return meta.get("status") == "stopped"
    return False

def is_ip_address(target):
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        return False

def run_scan(job_id, target):
    job_dir = os.path.join(DATA_DIR, job_id)
    os.makedirs(job_dir, exist_ok=True)
    meta = {"id": job_id, "target": target, "status": "running", "start": time.time(), "progress": "dns"}
    write_meta(job_dir, meta)

    results = {}
    is_ip = is_ip_address(target)
    
    try:
        # DNS lookup - different for IP vs domain
        try:
            if is_ip:
                # Reverse DNS lookup for IP addresses
                answers = dns.resolver.resolve(dns.reversename.from_address(target), 'PTR', lifetime=6.0)
                results['dns'] = [r.to_text().rstrip('.') for r in answers]
            else:
                # Forward DNS lookup for domains
                answers = dns.resolver.resolve(target, 'A', lifetime=6.0)
                results['dns'] = [r.to_text() for r in answers]
        except Exception as e:
            results['dns_error'] = str(e)
        
        # Save DNS results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'whois'
        write_meta(job_dir, meta)

        # Enhanced WHOIS lookup - handle IP addresses
        try:
            if is_ip:
                # For IP addresses, try WHOIS on the IP
                w = whois.whois(target)
            else:
                # For domains, normal WHOIS lookup
                w = whois.whois(target)
            # Extract and format detailed WHOIS information
            whois_data = {}
            
            # Basic domain info
            if hasattr(w, 'domain_name') and w.domain_name:
                whois_data['domain_name'] = str(w.domain_name[0] if isinstance(w.domain_name, list) else w.domain_name)
            
            # Registrar information
            if hasattr(w, 'registrar') and w.registrar:
                whois_data['registrar'] = str(w.registrar)
            if hasattr(w, 'registrar_url') and w.registrar_url:
                whois_data['registrar_url'] = str(w.registrar_url)
            if hasattr(w, 'registrar_iana_id') and w.registrar_iana_id:
                whois_data['registrar_iana'] = str(w.registrar_iana_id)
            
            # Important dates
            if hasattr(w, 'creation_date') and w.creation_date:
                creation = w.creation_date[0] if isinstance(w.creation_date, list) else w.creation_date
                whois_data['creation_date'] = str(creation)
            
            if hasattr(w, 'expiration_date') and w.expiration_date:
                expiration = w.expiration_date[0] if isinstance(w.expiration_date, list) else w.expiration_date
                whois_data['expiration_date'] = str(expiration)
                # Calculate days until expiration
                try:
                    from datetime import datetime
                    if isinstance(expiration, datetime):
                        days_left = (expiration - datetime.now()).days
                        whois_data['days_until_expiration'] = days_left
                        whois_data['expiration_status'] = 'Active' if days_left > 30 else 'Expiring Soon' if days_left > 0 else 'Expired'
                except:
                    pass
            
            if hasattr(w, 'updated_date') and w.updated_date:
                updated = w.updated_date[0] if isinstance(w.updated_date, list) else w.updated_date
                whois_data['updated_date'] = str(updated)
            
            # Contact information
            if hasattr(w, 'org') and w.org:
                whois_data['organization'] = str(w.org)
            if hasattr(w, 'registrant_name') and w.registrant_name:
                whois_data['registrant_name'] = str(w.registrant_name)
            if hasattr(w, 'admin_name') and w.admin_name:
                whois_data['admin_name'] = str(w.admin_name)
            
            # Location information
            if hasattr(w, 'country') and w.country:
                whois_data['country'] = str(w.country)
            if hasattr(w, 'state') and w.state:
                whois_data['state'] = str(w.state)
            if hasattr(w, 'city') and w.city:
                whois_data['city'] = str(w.city)
            if hasattr(w, 'address') and w.address:
                whois_data['address'] = str(w.address)
            
            # Technical information
            if hasattr(w, 'name_servers') and w.name_servers:
                whois_data['name_servers'] = str(w.name_servers)
            if hasattr(w, 'status') and w.status:
                whois_data['status'] = str(w.status)
            if hasattr(w, 'dnssec') and w.dnssec:
                whois_data['dnssec'] = str(w.dnssec)
            
            # Contact emails
            if hasattr(w, 'emails') and w.emails:
                whois_data['emails'] = str(w.emails)
            if hasattr(w, 'registrant_email') and w.registrant_email:
                whois_data['registrant_email'] = str(w.registrant_email)
            if hasattr(w, 'admin_email') and w.admin_email:
                whois_data['admin_email'] = str(w.admin_email)
            if hasattr(w, 'tech_email') and w.tech_email:
                whois_data['tech_email'] = str(w.tech_email)
            
            results['whois'] = whois_data
        except Exception as e:
            results['whois_error'] = str(e)
        
        # Save WHOIS results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'subdomains'
        write_meta(job_dir, meta)

        # Subdomain enumeration - skip for IP addresses
        try:
            if is_ip:
                results['subdomains'] = []
                results['subdomains_note'] = 'Subdomain enumeration not applicable for IP addresses'
            else:
                subdomains = ['www', 'mail', 'ftp', 'admin', 'test', 'dev', 'api', 'blog', 'shop']
                found_subdomains = []
                for sub in subdomains:
                    try:
                        subdomain = f'{sub}.{target}'
                        answers = dns.resolver.resolve(subdomain, 'A', lifetime=3.0)
                        found_subdomains.append({
                            'subdomain': subdomain,
                            'ips': [r.to_text() for r in answers]
                        })
                    except:
                        pass
                results['subdomains'] = found_subdomains
        except Exception as e:
            results['subdomains_error'] = str(e)
        
        # Save Subdomains results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'headers'
        write_meta(job_dir, meta)

        # HTTP Header Analysis - FAST
        try:
            headers_result = subprocess.run(
                ['curl', '-I', '-s', '--max-time', '30', f'http://{target}'],
                capture_output=True, text=True, timeout=35
            )
            if headers_result.stdout:
                results['headers'] = headers_result.stdout
                # Analyze security headers
                headers_text = headers_result.stdout.lower()
                security_headers = {
                    'x-frame-options': 'x-frame-options' in headers_text,
                    'x-xss-protection': 'x-xss-protection' in headers_text,
                    'x-content-type-options': 'x-content-type-options' in headers_text,
                    'strict-transport-security': 'strict-transport-security' in headers_text,
                    'content-security-policy': 'content-security-policy' in headers_text
                }
                results['security_headers'] = security_headers
            else:
                results['headers_error'] = headers_result.stderr or 'Header analysis failed'
        except Exception as e:
            results['headers_error'] = str(e)
        
        # Save Headers results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'ssl'
        write_meta(job_dir, meta)

        # SSL/TLS Certificate Analysis - MEDIUM
        try:
            ssl_result = subprocess.run(
                ['openssl', 's_client', '-connect', f'{target}:443', '-servername', target],
                input='', capture_output=True, text=True, timeout=30
            )
            if ssl_result.stdout:
                results['ssl'] = ssl_result.stdout
            else:
                results['ssl_error'] = ssl_result.stderr or 'SSL analysis failed'
        except Exception as e:
            results['ssl_error'] = str(e)
        
        # Save SSL results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'dirb'
        write_meta(job_dir, meta)

        # Directory enumeration with Dirb - SLOW
        try:
            dirb_result = subprocess.run(
                ['dirb', f'http://{target}', '-w', '-S', '-r'],
                capture_output=True, text=True, timeout=180
            )
            if dirb_result.stdout:
                results['dirb'] = dirb_result.stdout
            else:
                results['dirb_error'] = dirb_result.stderr or 'Directory scan failed'
        except Exception as e:
            results['dirb_error'] = str(e)
        
        # Save Dirb results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'nikto'
        write_meta(job_dir, meta)

        # Nikto web vulnerability scan - VERY SLOW
        try:
            nikto_result = subprocess.run(
                ['nikto', '-h', target, '-timeout', '60', '-maxtime', '300', '-C', 'all'],
                capture_output=True, text=True, timeout=360
            )
            if nikto_result.stdout:
                results['nikto'] = nikto_result.stdout
            else:
                results['nikto_error'] = nikto_result.stderr or 'Nikto scan failed'
        except Exception as e:
            results['nikto_error'] = str(e)
        
        # Save Nikto results immediately
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)
        
        # Check if scan should be stopped
        if check_stop_status(job_dir):
            return
        
        meta['progress'] = 'nmap'
        write_meta(job_dir, meta)

        # Nmap scan - ENHANCED comprehensive security scan
        try:
            nm = nmap.PortScanner()
            # Enhanced but reliable scan arguments
            nm_scan = nm.scan(
                hosts=target, 
                arguments='-sV -sC -Pn -T4 --top-ports 1000 --host-timeout 180s --max-retries 2 --version-intensity 5'
            )
            
            # Enhanced result processing
            enhanced_results = nm_scan.copy()
            
            # Add summary statistics
            if 'scan' in nm_scan and nm_scan['scan']:
                for host_ip, host_data in nm_scan['scan'].items():
                    if 'tcp' in host_data:
                        tcp_ports = host_data['tcp']
                        open_ports = [port for port, info in tcp_ports.items() if info.get('state') == 'open']
                        filtered_ports = [port for port, info in tcp_ports.items() if info.get('state') == 'filtered']
                        closed_ports = [port for port, info in tcp_ports.items() if info.get('state') == 'closed']
                        
                        # Add port statistics
                        enhanced_results['scan'][host_ip]['port_stats'] = {
                            'open_count': len(open_ports),
                            'filtered_count': len(filtered_ports),
                            'closed_count': len(closed_ports),
                            'total_scanned': len(tcp_ports)
                        }
                        
                        # Extract service information
                        services = {}
                        for port, info in tcp_ports.items():
                            if info.get('state') == 'open':
                                service_name = info.get('name', 'unknown')
                                service_version = info.get('version', '')
                                service_product = info.get('product', '')
                                services[port] = {
                                    'service': service_name,
                                    'version': service_version,
                                    'product': service_product,
                                    'extrainfo': info.get('extrainfo', ''),
                                    'cpe': info.get('cpe', '')
                                }
                        enhanced_results['scan'][host_ip]['services'] = services
            
            results['nmap'] = enhanced_results
        except Exception as e:
            results['nmap_error'] = str(e)

        # Save raw JSON
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)

        # Render HTML report
        env = Environment(loader=FileSystemLoader(os.path.dirname(__file__)))
        template = env.get_template('report_template.html')
        html = template.render(job_id=job_id, target=target, results=results, ts=time.ctime())
        html_path = os.path.join(job_dir, "report.html")
        with open(html_path, "w", encoding="utf-8") as f:
            f.write(html)

        # Optional: try to create PDF with wkhtmltopdf (if present in image)
        pdf_path = os.path.join(job_dir, "report.pdf")
        try:
            subprocess.run(["wkhtmltopdf", html_path, pdf_path], check=True, timeout=60)
            results['pdf'] = 'report.pdf'
        except Exception:
            # PDF generation is optional; ignore errors
            pass

        meta['status'] = 'finished'
        meta['end'] = time.time()
        write_meta(job_dir, meta)
    except Exception as e:
        meta['status'] = 'error'
        meta['error'] = str(e)
        write_meta(job_dir, meta)
        # save partial results
        with open(os.path.join(job_dir, "results.json"), "w") as f:
            json.dump(results, f, default=str, indent=2)

@app.post("/scan")
async def submit_scan(req: ScanRequest, background_tasks: BackgroundTasks):
    if not req.attest:
        raise HTTPException(status_code=400, detail="You must attest you have permission to scan the target.")
    target = req.target.strip()
    # basic validation - allow hostname, domain, or IPv4/IPv6 (very permissive)
    if len(target) < 3:
        raise HTTPException(status_code=400, detail="Invalid target")
    job_id = str(uuid.uuid4())
    job_dir = os.path.join(DATA_DIR, job_id)
    os.makedirs(job_dir, exist_ok=True)
    meta = {"id": job_id, "target": target, "status": "queued", "queued_at": time.time()}
    write_meta(job_dir, meta)
    # run scan in background
    background_tasks.add_task(run_scan, job_id, target)
    return {"job_id": job_id}

@app.get("/status/{job_id}")
def status(job_id: str):
    job_dir = os.path.join(DATA_DIR, job_id)
    meta_path = os.path.join(job_dir, "meta.json")
    if not os.path.exists(meta_path):
        raise HTTPException(status_code=404, detail="Job not found")
    with open(meta_path) as f:
        meta = json.load(f)
    # attach quick results summary if finished
    if meta.get("status") == "finished":
        results_path = os.path.join(job_dir, "results.json")
        if os.path.exists(results_path):
            with open(results_path) as rf:
                results = json.load(rf)
            meta['results'] = {
                "has_dns": bool(results.get('dns')),
                "has_whois": bool(results.get('whois')),
                "nmap_ports": _extract_open_ports(results.get('nmap'))
            }
    return meta

def _extract_open_ports(nmap_json):
    if not nmap_json:
        return []
    try:
        entries = []
        sc = nmap_json.get('scan', {})
        for host, hd in sc.items():
            tcp = hd.get('tcp', {})
            if tcp:
                for port, info in tcp.items():
                    entries.append(f"{port}/{info.get('name','')}/{info.get('state','')}")
        return entries
    except Exception as e:
        print(f"Port extraction error: {e}")
        return []

from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
app.mount("/files", StaticFiles(directory=DATA_DIR), name="files")

@app.post("/stop/{job_id}")
def stop_scan(job_id: str):
    job_dir = os.path.join(DATA_DIR, job_id)
    meta_path = os.path.join(job_dir, "meta.json")
    if not os.path.exists(meta_path):
        raise HTTPException(status_code=404, detail="Job not found")
    
    with open(meta_path) as f:
        meta = json.load(f)
    
    if meta.get("status") == "running":
        meta["status"] = "stopped"
        meta["end"] = time.time()
        write_meta(job_dir, meta)
        return {"message": "Scan stopped successfully"}
    else:
        raise HTTPException(status_code=400, detail="Scan is not running")

@app.get("/download-pdf/{job_id}")
def download_report(job_id: str):
    job_dir = os.path.join(DATA_DIR, job_id)
    html_path = os.path.join(job_dir, "report.html")
    results_path = os.path.join(job_dir, "results.json")
    meta_path = os.path.join(job_dir, "meta.json")
    
    # If report doesn't exist but results do, regenerate it
    if not os.path.exists(html_path) and os.path.exists(results_path) and os.path.exists(meta_path):
        try:
            with open(results_path) as f:
                results = json.load(f)
            with open(meta_path) as f:
                meta = json.load(f)
            
            # Regenerate HTML report
            env = Environment(loader=FileSystemLoader(os.path.dirname(__file__)))
            template = env.get_template('report_template.html')
            html = template.render(
                job_id=job_id, 
                target=meta.get('target', 'Unknown'), 
                results=results, 
                ts=time.ctime()
            )
            with open(html_path, "w", encoding="utf-8") as f:
                f.write(html)
        except Exception as e:
            raise HTTPException(status_code=500, detail=f"Failed to regenerate report: {str(e)}")
    
    if os.path.exists(html_path):
        return FileResponse(
            path=html_path,
            filename=f"scan-report-{job_id}.html",
            media_type="text/html",
            headers={
                "Content-Disposition": f"attachment; filename=scan-report-{job_id}.html",
                "Content-Type": "text/html; charset=utf-8"
            }
        )
    else:
        raise HTTPException(status_code=404, detail="Report not found")
