import React, { useState, useEffect } from "react";
import api from "./api";

export default function App() {
  const [target, setTarget] = useState("");
  const [job, setJob] = useState(null);
  const [status, setStatus] = useState(null);
  const [summary, setSummary] = useState(null);
  const [attest, setAttest] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState(null);
  const [scanHistory, setScanHistory] = useState([]);
  const [reportData, setReportData] = useState(null);
  const [progress, setProgress] = useState(null);
  const [activeView, setActiveView] = useState('dashboard');

  useEffect(() => {
    let iv;
    if (job) {
      iv = setInterval(async () => {
        try {
          const res = await api.get(`/status/${job}`);
          setStatus(res.data.status);
          setProgress(res.data.progress);
          if (res.data.results) setSummary(res.data.results);
          
          // Load real-time results
          if (res.data.status === 'running' || res.data.status === 'finished') {
            try {
              const resultsRes = await api.get(`/files/${job}/results.json`);
              setReportData(resultsRes.data);
            } catch (e) {
              // Results not ready yet
            }
          }
          
          if (res.data.status === "finished" || res.data.status === "error") {
            clearInterval(iv);
            setLoading(false);
            // Add to scan history
            setScanHistory(prev => [{
              id: job,
              target,
              status: res.data.status,
              timestamp: new Date().toLocaleString(),
              results: res.data.results
            }, ...prev.slice(0, 4)]);
          }
        } catch (e) {
          console.error(e);
          clearInterval(iv);
          setLoading(false);
          setError("Failed to get scan status");
        }
      }, 2000);
    }
    return () => clearInterval(iv);
  }, [job, target]);

  const submit = async () => {
    if (!attest) {
      setError("You must confirm you have permission to scan the target.");
      return;
    }
    if (!target || target.length < 3) {
      setError("Enter a valid target (domain or IP address).");
      return;
    }
    
    setLoading(true);
    setError(null);
    setSummary(null);
    setReportData(null);
    
    try {
      const r = await api.post("/scan", { target: target.trim(), attest: true });
      setJob(r.data.job_id);
      setStatus("queued");
    } catch (e) {
      console.error('API Error:', e);
      const errorMsg = e.response?.data?.detail || e.message || 'Network error - check if backend is running';
      setError(errorMsg);
      setLoading(false);
    }
  };

  const downloadPDF = async () => {
    if (!job) return;
    try {
      const response = await api.get(`/download-pdf/${job}`, {
        responseType: 'blob'
      });
      const blob = new Blob([response.data], { type: 'text/html' });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement('a');
      link.href = url;
      link.download = `scan-report-${target}-${job.substring(0, 8)}.html`;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      window.URL.revokeObjectURL(url);
    } catch (e) {
      setError("Failed to download report");
    }
  };

  const stopScan = async () => {
    if (!job) return;
    try {
      await api.post(`/stop/${job}`);
      setLoading(false);
      setStatus('stopped');
    } catch (e) {
      setError("Failed to stop scan");
    }
  };

  const resetScan = () => {
    setJob(null);
    setStatus(null);
    setSummary(null);
    setError(null);
    setLoading(false);
    setReportData(null);
    setProgress(null);
  };

  const getStatusBadge = (status) => {
    const badges = {
      queued: { class: 'status-queued', text: 'Queued' },
      running: { class: 'status-running', text: 'Scanning...' },
      finished: { class: 'status-finished', text: 'Completed' },
      stopped: { class: 'status-error', text: 'Stopped' },
      error: { class: 'status-error', text: 'Failed' }
    };
    const badge = badges[status] || { class: '', text: status };
    return <span className={`status-badge ${badge.class}`}>{badge.text}</span>;
  };

  const getSecurityHeaderNote = (header) => {
    const notes = {
      'x-frame-options': 'Protects against clickjacking attacks',
      'x-xss-protection': 'Enables XSS filtering in browsers',
      'x-content-type-options': 'Prevents MIME type sniffing',
      'strict-transport-security': 'Enforces HTTPS connections',
      'content-security-policy': 'Prevents XSS and data injection attacks'
    };
    return notes[header] || 'Important security header';
  };

  const extractSSLInfo = (sslData) => {
    const info = [];
    if (!sslData) return info;

    // Extract subject
    const subjectMatch = sslData.match(/subject=(.+?)\n/);
    if (subjectMatch) {
      info.push({ label: 'Subject', value: subjectMatch[1] });
    }

    // Extract issuer
    const issuerMatch = sslData.match(/issuer=(.+?)\n/);
    if (issuerMatch) {
      info.push({ label: 'Issuer', value: issuerMatch[1] });
    }

    // Extract validity dates
    const validityMatch = sslData.match(/NotBefore: (.+?); NotAfter: (.+?)\n/);
    if (validityMatch) {
      info.push({ label: 'Valid From', value: validityMatch[1] });
      info.push({ label: 'Valid Until', value: validityMatch[2] });
    }

    // Extract protocol
    const protocolMatch = sslData.match(/Protocol: (.+?)\n/);
    if (protocolMatch) {
      info.push({ label: 'Protocol', value: protocolMatch[1] });
    }

    // Extract cipher
    const cipherMatch = sslData.match(/Cipher is (.+?)\n/);
    if (cipherMatch) {
      info.push({ label: 'Cipher', value: cipherMatch[1] });
    }

    // Extract verification status
    const verifyMatch = sslData.match(/Verify return code: (\d+) \((.+?)\)/);
    if (verifyMatch) {
      info.push({ label: 'Verification', value: `${verifyMatch[2]} (Code: ${verifyMatch[1]})` });
    }

    return info;
  };

  const parseNiktoResults = (niktoData) => {
    const findings = [];
    if (!niktoData) return findings;

    const lines = niktoData.split('\n');
    for (const line of lines) {
      if (line.startsWith('+ ') && line.includes(':')) {
        const content = line.substring(2);
        
        if (content.includes('security header missing')) {
          const headerMatch = content.match(/security header missing: ([^.]+)/);
          findings.push({
            title: `Missing: ${headerMatch ? headerMatch[1] : 'Security Header'}`,
            severity: 'medium'
          });
        }
        else if (content.includes('Server banner') || content.includes('Server:')) {
          findings.push({
            title: 'Server Information Disclosure',
            severity: 'low'
          });
        }
      }
    }

    const summaryMatch = niktoData.match(/(\d+) error\(s\) and (\d+) item\(s\) reported/);
    if (summaryMatch && summaryMatch[2] !== '0') {
      findings.unshift({
        title: `Found ${summaryMatch[2]} security issues`,
        severity: 'info'
      });
    }

    return findings;
  };

  return (
    <>
      <nav className="navbar">
        <div className="nav-container">
          <div className="nav-logo">
            <span className="logo-icon">🔍</span>
            <span className="logo-text">WebScanner Pro</span>
          </div>
          <div className="nav-menu">
            <a href="#" className={`nav-link ${activeView === 'dashboard' ? 'active' : ''}`} onClick={(e) => { e.preventDefault(); setActiveView('dashboard'); }}>Dashboard</a>
            <a href="#" className={`nav-link ${activeView === 'scans' ? 'active' : ''}`} onClick={(e) => { e.preventDefault(); setActiveView('scans'); }}>Scans</a>
            <a href="#" className={`nav-link ${activeView === 'reports' ? 'active' : ''}`} onClick={(e) => { e.preventDefault(); setActiveView('reports'); }}>Reports</a>
            <a href="#" className={`nav-link ${activeView === 'help' ? 'active' : ''}`} onClick={(e) => { e.preventDefault(); setActiveView('help'); }}>Help</a>
          </div>
        </div>
      </nav>
      
      <div className="container">
        <div className="header">
          <h1>Security Scanner</h1>
          <p>Advanced Web Vulnerability Scanner & Security Assessment Tool</p>
        </div>

        <div className="main-content">
          {activeView === 'dashboard' && (
            <div className="scan-form">
              <div className="form-group">
                <label htmlFor="target">Target Domain or IP Address</label>
                <input
                  id="target"
                  type="text"
                  className="form-input"
                  value={target}
                  onChange={e => setTarget(e.target.value)}
                  placeholder="example.com, subdomain.example.com, or 192.168.1.1"
                  disabled={loading}
                />
              </div>

              <div className="checkbox-group">
                <input
                  type="checkbox"
                  id="attest"
                  checked={attest}
                  onChange={e => setAttest(e.target.checked)}
                  disabled={loading}
                />
                <label htmlFor="attest">
                  I confirm that I have explicit permission to scan this target
                </label>
              </div>

              <div className="actions">
                <button
                  className="btn btn-primary"
                  onClick={submit}
                  disabled={loading || !target.trim() || !attest}
                >
                  {loading ? (
                    <>
                      <span>🔄</span> Scanning...
                    </>
                  ) : (
                    <>
                      <span>🚀</span> Start Security Scan
                    </>
                  )}
                </button>
                
                {(job || error) && (
                  <button className="btn btn-secondary" onClick={resetScan}>
                    <span>🔄</span> New Scan
                  </button>
                )}
              </div>

              {error && (
                <div className="error-message">
                  <strong>⚠️ Error:</strong> {error}
                </div>
              )}

              {job && (
                <div className="status-card">
                  <div className="status-header">
                    <div>
                      <h3>Scan Progress</h3>
                      <div className="job-id">Job ID: {job}</div>
                      {progress && <div style={{color: '#666', fontSize: '0.9rem'}}>Current Phase: {progress}</div>}
                    </div>
                    {getStatusBadge(status)}
                  </div>
                  
                  {(status === 'running' || status === 'queued') && (
                    <div className="progress-section">
                      <div className="progress-bar">
                        <div className="progress-fill"></div>
                      </div>
                      <div className="progress-steps">
                        <div className={`progress-step ${progress === 'dns' ? 'active' : ''} ${reportData?.dns || reportData?.dns_error ? 'completed' : ''}`}>
                          🌐 DNS
                        </div>
                        <div className={`progress-step ${progress === 'whois' ? 'active' : ''} ${reportData?.whois || reportData?.whois_error ? 'completed' : ''}`}>
                          📋 WHOIS
                        </div>
                        <div className={`progress-step ${progress === 'subdomains' ? 'active' : ''} ${reportData?.subdomains || reportData?.subdomains_error ? 'completed' : ''}`}>
                          🌍 Subs
                        </div>
                        <div className={`progress-step ${progress === 'headers' ? 'active' : ''} ${reportData?.headers || reportData?.headers_error ? 'completed' : ''}`}>
                          📄 Headers
                        </div>
                        <div className={`progress-step ${progress === 'ssl' ? 'active' : ''} ${reportData?.ssl || reportData?.ssl_error ? 'completed' : ''}`}>
                          🔒 SSL
                        </div>
                        <div className={`progress-step ${progress === 'dirb' ? 'active' : ''} ${reportData?.dirb || reportData?.dirb_error ? 'completed' : ''}`}>
                          📁 Dirs
                        </div>
                        <div className={`progress-step ${progress === 'nikto' ? 'active' : ''} ${reportData?.nikto || reportData?.nikto_error ? 'completed' : ''}`}>
                          🔍 Vulns
                        </div>
                        <div className={`progress-step ${progress === 'nmap' ? 'active' : ''} ${reportData?.nmap || reportData?.nmap_error ? 'completed' : ''}`}>
                          🔌 Ports
                        </div>
                      </div>
                    </div>
                  )}

                  {reportData && (
                    <div className="live-results">
                      <h3>📊 Live Results</h3>
                      
                      {/* DNS Results */}
                      {(reportData.dns || reportData.dns_error) && (
                        <div className="result-section live">
                          <h4>🌐 DNS Resolution</h4>
                          {reportData.dns ? (
                            <div className="result-item success">
                              <strong>✅ Resolved IPs:</strong> {reportData.dns.join(', ')}
                            </div>
                          ) : reportData.dns_error ? (
                            <div className="result-item error">
                              <strong>❌ DNS Failed:</strong> {reportData.dns_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* WHOIS Results */}
                      {(reportData.whois || reportData.whois_error) && (
                        <div className="result-section live">
                          <h4>📋 WHOIS Information</h4>
                          {reportData.whois ? (
                            <div className="result-item success">
                              <strong>✅ WHOIS Data Retrieved</strong>
                              <div className="whois-details">
                                {reportData.whois.domain_name && <div><strong>Domain:</strong> {reportData.whois.domain_name}</div>}
                                {reportData.whois.registry_domain_id && <div><strong>Registry Domain ID:</strong> {reportData.whois.registry_domain_id}</div>}
                                {reportData.whois.registrar && <div><strong>Registrar:</strong> {reportData.whois.registrar}</div>}
                                {reportData.whois.registrar_url && <div><strong>Registrar URL:</strong> <a href="{reportData.whois.registrar_url}" target="_blank" rel="noopener">{reportData.whois.registrar_url}</a></div>}
                                {reportData.whois.creation_date && <div><strong>Registered Date:</strong> {reportData.whois.creation_date}</div>}
                                {reportData.whois.updated_date && <div><strong>Updated Date:</strong> {reportData.whois.updated_date}</div>}
                                {reportData.whois.expiration_date && (
                                  <div className={reportData.whois.expiration_status === 'Active' ? 'success' : reportData.whois.expiration_status === 'Expiring Soon' ? 'warning' : 'error'}>
                                    <strong>Expires:</strong> {reportData.whois.expiration_date} ({reportData.whois.expiration_status})
                                  </div>
                                )}
                                {reportData.whois.organization && <div><strong>Organization:</strong> {reportData.whois.organization}</div>}
                                {reportData.whois.registrant_name && <div><strong>Registrant:</strong> {reportData.whois.registrant_name}</div>}
                                {reportData.whois.registrant_country && <div><strong>Country:</strong> {reportData.whois.registrant_country}</div>}
                                {reportData.whois.name_servers && <div><strong>Name Servers:</strong> {reportData.whois.name_servers}</div>}
                                {reportData.whois.dnssec && <div><strong>DNSSEC:</strong> {reportData.whois.dnssec}</div>}
                                {reportData.whois.status && <div><strong>Status:</strong> {reportData.whois.status}</div>}
                              </div>
                            </div>
                          ) : reportData.whois_error ? (
                            <div className="result-item error">
                              <strong>❌ WHOIS Failed:</strong> {reportData.whois_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* Subdomains */}
                      {(reportData.subdomains || reportData.subdomains_error) && (
                        <div className="result-section live">
                          <h4>🌍 Subdomains</h4>
                          {reportData.subdomains && reportData.subdomains.length > 0 ? (
                            <div>
                              <div className="result-item success">
                                <strong>✅ Found {reportData.subdomains.length} subdomains</strong>
                              </div>
                              <div className="subdomain-list">
                                {reportData.subdomains.slice(0, 5).map((sub, idx) => (
                                  <div key={idx} className="result-item">
                                    <strong>{sub.subdomain}:</strong> {sub.ips.join(', ')}
                                  </div>
                                ))}
                                {reportData.subdomains.length > 5 && (
                                  <div className="result-item">... and {reportData.subdomains.length - 5} more</div>
                                )}
                              </div>
                            </div>
                          ) : reportData.subdomains_error ? (
                            <div className="result-item error">
                              <strong>❌ Subdomain scan failed:</strong> {reportData.subdomains_error}
                            </div>
                          ) : (
                            <div className="result-item">
                              <strong>ℹ️ No subdomains found</strong>
                            </div>
                          )}
                        </div>
                      )}
                      
                      {/* Headers */}
                      {(reportData.headers || reportData.headers_error) && (
                        <div className="result-section live">
                          <h4>📄 HTTP Headers</h4>
                          {reportData.headers ? (
                            <div>
                              <div className="result-item success">
                                <strong>✅ Headers Retrieved</strong>
                              </div>
                              <div className="header-details">
                                <details>
                                  <summary><strong>Raw Headers</strong></summary>
                                  <pre className="header-raw">{reportData.headers}</pre>
                                </details>
                              </div>
                              {reportData.security_headers && (
                                <div className="security-headers">
                                  <strong>Security Headers Analysis:</strong>
                                  {Object.entries(reportData.security_headers).map(([header, present]) => (
                                    <div key={header} className={`result-item ${present ? 'success' : 'warning'}`}>
                                      <strong>{header.replace(/-/g, '-').toUpperCase()}:</strong> {present ? '✅ Present' : '⚠️ Missing'}
                                      {!present && (
                                        <div className="security-note">
                                          {getSecurityHeaderNote(header)}
                                        </div>
                                      )}
                                    </div>
                                  ))}
                                </div>
                              )}
                            </div>
                          ) : reportData.headers_error ? (
                            <div className="result-item error">
                              <strong>❌ Headers Failed:</strong> {reportData.headers_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* SSL */}
                      {(reportData.ssl || reportData.ssl_error) && (
                        <div className="result-section live">
                          <h4>🔒 SSL Certificate</h4>
                          {reportData.ssl ? (
                            <div className="result-item success">
                              <strong>✅ SSL Certificate Retrieved</strong>
                              <div className="ssl-details">
                                {extractSSLInfo(reportData.ssl).map((info, idx) => (
                                  <div key={idx}><strong>{info.label}:</strong> {info.value}</div>
                                ))}
                                <details style={{marginTop: '10px'}}>
                                  <summary><strong>Full Certificate Details</strong></summary>
                                  <pre className="ssl-raw">{reportData.ssl}</pre>
                                </details>
                              </div>
                            </div>
                          ) : reportData.ssl_error ? (
                            <div className="result-item error">
                              <strong>❌ SSL Failed:</strong> {reportData.ssl_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* Dirb */}
                      {(reportData.dirb || reportData.dirb_error) && (
                        <div className="result-section live">
                          <h4>📁 Directory Scan</h4>
                          {reportData.dirb ? (
                            <div className="result-item success">
                              <strong>✅ Directory Scan Completed</strong>
                              <div style={{fontSize: '0.9rem', marginTop: '5px', color: '#666'}}>
                                Found directories and files
                              </div>
                            </div>
                          ) : reportData.dirb_error ? (
                            <div className="result-item error">
                              <strong>❌ Directory Scan Failed:</strong> {reportData.dirb_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* Nikto */}
                      {(reportData.nikto || reportData.nikto_error) && (
                        <div className="result-section live">
                          <h4>🔍 Vulnerability Scan</h4>
                          {reportData.nikto ? (
                            <div className="result-item success">
                              <strong>✅ Vulnerability Scan Completed</strong>
                              <div className="vuln-details">
                                {parseNiktoResults(reportData.nikto).map((finding, idx) => (
                                  <div key={idx} className={`vuln-finding ${finding.severity}`}>
                                    <div className="vuln-title">{finding.title}</div>
                                  </div>
                                ))}
                                <details style={{marginTop: '10px'}}>
                                  <summary><strong>View Full Report</strong></summary>
                                  <pre className="vuln-raw">{reportData.nikto}</pre>
                                </details>
                              </div>
                            </div>
                          ) : reportData.nikto_error ? (
                            <div className="result-item error">
                              <strong>❌ Vulnerability Scan Failed:</strong> {reportData.nikto_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                      
                      {/* Nmap */}
                      {(reportData.nmap || reportData.nmap_error) && (
                        <div className="result-section live">
                          <h4>🔌 Port Scan</h4>
                          {reportData.nmap && reportData.nmap.scan && Object.keys(reportData.nmap.scan).length > 0 ? (
                            <div>
                              <div className="result-item success">
                                <strong>✅ Port Scan Completed</strong>
                                <div className="scan-stats">
                                  <span>Scan Time: {reportData.nmap.nmap?.scanstats?.elapsed}s</span>
                                  <span>Hosts Up: {reportData.nmap.nmap?.scanstats?.uphosts}</span>
                                </div>
                              </div>
                              {Object.entries(reportData.nmap.scan).map(([host, data]) => (
                                <div key={host} className="host-details">
                                  <div className="host-header">
                                    <strong>💻 Host: {host}</strong>
                                    <span className="host-status">{data.status?.state}</span>
                                  </div>
                                  {data.hostnames && data.hostnames.length > 0 && (
                                    <div className="host-info">
                                      <strong>Hostnames:</strong> {data.hostnames.map(h => h.name).join(', ')}
                                    </div>
                                  )}
                                  {data.tcp && Object.keys(data.tcp).length > 0 && (
                                    <div className="ports-section">
                                      <div className="ports-summary">
                                        <strong>🔌 Open Ports: {Object.entries(data.tcp).filter(([,info]) => info.state === 'open').length}</strong>
                                      </div>
                                      <div className="ports-grid">
                                        {Object.entries(data.tcp).map(([port, info]) => (
                                          <div key={port} className={`port-card ${info.state}`}>
                                            <div className="port-header">
                                              <span className="port-number">{port}/{info.name || 'unknown'}</span>
                                              <span className={`port-state ${info.state}`}>{info.state}</span>
                                            </div>
                                            {info.product && (
                                              <div className="port-service">
                                                <strong>Service:</strong> {info.product} {info.version}
                                              </div>
                                            )}
                                            {info.extrainfo && (
                                              <div className="port-extra">{info.extrainfo}</div>
                                            )}
                                            {info.script && Object.keys(info.script).length > 0 && (
                                              <details className="port-scripts">
                                                <summary>Scripts ({Object.keys(info.script).length})</summary>
                                                {Object.entries(info.script).map(([scriptName, output]) => (
                                                  <div key={scriptName} className="script-result">
                                                    <strong>{scriptName}:</strong>
                                                    <pre>{typeof output === 'string' ? output : JSON.stringify(output, null, 2)}</pre>
                                                  </div>
                                                ))}
                                              </details>
                                            )}
                                          </div>
                                        ))}
                                      </div>
                                    </div>
                                  )}
                                </div>
                              ))}
                            </div>
                          ) : reportData.nmap_error ? (
                            <div className="result-item error">
                              <strong>❌ Port Scan Failed:</strong> {reportData.nmap_error}
                            </div>
                          ) : null}
                        </div>
                      )}
                    </div>
                  )}

                  {status === "running" && (
                    <div className="actions">
                      <button className="btn btn-secondary" onClick={stopScan} style={{background: '#dc3545', borderColor: '#dc3545'}}>
                        <span>⏹️</span> Stop Scan
                      </button>
                    </div>
                  )}

                  {(status === "finished" || status === "stopped") && (
                    <div className="actions">
                      <button className="btn btn-primary" onClick={downloadPDF}>
                        <span>📄</span> Download Report
                      </button>
                    </div>
                  )}
                </div>
              )}
            </div>
          )}
          
          {activeView === 'scans' && (
            <div className="view-content">
              <h2>Scan History</h2>
              {scanHistory.length > 0 ? (
                <div className="scan-history">
                  {scanHistory.map((scan, idx) => (
                    <div key={idx} className="scan-item">
                      <div className="scan-header">
                        <strong>{scan.target}</strong>
                        {getStatusBadge(scan.status)}
                      </div>
                      <div className="scan-details">
                        <span>Job ID: {scan.id}</span>
                        <span>{scan.timestamp}</span>
                      </div>
                    </div>
                  ))}
                </div>
              ) : (
                <p>No scans completed yet.</p>
              )}
            </div>
          )}
          
          {activeView === 'reports' && (
            <div className="view-content">
              <h2>Reports</h2>
              {job && status === 'finished' ? (
                <div className="report-actions">
                  <button className="btn btn-secondary" onClick={downloadPDF}>
                    📥 Download Report
                  </button>
                </div>
              ) : (
                <p>Complete a scan to generate reports.</p>
              )}
            </div>
          )}
          
          {activeView === 'help' && (
            <div className="view-content">
              <h2>Help & Documentation</h2>
              <div className="help-section">
                <h3>🚀 Getting Started</h3>
                <p>Enter a domain or IP address and confirm you have permission to scan.</p>
                
                <h3>🔍 Scanning Process</h3>
                <p>The scanner performs 8 phases: DNS, WHOIS, Subdomains, Headers, SSL, Directory Enumeration, Vulnerability Detection, and Port Scanning.</p>
                
                <h3>⚠️ Important Notice</h3>
                <p>Only scan targets you own or have explicit permission to test. Unauthorized scanning may violate laws.</p>
              </div>
            </div>
          )}
        </div>
      </div>
    </>
  );
}