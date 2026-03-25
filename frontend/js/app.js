/* frontend/js/app.js - Handles API Interactions */

document.addEventListener('DOMContentLoaded', () => {
    const form = document.getElementById('auditForm');
    const loadingOverlay = document.getElementById('loading-overlay');
    const preRunState = document.getElementById('pre-run-state');
    const resultsState = document.getElementById('results-state');

    if (!form) return;

    form.addEventListener('submit', async (e) => {
        e.preventDefault();
        
        // Show loading
        loadingOverlay.classList.add('active');
        
        const formData = new FormData(form);
        
        try {
            const response = await fetch('/api/run_audit', {
                method: 'POST',
                body: formData
            });

            if (!response.ok) {
                throw new Error(`HTTP error! status: ${response.status}`);
            }

            const data = await response.json();
            
            if (data.status === 'success') {
                renderResults(data);
            } else {
                alert('Audit failed: ' + data.message);
            }
        } catch (error) {
            console.error('API Error:', error);
            alert('A network error occurred while running the audit.');
        } finally {
            loadingOverlay.classList.remove('active');
        }
    });

    function renderResults(data) {
        // Toggle view
        preRunState.style.display = 'none';
        resultsState.style.display = 'block';

        // Exec Summary
        document.getElementById('exec-summary').textContent = data.executive_summary;

        // Metrics
        const total = data.verdicts.length;
        const drifts = data.drift_alerts.length;
        const critical = data.verdicts.filter(v => v.severity === 'CRITICAL').length;
        const passing = data.verdicts.filter(v => ['OK', 'LOW'].includes(v.severity)).length;

        document.getElementById('kpi-controls').textContent = total;
        document.getElementById('kpi-drifts').textContent = drifts;
        document.getElementById('kpi-critical').textContent = critical;
        document.getElementById('kpi-passing').textContent = passing;
        
        // PDF Link (Mocked since we can't easily download absolute server paths directly without a download endpoint, 
        // but for now we'll just show the path or # )
        // In a real app we'd have an endpoint /api/download?file=path
        const pdfBtn = document.getElementById('download-pdf');
        pdfBtn.onclick = () => alert(`PDF generated on server at: ${data.pdf_report}\n(Create a download endpoint to serve this file)`);

        // Render Drifts
        const driftsContainer = document.getElementById('drifts-container');
        driftsContainer.innerHTML = '';
        if (data.drift_alerts.length === 0) {
            driftsContainer.innerHTML = '<p style="color:var(--text-muted); font-size:14px; padding:16px;">✅ No compliance drift detected.</p>';
        } else {
            data.drift_alerts.forEach(alert => {
                const badgeClass = alert.severity === 'CRITICAL' ? 'bg-red' : (alert.severity === 'HIGH' ? 'bg-orange' : 'bg-red');
                driftsContainer.innerHTML += `
                    <div class="finding-row">
                        <div>
                            <div class="finding-title">${alert.control} <span class="badge ${badgeClass}" style="margin-left:8px;">${alert.severity}</span></div>
                            <div class="finding-desc">Resource: ${alert.resource}</div>
                            <div class="finding-desc" style="margin-top:4px; color:#ddd;">${alert.explanation}</div>
                            ${alert.remediation_iac ? `<pre style="background:#000; padding:8px; border-radius:6px; margin-top:8px; font-size:12px; border:1px solid #333;"><code>${alert.remediation_iac}</code></pre>` : ''}
                        </div>
                    </div>
                `;
            });
        }

        // Render AWS
        const awsContainer = document.getElementById('aws-container');
        awsContainer.innerHTML = '';
        if (data.aws_report) {
            data.aws_report.findings.forEach(f => {
                const badge = f.status === 'PASS' ? '<span class="badge bg-green">PASS</span>' : '<span class="badge bg-red">FAIL</span>';
                awsContainer.innerHTML += `
                    <div class="finding-row">
                        <div>
                            <div class="finding-title" style="font-size:13px;">${f.control} ${badge}</div>
                            <div class="finding-desc">${f.resource}</div>
                        </div>
                    </div>
                `;
            });
        } else {
            awsContainer.innerHTML = '<p class="finding-desc" style="padding:16px;">Not Run</p>';
        }

        // Render Access
        const accContainer = document.getElementById('access-container');
        accContainer.innerHTML = '';
        if (data.access_result) {
            accContainer.innerHTML = `
                <div class="metric-grid" style="grid-template-columns: 1fr 1fr;">
                    <div class="metric-block" style="padding:12px;">
                        <h4 style="font-size:10px;">IAM Users</h4>
                        <div class="val" style="font-size:24px;">${data.access_result.total_iam_users}</div>
                    </div>
                    <div class="metric-block" style="padding:12px;">
                        <h4 style="font-size:10px;">Violations</h4>
                        <div class="val" style="font-size:24px; color:#ff3b30;">${data.access_result.violation_users.length}</div>
                    </div>
                </div>
            `;
            if (data.access_result.violation_users.length > 0) {
                accContainer.innerHTML += `
                    <div style="font-size:13px; color:#ff3b30; margin-top:12px; background:rgba(255,59,48,0.1); padding:8px; border-radius:8px;">
                        <strong>Anomalies:</strong> ${data.access_result.violation_users.join(', ')}
                    </div>
                `;
            }
        } else {
            accContainer.innerHTML = '<p class="finding-desc" style="padding:16px;">Not Run</p>';
        }
    }
});
