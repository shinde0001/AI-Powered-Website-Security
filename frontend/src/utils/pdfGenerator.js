import jsPDF from 'jspdf';
import autoTable from 'jspdf-autotable';

export const generatePDFReport = (results) => {
  const doc = new jsPDF();
  
  // Title
  doc.setFontSize(22);
  doc.setTextColor(10, 14, 26); // Dark theme color
  doc.text('Website Security Scan Report', 14, 22);
  
  // Meta details
  doc.setFontSize(12);
  doc.setTextColor(100, 100, 100);
  doc.text(`Target URL: ${results.target_url}`, 14, 32);
  doc.text(`Date: ${new Date(results.completed_at).toLocaleString()}`, 14, 38);
  doc.text(`Scan Scope: ${results.scan_scope.toUpperCase()}`, 14, 44);
  
  // Score block
  doc.setFontSize(16);
  let scoreColor = [220, 53, 69]; // Danger red
  if (results.security_score >= 90) scoreColor = [40, 167, 69]; // Success green
  else if (results.security_score >= 70) scoreColor = [255, 193, 7]; // Warning yellow
  
  doc.setTextColor(scoreColor[0], scoreColor[1], scoreColor[2]);
  doc.text(
    results.security_score == null ? 'Overall Security Score: not available' : `Overall Security Score: ${results.security_score}/100`,
    14, 54,
  );

  // Stats
  doc.setFontSize(12);
  doc.setTextColor(0, 0, 0);
  doc.text(`Total Findings: ${results.total_findings}`, 14, 62);
  doc.text(`Unique Scanners Executed: ${results.scanners_completed.length}`, 14, 68);

  // Table of findings
  const tableColumn = ["#", "Severity", "Category", "Vulnerability", "Scanner"];
  const tableRows = [];

  // Sort findings by severity (Critical -> High -> Medium -> Low -> Info -> Pass)
  const severityOrder = { "critical": 1, "high": 2, "medium": 3, "low": 4, "info": 5, "pass": 6 };
  const sortedFindings = [...results.findings].sort((a, b) => severityOrder[a.severity.toLowerCase()] - severityOrder[b.severity.toLowerCase()]);
  
  const passedScannerNames = results.scanners_completed.filter(s => !results.findings.some(f => f.scanner_name === s));
  const passedFindings = passedScannerNames.map(scanner => ({
    severity: "pass",
    category: "Security Check Passed",
    finding: "PASS — No issue detected by automated testing.",
    scanner_name: scanner,
    status: "",
    confidence: ""
  }));
  
  const uncheckedFindings = (results.scanners_failed || []).map(scanner => ({
    severity: "unchecked",
    category: "Could Not Check",
    finding: "This check did not finish. It is not a pass.",
    scanner_name: scanner,
    status: "",
    confidence: ""
  }));

  const allTableData = [...sortedFindings, ...uncheckedFindings, ...passedFindings];

  // Adjust table text for checks
  doc.text(`Total Security Checks Displayed: ${allTableData.length}`, 14, 74);

  let startY = 82;
  
  // Render score breakdown if available
  if (results.score_breakdown && Object.keys(results.score_breakdown).length > 0) {
    doc.setFontSize(11);
    doc.setTextColor(100, 100, 100);
    doc.text("Score Calculation:", 140, 54);
    
    let breakdownY = 60;
    doc.setFontSize(10);
    doc.setTextColor(0, 0, 0);
    Object.values(results.score_breakdown).forEach(item => {
      const calculation = item.count > 0 ? `${item.count} x ${item.penalty_per_item} = ${item.total_penalty}` : item.total_penalty;
      doc.text(`${item.label}: ${calculation}`, 140, breakdownY);
      breakdownY += 5;
    });
    
    // Line separator
    doc.setDrawColor(200, 200, 200);
    doc.line(140, breakdownY - 2, 190, breakdownY - 2);
    doc.text(`Final: ${results.security_score}`, 140, breakdownY + 3);
    
    // Ensure table starts below the breakdown
    startY = Math.max(startY, breakdownY + 12);
  }

  allTableData.forEach((finding, index) => {
    let vulnText = finding.finding;
    if (finding.severity !== 'pass' && (finding.status || finding.confidence)) {
      vulnText += `\nStatus: ${finding.status || 'N/A'}`;
      vulnText += `\nConfidence: ${finding.confidence || 'N/A'}`;
    }
    
    const row = [
      (index + 1).toString(),
      finding.severity.toUpperCase(),
      finding.category.replace(' - ', '\n'),
      vulnText,
      finding.scanner_name
    ];
    tableRows.push(row);
  });

  autoTable(doc, {
    startY: startY,
    head: [tableColumn],
    body: tableRows,
    theme: 'grid',
    headStyles: { fillColor: [10, 14, 26], textColor: 255 },
    columnStyles: {
      0: { cellWidth: 10 },
      1: { cellWidth: 25, fontStyle: 'bold' },
      2: { cellWidth: 40 },
      3: { cellWidth: 70 },
      4: { cellWidth: 'auto' }
    },
    didParseCell: function(data) {
      if (data.section === 'body' && data.column.index === 1) {
        const sev = data.cell.raw;
        if (sev === 'CRITICAL') data.cell.styles.textColor = [220, 53, 69];
        else if (sev === 'HIGH') data.cell.styles.textColor = [220, 53, 69];
        else if (sev === 'MEDIUM') data.cell.styles.textColor = [255, 152, 0];
        else if (sev === 'LOW') data.cell.styles.textColor = [255, 193, 7];
        else if (sev === 'INFO') data.cell.styles.textColor = [23, 162, 184];
        else if (sev === 'PASS') data.cell.styles.textColor = [40, 167, 69];
      }
    }
  });

  // Footer Disclaimer
  const finalY = doc.lastAutoTable.finalY || 75;
  doc.setFontSize(10);
  doc.setTextColor(150, 150, 150);
  doc.text('This report was generated by AI-Powered Website Security Dashboard.', 14, finalY + 15);
  doc.setFontSize(9);
  doc.text('Important: This automated scan does not guarantee the absence of vulnerabilities.', 14, finalY + 22);
  doc.text('Results should be validated manually and with authorized penetration testing where appropriate.', 14, finalY + 27);

  // Download the PDF
  const domain = results.target_url.replace(/(^\w+:|^)\/\//, '').split('/')[0];
  doc.save(`Security_Report_${domain}.pdf`);
};
