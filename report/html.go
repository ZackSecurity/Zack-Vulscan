// SPDX-FileCopyrightText: 2026 ZackSecurity
// SPDX-License-Identifier: GPL-3.0-or-later

package report

import (
	"fmt"
	"os"
	"strings"
	"time"

	"Zack-Vulscan-v2/scanner"
)

func GenerateHTML(path string, vulns []scanner.VulnResult) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()

	f.WriteString(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Zack-Vulscan Vulnerability Report</title>
<style>
body{font-family:Arial,Helvetica,sans-serif;margin:20px;background:#f5f5f5;font-size:15px}
h1{color:#333;font-size:22px;margin:0 0 15px 0}
h2{color:#555;font-size:18px;margin:20px 0 12px 0}
.summary{background:#fff;padding:15px;margin:10px 0;box-shadow:0 1px 3px rgba(0,0,0,.1);border-radius:4px}
.summary span{margin-right:20px;font-size:14px}
table{width:100%;table-layout:fixed;border-collapse:collapse;background:#fff;margin:10px 0;box-shadow:0 1px 3px rgba(0,0,0,.1)}
th,td{padding:12px 15px;text-align:left;border-bottom:1px solid #eee;font-size:14px;word-break:break-all}
th{background:#333;color:#fff}
.vuln-row:hover{background:#f0f0f0}
.seq-cell{cursor:pointer}
.vuln-row .expand-icon{display:inline-block;width:16px;font-size:12px;color:#999;margin-right:4px}
.detail-row{display:none}
.detail-row.open{display:table-row}
.detail-row td{background:#fafafa;padding:0}
.detail-wrap{display:flex;gap:12px;padding:15px}
.detail-col{flex:1;min-width:0;display:flex;flex-direction:column}
.detail-col h4{color:#333;font-size:13px;margin:0 0 8px 0;flex-shrink:0}
.packet{flex:1;min-height:0;background:#1e1e1e;color:#d4d4d4;font-family:Consolas,"Courier New",monospace;font-size:12px;padding:12px;border-radius:4px;overflow-x:auto;white-space:pre-wrap;word-break:break-all;max-height:400px;overflow-y:auto;line-height:1.5;margin:0}
.severity{padding:4px 10px;border-radius:4px;font-size:13px;font-weight:bold}
.critical{background:#f44336;color:#fff}.high{background:#ff9800;color:#fff}
.medium{background:#ffc107;color:#000}.low{background:#4caf50;color:#fff}
.info{background:#2196f3;color:#fff}.unknown{background:#9e9e9e;color:#fff}
</style>
</head>
<body>
<h1>Zack-Vulscan Vulnerability Scan Report</h1>
<div class="summary">
<span>Generated at: ` + time.Now().Format("2006-01-02 15:04:05") + `</span>
<span>Findings: ` + fmt.Sprint(len(vulns)) + `</span>
</div>

<h2>Finding Details</h2>
<table>
<colgroup>
<col style="width:6%">
<col style="width:25%">
<col style="width:32%">
<col style="width:9%">
<col style="width:28%">
</colgroup>
<tr><th>#</th><th>Asset URL</th><th>Finding</th><th>Severity</th><th>Template ID</th></tr>
`)

	for i, v := range vulns {
		seq := i + 1
		f.WriteString(fmt.Sprintf(`<tr class="vuln-row">
	<td class="seq-cell" onclick="toggleDetail(this.parentElement)" title="Click to expand/collapse details"><span class="expand-icon">▶</span>%d</td>
	<td><a href="%s" onclick="event.stopPropagation()">%s</a></td>
	<td>%s</td>
	<td><span class="severity %s">%s</span></td>
	<td>%s</td>
	</tr>
	<tr class="detail-row">
	<td colspan="5">
	`, seq, escapeHTML(v.Asset.URL), escapeHTML(v.Asset.URL),
			escapeHTML(v.TemplateName), escapeHTML(v.Severity), escapeHTML(severityLabel(v.Severity)),
			escapeHTML(v.FileName)))

		reqs := v.RawRequests
		resps := v.RawResponses
		if len(reqs) == 0 {
			reqs = []string{v.RawRequest}
			resps = []string{v.RawResponse}
		}
		for j := range reqs {
			reqLabel := "Request"
			respLabel := "Response"
			if len(reqs) > 1 {
				n := j + 1
				reqLabel = fmt.Sprintf("Request %d", n)
				respLabel = fmt.Sprintf("Response %d", n)
			}
			f.WriteString(fmt.Sprintf(`<div class="detail-wrap"><div class="detail-col"><h4>%s</h4><pre class="packet">%s</pre></div><div class="detail-col"><h4>%s</h4><pre class="packet">%s</pre></div></div>
			`, reqLabel, escapeHTML(reqs[j]), respLabel, escapeHTML(resps[j])))
		}

		f.WriteString(`</td></tr>
	`)
	}

	f.WriteString(`</table>
<script>
function toggleDetail(row) {
	var next = row.nextElementSibling;
	if (next && next.classList.contains("detail-row")) {
		next.classList.toggle("open");
		var icon = row.querySelector(".expand-icon");
		if (icon) {
			icon.textContent = next.classList.contains("open") ? "▼" : "▶";
		}
	}
}
</script>
</body></html>`)
	return nil
}

func severityLabel(severity string) string {
	switch severity {
	case "critical":
		return "Critical"
	case "high":
		return "High"
	case "medium":
		return "Medium"
	case "low":
		return "Low"
	case "info":
		return "Info"
	default:
		return severity
	}
}

func escapeHTML(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, `"`, "&quot;")
	return s
}
