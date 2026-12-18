# nikto — web server misconfig/vuln scan
nikto -h http://target
nikto -h https://target -ssl
nikto -h target -p 8080
nikto -h target -o report.html -Format htm
