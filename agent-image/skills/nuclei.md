# nuclei — template-based vuln/misconfig scanner (fast, low-noise, non-destructive)
nuclei -u https://target
nuclei -u https://target -severity medium,high,critical
nuclei -u https://target -t http/cves/
nuclei -l urls.txt
nuclei -update-templates          # first run pulls templates (needs network)
# Best first pass on a web app.
