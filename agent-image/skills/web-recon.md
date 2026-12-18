# Web recon / fingerprint / attack-surface
whatweb https://target                          # tech fingerprint
wafw00f https://target                           # detect WAF/CDN
subfinder -d target.com                          # passive subdomain enum
subfinder -d target.com | httpx -sc -title -td   # live subdomains + status/title/tech
curl -sSI https://target                         # security headers review
