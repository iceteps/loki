# Content / directory / param discovery
ffuf -u https://target/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc 200,301,302,401
ffuf -u "https://target/?FUZZ=1" -w params.txt          # param names
gobuster dir -u https://target -w /usr/share/wordlists/dirb/common.txt
gobuster dns -d target.com -w subdomains.txt
dirsearch -u https://target
# Wordlists: /usr/share/wordlists (rockyou), /usr/share/dirb/wordlists, /usr/share/wfuzz
