# Lab recon methodology
1. Hosts:    nmap -sn <subnet>
2. Ports:    nmap -sV -p- <host>   (nmap -F first for speed)
3. Per service:
   - http(80/443): nikto -h ; dir brute ; params -> sqlmap
   - ssh/ftp/rdp: hydra with a SMALL authorized wordlist
   - smb(445): nmap --script "smb-enum*,smb-vuln*"
4. Save raw output + notes under /workspace/<target>/.
5. Verify every finding by re-running the tool. Never report from memory.
