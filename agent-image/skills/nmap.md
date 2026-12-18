# nmap — host/port/service scanning
nmap <target>                      # basic
nmap -sV <target>                  # service + version
nmap -p- <target>                  # all 65535 ports
nmap -F <target>                   # fast (top 100)
nmap -A <target>                   # OS+version+scripts+traceroute
nmap -sn 192.168.56.0/24           # host discovery (ping sweep)
nmap --script vuln <target>        # NSE vuln scripts
nmap -sU <target>                  # UDP
-oN out.txt | -oX out.xml | -oG grep.txt   # output
# -sS (SYN) and -O (OS) need root/raw sockets; without root nmap uses -sT connect scan.
