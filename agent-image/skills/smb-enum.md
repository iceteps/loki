# SMB / Windows shares (internal/lab)
enum4linux -a <target>
smbclient -L //<target> -N
smbclient //<target>/<share> -N
nmap --script "smb-enum*,smb-vuln*" -p445 <target>
