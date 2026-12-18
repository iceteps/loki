# hydra — online login brute force (authorized targets only)
hydra -l <user> -P <wordlist> ssh://<target>
hydra -L users.txt -P pass.txt ftp://<target>
hydra -l admin -P pass.txt <target> http-post-form "/login:user=^USER^&pass=^PASS^:F=incorrect"
# -l user | -L userlist | -p pass | -P passlist | -s port | -t tasks | -f stop-on-hit | -V verbose
