# John the Ripper — offline password cracking
unshadow /etc/passwd /etc/shadow > hashes.txt
john --wordlist=/usr/share/wordlists/rockyou.txt hashes.txt
john --show hashes.txt
john --list=formats ; john --format=<fmt> hashes.txt
zip2john file.zip > h.txt ; john h.txt
