# netcat (nc)
nc -lvnp 4444                 # listen
nc <host> <port>              # connect
nc -zv <host> 20-25           # port check range
nc -lvnp 4444 > out           # receive file (sender: nc <host> 4444 < file)
