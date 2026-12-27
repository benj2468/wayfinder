import socket,sys,time
if sys.argv[1]=='s':
    s=socket.create_server(('',5001),family=(socket.AF_INET6 if socket.has_ipv6 and len(sys.argv)<9 and __import__('os').path.exists('/proc/net/if_inet6') else socket.AF_INET),dualstack_ipv6=__import__('os').path.exists('/proc/net/if_inet6')); c,_=s.accept(); n=0; t=None
    while True:
        d=c.recv(1<<17)
        if not d: break
        t=t or time.time(); n+=len(d)
    e=time.time()-t; print(f"{n/1e6:.1f} MB in {e:.2f}s = {n*8/e/1e6:.0f} Mbit/s")
else:
    c=socket.create_connection((sys.argv[2],5001)); b=(b'SECRET12'*8192); e=time.time()+float(sys.argv[3])
    while time.time()<e: c.sendall(b)
    c.close()
