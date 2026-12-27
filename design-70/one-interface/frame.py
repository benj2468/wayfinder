import socket,sys,time
m,dev=sys.argv[1:3]; s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(0x9999)); s.bind((dev,0x9999))
if m=='r':
    s.settimeout(3)
    try: print("got non-IP frame:",s.recv(2000)[14:40])
    except Exception as e: print("none",e)
else:
    d=bytes.fromhex(sys.argv[3].replace(':','')); s.send(d+s.getsockname()[4]+b'\x99\x99'+b'SECRET-NOT-IP'*3)
