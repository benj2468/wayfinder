use bytes::BytesMut;use gotatun_noise::{Tunn,TunnResult,index_table::IndexTable,rate_limiter::RateLimiter};
use gotatun_packet::Packet;use x25519_dalek::*;use std::sync::Arc;
fn t(k:[u8;32],p:[u8;32])->Tunn{let s=StaticSecret::from(k);let own=PublicKey::from(&s);
 Tunn::new(s,PublicKey::from(&StaticSecret::from(p)),None,None,IndexTable::from_os_rng(),Arc::new(RateLimiter::new(&own,100)))}
fn main(){let (a,b)=([7u8;32],[9u8;32]);eprintln!("x25519");let mut a_=t(a,b);let mut b_=t(b,a);
 let m=b"\x88\xb5 a frame that is not IP, SECRET".to_vec();
 eprintln!("init");let i=a_.handle_outgoing_packet(Packet::from_bytes(BytesMut::from(&m[..])),||1500).unwrap();
 eprintln!("resp");let TunnResult::WriteToNetwork(r)=b_.handle_incoming_packet(i) else{panic!()};
 eprintln!("finish");let _=a_.handle_incoming_packet(r);
 let mut n=0;for d in a_.get_queued_packets(||1500){eprintln!("open");if let TunnResult::WriteToTunnel(p)=b_.handle_incoming_packet(d){if p.len()>2{assert!(p.starts_with(&m));n+=1}}}
 for len in [64usize,300,1500]{let mut f=m.clone();f.resize(len,1);let d=a_.handle_outgoing_packet(Packet::from_bytes(BytesMut::from(&f[..])),||1500).unwrap();
 let TunnResult::WriteToTunnel(p)=b_.handle_incoming_packet(d) else{panic!()};assert!(p.starts_with(&f));n+=1}
 println!("ok {n} frames");}
