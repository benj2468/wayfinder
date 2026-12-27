import re
P='libs/batman/src/engine.rs'
def ed(p,a,b,n=1):
    s=open(p).read(); assert s.count(a)==n,(p,a,s.count(a)); open(p,'w').write(s.replace(a,b))
ed('libs/batman/src/lib.rs','\nmod engine;','''
extern crate std;
/// proto
pub fn rule() -> u32 { static R: std::sync::OnceLock<u32> = std::sync::OnceLock::new(); *R.get_or_init(|| std::env::var("LOOPRULE").ok().and_then(|v| v.parse().ok()).unwrap_or(0)) }
/// proto: repeats seen
pub static REPEATS: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
/// proto: relayed unicasts
pub static RELAYED: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
mod engine;''')
s=open('libs/batman/src/lib.rs').read()
i=s.index('pub struct NeighborStats'); j=s.index('\n}\n',i)
s=s[:j]+'\n    /// proto\n    pub looped: bool,'+s[j:]
open('libs/batman/src/lib.rs','w').write(s)
s=open(P).read()
s,n=re.subn(r'(let newcomer = NeighborStats \{\n)',r'\1                    looped: false,\n',s); assert n==1
a='                if incoming_seqno > path.last_seqno {\n'; assert s.count(a)==1
s=s.replace(a,a+'                    path.looped = false;\n')
a='''            Some(p.neighbor_ident) == current
                && !self.keepalive_missed'''; assert s.count(a)==1
s=s.replace(a,'''            Some(p.neighbor_ident) == current
                && !p.looped
                && !self.keepalive_missed''')
a='    ) -> (bool, bool, u8, u8) {'; assert s.count(a)==1
s=s.replace(a,'    ) -> (bool, bool, bool, u8, u8) {')
a='''            !self.keepalive_missed(now, path.neighbor_ident),
            !Self::path_late'''; assert s.count(a)==1
s=s.replace(a,'''            !self.keepalive_missed(now, path.neighbor_ident),
            !path.looped,
            !Self::path_late''')
a='''        if let Some(next) = self.relay_next_hop(now, dst, frame.src) {
            // Re-write'''; assert s.count(a)==1
s=s.replace(a,'''        crate::RELAYED.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        let rule = crate::rule();
        if rule > 0 {
            let body = &frame.payload[3..];
            let mut h = 0x811c9dc5u32;
            for b in body { h = (h ^ u32::from(*b)).wrapping_mul(0x01000193); }
            if let Some(e) = self.seen.iter_mut().find(|e| e.0 == h) {
                let again = unicast_hdr.ttl < e.1;
                e.1 = unicast_hdr.ttl;
                let via = e.2;
                if again {
                    crate::REPEATS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                    if rule == 2 || rule == 3 {
                        if let Some(r) = self.originator_table.get_mut(&dst) {
                            for p in r.paths.iter_mut().filter(|p| p.neighbor_ident == via) { p.looped = true; }
                        }
                        self.refresh_selection(now, dst);
                    }
                    if rule <= 2 { trace_drop("loop"); return RoutingAction::Consumed; }
                }
            }
        }
        if let Some(next) = self.relay_next_hop(now, dst, frame.src) {
            if rule > 0 {
                let mut h = 0x811c9dc5u32;
                for b in &frame.payload[3..] { h = (h ^ u32::from(*b)).wrapping_mul(0x01000193); }
                if let Some(e) = self.seen.iter_mut().find(|e| e.0 == h) { e.2 = next; }
                else { self.seen[self.seen_at] = (h, unicast_hdr.ttl, next); self.seen_at = (self.seen_at + 1) % 16; }
            }
            // Re-write''')
open(P,'w').write(s)
L='libs/batman/src/lib.rs'
ed(L,'            path_displacements: 0,','            path_displacements: 0,\n            seen: [(0, 0, Mac([0; 6])); 16],\n            seen_at: 0,')
ed(L,'    pub(crate) path_displacements: u32,','    pub(crate) path_displacements: u32,\n    pub(crate) seen: [(u32, u8, Mac); 16],\n    pub(crate) seen_at: usize,')
ed('libs/wayfinder-py/Cargo.toml','wayfinder = { path = "../wayfinder" }','wayfinder = { path = "../wayfinder" }\nbatman = { path = "../batman" }')
ed('libs/wayfinder-py/src/driver.rs','''    /// The number of mesh interfaces this driver was constructed with.
''','''    /// proto
    #[staticmethod]
    fn loop_counts() -> (usize, usize) {
        use core::sync::atomic::Ordering::Relaxed;
        (batman::REPEATS.load(Relaxed), batman::RELAYED.load(Relaxed))
    }

    /// The number of mesh interfaces this driver was constructed with.
''')
ed('libs/wayfinder-py/src/state.rs','''            interval_estimate_ms,
        } = stats;''','''            interval_estimate_ms,
            looped: _,
        } = stats;''')
