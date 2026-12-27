import re
def ed(p,a,b):
    s=open(p).read(); assert s.count(a)==1,(p,a); open(p,'w').write(s.replace(a,b))
ed('libs/wayfinder-py/src/driver.rs','''        Self {
            inner: Driver::new(mac.0, &trickle, &features, &names),
''','''        let mut inner = Driver::new(mac.0, &trickle, &features, &names);
        for (i, n) in names.iter().enumerate() {
            if n.starts_with("ble") {
                inner.set_fan_out(i, Some(wayfinder::link::FanOut::broadcast(270)));
            }
        }
        let e = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u8>().ok()).unwrap_or(0);
        let groups: Vec<_> = (0..e("GROUPS")).map(|n| wayfinder::interfaces::frame::Mac([1, 0, 0x5e, 0, mac.0.0[5], n])).collect();
        inner.router_mut().set_local_mcast_groups(Duration::ZERO, &groups);
        inner.router_mut().set_lazy_cert_distribution(e("LAZYC") == 1);
        Self {
            inner,
''')
ed('libs/wayfinder-py/src/driver.rs','''    /// The number of mesh interfaces this driver was constructed with.
''','''    /// Frames refused as over the link's cap, since last asked.
    #[staticmethod]
    fn over_cap() -> usize {
        wayfinder_tick_driver::OVER.swap(0, core::sync::atomic::Ordering::Relaxed)
    }

    /// The number of mesh interfaces this driver was constructed with.
''')
ed('libs/wayfinder-tick-driver/src/lib.rs','''        let mut wire = Vec::with_capacity(dst.as_bytes()''','''        if let Some(Some(f)) = self.fan_out.get(idx)
            && payload.len() + 14 > f.max_frame_len
        {
            OVER.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            return;
        }
        let mut wire = Vec::with_capacity(dst.as_bytes()''')
ed('libs/wayfinder-tick-driver/src/lib.rs','#[cfg(test)]\nmod tests {','''/// Test only.
pub static OVER: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

#[cfg(test)]
mod tests {''')
import os
k=os.environ.get('KEYS')
if k:
    s=open('libs/wayfinder/src/auth/mod.rs').read(); s,n=re.subn(r'^pub const MAX_NEIGHBOR_KEYS: usize = 64;',f'pub const MAX_NEIGHBOR_KEYS: usize = {k};',s,flags=re.M); assert n==1; open('libs/wayfinder/src/auth/mod.rs','w').write(s)
    s=open('libs/wayfinder/src/lib.rs').read(); assert 'neighbor_keys: 64,' in s; open('libs/wayfinder/src/lib.rs','w').write(s.replace('neighbor_keys: 64,',f'neighbor_keys: {k},',1))
