//! Bounds on what a client holds before it has been authorized.
//!
//! A bounded number of connections may be in the handshake at once, globally
//! and per source address, and a connection over either bound is closed
//! immediately rather than queued: a refused client learns so at once instead
//! of waiting out a handshake timeout behind someone else's stall. Admission
//! is taken once TLS has been accepted, so a stall inside the TLS handshake
//! is bounded only by the accept timeout, not by this module. The session cap
//! in `session.rs`, which queues, is taken once the control plane has
//! authorized the connection.
//!
//! The per-address bound is what stops one remote client pinning the global
//! bound. IPv6 peers are keyed on their /64, since a single host
//! routinely controls the whole of one. The bound is blind to real clients
//! when a TCP-mode load balancer or NAT fronts the proxy, as every peer then
//! shares one address; `--preauth-per-address` raises or disables it for
//! those deployments.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::metrics;

/// The key a source address is counted under: the address itself for IPv4,
/// its /64 for IPv6.
fn bucket(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V4(_) => address,
        // An IPv4 peer on a dual-stack listener arrives as ::ffff:a.b.c.d,
        // which a /64 mask would collapse into a single bucket.
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(Ipv6Addr::from(u128::from(v6) & (u128::MAX << 64))),
        },
    }
}

/// Lock the address map, continuing with its counts if a panic elsewhere
/// poisoned it: they are plain integers and stay valid, and a `Drop` that
/// panicked here would abort the process.
fn lock_map(map: &Mutex<HashMap<IpAddr, usize>>) -> MutexGuard<'_, HashMap<IpAddr, usize>> {
    map.lock().unwrap_or_else(|e| e.into_inner())
}

/// Why a connection was not admitted to the handshake. The variants are the
/// `reason` label of `kerbside_proxy_preauth_refused_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The global bound on connections in the handshake is full.
    Global,
    /// This source address already holds its share of it.
    PerAddress,
    /// An authorized connection waited out the handshake timeout for a
    /// session-cap permit. Unlike the other two, taken after authorization,
    /// and never returned by the limiter: `session.rs` counts it.
    SessionCap,
}

impl Refusal {
    /// The metric label and log value for this refusal.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Global => "global",
            Refusal::PerAddress => "per_address",
            Refusal::SessionCap => "session_cap",
        }
    }
}

/// Admission control for connections that have not yet been authorized.
pub struct PreauthLimiter {
    /// The global bound. A semaphore rather than a counter so the permit's
    /// lifetime is the connection's, with no path that forgets to release it.
    global: Arc<Semaphore>,
    /// How many connections each source address currently holds. An address
    /// is removed when its last connection goes, so the map is the size of
    /// the live client set rather than of everything that has ever dialled.
    per_address: Mutex<HashMap<IpAddr, usize>>,
    /// The per-address bound; `usize::MAX` disables it.
    max_per_address: usize,
}

/// One admitted connection's place in both bounds, released on drop so that
/// every exit path from the handshake -- a refusal, a timeout, an error, or
/// authorization -- gives it back.
pub struct PreauthGuard {
    limiter: Arc<PreauthLimiter>,
    address: IpAddr,
    _permit: OwnedSemaphorePermit,
}

impl Drop for PreauthGuard {
    fn drop(&mut self) {
        let mut per_address = lock_map(&self.limiter.per_address);
        if let Some(held) = per_address.get_mut(&self.address) {
            *held -= 1;
            if *held == 0 {
                per_address.remove(&self.address);
            }
        }
    }
}

impl PreauthLimiter {
    /// Build a limiter bounding the handshake to `max_total` connections at
    /// once, of which any one source address may hold `max_per_address`.
    pub fn new(max_total: usize, max_per_address: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(max_total)),
            per_address: Mutex::new(HashMap::new()),
            max_per_address,
        })
    }

    /// Admit one connection from `address`, or say why not.
    ///
    /// Never waits: both bounds are checked with a try, because a connection
    /// that cannot be admitted is closed rather than held. The address bound
    /// is checked while holding a global permit, and the permit is handed
    /// back by the guard's drop if the address is over its share.
    pub fn try_admit(self: &Arc<Self>, address: IpAddr) -> Result<PreauthGuard, Refusal> {
        let address = bucket(address);
        let permit = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Global)?;

        {
            let mut per_address = lock_map(&self.per_address);
            // Read before writing, so a refused connection leaves no entry
            // for an address that holds nothing.
            let held = per_address.get(&address).copied().unwrap_or(0);
            if held >= self.max_per_address {
                return Err(Refusal::PerAddress);
            }
            per_address.insert(address, held + 1);
        }

        Ok(PreauthGuard {
            limiter: self.clone(),
            address,
            _permit: permit,
        })
    }

    /// Addresses currently holding any handshake slot, for tests.
    #[cfg(test)]
    pub fn live_addresses(&self) -> usize {
        lock_map(&self.per_address).len()
    }

    /// Admit one connection from `address`, counting a refusal by reason.
    ///
    /// The counter is the whole point of refusing rather than queueing: a
    /// deployment that has started turning clients away at either bound can
    /// see that it has, which backpressure never showed.
    pub fn admit(self: &Arc<Self>, address: IpAddr) -> Result<PreauthGuard, Refusal> {
        self.try_admit(address).inspect_err(|refusal| {
            metrics::inc_preauth_refused(refusal.as_str());
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn address(last: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, last])
    }

    #[test]
    fn ipv4_mapped_peers_are_bucketed_by_their_ipv4_address() {
        let a: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        let b: IpAddr = "::ffff:10.0.0.2".parse().unwrap();
        assert_ne!(bucket(a), bucket(b));
        assert_eq!(bucket(a), address(1));
    }

    #[test]
    fn one_address_cannot_take_more_than_its_share() {
        let limiter = PreauthLimiter::new(10, 2);
        let first = limiter.try_admit(address(1)).expect("first is admitted");
        let _second = limiter.try_admit(address(1)).expect("second is admitted");

        assert!(
            matches!(limiter.try_admit(address(1)), Err(Refusal::PerAddress)),
            "a third connection from one address is over its share"
        );
        // The bound is per address, not global: another client is unaffected
        // by the first one's stalling, which is the point of having it.
        let _other = limiter
            .try_admit(address(2))
            .expect("another address is unaffected");

        // A finished handshake returns the slot, so an address that behaves
        // is not permanently penalised for having been busy.
        drop(first);
        limiter
            .try_admit(address(1))
            .expect("a released slot is reusable");
    }

    #[test]
    fn an_ipv6_client_is_counted_by_its_64_not_its_address() {
        let limiter = PreauthLimiter::new(10, 1);
        let in_prefix = |low: u16| -> IpAddr { format!("2001:db8:1:2::{low:x}").parse().unwrap() };
        let _first = limiter.try_admit(in_prefix(1)).expect("first is admitted");

        assert!(
            matches!(limiter.try_admit(in_prefix(2)), Err(Refusal::PerAddress)),
            "another address in the same /64 shares the first one's bound"
        );
        let elsewhere: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        limiter
            .try_admit(elsewhere)
            .expect("a different /64 is unaffected");
    }

    #[test]
    fn a_poisoned_map_keeps_counting() {
        let limiter = PreauthLimiter::new(10, 1);
        let held = limiter.try_admit(address(1)).expect("admitted");
        let poisoner = limiter.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.per_address.lock().unwrap();
            panic!("poison the map");
        })
        .join();

        drop(held);
        limiter
            .try_admit(address(1))
            .expect("a poisoned map must still release and admit");
    }

    #[test]
    fn the_global_bound_holds_whatever_the_addresses() {
        let limiter = PreauthLimiter::new(2, 100);
        let first = limiter.try_admit(address(1)).expect("first is admitted");
        let _second = limiter.try_admit(address(2)).expect("second is admitted");

        assert!(
            matches!(limiter.try_admit(address(3)), Err(Refusal::Global)),
            "the global bound must hold even for an address with no history"
        );

        drop(first);
        limiter
            .try_admit(address(3))
            .expect("a released global permit is reusable");
    }

    #[test]
    fn a_refused_address_does_not_hold_a_global_permit() {
        // The global permit is taken first, so a refusal on the address
        // bound must give it back or the global bound leaks one per refusal.
        let limiter = PreauthLimiter::new(2, 1);
        let _first = limiter.try_admit(address(1)).expect("first is admitted");
        for _ in 0..10 {
            assert!(matches!(
                limiter.try_admit(address(1)),
                Err(Refusal::PerAddress)
            ));
        }

        limiter
            .try_admit(address(2))
            .expect("the second global permit must still be free");
    }

    #[test]
    fn an_address_with_nothing_live_is_forgotten() {
        // Otherwise the map grows by one entry per address that has ever
        // connected, which on a public listener is unbounded.
        let limiter = PreauthLimiter::new(10, 1);
        let admitted = limiter.try_admit(address(1)).expect("admitted");
        assert!(matches!(
            limiter.try_admit(address(1)),
            Err(Refusal::PerAddress)
        ));
        drop(admitted);

        assert!(
            lock_map(&limiter.per_address).get(&address(1)).is_none(),
            "an address holding nothing must leave no entry behind"
        );
    }

    #[test]
    fn refusals_are_counted_by_reason() {
        // Two global permits and one per address, so the two refusals can be
        // provoked one at a time: the second connection from an address is
        // over its share while a permit is still free, and the one after the
        // last permit goes is over the global bound.
        let _serialised = metrics::PREAUTH_METRICS.blocking_lock();
        let limiter = PreauthLimiter::new(2, 1);
        let global_before = metrics::preauth_refused("global");
        let address_before = metrics::preauth_refused("per_address");

        let _first = limiter.admit(address(1)).expect("first is admitted");
        assert!(matches!(
            limiter.admit(address(1)),
            Err(Refusal::PerAddress)
        ));
        let _second = limiter.admit(address(2)).expect("second is admitted");
        assert!(matches!(limiter.admit(address(3)), Err(Refusal::Global)));

        assert_eq!(metrics::preauth_refused("per_address"), address_before + 1);
        assert_eq!(metrics::preauth_refused("global"), global_before + 1);
    }
}
