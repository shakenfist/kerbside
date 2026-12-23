//! Bounds on what a client holds before it has been authorized.
//!
//! The concurrency cap used to be taken at accept, which meant an
//! unauthenticated peer could hold one of its permits through the whole
//! client handshake: TLS, the link message, the link reply and the ticket
//! read, up to a minute of it on the timeouts alone. Opening connections and
//! then stalling therefore pinned the pool, and every legitimate client past
//! the cap waited on backpressure behind connections that had proved nothing
//! about themselves.
//!
//! So the pool is now two pools with different admission rules. This module
//! is the first: a bounded number of connections may be in the handshake at
//! once, globally and per source address, and a connection over either bound
//! is closed immediately rather than queued -- a client that is refused
//! learns so at once instead of waiting out a handshake timeout behind
//! someone else's stall. The second is the session cap in `session.rs`,
//! taken once the control plane has authorized the connection, which is what
//! the cap was always meant to count.
//!
//! The per-address bound is the one that does the work: a single remote
//! client can occupy only its own share, so filling the global bound takes
//! as many addresses as the bound divided by that share. It is deliberately
//! generous, because a whole office behind one NAT is an ordinary VDI
//! deployment and shares one address.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::metrics;

/// Why a connection was not admitted to the handshake. The variants are the
/// `reason` label of `kerbside_proxy_preauth_refused_total`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The global bound on connections in the handshake is full.
    Global,
    /// This source address already holds its share of it.
    PerAddress,
}

impl Refusal {
    /// The metric label and log value for this refusal.
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Global => "global",
            Refusal::PerAddress => "per_address",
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
    /// The per-address bound.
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
        let mut per_address = self
            .limiter
            .per_address
            .lock()
            .expect("preauth address map mutex poisoned");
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
        let permit = self
            .global
            .clone()
            .try_acquire_owned()
            .map_err(|_| Refusal::Global)?;

        {
            let mut per_address = self
                .per_address
                .lock()
                .expect("preauth address map mutex poisoned");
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
            limiter
                .per_address
                .lock()
                .expect("map mutex")
                .get(&address(1))
                .is_none(),
            "an address holding nothing must leave no entry behind"
        );
    }

    #[test]
    fn refusals_are_counted_by_reason() {
        // Two global permits and one per address, so the two refusals can be
        // provoked one at a time: the second connection from an address is
        // over its share while a permit is still free, and the one after the
        // last permit goes is over the global bound.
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
