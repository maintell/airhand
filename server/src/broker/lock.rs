//! broker 的锁：每把锁有一个等级（[`Rank`]），同时拿几把的时候只能从低往高拿。
//!
//! 调试构建（包括所有测试）里每次加锁都会检查：这个线程手里不能已经有等级不低于它的锁，
//! 违反了直接 panic，而不是偶尔死锁。发布构建里没有任何检查，就是普通的 [`std::sync::Mutex`]。

use std::ops::{Deref, DerefMut};
use std::sync::{Mutex, MutexGuard};

/// 锁的等级，从低到高：同时拿几把的时候按这个顺序
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum Rank {
    /// 在线的被控端（设备 ID → 登记）
    Hosts,
    /// 会话：转发通道和数据报
    Sessions,
    /// 等被控端上线的控制端
    Waiters,
    /// 订阅设备在线状态的控制端
    Watchers,
    /// 连接登记（按 conn_id）
    Connections,
    /// 等待管理员审批的连接请求
    Approvals,
    /// 等待管理员审批的动作许可
    Permits,
    /// 每个来源向每台被控端发起会话的计数
    Connects,
    /// 审计批次上报计数
    Audit,
    /// 每个来源有几条连接
    Conns,
}

impl Rank {
    #[cfg(debug_assertions)]
    const ALL: [Rank; 10] = [
        Rank::Hosts,
        Rank::Sessions,
        Rank::Waiters,
        Rank::Watchers,
        Rank::Connections,
        Rank::Approvals,
        Rank::Permits,
        Rank::Connects,
        Rank::Audit,
        Rank::Conns,
    ];
}

#[cfg(debug_assertions)]
mod held {
    use super::Rank;
    use std::cell::Cell;

    thread_local! {
        /// 这个线程手里有哪些等级的锁（第 n 位是 `Rank` 的第 n 个）
        static HELD: Cell<u16> = const { Cell::new(0) };
    }

    /// 要拿 `rank`：手里不能有等级不低于它的锁
    pub(super) fn check(rank: Rank) {
        let held = HELD.get();
        let not_below = held & !((1u16 << rank as u16) - 1);
        if not_below != 0 {
            let holding: Vec<Rank> = Rank::ALL
                .into_iter()
                .filter(|r| held & (1 << *r as u16) != 0)
                .collect();
            panic!(
                "broker lock order violated: taking {rank:?} while holding {holding:?} \
                 (see the order in server/src/broker/lock.rs)"
            );
        }
    }

    pub(super) fn set(rank: Rank, on: bool) {
        let bit = 1u16 << rank as u16;
        HELD.set(if on {
            HELD.get() | bit
        } else {
            HELD.get() & !bit
        });
    }
}

/// 带等级的锁
pub(super) struct Ranked<T> {
    rank: Rank,
    inner: Mutex<T>,
}

impl<T> Ranked<T> {
    pub(super) fn new(rank: Rank, value: T) -> Self {
        Self {
            rank,
            inner: Mutex::new(value),
        }
    }

    pub(super) fn lock(&self) -> Guard<'_, T> {
        #[cfg(debug_assertions)]
        held::check(self.rank);
        let inner = self.inner.lock().expect("a broker lock is poisoned");
        #[cfg(debug_assertions)]
        held::set(self.rank, true);
        Guard {
            inner,
            rank: self.rank,
        }
    }
}

impl<T: Default> Ranked<T> {
    pub(super) fn default_with(rank: Rank) -> Self {
        Self::new(rank, T::default())
    }
}

pub(super) struct Guard<'a, T> {
    inner: MutexGuard<'a, T>,
    #[cfg_attr(not(debug_assertions), allow(dead_code))]
    rank: Rank,
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        held::set(self.rank, false);
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        &mut self.inner
    }
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;

    #[test]
    fn locks_in_order_are_fine() {
        let a = Ranked::new(Rank::Hosts, 1);
        let b = Ranked::new(Rank::Sessions, 2);
        let c = Ranked::new(Rank::Conns, 3);
        {
            let _a = a.lock();
            let _b = b.lock();
            let _c = c.lock();
        }
        let ga = a.lock();
        let gb = b.lock();
        drop(ga);
        drop(gb);
        let _a = a.lock();
        let _c = c.lock();
    }

    #[test]
    #[should_panic(expected = "lock order violated")]
    fn reverse_order_panics() {
        let hosts = Ranked::new(Rank::Hosts, ());
        let pending = Ranked::new(Rank::Sessions, ());
        let _p = pending.lock();
        let _h = hosts.lock();
    }

    #[test]
    #[should_panic(expected = "lock order violated")]
    fn the_same_rank_twice_panics() {
        let a = Ranked::new(Rank::Connects, ());
        let b = Ranked::new(Rank::Connects, ());
        let _a = a.lock();
        let _b = b.lock();
    }

    #[test]
    fn a_panic_releases_the_rank() {
        let hosts = Ranked::new(Rank::Hosts, ());
        let pending = Ranked::new(Rank::Sessions, ());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _p = pending.lock();
            panic!("boom");
        }));
        assert!(r.is_err());
        let _h = hosts.lock();
    }
}
