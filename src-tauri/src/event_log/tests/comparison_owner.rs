use super::{
    acquire_channel_query, comparison_page_epoch, handle_query_page_load,
    register_comparison_query, release_query_cancel,
};
use crate::state::app_state::EventLogQueryRegistry;
use std::sync::{atomic::Ordering, Arc};
use tauri::webview::PageLoadEvent::{Finished, Started};

#[test]
fn main_navigation_retires_active_and_idle_comparisons_only() {
    let mut registry = EventLogQueryRegistry::default();
    handle_query_page_load(&mut registry, "main", Started);
    handle_query_page_load(&mut registry, "main", Finished);
    let epoch = comparison_page_epoch(&registry).unwrap();
    let active = "event-log-compare-active";
    let idle = "event-log-compare-idle";
    let ordinary = "event-log-7";
    for id in [active, idle] {
        register_comparison_query(&mut registry, id.into(), epoch).unwrap();
    }
    let worker = acquire_channel_query(&mut registry, active, true).unwrap();
    let sibling = acquire_channel_query(&mut registry, ordinary, false).unwrap();
    acquire_channel_query(&mut registry, idle, true).unwrap();
    assert!(!release_query_cancel(&mut registry.requests, idle));

    handle_query_page_load(&mut registry, "other", Started);
    handle_query_page_load(&mut registry, "main", Finished);
    assert_eq!(comparison_page_epoch(&registry).unwrap(), epoch);
    assert!(registry.requests.contains_key(idle));
    assert!(!worker.flag.load(Ordering::Relaxed));

    handle_query_page_load(&mut registry, "main", Started);
    assert!(comparison_page_epoch(&registry).is_err());
    assert!(!registry.requests.contains_key(idle));
    assert!(Arc::ptr_eq(&registry.requests[active], &worker));
    assert!(worker.flag.load(Ordering::Relaxed));
    assert!(!worker.registered.load(Ordering::Relaxed));
    assert!(acquire_channel_query(&mut registry, active, true).is_err());
    assert_eq!(worker.in_flight.load(Ordering::Relaxed), 1);

    handle_query_page_load(&mut registry, "main", Finished);
    assert!(acquire_channel_query(&mut registry, idle, true).is_err());
    assert!(acquire_channel_query(&mut registry, active, true).is_err());
    assert!(release_query_cancel(&mut registry.requests, active));
    assert!(acquire_channel_query(&mut registry, active, true).is_err());
    assert!(acquire_channel_query(&mut registry, active, false).is_err());
    assert!(acquire_channel_query(&mut registry, ordinary, true).is_err());
    assert_eq!(registry.requests.len(), 1);
    assert!(Arc::ptr_eq(&registry.requests[ordinary], &sibling));
    assert!(!sibling.flag.load(Ordering::Relaxed));
    assert_eq!(sibling.in_flight.load(Ordering::Relaxed), 1);
    assert!(release_query_cancel(&mut registry.requests, ordinary));
    assert!(registry.requests.is_empty());
}

#[test]
fn late_registration_cannot_claim_the_next_main_document() {
    let mut registry = EventLogQueryRegistry::default();
    handle_query_page_load(&mut registry, "main", Started);
    handle_query_page_load(&mut registry, "main", Finished);
    let old = comparison_page_epoch(&registry).unwrap();
    let stale = "event-log-compare-stale";
    handle_query_page_load(&mut registry, "main", Started);
    assert!(register_comparison_query(&mut registry, stale.into(), old).is_err());
    handle_query_page_load(&mut registry, "other", Finished);
    assert!(comparison_page_epoch(&registry).is_err());
    handle_query_page_load(&mut registry, "main", Finished);
    let current = comparison_page_epoch(&registry).unwrap();
    assert_ne!(current, old);
    assert!(register_comparison_query(&mut registry, stale.into(), old).is_err());
    assert!(acquire_channel_query(&mut registry, stale, true).is_err());
    assert!(registry.requests.is_empty());

    let fresh = "event-log-compare-fresh";
    register_comparison_query(&mut registry, fresh.into(), current).unwrap();
    let worker = acquire_channel_query(&mut registry, fresh, true).unwrap();
    assert!(!worker.flag.load(Ordering::Relaxed));
}
