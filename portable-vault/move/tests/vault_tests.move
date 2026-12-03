#[test_only]
module brickhouse_vault::vault_tests;

use brickhouse_identity::identity::{Self, BrickhouseIdentity};
use brickhouse_vault::vault;
use sui::test_scenario::{Self, Scenario};

fun fixture(): (Scenario, ID, vector<u8>) {
    let mut s = test_scenario::begin(@0x20);
    let id = identity::create(s.ctx());
    s.next_tx(@0x20);
    let mut key = id.to_bytes();
    key.append(b"0123456789abcdef0123456789abcdef");
    (s, id, key)
}

#[test]
fun controller_then_accepted_successor_can_unlock() {
    let (mut s, id, key) = fixture();
    let mut identity = s.take_shared_by_id<BrickhouseIdentity>(id);
    vault::check(key, &identity, s.ctx());
    identity.set_successor(option::some(@0x30), s.ctx());
    test_scenario::return_shared(identity);
    s.next_tx(@0x30);
    let mut identity = s.take_shared_by_id<BrickhouseIdentity>(id);
    identity.accept_control(s.ctx());
    vault::check(key, &identity, s.ctx());
    test_scenario::return_shared(identity);
    s.end();
}

#[test, expected_failure(abort_code = vault::EControllerOnly)]
fun nomination_alone_does_not_unlock() {
    let (mut s, id, key) = fixture();
    let mut identity = s.take_shared_by_id<BrickhouseIdentity>(id);
    identity.set_successor(option::some(@0x30), s.ctx());
    test_scenario::return_shared(identity);
    s.next_tx(@0x30);
    let identity = s.take_shared_by_id<BrickhouseIdentity>(id);
    vault::check(key, &identity, s.ctx());
    test_scenario::return_shared(identity);
    s.end();
}

#[test, expected_failure(abort_code = vault::EWrongIdentity)]
fun approval_is_bound_to_exact_object() {
    let (mut s, id, mut key) = fixture();
    let changed = key[0] ^ 1;
    *key.borrow_mut(0) = changed;
    let identity = s.take_shared_by_id<BrickhouseIdentity>(id);
    vault::check(key, &identity, s.ctx());
    test_scenario::return_shared(identity);
    s.end();
}
