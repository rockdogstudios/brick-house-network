#[test_only]
module brickhouse_identity::identity_tests;

use brickhouse_identity::identity::{Self, BrickhouseIdentity};
use sui::test_scenario::{Self, Scenario, TransactionEffects};

const BROKER: address = @0x10;
const PRIMARY: address = @0x20;
const BACKUP: address = @0x30;
const NEW_DEVICE: address = @0x40;

fun created(): (Scenario, ID) {
    let mut scenario = test_scenario::begin(PRIMARY);
    let id = identity::create(scenario.ctx());
    let effects = scenario.next_tx(PRIMARY);
    assert!(effects.created() == vector[id]);
    let identity = scenario.take_shared_by_id<BrickhouseIdentity>(id);
    assert!(identity.controller() == PRIMARY && identity.successor().is_none());
    test_scenario::return_shared(identity);
    scenario.next_tx(PRIMARY);
    (scenario, id)
}

fun designate(scenario: &mut Scenario, id: ID, next: Option<address>) {
    let mut identity = scenario.take_shared_by_id<BrickhouseIdentity>(id);
    identity.set_successor(next, scenario.ctx());
    test_scenario::return_shared(identity);
}

fun accept(scenario: &mut Scenario, id: ID) {
    let mut identity = scenario.take_shared_by_id<BrickhouseIdentity>(id);
    identity.accept_control(scenario.ctx());
    assert!(object::id(&identity) == id);
    assert!(identity.controller() == scenario.sender() && identity.successor().is_none());
    test_scenario::return_shared(identity);
}

fun assert_in_place(effects: TransactionEffects, id: ID) {
    assert!(effects.created().is_empty() && effects.deleted().is_empty());
    assert!(effects.written().contains(&id));
}

#[test]
fun recovery_then_planned_device_change_preserves_original_id() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(BACKUP));
    // The primary device is now unavailable. Only the preauthorized backup signs recovery.
    assert_in_place(scenario.next_tx(BACKUP), id);
    accept(&mut scenario, id);
    assert_in_place(scenario.next_tx(BACKUP), id);
    designate(&mut scenario, id, option::some(NEW_DEVICE));
    assert_in_place(scenario.next_tx(NEW_DEVICE), id);
    accept(&mut scenario, id);
    assert_in_place(scenario.next_tx(BROKER), id);
    let identity = scenario.take_shared_by_id<BrickhouseIdentity>(id);
    assert!(identity.controller() == NEW_DEVICE && identity.successor().is_none());
    test_scenario::return_shared(identity);
    scenario.end();
}

#[test, expected_failure(abort_code = identity::EControllerOnly)]
fun broker_cannot_nominate() {
    let (mut scenario, id) = created();
    scenario.next_tx(BROKER);
    designate(&mut scenario, id, option::some(BROKER));
    scenario.end();
}

#[test, expected_failure(abort_code = identity::ESuccessorOnly)]
fun broker_cannot_accept_for_another_wallet() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(BACKUP));
    scenario.next_tx(BROKER);
    accept(&mut scenario, id);
    scenario.end();
}

#[test, expected_failure(abort_code = identity::ESuccessorOnly)]
fun cancelled_nominee_cannot_accept() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(BACKUP));
    scenario.next_tx(PRIMARY);
    designate(&mut scenario, id, option::none());
    scenario.next_tx(BACKUP);
    accept(&mut scenario, id);
    scenario.end();
}

#[test, expected_failure(abort_code = identity::ESuccessorOnly)]
fun superseded_nominee_cannot_accept() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(BACKUP));
    scenario.next_tx(PRIMARY);
    designate(&mut scenario, id, option::some(NEW_DEVICE));
    scenario.next_tx(BACKUP);
    accept(&mut scenario, id);
    scenario.end();
}

#[test, expected_failure(abort_code = identity::EControllerOnly)]
fun former_controller_cannot_rebind() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(BACKUP));
    scenario.next_tx(BACKUP);
    accept(&mut scenario, id);
    scenario.next_tx(PRIMARY);
    designate(&mut scenario, id, option::some(PRIMARY));
    scenario.end();
}

#[test, expected_failure(abort_code = identity::ESuccessorOnly)]
fun unset_recovery_cannot_be_claimed() {
    let (mut scenario, id) = created();
    scenario.next_tx(BACKUP);
    accept(&mut scenario, id);
    scenario.end();
}

#[test, expected_failure(abort_code = identity::EInvalidAddress)]
fun zero_address_cannot_be_nominated() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(@0x0));
    scenario.end();
}

#[test, expected_failure(abort_code = identity::EInvalidAddress)]
fun controller_cannot_name_itself_as_backup() {
    let (mut scenario, id) = created();
    designate(&mut scenario, id, option::some(PRIMARY));
    scenario.end();
}
