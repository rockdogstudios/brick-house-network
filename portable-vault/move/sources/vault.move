module brickhouse_vault::vault;

use brickhouse_identity::identity::BrickhouseIdentity;

const EWrongIdentity: u64 = 0;
const EControllerOnly: u64 = 1;

// The Seal ID contains the identity object's canonical 32 bytes followed by a random revision.
entry fun seal_approve(id: vector<u8>, identity: &BrickhouseIdentity, ctx: &TxContext) {
    assert!(id.length() == 64, EWrongIdentity);
    let expected = object::id(identity).to_bytes();
    let mut i = 0;
    while (i < 32) {
        assert!(id[i] == expected[i], EWrongIdentity);
        i = i + 1;
    };
    assert!(ctx.sender() == identity.controller(), EControllerOnly);
}

#[test_only]
public(package) fun check(id: vector<u8>, identity: &BrickhouseIdentity, ctx: &TxContext) {
    seal_approve(id, identity, ctx);
}
