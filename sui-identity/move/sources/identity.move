module brickhouse_identity::identity;

const EControllerOnly: u64 = 0;
const ESuccessorOnly: u64 = 1;
const EInvalidAddress: u64 = 2;

/// Shared so a preauthorized wallet can recover control without the lost wallet's signature.
public struct BrickhouseIdentity has key {
    id: UID,
    controller: address,
    successor: Option<address>,
}

/// Creation grants control to the transaction signer. App membership is separate.
public fun create(ctx: &mut TxContext): ID {
    let identity = BrickhouseIdentity {
        id: object::new(ctx),
        controller: ctx.sender(),
        successor: option::none(),
    };
    let id = object::id(&identity);
    transfer::share_object(identity);
    id
}

public fun controller(identity: &BrickhouseIdentity): address { identity.controller }
public fun successor(identity: &BrickhouseIdentity): Option<address> { identity.successor }

/// Some designates the only wallet eligible to take control. None revokes that designation.
public fun set_successor(identity: &mut BrickhouseIdentity, next: Option<address>, ctx: &TxContext) {
    assert!(ctx.sender() == identity.controller, EControllerOnly);
    if (next.is_some()) {
        let candidate = *next.borrow();
        assert!(candidate != @0x0 && candidate != identity.controller, EInvalidAddress);
    };
    identity.successor = next;
}

/// Acceptance is always signed by the designated wallet and consumes its authority once.
public fun accept_control(identity: &mut BrickhouseIdentity, ctx: &TxContext) {
    let next = ctx.sender();
    assert!(identity.successor == option::some(next), ESuccessorOnly);
    identity.controller = next;
    identity.successor = option::none();
}
