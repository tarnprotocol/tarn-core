// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import {IERC20Minimal, IC2CEscrow, OrderOutcome, OrderStatus} from "../interfaces/IC2CProtocol.sol";
import {CryptoLib} from "../libraries/CryptoLib.sol";

/// @title AsyncStakeVault (V2.8.1 Code-Freeze)
/// @notice Layer 3 external async staking vault: read-only escrow hook with orderId + txNullifier anti-double-claim (P-04, P-10)
contract AsyncStakeVault {
    error Unauthorized();
    error InvalidAmount();
    error InvalidAddress();
    error BondAlreadyExists();
    error BondNotFound();
    error OrderAlreadyClaimed(bytes32 orderId);
    error TxNullifierAlreadyClaimed(bytes32 txNullifier);
    error OrderNotFinalized();
    error ObservationWindowExpired();
    error ObservationWindowActive(uint64 unlockAt);
    error NotSlashable();
    error BondBelowMinimumUsd(uint256 providedUsd6, uint256 minUsd6);
    error TransferFailed();

    struct OrderBond {
        address staker;
        address beneficiary;
        address bondToken;
        uint8 bondDecimals;
        uint256 bondAmount;
        uint64 observationWindow;
        bool active;
    }

    IC2CEscrow public immutable escrow;

    // P-10: On-chain dual anti-replay locks preventing multi-pool double claims
    mapping(bytes32 => bool) public claimedOrderNullifier;
    mapping(bytes32 => bool) public claimedTxNullifier;

    mapping(bytes32 => OrderBond) public orderBonds;
    mapping(address => mapping(address => uint256)) public claimable;

    event BondLocked(
        bytes32 indexed orderId,
        address indexed staker,
        address indexed beneficiary,
        address bondToken,
        uint256 bondAmount,
        uint64 observationWindow
    );
    event BondSlashed(
        bytes32 indexed orderId,
        bytes32 indexed txNullifier,
        address indexed beneficiary,
        uint256 amount
    );
    event BondReleased(bytes32 indexed orderId, address indexed staker, uint256 amount);
    event VaultWithdrawn(address indexed account, address indexed to, address indexed token, uint256 amount);

    constructor(address _escrow) {
        if (_escrow == address(0)) revert InvalidAddress();
        escrow = IC2CEscrow(_escrow);
    }

    /// @notice Lock async order bond with cross-decimal USD equivalence validation (P-04 / N-05)
    function lockOrderBond(
        bytes32 orderId,
        address beneficiary,
        address bondToken,
        uint256 bondAmount,
        uint256 minRequiredUsd6,
        uint64 observationWindow
    ) external {
        if (orderBonds[orderId].active) revert BondAlreadyExists();
        if (beneficiary == address(0) || bondToken == address(0)) revert InvalidAddress();
        if (bondAmount == 0 || observationWindow == 0) revert InvalidAmount();

        uint8 decimals = IERC20Minimal(bondToken).decimals();
        uint256 providedUsd6 = CryptoLib.normalizeTo6Decimals(bondAmount, decimals);
        if (providedUsd6 < minRequiredUsd6) revert BondBelowMinimumUsd(providedUsd6, minRequiredUsd6);

        (bool ok, bytes memory ret) = bondToken.call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, msg.sender, address(this), bondAmount)
        );
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TransferFailed();

        orderBonds[orderId] = OrderBond({
            staker: msg.sender,
            beneficiary: beneficiary,
            bondToken: bondToken,
            bondDecimals: decimals,
            bondAmount: bondAmount,
            observationWindow: observationWindow,
            active: true
        });

        emit BondLocked(orderId, msg.sender, beneficiary, bondToken, bondAmount, observationWindow);
    }

    /// @notice P-10: Claim slash based on immutable escrow outcome; strictly one claim per orderId and txNullifier
    function claimSlash(bytes32 orderId) external {
        if (claimedOrderNullifier[orderId]) revert OrderAlreadyClaimed(orderId);

        OrderBond storage b = orderBonds[orderId];
        if (!b.active) revert BondNotFound();

        OrderOutcome memory outcome = escrow.getOrderOutcome(orderId);
        if (outcome.finalizedAt == 0) revert OrderNotFinalized();

        bool slashable = outcome.isChargeback || outcome.status == OrderStatus.EXPIRED_UNPAID;
        if (!slashable) revert NotSlashable();

        if (block.timestamp > outcome.finalizedAt + b.observationWindow) {
            revert ObservationWindowExpired();
        }

        if (outcome.txNullifier != bytes32(0)) {
            if (claimedTxNullifier[outcome.txNullifier]) {
                revert TxNullifierAlreadyClaimed(outcome.txNullifier);
            }
            claimedTxNullifier[outcome.txNullifier] = true;
        }

        claimedOrderNullifier[orderId] = true;
        b.active = false;

        claimable[b.beneficiary][b.bondToken] += b.bondAmount;
        emit BondSlashed(orderId, outcome.txNullifier, b.beneficiary, b.bondAmount);
    }

    /// @notice Release bond to staker once observation window elapses cleanly after finalizedAt
    function releaseBond(bytes32 orderId) external {
        OrderBond storage b = orderBonds[orderId];
        if (!b.active) revert BondNotFound();

        OrderOutcome memory outcome = escrow.getOrderOutcome(orderId);
        if (outcome.finalizedAt == 0) revert OrderNotFinalized();
        if (outcome.isChargeback || outcome.status == OrderStatus.EXPIRED_UNPAID) revert NotSlashable();

        uint64 unlockAt = outcome.finalizedAt + b.observationWindow;
        if (block.timestamp <= unlockAt) revert ObservationWindowActive(unlockAt);

        b.active = false;
        claimable[b.staker][b.bondToken] += b.bondAmount;
        emit BondReleased(orderId, b.staker, b.bondAmount);
    }

    function withdraw(address token, address to, uint256 amount) external {
        if (to == address(0)) revert InvalidAddress();
        if (claimable[msg.sender][token] < amount) revert InvalidAmount();
        claimable[msg.sender][token] -= amount;

        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount)
        );
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TransferFailed();

        emit VaultWithdrawn(msg.sender, to, token, amount);
    }
}
