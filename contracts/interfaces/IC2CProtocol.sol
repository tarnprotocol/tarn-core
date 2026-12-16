// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

interface IERC20Minimal {
    function decimals() external view returns (uint8);
    function balanceOf(address account) external view returns (uint256);
    function transfer(address to, uint256 amount) external returns (bool);
    function transferFrom(address from, address to, uint256 amount) external returns (bool);
}

enum OrderStatus {
    NONE,
    LOCKED,
    PAYMENT_PENDING,
    SETTLED_FULL,
    SETTLED_MANUAL,
    CANCELLED_MUTUAL,
    EXPIRED_UNPAID,
    EXPIRED_PENDING_TIMEOUT
}

struct OrderOutcome {
    OrderStatus status;
    uint64 finalizedAt;
    bytes32 txNullifier;
    address token;
    uint8 tokenDecimals;
    uint256 principalAmount;
    address buyer;
    address seller;
    bool isChargeback;
}

struct Attestation {
    bytes32 orderId;
    bytes32 txNullifier;
    uint256 usdValue6; // Normalized 6-decimal USD value (e.g. $500 = 500_000_000)
    uint64 deadline;
    bytes[] signatures;
}

interface IPaymentVerifier {
    function verifySettlement(Attestation calldata att) external returns (bytes32 txNullifier);
    function verifyPaymentPending(Attestation calldata att) external returns (bytes32 txNullifier);
    function verifyChargeback(Attestation calldata att) external returns (bytes32 txNullifier);
    function isTxNullifierUsed(bytes32 txNullifier) external view returns (bool);
}

interface IC2CEscrow {
    function getOrderOutcome(bytes32 orderId) external view returns (OrderOutcome memory);
}
