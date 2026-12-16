// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import {
    IERC20Minimal,
    OrderStatus,
    OrderOutcome,
    Attestation,
    IPaymentVerifier,
    IC2CEscrow
} from "../interfaces/IC2CProtocol.sol";
import {CryptoLib} from "../libraries/CryptoLib.sol";

/// @title C2CEscrow (V2.8.1 Code-Freeze Immutable Core)
/// @notice Minimalist non-upgradeable escrow base: custody, state machine, additive fees, rail freezes, Pull-over-Push ledger
/// @dev Immutable by design: no proxy, no Sybil/KYC logic, no cross-chain bridges, no manual arbitration
contract C2CEscrow is IC2CEscrow {
    // =========================== Errors ===========================
    error Reentrancy();
    error Unauthorized();
    error InvalidAmount();
    error InvalidAddress();
    error FeeTooHigh();
    error QuoteExpired();
    error QuoteNonceUsed();
    error GatePermitExpired();
    error InvalidSignature();
    error RailCurrentlyFrozen();
    error RailNotFrozen();
    error OrderAlreadyExists();
    error InvalidOrderStatus(OrderStatus current);
    error OrderNotExpiredYet(uint64 effectiveExpiry);
    error OrderAlreadyExpired();
    error InsufficientHotLiquidity();
    error InsufficientBalance();
    error TokenTransferFailed();
    error FeeOnTransferTokenNotSupported();
    error UsdValueMismatch();

    // =========================== Constants ===========================
    uint16 public constant BPS_DENOMINATOR = 10_000;
    uint16 public constant MAX_PROTOCOL_FEE_BPS = 15; // Additive protocol fee hard cap: 10-15 bps
    uint16 public constant MAX_CHANNEL_FEE_BPS = 15;  // B2B channel fee hard cap: 0-15 bps
    uint16 public constant MAX_CURATOR_FEE_BPS = 20;  // Curator local service fee hard cap: 0-20 bps

    uint64 public constant UNFREEZE_HARD_BUFFER = 2 hours; // P-05: Minimum 2h window after rail unfreeze
    uint64 public constant MAX_ORDER_LIFETIME = 7 days;    // P-05: Absolute maximum order lock duration
    uint64 public constant PENDING_EXTENSION = 24 hours;   // Grace extension for PAYMENT_PENDING

    bytes32 public immutable DOMAIN_SEPARATOR;
    IPaymentVerifier public immutable paymentVerifier;
    address public immutable protocolTreasury;
    address public immutable railGuardian; // Can only toggle rail freeze/unfreeze; cannot touch funds or orders

    uint16 public immutable protocolFeeBps;

    bytes32 private constant JIT_QUOTE_TYPEHASH = keccak256(
        "JitQuote(bytes32 poolId,address seller,address token,uint256 maxPrincipal,uint256 nonce,uint64 deadline)"
    );
    bytes32 private constant GATE_PERMIT_TYPEHASH = keccak256(
        "GatePermit(bytes32 poolId,bytes32 orderId,address buyer,address recipient,uint256 buyerDeposit,address channel,uint16 channelFeeBps,uint16 curatorFeeBps,uint64 deadline)"
    );
    bytes32 private constant MUTUAL_CANCEL_TYPEHASH = keccak256(
        "MutualCancel(bytes32 orderId,uint64 deadline)"
    );

    // =========================== Structs ===========================
    struct PoolConfig {
        address curator;
        address gateSigner; // Pool-level independent risk/whitelist signer (P-08 decoupled entry)
        bool active;
    }

    struct Order {
        bytes32 poolId;
        bytes32 railId;
        address token;
        uint8 tokenDecimals;
        address seller;
        address buyer;
        address recipient;              // Supports ERC-5564 one-time stealth address (P-05)
        bytes32 stealthMetaCommitment;  // P-05: Stealth metadata commitment
        uint256 principal;
        uint256 totalLocked;            // principal + protocolFee + channelFee + curatorFee
        uint256 protocolFee;
        uint256 channelFee;
        uint256 curatorFee;
        address channel;
        address curator;
        uint256 buyerDeposit;
        uint64 createdAt;
        uint64 expiry;
        uint64 pendingExpiry;
        uint64 finalizedAt;             // P-04: Finalization timestamp for external StakeVault observation window
        uint32 freezeIndexAtCreation;   // N-06: Starting freeze window index to prevent unbounded loop DoS
        bool fromHotVault;
        bool isChargeback;              // P-04: Phase 3 chargeback flag
        OrderStatus status;
        bytes32 txNullifier;
    }

    struct CreateOrderParams {
        bytes32 orderId;
        bytes32 poolId;
        bytes32 railId;
        address token;
        address seller;
        address recipient;
        bytes32 stealthMetaCommitment;
        uint256 principal;
        uint256 buyerDeposit;
        address channel;
        uint16 channelFeeBps;
        uint16 curatorFeeBps;
        uint64 lockDuration;
        uint64 permitDeadline;
        bytes gateSignature;
    }

    struct JitQuoteParams {
        uint256 maxPrincipal;
        uint256 nonce;
        uint64 deadline;
        bytes sellerSignature;
    }

    struct FreezeWindow {
        uint64 start;
        uint64 end;
    }

    // =========================== Storage ===========================
    uint256 private _locked = 1;

    mapping(bytes32 => PoolConfig) public pools;
    mapping(bytes32 => Order) public orders;

    // Four-bucket accounting ledger for 1-wei global conservation invariant
    mapping(address => mapping(address => uint256)) public makerHotBalance;  // maker => token => amount
    mapping(address => mapping(address => uint256)) public claimableBalance; // user  => token => amount

    mapping(address => uint256) public totalHotLiquidity;
    mapping(address => uint256) public totalEscrowedPrincipal;
    mapping(address => uint256) public totalActiveBuyerDeposits;
    mapping(address => uint256) public totalPendingPullBalances;

    // N-06: Single-use JIT quote nonce anti-replay
    mapping(address => mapping(uint256 => bool)) public usedQuoteNonces;

    // Rail freeze windows (strictly monotonic & non-overlapping)
    mapping(bytes32 => bool) public railFrozen;
    mapping(bytes32 => uint64) public railCurrentFreezeStart;
    mapping(bytes32 => FreezeWindow[]) public railFreezeWindows;

    // =========================== Events ===========================
    event PoolRegistered(bytes32 indexed poolId, address indexed curator, address indexed gateSigner);
    event PoolGateSignerUpdated(bytes32 indexed poolId, address indexed newGateSigner);
    event HotLiquidityDeposited(address indexed maker, address indexed token, uint256 amount);
    event HotLiquidityWithdrawn(address indexed maker, address indexed token, address indexed to, uint256 amount);
    event OrderCreated(
        bytes32 indexed orderId,
        bytes32 indexed poolId,
        bytes32 indexed railId,
        address seller,
        address buyer,
        address recipient,
        bytes32 stealthMetaCommitment,
        address token,
        uint256 principal,
        uint256 buyerDeposit,
        bool fromHotVault
    );
    event OrderMarkedPending(bytes32 indexed orderId, bytes32 indexed txNullifier, uint64 pendingExpiry);
    event OrderSettled(
        bytes32 indexed orderId,
        OrderStatus status,
        bytes32 indexed txNullifier,
        address indexed recipient,
        bytes32 stealthMetaCommitment,
        uint256 principal
    );
    event OrderCancelledMutual(bytes32 indexed orderId);
    event OrderExpired(bytes32 indexed orderId, OrderStatus status);
    event OrderChargebackRecorded(bytes32 indexed orderId, bytes32 indexed txNullifier);
    event PushFailedCreditedToPull(bytes32 indexed orderId, address indexed beneficiary, address indexed token, uint256 amount);
    event ClaimableWithdrawn(address indexed beneficiary, address indexed to, address indexed token, uint256 amount);
    event RailFrozen(bytes32 indexed railId, uint64 startTime);
    event RailUnfrozen(bytes32 indexed railId, uint64 startTime, uint64 endTime);

    // =========================== Modifiers ===========================
    modifier nonReentrant() {
        if (_locked != 1) revert Reentrancy();
        _locked = 2;
        _;
        _locked = 1;
    }

    // =========================== Constructor ===========================
    constructor(
        address _paymentVerifier,
        address _protocolTreasury,
        address _railGuardian,
        uint16 _protocolFeeBps
    ) {
        if (_paymentVerifier == address(0) || _protocolTreasury == address(0) || _railGuardian == address(0)) {
            revert InvalidAddress();
        }
        if (_protocolFeeBps > MAX_PROTOCOL_FEE_BPS) revert FeeTooHigh();

        paymentVerifier = IPaymentVerifier(_paymentVerifier);
        protocolTreasury = _protocolTreasury;
        railGuardian = _railGuardian;
        protocolFeeBps = _protocolFeeBps;

        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("C2CEscrow"),
                keccak256("2.8.1"),
                block.chainid,
                address(this)
            )
        );
    }

    // =========================== Pool Management (Permissionless Curator) ===========================

    function registerPool(bytes32 poolId, address gateSigner) external {
        if (pools[poolId].active) revert Unauthorized();
        if (gateSigner == address(0)) revert InvalidAddress();
        pools[poolId] = PoolConfig({curator: msg.sender, gateSigner: gateSigner, active: true});
        emit PoolRegistered(poolId, msg.sender, gateSigner);
    }

    function updatePoolGateSigner(bytes32 poolId, address newGateSigner) external {
        PoolConfig storage pool = pools[poolId];
        if (!pool.active || pool.curator != msg.sender) revert Unauthorized();
        if (newGateSigner == address(0)) revert InvalidAddress();
        pool.gateSigner = newGateSigner;
        emit PoolGateSignerUpdated(poolId, newGateSigner);
    }

    // =========================== Slot 1: Hot Liquidity Vault ===========================

    function depositHotLiquidity(address token, uint256 amount) external nonReentrant {
        if (amount == 0) revert InvalidAmount();
        _pullExactTokens(token, msg.sender, amount);
        makerHotBalance[msg.sender][token] += amount;
        totalHotLiquidity[token] += amount;
        emit HotLiquidityDeposited(msg.sender, token, amount);
    }

    /// @notice Withdraw to any clean address `to` (blacklist rescue safe)
    function withdrawHotLiquidity(address token, address to, uint256 amount) external nonReentrant {
        if (to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        uint256 bal = makerHotBalance[msg.sender][token];
        if (bal < amount) revert InsufficientHotLiquidity();

        makerHotBalance[msg.sender][token] = bal - amount;
        totalHotLiquidity[token] -= amount;
        _strictTransfer(token, to, amount);
        emit HotLiquidityWithdrawn(msg.sender, token, to, amount);
    }

    // =========================== Slot 2: Order Creation (Hot Vault & Atomic JIT) ===========================

    function createOrderFromHotVault(CreateOrderParams calldata p) external nonReentrant {
        _createOrder(p, true);
    }

    function createOrderJIT(
        CreateOrderParams calldata p,
        JitQuoteParams calldata q
    ) external nonReentrant {
        if (block.timestamp > q.deadline) revert QuoteExpired();
        if (p.principal > q.maxPrincipal) revert InvalidAmount();
        if (usedQuoteNonces[p.seller][q.nonce]) revert QuoteNonceUsed();

        bytes32 digest = CryptoLib.toTypedDataHash(
            DOMAIN_SEPARATOR,
            keccak256(abi.encode(JIT_QUOTE_TYPEHASH, p.poolId, p.seller, p.token, q.maxPrincipal, q.nonce, q.deadline))
        );
        if (CryptoLib.recover(digest, q.sellerSignature) != p.seller) revert InvalidSignature();

        // N-06: Atomically burn JIT quote nonce to prevent multi-fill replay
        usedQuoteNonces[p.seller][q.nonce] = true;
        _createOrder(p, false);
    }

    function _createOrder(CreateOrderParams calldata p, bool fromHotVault) internal {
        if (railFrozen[p.railId]) revert RailCurrentlyFrozen();
        if (orders[p.orderId].status != OrderStatus.NONE) revert OrderAlreadyExists();
        if (p.principal == 0 || p.lockDuration == 0 || p.lockDuration > MAX_ORDER_LIFETIME) revert InvalidAmount();
        if (p.token == address(0) || p.seller == address(0) || p.recipient == address(0)) revert InvalidAddress();
        if (p.channelFeeBps > MAX_CHANNEL_FEE_BPS || p.curatorFeeBps > MAX_CURATOR_FEE_BPS) revert FeeTooHigh();
        if (p.channelFeeBps > 0 && p.channel == address(0)) revert InvalidAddress();

        PoolConfig memory pool = pools[p.poolId];
        if (!pool.active) revert Unauthorized();

        // Verify pool gateSigner permit (carries off-chain risk decision, 0-deposit exemption & channel fees)
        if (block.timestamp > p.permitDeadline) revert GatePermitExpired();
        bytes32 permitDigest = CryptoLib.toTypedDataHash(
            DOMAIN_SEPARATOR,
            keccak256(
                abi.encode(
                    GATE_PERMIT_TYPEHASH,
                    p.poolId,
                    p.orderId,
                    msg.sender,
                    p.recipient,
                    p.buyerDeposit,
                    p.channel,
                    p.channelFeeBps,
                    p.curatorFeeBps,
                    p.permitDeadline
                )
            )
        );
        if (CryptoLib.recover(permitDigest, p.gateSignature) != pool.gateSigner) revert InvalidSignature();

        uint8 decimals = IERC20Minimal(p.token).decimals();
        CryptoLib.normalizeTo6Decimals(p.principal, decimals);

        // Additive fee calculation
        uint256 pFee = (p.principal * protocolFeeBps) / BPS_DENOMINATOR;
        uint256 chFee = (p.principal * p.channelFeeBps) / BPS_DENOMINATOR;
        uint256 cuFee = (p.principal * p.curatorFeeBps) / BPS_DENOMINATOR;
        uint256 totalLocked = p.principal + pFee + chFee + cuFee;

        // Lock seller liquidity
        if (fromHotVault) {
            uint256 hotBal = makerHotBalance[p.seller][p.token];
            if (hotBal < totalLocked) revert InsufficientHotLiquidity();
            makerHotBalance[p.seller][p.token] = hotBal - totalLocked;
            totalHotLiquidity[p.token] -= totalLocked;
        } else {
            _pullExactTokens(p.token, p.seller, totalLocked);
        }
        totalEscrowedPrincipal[p.token] += totalLocked;

        // Lock buyer deposit (0 when Curator issues zero-deposit permit)
        if (p.buyerDeposit > 0) {
            _pullExactTokens(p.token, msg.sender, p.buyerDeposit);
            totalActiveBuyerDeposits[p.token] += p.buyerDeposit;
        }

        uint64 nowTs = uint64(block.timestamp);
        orders[p.orderId] = Order({
            poolId: p.poolId,
            railId: p.railId,
            token: p.token,
            tokenDecimals: decimals,
            seller: p.seller,
            buyer: msg.sender,
            recipient: p.recipient,
            stealthMetaCommitment: p.stealthMetaCommitment,
            principal: p.principal,
            totalLocked: totalLocked,
            protocolFee: pFee,
            channelFee: chFee,
            curatorFee: cuFee,
            channel: p.channel,
            curator: pool.curator,
            buyerDeposit: p.buyerDeposit,
            createdAt: nowTs,
            expiry: nowTs + p.lockDuration,
            pendingExpiry: 0,
            finalizedAt: 0,
            freezeIndexAtCreation: uint32(railFreezeWindows[p.railId].length),
            fromHotVault: fromHotVault,
            isChargeback: false,
            status: OrderStatus.LOCKED,
            txNullifier: bytes32(0)
        });

        emit OrderCreated(
            p.orderId,
            p.poolId,
            p.railId,
            p.seller,
            msg.sender,
            p.recipient,
            p.stealthMetaCommitment,
            p.token,
            p.principal,
            p.buyerDeposit,
            fromHotVault
        );
    }

    // =========================== Slot 4 & 5: Settlement, Release, Cancel & Expire ===========================

    /// @notice Mark fiat payment as pending upon delayed bank settlement (P-03 Canary cap enforced)
    function markPaymentPending(Attestation calldata att) external nonReentrant {
        Order storage o = orders[att.orderId];
        if (o.status != OrderStatus.LOCKED) revert InvalidOrderStatus(o.status);
        if (block.timestamp > effectiveExpiry(att.orderId)) revert OrderAlreadyExpired();

        uint256 expectedUsd6 = CryptoLib.normalizeTo6Decimals(o.principal, o.tokenDecimals);
        if (att.usdValue6 < expectedUsd6) revert UsdValueMismatch();

        bytes32 nullifier = paymentVerifier.verifyPaymentPending(att);

        uint64 newPendingExp = uint64(block.timestamp) + PENDING_EXTENSION;
        uint64 maxCap = o.createdAt + MAX_ORDER_LIFETIME;
        if (newPendingExp > maxCap) newPendingExp = maxCap;

        o.status = OrderStatus.PAYMENT_PENDING;
        o.pendingExpiry = newPendingExp;
        o.txNullifier = nullifier;

        emit OrderMarkedPending(att.orderId, nullifier, newPendingExp);
    }

    /// @notice Final automated settlement verified by TEE attestation (blacklist-safe Pull fallback)
    function settleOrder(Attestation calldata att) external nonReentrant {
        Order storage o = orders[att.orderId];
        if (o.status != OrderStatus.LOCKED && o.status != OrderStatus.PAYMENT_PENDING) {
            revert InvalidOrderStatus(o.status);
        }

        uint256 expectedUsd6 = CryptoLib.normalizeTo6Decimals(o.principal, o.tokenDecimals);
        if (att.usdValue6 < expectedUsd6) revert UsdValueMismatch();

        bytes32 nullifier = paymentVerifier.verifySettlement(att);

        o.status = OrderStatus.SETTLED_FULL;
        o.txNullifier = nullifier;
        o.finalizedAt = uint64(block.timestamp);

        _executeSettlementPayouts(att.orderId, o, OrderStatus.SETTLED_FULL, nullifier);
    }

    /// @notice Seller manual release sharing terminal status lock with settleOrder (P-05)
    function sellerRelease(bytes32 orderId) external nonReentrant {
        Order storage o = orders[orderId];
        if (msg.sender != o.seller) revert Unauthorized();
        if (o.status != OrderStatus.LOCKED && o.status != OrderStatus.PAYMENT_PENDING) {
            revert InvalidOrderStatus(o.status);
        }

        o.status = OrderStatus.SETTLED_MANUAL;
        o.finalizedAt = uint64(block.timestamp);

        _executeSettlementPayouts(orderId, o, OrderStatus.SETTLED_MANUAL, o.txNullifier);
    }

    function _executeSettlementPayouts(
        bytes32 orderId,
        Order storage o,
        OrderStatus finalStatus,
        bytes32 nullifier
    ) internal {
        address token = o.token;
        totalEscrowedPrincipal[token] -= o.totalLocked;

        // 1. All protocol/channel/curator fees credited to Pull ledger
        if (o.protocolFee > 0) _creditPull(protocolTreasury, token, o.protocolFee);
        if (o.channelFee > 0) _creditPull(o.channel, token, o.channelFee);
        if (o.curatorFee > 0) _creditPull(o.curator, token, o.curatorFee);

        // 2. P-02: Buyer deposit refund routed via Pull-over-Push
        if (o.buyerDeposit > 0) {
            totalActiveBuyerDeposits[token] -= o.buyerDeposit;
            _creditPull(o.buyer, token, o.buyerDeposit);
        }

        // 3. Optimistic push to recipient; fallback to Pull ledger if recipient is blacklisted
        if (!_tryTransfer(token, o.recipient, o.principal)) {
            _creditPull(o.recipient, token, o.principal);
            emit PushFailedCreditedToPull(orderId, o.recipient, token, o.principal);
        }

        emit OrderSettled(orderId, finalStatus, nullifier, o.recipient, o.stealthMetaCommitment, o.principal);
    }

    /// @notice P-01 / P-09: Pre-expiry cancellation requires 2-of-2 EIP-712 mutual signatures; P-02: Pull refunds
    function cancelOrderMutual(
        bytes32 orderId,
        uint64 deadline,
        bytes calldata buyerSig,
        bytes calldata sellerSig
    ) external nonReentrant {
        if (block.timestamp > deadline) revert GatePermitExpired();
        Order storage o = orders[orderId];
        if (o.status != OrderStatus.LOCKED && o.status != OrderStatus.PAYMENT_PENDING) {
            revert InvalidOrderStatus(o.status);
        }

        bytes32 digest = CryptoLib.toTypedDataHash(
            DOMAIN_SEPARATOR,
            keccak256(abi.encode(MUTUAL_CANCEL_TYPEHASH, orderId, deadline))
        );
        if (CryptoLib.recover(digest, buyerSig) != o.buyer) revert InvalidSignature();
        if (CryptoLib.recover(digest, sellerSig) != o.seller) revert InvalidSignature();

        o.status = OrderStatus.CANCELLED_MUTUAL;
        o.finalizedAt = uint64(block.timestamp);

        _refundSellerPrincipal(o);
        if (o.buyerDeposit > 0) {
            totalActiveBuyerDeposits[o.token] -= o.buyerDeposit;
            _creditPull(o.buyer, o.token, o.buyerDeposit);
        }

        emit OrderCancelledMutual(orderId);
    }

    /// @notice P-01: Unilateral expiry allowed strictly after effectiveExpiry; P-02: Pull-over-Push refunds
    function expireOrder(bytes32 orderId) external nonReentrant {
        Order storage o = orders[orderId];
        if (o.status != OrderStatus.LOCKED && o.status != OrderStatus.PAYMENT_PENDING) {
            revert InvalidOrderStatus(o.status);
        }

        uint64 effExp = effectiveExpiry(orderId);
        if (block.timestamp < effExp) revert OrderNotExpiredYet(effExp);

        OrderStatus finalStatus = (o.status == OrderStatus.LOCKED)
            ? OrderStatus.EXPIRED_UNPAID
            : OrderStatus.EXPIRED_PENDING_TIMEOUT;

        o.status = finalStatus;
        o.finalizedAt = uint64(block.timestamp);

        _refundSellerPrincipal(o);

        if (o.buyerDeposit > 0) {
            totalActiveBuyerDeposits[o.token] -= o.buyerDeposit;
            if (finalStatus == OrderStatus.EXPIRED_UNPAID) {
                _creditPull(o.seller, o.token, o.buyerDeposit);
            } else {
                _creditPull(o.buyer, o.token, o.buyerDeposit);
            }
        }

        emit OrderExpired(orderId, finalStatus);
    }

    /// @notice P-04: Record Phase 3 chargeback attestation without touching escrow funds
    function reportChargeback(Attestation calldata att) external nonReentrant {
        Order storage o = orders[att.orderId];
        if (o.status != OrderStatus.SETTLED_FULL && o.status != OrderStatus.SETTLED_MANUAL) {
            revert InvalidOrderStatus(o.status);
        }
        paymentVerifier.verifyChargeback(att);
        o.isChargeback = true;
        emit OrderChargebackRecorded(att.orderId, att.txNullifier);
    }

    /// @notice Pull-over-Push claim entry supporting withdrawal to any clean destination `to`
    function withdrawClaimable(address token, address to, uint256 amount) external nonReentrant {
        if (to == address(0)) revert InvalidAddress();
        if (amount == 0) revert InvalidAmount();
        uint256 bal = claimableBalance[msg.sender][token];
        if (bal < amount) revert InsufficientBalance();

        claimableBalance[msg.sender][token] = bal - amount;
        totalPendingPullBalances[token] -= amount;
        _strictTransfer(token, to, amount);

        emit ClaimableWithdrawn(msg.sender, to, token, amount);
    }

    // =========================== Rail Freeze / Unfreeze (P-05, N-06) ===========================

    function freezeRail(bytes32 railId) external {
        if (msg.sender != railGuardian) revert Unauthorized();
        if (railFrozen[railId]) revert RailCurrentlyFrozen();
        railFrozen[railId] = true;
        railCurrentFreezeStart[railId] = uint64(block.timestamp);
        emit RailFrozen(railId, uint64(block.timestamp));
    }

    function unfreezeRail(bytes32 railId) external {
        if (msg.sender != railGuardian) revert Unauthorized();
        if (!railFrozen[railId]) revert RailNotFrozen();
        uint64 start = railCurrentFreezeStart[railId];
        uint64 end = uint64(block.timestamp);
        railFrozen[railId] = false;
        railCurrentFreezeStart[railId] = 0;
        railFreezeWindows[railId].push(FreezeWindow({start: start, end: end}));
        emit RailUnfrozen(railId, start, end);
    }

    /// @notice Compute effective expiry with freeze extension, 2h unfreeze buffer, and 7d lifetime cap (P-05)
    function effectiveExpiry(bytes32 orderId) public view returns (uint64) {
        Order storage o = orders[orderId];
        uint64 exp = (o.status == OrderStatus.PAYMENT_PENDING) ? o.pendingExpiry : o.expiry;
        uint64 maxCap = o.createdAt + MAX_ORDER_LIFETIME;

        FreezeWindow[] storage windows = railFreezeWindows[o.railId];
        uint256 len = windows.length;
        for (uint256 i = o.freezeIndexAtCreation; i < len; ++i) {
            FreezeWindow memory w = windows[i];
            if (w.start < exp) {
                uint64 overlapStart = w.start > o.createdAt ? w.start : o.createdAt;
                exp += (w.end - overlapStart);
                uint64 minAfterUnfreeze = w.end + UNFREEZE_HARD_BUFFER;
                if (exp < minAfterUnfreeze) {
                    exp = minAfterUnfreeze;
                }
            }
        }

        if (railFrozen[o.railId] && railCurrentFreezeStart[o.railId] < exp) {
            return maxCap;
        }

        return exp > maxCap ? maxCap : exp;
    }

    // =========================== Read-Only Hooks (P-04 & Conservation) ===========================

    function getOrderOutcome(bytes32 orderId) external view override returns (OrderOutcome memory) {
        Order storage o = orders[orderId];
        return OrderOutcome({
            status: o.status,
            finalizedAt: o.finalizedAt,
            txNullifier: o.txNullifier,
            token: o.token,
            tokenDecimals: o.tokenDecimals,
            principalAmount: o.principal,
            buyer: o.buyer,
            seller: o.seller,
            isChargeback: o.isChargeback
        });
    }

    /// @notice Global 1-wei conservation liability check (P-02)
    function totalAccountedLiabilities(address token) external view returns (uint256) {
        return totalHotLiquidity[token]
            + totalEscrowedPrincipal[token]
            + totalActiveBuyerDeposits[token]
            + totalPendingPullBalances[token];
    }

    // =========================== Internal Accounting & Safe Transfer ===========================

    function _refundSellerPrincipal(Order storage o) internal {
        address token = o.token;
        uint256 amount = o.totalLocked;
        totalEscrowedPrincipal[token] -= amount;

        if (o.fromHotVault) {
            makerHotBalance[o.seller][token] += amount;
            totalHotLiquidity[token] += amount;
        } else {
            _creditPull(o.seller, token, amount);
        }
    }

    function _creditPull(address account, address token, uint256 amount) internal {
        claimableBalance[account][token] += amount;
        totalPendingPullBalances[token] += amount;
    }

    function _pullExactTokens(address token, address from, uint256 amount) internal {
        uint256 beforeBal = IERC20Minimal(token).balanceOf(address(this));
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transferFrom.selector, from, address(this), amount)
        );
        if (!ok || (ret.length > 0 && !abi.decode(ret, (bool)))) revert TokenTransferFailed();

        uint256 received = IERC20Minimal(token).balanceOf(address(this)) - beforeBal;
        if (received != amount) revert FeeOnTransferTokenNotSupported();
    }

    function _tryTransfer(address token, address to, uint256 amount) internal returns (bool) {
        (bool ok, bytes memory ret) = token.call(
            abi.encodeWithSelector(IERC20Minimal.transfer.selector, to, amount)
        );
        return ok && (ret.length == 0 || abi.decode(ret, (bool)));
    }

    function _strictTransfer(address token, address to, uint256 amount) internal {
        if (!_tryTransfer(token, to, amount)) revert TokenTransferFailed();
    }
}
