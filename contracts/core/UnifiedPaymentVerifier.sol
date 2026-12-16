// SPDX-License-Identifier: BUSL-1.1
pragma solidity ^0.8.24;

import {IPaymentVerifier, Attestation} from "../interfaces/IC2CProtocol.sol";
import {CryptoLib} from "../libraries/CryptoLib.sol";

/// @title UnifiedPaymentVerifier (V2.8.1 Code-Freeze)
/// @notice Slot 3: External TEE multisig verifier with operatorId deduplication and Canary dual circuit breakers (P-03, P-04)
contract UnifiedPaymentVerifier is IPaymentVerifier {
    // =========================== Errors ===========================
    error Unauthorized();
    error InvalidThreshold();
    error AttestationExpired();
    error NullifierAlreadyUsed(bytes32 txNullifier);
    error InsufficientSignatures(uint256 got, uint256 required);
    error SignerNotAscending();
    error EnclaveInactive(address signer);
    error DuplicateOperatorId(bytes32 operatorId);
    error CanarySingleCapExceeded(uint256 value, uint256 cap);
    error CanaryDailyCapExceeded(uint256 projected, uint256 cap);
    error TimelockNotReady(uint64 readyAt);
    error PendingEnclaveNotFound();

    // =========================== Structs ===========================
    struct EnclaveInfo {
        bytes32 pcr0;
        bytes32 operatorId;
        bool isCanary;
        bool active;
        uint64 expiresAt; // 0 = no expiry (or drainingPCR0 grace deadline)
    }

    struct PendingEnclave {
        bytes32 pcr0;
        bytes32 operatorId;
        bool isCanary;
        uint64 readyAt;
        bool exists;
    }

    // =========================== Constants ===========================
    uint64 public constant ENCLAVE_TIMELOCK = 48 hours;
    uint64 public constant CANARY_WINDOW_DURATION = 24 hours;
    uint256 public constant CANARY_SINGLE_CAP_USD6 = 500e6;       // Single tx <= $500
    uint256 public constant CANARY_DAILY_CAP_USD6 = 50_000e6;     // 24h global rolling <= $50,000

    bytes32 public immutable DOMAIN_SEPARATOR;

    bytes32 private constant SETTLEMENT_TYPEHASH = keccak256(
        "PaymentSettlement(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );
    bytes32 private constant PENDING_TYPEHASH = keccak256(
        "PaymentPending(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );
    bytes32 private constant CHARGEBACK_TYPEHASH = keccak256(
        "PaymentChargeback(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );

    // =========================== Storage ===========================
    address public governance;
    address public escrow;
    uint8 public requiredThreshold; // Phase 1/2 = 1; Phase 3 = 2 (2-of-3)

    uint64 public canaryWindowStart;
    uint128 public canaryWindowVolumeUsd6;

    mapping(address => EnclaveInfo) public enclaves;
    mapping(address => PendingEnclave) public pendingEnclaves;
    mapping(bytes32 => bool) public usedTxNullifiers;

    // =========================== Events ===========================
    event EnclaveQueued(address indexed signer, bytes32 pcr0, bytes32 indexed operatorId, bool isCanary, uint64 readyAt);
    event EnclaveActivated(address indexed signer, bytes32 pcr0, bytes32 indexed operatorId, bool isCanary);
    event EnclaveRevoked(address indexed signer);
    event ThresholdUpdated(uint8 oldThreshold, uint8 newThreshold);
    event EscrowBound(address indexed escrow);
    event CanaryVolumeRecorded(uint256 amountUsd6, uint128 windowTotalUsd6);

    // =========================== Modifiers ===========================
    modifier onlyGovernance() {
        if (msg.sender != governance) revert Unauthorized();
        _;
    }

    modifier onlyEscrow() {
        if (msg.sender != escrow) revert Unauthorized();
        _;
    }

    // =========================== Constructor ===========================
    constructor(address _governance, uint8 _initialThreshold) {
        if (_governance == address(0)) revert Unauthorized();
        if (_initialThreshold == 0 || _initialThreshold > 5) revert InvalidThreshold();
        governance = _governance;
        requiredThreshold = _initialThreshold;
        canaryWindowStart = uint64(block.timestamp);

        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256("C2CUnifiedPaymentVerifier"),
                keccak256("2.8.1"),
                block.chainid,
                address(this)
            )
        );
    }

    /// @notice One-time binding to immutable C2CEscrow contract
    function bindEscrow(address _escrow) external onlyGovernance {
        if (escrow != address(0) || _escrow == address(0)) revert Unauthorized();
        escrow = _escrow;
        emit EscrowBound(_escrow);
    }

    /// @notice Queue a new TEE enclave signer (Canary activates immediately under caps; regular enforces 48h timelock)
    function queueEnclave(
        address signer,
        bytes32 pcr0,
        bytes32 operatorId,
        bool isCanary
    ) external onlyGovernance {
        if (signer == address(0) || operatorId == bytes32(0)) revert Unauthorized();
        if (isCanary) {
            enclaves[signer] = EnclaveInfo({
                pcr0: pcr0,
                operatorId: operatorId,
                isCanary: true,
                active: true,
                expiresAt: 0
            });
            emit EnclaveActivated(signer, pcr0, operatorId, true);
        } else {
            uint64 readyAt = uint64(block.timestamp) + ENCLAVE_TIMELOCK;
            pendingEnclaves[signer] = PendingEnclave({
                pcr0: pcr0,
                operatorId: operatorId,
                isCanary: false,
                readyAt: readyAt,
                exists: true
            });
            emit EnclaveQueued(signer, pcr0, operatorId, false, readyAt);
        }
    }

    function activateQueuedEnclave(address signer) external {
        PendingEnclave memory p = pendingEnclaves[signer];
        if (!p.exists) revert PendingEnclaveNotFound();
        if (block.timestamp < p.readyAt) revert TimelockNotReady(p.readyAt);

        delete pendingEnclaves[signer];
        enclaves[signer] = EnclaveInfo({
            pcr0: p.pcr0,
            operatorId: p.operatorId,
            isCanary: p.isCanary,
            active: true,
            expiresAt: 0
        });
        emit EnclaveActivated(signer, p.pcr0, p.operatorId, p.isCanary);
    }

    /// @notice Emergency zero-delay revocation of compromised enclave
    function revokeEnclave(address signer) external onlyGovernance {
        enclaves[signer].active = false;
        emit EnclaveRevoked(signer);
    }

    function setThreshold(uint8 newThreshold) external onlyGovernance {
        if (newThreshold == 0 || newThreshold > 5) revert InvalidThreshold();
        emit ThresholdUpdated(requiredThreshold, newThreshold);
        requiredThreshold = newThreshold;
    }

    /// @notice Initial genesis enclave bootstrap (only usable before bindEscrow)
    function bootstrapEnclave(
        address signer,
        bytes32 pcr0,
        bytes32 operatorId,
        bool isCanary
    ) external onlyGovernance {
        if (escrow != address(0)) revert Unauthorized();
        if (signer == address(0) || operatorId == bytes32(0)) revert Unauthorized();
        enclaves[signer] = EnclaveInfo({
            pcr0: pcr0,
            operatorId: operatorId,
            isCanary: isCanary,
            active: true,
            expiresAt: 0
        });
        emit EnclaveActivated(signer, pcr0, operatorId, isCanary);
    }

    // =========================== Verification APIs ===========================

    function verifySettlement(Attestation calldata att) external override onlyEscrow returns (bytes32) {
        if (usedTxNullifiers[att.txNullifier]) revert NullifierAlreadyUsed(att.txNullifier);
        bytes32 digest = _buildDigest(SETTLEMENT_TYPEHASH, att);
        _verifySignaturesAndCanary(digest, att.signatures, att.usdValue6);
        usedTxNullifiers[att.txNullifier] = true;
        return att.txNullifier;
    }

    /// @notice P-03 / N-04: markPaymentPending is also governed by Canary single-tx & 24h global circuit breakers
    function verifyPaymentPending(Attestation calldata att) external override onlyEscrow returns (bytes32) {
        if (usedTxNullifiers[att.txNullifier]) revert NullifierAlreadyUsed(att.txNullifier);
        bytes32 digest = _buildDigest(PENDING_TYPEHASH, att);
        _verifySignaturesAndCanary(digest, att.signatures, att.usdValue6);
        // Do not burn txNullifier on pending so final settlement with the same receipt succeeds
        return att.txNullifier;
    }

    /// @notice P-04 / N-05: Verify Phase 3 chargeback attestation for external StakeVault slashing
    function verifyChargeback(Attestation calldata att) external override onlyEscrow returns (bytes32) {
        bytes32 digest = _buildDigest(CHARGEBACK_TYPEHASH, att);
        _verifySignaturesAndCanary(digest, att.signatures, att.usdValue6);
        return att.txNullifier;
    }

    function isTxNullifierUsed(bytes32 txNullifier) external view override returns (bool) {
        return usedTxNullifiers[txNullifier];
    }

    // =========================== Internal Core ===========================

    function _buildDigest(bytes32 typehash, Attestation calldata att) internal view returns (bytes32) {
        if (block.timestamp > att.deadline) revert AttestationExpired();
        bytes32 structHash = keccak256(
            abi.encode(typehash, att.orderId, att.txNullifier, att.usdValue6, att.deadline)
        );
        return CryptoLib.toTypedDataHash(DOMAIN_SEPARATOR, structHash);
    }

    function _verifySignaturesAndCanary(
        bytes32 digest,
        bytes[] calldata signatures,
        uint256 usdValue6
    ) internal {
        uint256 sigCount = signatures.length;
        if (sigCount < requiredThreshold) revert InsufficientSignatures(sigCount, requiredThreshold);

        address lastSigner = address(0);
        bytes32[] memory seenOperators = new bytes32[](sigCount);
        bool usedCanary = false;

        for (uint256 i = 0; i < sigCount; ++i) {
            address signer = CryptoLib.recover(digest, signatures[i]);
            if (signer <= lastSigner) revert SignerNotAscending();
            lastSigner = signer;

            EnclaveInfo memory info = enclaves[signer];
            if (!info.active || (info.expiresAt != 0 && block.timestamp > info.expiresAt)) {
                revert EnclaveInactive(signer);
            }

            // P-03 / N-03: Strict operatorId deduplication prevents same-operator active+draining PCR0 bypass
            bytes32 opId = info.operatorId;
            for (uint256 j = 0; j < i; ++j) {
                if (seenOperators[j] == opId) revert DuplicateOperatorId(opId);
            }
            seenOperators[i] = opId;

            if (info.isCanary) {
                usedCanary = true;
            }
        }

        // P-03 / N-04: Enforce Canary single-tx and 24h rolling global caps if any Canary signer participates
        if (usedCanary) {
            if (usdValue6 > CANARY_SINGLE_CAP_USD6) {
                revert CanarySingleCapExceeded(usdValue6, CANARY_SINGLE_CAP_USD6);
            }
            if (block.timestamp >= canaryWindowStart + CANARY_WINDOW_DURATION) {
                canaryWindowStart = uint64(block.timestamp);
                canaryWindowVolumeUsd6 = 0;
            }
            uint256 projected = uint256(canaryWindowVolumeUsd6) + usdValue6;
            if (projected > CANARY_DAILY_CAP_USD6) {
                revert CanaryDailyCapExceeded(projected, CANARY_DAILY_CAP_USD6);
            }
            canaryWindowVolumeUsd6 = uint128(projected);
            emit CanaryVolumeRecorded(usdValue6, canaryWindowVolumeUsd6);
        }
    }
}
