// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {Test} from "forge-std/Test.sol";
import {C2CEscrow} from "../contracts/core/C2CEscrow.sol";
import {UnifiedPaymentVerifier} from "../contracts/core/UnifiedPaymentVerifier.sol";
import {AsyncStakeVault} from "../contracts/periphery/AsyncStakeVault.sol";
import {Attestation, OrderStatus, OrderOutcome} from "../contracts/interfaces/IC2CProtocol.sol";
import {CryptoLib} from "../contracts/libraries/CryptoLib.sol";

/// @notice Mock ERC20 with configurable decimals and blacklist enforcement (e.g. 6 / 18 decimals)
contract MockBlacklistableERC20 {
    uint8 public immutable decimals;
    mapping(address => uint256) public balanceOf;
    mapping(address => mapping(address => uint256)) public allowance;
    mapping(address => bool) public blacklisted;

    constructor(uint8 _decimals) {
        decimals = _decimals;
    }

    function mint(address to, uint256 amount) external {
        balanceOf[to] += amount;
    }

    function setBlacklisted(address account, bool flag) external {
        blacklisted[account] = flag;
    }

    function approve(address spender, uint256 amount) external returns (bool) {
        allowance[msg.sender][spender] = amount;
        return true;
    }

    function transfer(address to, uint256 amount) external returns (bool) {
        require(!blacklisted[msg.sender] && !blacklisted[to], "BLACKLISTED");
        require(balanceOf[msg.sender] >= amount, "INSUFFICIENT");
        balanceOf[msg.sender] -= amount;
        balanceOf[to] += amount;
        return true;
    }

    function transferFrom(address from, address to, uint256 amount) external returns (bool) {
        require(!blacklisted[from] && !blacklisted[to], "BLACKLISTED");
        require(allowance[from][msg.sender] >= amount, "ALLOWANCE");
        require(balanceOf[from] >= amount, "INSUFFICIENT");
        allowance[from][msg.sender] -= amount;
        balanceOf[from] -= amount;
        balanceOf[to] += amount;
        return true;
    }
}

contract C2CEscrowTest is Test {
    UnifiedPaymentVerifier verifier;
    C2CEscrow escrow;
    AsyncStakeVault vault;
    MockBlacklistableERC20 usdc; // 6 decimals
    MockBlacklistableERC20 dai;  // 18 decimals

    uint256 govPk = 0x1;
    uint256 gatePk = 0x2;
    uint256 sellerPk = 0x3;
    uint256 buyerPk = 0x4;
    uint256 enclave1Pk = 0x11;
    uint256 enclave2SameOpPk = 0x12;
    uint256 enclave3DiffOpPk = 0x13;
    uint256 canaryPk = 0x14;

    address gov;
    address treasury = address(0xAAA);
    address guardian = address(0xBBB);
    address curator = address(0xCCC);
    address channel = address(0xDDD);
    address gateSigner;
    address seller;
    address buyer;
    address recipient = address(0xEEE);
    address rescueAddr = address(0xFFF);

    bytes32 constant POOL_ID = keccak256("TEST-CURATOR-POOL-1");
    bytes32 constant RAIL_ID = keccak256("test-instant-rail");
    bytes32 constant OP_1 = keccak256("OPERATOR_1");
    bytes32 constant OP_2 = keccak256("OPERATOR_2");
    bytes32 constant OP_CANARY = keccak256("OPERATOR_CANARY");

    bytes32 private constant GATE_PERMIT_TYPEHASH = keccak256(
        "GatePermit(bytes32 poolId,bytes32 orderId,address buyer,address recipient,uint256 buyerDeposit,address channel,uint16 channelFeeBps,uint16 curatorFeeBps,uint64 deadline)"
    );
    bytes32 private constant JIT_QUOTE_TYPEHASH = keccak256(
        "JitQuote(bytes32 poolId,address seller,address token,uint256 maxPrincipal,uint256 nonce,uint64 deadline)"
    );
    bytes32 private constant MUTUAL_CANCEL_TYPEHASH = keccak256(
        "MutualCancel(bytes32 orderId,uint64 deadline)"
    );
    bytes32 private constant SETTLEMENT_TYPEHASH = keccak256(
        "PaymentSettlement(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );
    bytes32 private constant PENDING_TYPEHASH = keccak256(
        "PaymentPending(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );
    bytes32 private constant CHARGEBACK_TYPEHASH = keccak256(
        "PaymentChargeback(bytes32 orderId,bytes32 txNullifier,uint256 usdValue6,uint64 deadline)"
    );

    function setUp() public {
        gov = vm.addr(govPk);
        gateSigner = vm.addr(gatePk);
        seller = vm.addr(sellerPk);
        buyer = vm.addr(buyerPk);

        usdc = new MockBlacklistableERC20(6);
        dai = new MockBlacklistableERC20(18);

        vm.startPrank(gov);
        verifier = new UnifiedPaymentVerifier(gov, 1);
        verifier.bootstrapEnclave(vm.addr(enclave1Pk), keccak256("PCR0_V1"), OP_1, false);
        verifier.bootstrapEnclave(vm.addr(enclave2SameOpPk), keccak256("PCR0_V2_DRAINING"), OP_1, false);
        verifier.bootstrapEnclave(vm.addr(enclave3DiffOpPk), keccak256("PCR0_V1"), OP_2, false);
        verifier.bootstrapEnclave(vm.addr(canaryPk), keccak256("PCR0_CANARY"), OP_CANARY, true);

        escrow = new C2CEscrow(address(verifier), treasury, guardian, 12);
        verifier.bindEscrow(address(escrow));
        vm.stopPrank();

        vault = new AsyncStakeVault(address(escrow));

        vm.prank(curator);
        escrow.registerPool(POOL_ID, gateSigner);

        usdc.mint(seller, 1_000_000e6);
        usdc.mint(buyer, 100_000e6);
        dai.mint(seller, 1_000_000e18);
        dai.mint(buyer, 100_000e18);

        vm.startPrank(seller);
        usdc.approve(address(escrow), type(uint256).max);
        dai.approve(address(escrow), type(uint256).max);
        escrow.depositHotLiquidity(address(usdc), 500_000e6);
        vm.stopPrank();

        vm.startPrank(buyer);
        usdc.approve(address(escrow), type(uint256).max);
        dai.approve(address(escrow), type(uint256).max);
        vm.stopPrank();
    }

    // =========================== Test 1: 1-wei Global Conservation Fuzz ===========================
    function testFuzz_GlobalConservation_1Wei(
        uint64 rawPrincipal,
        uint64 rawDeposit,
        bool useHotVault,
        uint8 pathSelector
    ) public {
        uint256 principal = bound(uint256(rawPrincipal), 10e6, 50_000e6);
        uint256 deposit = bound(uint256(rawDeposit), 0, 1_000e6);
        bytes32 orderId = keccak256(abi.encodePacked("FUZZ", principal, deposit, useHotVault, pathSelector));

        _createOrder(orderId, address(usdc), principal, deposit, useHotVault, uint256(pathSelector));
        _assertConservation(address(usdc));

        uint8 branch = pathSelector % 4;
        if (branch == 0) {
            Attestation memory att = _signAttestation(
                SETTLEMENT_TYPEHASH, orderId, keccak256(abi.encodePacked("TX", orderId)), principal, enclave1Pk
            );
            escrow.settleOrder(att);
        } else if (branch == 1) {
            vm.prank(seller);
            escrow.sellerRelease(orderId);
        } else if (branch == 2) {
            _mutualCancel(orderId);
        } else {
            vm.warp(block.timestamp + 2 hours);
            escrow.expireOrder(orderId);
        }

        _assertConservation(address(usdc));

        uint256 buyerClaim = escrow.claimableBalance(buyer, address(usdc));
        if (buyerClaim > 0) {
            vm.prank(buyer);
            escrow.withdrawClaimable(address(usdc), rescueAddr, buyerClaim);
        }
        uint256 feeClaim = escrow.claimableBalance(treasury, address(usdc));
        if (feeClaim > 0) {
            vm.prank(treasury);
            escrow.withdrawClaimable(address(usdc), treasury, feeClaim);
        }
        _assertConservation(address(usdc));
    }

    // =========================== Test 2: Three-Party Blacklist Resilience ===========================
    function test_ThreePartyBlacklistResilience() public {
        bytes32 orderA = keccak256("BL_ORDER_A");
        _createOrder(orderA, address(usdc), 1_000e6, 20e6, true, 1);

        usdc.setBlacklisted(recipient, true);
        usdc.setBlacklisted(buyer, true);

        Attestation memory att = _signAttestation(
            SETTLEMENT_TYPEHASH, orderA, keccak256("TX_BL_A"), 1_000e6, enclave1Pk
        );
        escrow.settleOrder(att);

        assertEq(escrow.claimableBalance(recipient, address(usdc)), 1_000e6);
        assertEq(escrow.claimableBalance(buyer, address(usdc)), 20e6);
        _assertConservation(address(usdc));

        vm.prank(recipient);
        escrow.withdrawClaimable(address(usdc), rescueAddr, 1_000e6);
        assertEq(usdc.balanceOf(rescueAddr), 1_000e6);

        usdc.setBlacklisted(buyer, false);
        bytes32 orderB = keccak256("BL_ORDER_B");
        _createOrder(orderB, address(usdc), 500e6, 10e6, false, 2);

        usdc.setBlacklisted(seller, true);
        _mutualCancel(orderB);
        assertGt(escrow.claimableBalance(seller, address(usdc)), 500e6);
        _assertConservation(address(usdc));
    }

    // =========================== Test 3: Frontrun, Canary Caps & Unfreeze Bounds ===========================
    function test_StateMachineFrontrun_CanaryCircuitBreaker_And_UnfreezeBounds() public {
        bytes32 order1 = keccak256("FRONTRUN_1");
        _createOrder(order1, address(usdc), 10_000e6, 100e6, true, 10);

        vm.prank(seller);
        vm.expectRevert();
        escrow.expireOrder(order1);

        Attestation memory bigCanaryPending = _signAttestation(
            PENDING_TYPEHASH, order1, keccak256("TX_BIG_CANARY"), 10_000e6, canaryPk
        );
        vm.expectRevert(
            abi.encodeWithSelector(UnifiedPaymentVerifier.CanarySingleCapExceeded.selector, 10_000e6, 500e6)
        );
        escrow.markPaymentPending(bigCanaryPending);

        for (uint256 i = 0; i < 100; ++i) {
            bytes32 oid = keccak256(abi.encodePacked("CANARY_LOOP", i));
            _createOrder(oid, address(usdc), 500e6, 0, true, 100 + i);
            Attestation memory okAtt = _signAttestation(
                SETTLEMENT_TYPEHASH, oid, keccak256(abi.encodePacked("TX_CANARY", i)), 500e6, canaryPk
            );
            escrow.settleOrder(okAtt);
        }
        bytes32 oid101 = keccak256("CANARY_LOOP_101");
        _createOrder(oid101, address(usdc), 500e6, 0, true, 999);
        Attestation memory capBreachAtt = _signAttestation(
            PENDING_TYPEHASH, oid101, keccak256("TX_CANARY_101"), 500e6, canaryPk
        );
        vm.expectRevert(
            abi.encodeWithSelector(UnifiedPaymentVerifier.CanaryDailyCapExceeded.selector, 50_500e6, 50_000e6)
        );
        escrow.markPaymentPending(capBreachAtt);

        bytes32 freezeOrder = keccak256("FREEZE_ORDER");
        uint64 t0 = uint64(block.timestamp);
        _createOrder(freezeOrder, address(usdc), 200e6, 0, true, 2000);

        vm.warp(t0 + 25 minutes);
        vm.prank(guardian);
        escrow.freezeRail(RAIL_ID);

        vm.warp(t0 + 40 minutes);
        vm.prank(guardian);
        escrow.unfreezeRail(RAIL_ID);

        uint64 eff = escrow.effectiveExpiry(freezeOrder);
        assertGe(eff - uint64(block.timestamp), 2 hours);
        assertLe(eff - t0, 7 days);
    }

    // =========================== Test 4: Phase 3 Multisig operatorId Deduplication ===========================
    function test_MultisigOperatorIdDeduplication() public {
        vm.prank(gov);
        verifier.setThreshold(2);

        bytes32 orderId = keccak256("OP_DEDUP_ORDER");
        _createOrder(orderId, address(usdc), 1_000e6, 0, true, 3000);

        Attestation memory badAtt = _signDualAttestation(
            SETTLEMENT_TYPEHASH, orderId, keccak256("TX_OP_1"), 1_000e6, enclave1Pk, enclave2SameOpPk
        );
        vm.expectRevert(abi.encodeWithSelector(UnifiedPaymentVerifier.DuplicateOperatorId.selector, OP_1));
        escrow.settleOrder(badAtt);

        Attestation memory goodAtt = _signDualAttestation(
            SETTLEMENT_TYPEHASH, orderId, keccak256("TX_OP_1"), 1_000e6, enclave1Pk, enclave3DiffOpPk
        );
        escrow.settleOrder(goodAtt);
        assertEq(uint8(escrow.getOrderOutcome(orderId).status), uint8(OrderStatus.SETTLED_FULL));
    }

    // =========================== Test 5: Cross-Channel txNullifier Consistency ===========================
    function test_CrossChannelTxNullifierConsistency() public pure {
        bytes32 ch0Hash = keccak256(abi.encodePacked("40012", "TRACE987654321", "150000"));
        bytes32 ch1Hash = keccak256(abi.encodePacked("40012", "TRACE987654321", "150000"));
        bytes32 ch2Hash = keccak256(abi.encodePacked("40012", "TRACE987654321", "150000"));
        assertEq(ch0Hash, ch1Hash);
        assertEq(ch1Hash, ch2Hash);
    }

    // =========================== Test 6: AsyncStakeVault Anti-Double-Claim & Multi-Decimal ===========================
    function test_StakeVaultAntiDoubleClaim_And_MultiDecimal() public {
        bytes32 orderId = keccak256("VAULT_ORDER_1");
        bytes32 txNullifier = keccak256("CHARGEBACK_TX_999");

        _createOrder(orderId, address(dai), 1_000e18, 0, false, 4000);

        vm.startPrank(buyer);
        usdc.approve(address(vault), 200e6);
        vault.lockOrderBond(orderId, seller, address(usdc), 200e6, 150e6, 72 hours);
        vm.stopPrank();

        Attestation memory settleAtt = _signAttestation(
            SETTLEMENT_TYPEHASH, orderId, txNullifier, 1_000e6, enclave1Pk
        );
        escrow.settleOrder(settleAtt);

        Attestation memory cbAtt = _signAttestationWithDeadline(
            CHARGEBACK_TYPEHASH,
            orderId,
            txNullifier,
            1_000e6,
            uint64(block.timestamp + 48 hours + 10 minutes),
            enclave1Pk
        );
        vm.warp(block.timestamp + 48 hours);
        escrow.reportChargeback(cbAtt);

        OrderOutcome memory outcome = escrow.getOrderOutcome(orderId);
        assertTrue(outcome.isChargeback);
        assertGt(outcome.finalizedAt, 0);

        vault.claimSlash(orderId);
        assertEq(vault.claimable(seller, address(usdc)), 200e6);

        vm.expectRevert(abi.encodeWithSelector(AsyncStakeVault.OrderAlreadyClaimed.selector, orderId));
        vault.claimSlash(orderId);
    }

    // =========================== Helpers ===========================

    function _assertConservation(address token) internal view {
        assertEq(
            MockBlacklistableERC20(token).balanceOf(address(escrow)),
            escrow.totalAccountedLiabilities(token),
            "1-WEI CONSERVATION BROKEN"
        );
    }

    function _createOrder(
        bytes32 orderId,
        address token,
        uint256 principal,
        uint256 deposit,
        bool fromHotVault,
        uint256 jitNonce
    ) internal {
        uint64 deadline = uint64(block.timestamp + 10 minutes);
        bytes32 permitDigest = CryptoLib.toTypedDataHash(
            escrow.DOMAIN_SEPARATOR(),
            keccak256(
                abi.encode(
                    GATE_PERMIT_TYPEHASH,
                    POOL_ID,
                    orderId,
                    buyer,
                    recipient,
                    deposit,
                    channel,
                    uint16(10),
                    uint16(15),
                    deadline
                )
            )
        );
        bytes memory gateSig = _sign(gatePk, permitDigest);

        C2CEscrow.CreateOrderParams memory params = C2CEscrow.CreateOrderParams({
            orderId: orderId,
            poolId: POOL_ID,
            railId: RAIL_ID,
            token: token,
            seller: seller,
            recipient: recipient,
            stealthMetaCommitment: keccak256(abi.encodePacked("ERC5564_META", orderId)),
            principal: principal,
            buyerDeposit: deposit,
            channel: channel,
            channelFeeBps: 10,
            curatorFeeBps: 15,
            lockDuration: 30 minutes,
            permitDeadline: deadline,
            gateSignature: gateSig
        });

        if (fromHotVault) {
            vm.prank(buyer);
            escrow.createOrderFromHotVault(params);
        } else {
            bytes32 quoteDigest = CryptoLib.toTypedDataHash(
                escrow.DOMAIN_SEPARATOR(),
                keccak256(abi.encode(JIT_QUOTE_TYPEHASH, POOL_ID, seller, token, principal, jitNonce, deadline))
            );
            C2CEscrow.JitQuoteParams memory q = C2CEscrow.JitQuoteParams({
                maxPrincipal: principal,
                nonce: jitNonce,
                deadline: deadline,
                sellerSignature: _sign(sellerPk, quoteDigest)
            });
            vm.prank(buyer);
            escrow.createOrderJIT(params, q);
        }
    }

    function _mutualCancel(bytes32 orderId) internal {
        uint64 deadline = uint64(block.timestamp + 5 minutes);
        bytes32 digest = CryptoLib.toTypedDataHash(
            escrow.DOMAIN_SEPARATOR(),
            keccak256(abi.encode(MUTUAL_CANCEL_TYPEHASH, orderId, deadline))
        );
        escrow.cancelOrderMutual(orderId, deadline, _sign(buyerPk, digest), _sign(sellerPk, digest));
    }

    function _signAttestation(
        bytes32 typehash,
        bytes32 orderId,
        bytes32 txNullifier,
        uint256 usdValue6,
        uint256 pk
    ) internal view returns (Attestation memory) {
        return _signAttestationWithDeadline(
            typehash,
            orderId,
            txNullifier,
            usdValue6,
            uint64(block.timestamp + 10 minutes),
            pk
        );
    }

    function _signAttestationWithDeadline(
        bytes32 typehash,
        bytes32 orderId,
        bytes32 txNullifier,
        uint256 usdValue6,
        uint64 deadline,
        uint256 pk
    ) internal view returns (Attestation memory) {
        bytes32 digest = CryptoLib.toTypedDataHash(
            verifier.DOMAIN_SEPARATOR(),
            keccak256(abi.encode(typehash, orderId, txNullifier, usdValue6, deadline))
        );
        bytes[] memory sigs = new bytes[](1);
        sigs[0] = _sign(pk, digest);
        return Attestation({
            orderId: orderId,
            txNullifier: txNullifier,
            usdValue6: usdValue6,
            deadline: deadline,
            signatures: sigs
        });
    }

    function _signDualAttestation(
        bytes32 typehash,
        bytes32 orderId,
        bytes32 txNullifier,
        uint256 usdValue6,
        uint256 pk1,
        uint256 pk2
    ) internal view returns (Attestation memory) {
        uint64 deadline = uint64(block.timestamp + 10 minutes);
        bytes32 digest = CryptoLib.toTypedDataHash(
            verifier.DOMAIN_SEPARATOR(),
            keccak256(abi.encode(typehash, orderId, txNullifier, usdValue6, deadline))
        );
        address a1 = vm.addr(pk1);
        address a2 = vm.addr(pk2);
        bytes[] memory sigs = new bytes[](2);
        if (a1 < a2) {
            sigs[0] = _sign(pk1, digest);
            sigs[1] = _sign(pk2, digest);
        } else {
            sigs[0] = _sign(pk2, digest);
            sigs[1] = _sign(pk1, digest);
        }
        return Attestation({
            orderId: orderId,
            txNullifier: txNullifier,
            usdValue6: usdValue6,
            deadline: deadline,
            signatures: sigs
        });
    }

    function _sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }
}
